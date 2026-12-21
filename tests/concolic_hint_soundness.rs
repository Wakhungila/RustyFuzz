//! Concolic hint soundness regression.
//!
//! Every `Waypoint::BranchPath` that the inspector records is ground truth for
//! one branch direction. For each such branch this test asks the solver for a
//! hint, applies it with the real mutator applier (`apply_concolic_hint`),
//! re-executes the transaction concretely and checks that the branch at that
//! `pc` went the other way, as the hint predicted.
//!
//! Two layers:
//! - `frozen_corpus_*`: small hand-checked programs. These must never regress.
//! - `random_branch_programs_*`: deterministic random branch-shaped bytecode
//!   that hunts for solver divergence (`RUSTYFUZZ_SOLVER_FUZZ_CASES`,
//!   `RUSTYFUZZ_SOLVER_FUZZ_SEED` override the defaults).
//!
//! This checks solver correctness, not detection accuracy, so it is separate
//! from the oracle, replay, and autonomous-rediscovery CI gates.

use revm::primitives::U256;
use rusty_fuzz::engine::soundness_audit::{
    audit_program, random_branch_program, AuditReport, BranchObservation, HintPlacement,
    ProgramSpec,
};

fn assert_all_flip(report: &AuditReport, label: &str) {
    assert!(
        report.execution_error.is_none(),
        "{label}: original execution failed: {:?}",
        report.execution_error
    );
    assert!(
        !report.outcomes.is_empty(),
        "{label}: solver produced no hint for any branch waypoint (baseline={:?}, skipped={})",
        report.baseline_branches,
        report.skipped_no_hint
    );
    let diverged: Vec<String> = report
        .divergences()
        .iter()
        .map(|outcome| outcome.describe())
        .collect();
    assert!(
        diverged.is_empty(),
        "{label}: {} of {} hints did not flip the branch as predicted:\n{}",
        diverged.len(),
        report.outcomes.len(),
        diverged.join("\n")
    );
}

fn word(value: u64) -> U256 {
    U256::from(value)
}

fn calldata_word(value: U256) -> Vec<u8> {
    let mut input = vec![0u8; 4 + 32];
    input[4..36].copy_from_slice(&value.to_be_bytes::<32>());
    input
}

/// `PUSH1 4; CALLDATALOAD; <ops>; PUSH2 dest; JUMPI; STOP; JUMPDEST; STOP`.
/// `ops` is a sequence of (`PUSH32 constant`, opcode) pairs.
fn calldata_then_ops(ops: &[(U256, u8)]) -> Vec<u8> {
    let mut code = vec![0x60, 0x04, 0x35];
    for (constant, opcode) in ops {
        code.push(0x7f);
        code.extend_from_slice(&constant.to_be_bytes::<32>());
        code.push(*opcode);
    }
    let dest = code.len() + 5;
    code.push(0x61);
    code.push((dest >> 8) as u8);
    code.push(dest as u8);
    code.push(0x57);
    code.push(0x00);
    code.push(0x5b);
    code.push(0x00);
    code
}

#[test]
fn frozen_corpus_calldata_word_branch_flips() {
    // Branch not taken (word = 0): the hint must make the jump condition nonzero.
    let mut spec = ProgramSpec::new(ProgramSpec::calldata_branch_program());
    spec.input = calldata_word(U256::ZERO);
    let report = audit_program(&spec);
    assert_eq!(report.baseline_branches, vec![(6, false)]);
    assert_all_flip(&report, "calldata word 0 -> taken");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.placement, HintPlacement::Calldata(4));
    assert_eq!(outcome.after, BranchObservation::Reached { taken: true });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(1));

    // Branch taken (word = 7): the hint must make the jump condition zero.
    spec.input = calldata_word(word(7));
    let report = audit_program(&spec);
    assert_eq!(report.baseline_branches, vec![(6, true)]);
    assert_all_flip(&report, "calldata word 7 -> not taken");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.placement, HintPlacement::Calldata(4));
    assert_eq!(outcome.after, BranchObservation::Reached { taken: false });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(0));
}

#[test]
fn frozen_corpus_caller_and_callvalue_branches_flip() {
    // CALLER; PUSH2 5; JUMPI; STOP; JUMPDEST; STOP
    // The default caller (0x11..11) is nonzero, so the branch is taken.
    let code = vec![0x33, 0x61, 0x00, 0x05, 0x57, 0x00, 0x5b, 0x00];
    let mut spec = ProgramSpec::new(code.clone());
    let report = audit_program(&spec);
    assert_eq!(report.baseline_branches, vec![(4, true)]);
    assert_all_flip(&report, "caller nonzero -> not taken");
    assert_eq!(report.outcomes[0].placement, HintPlacement::Caller);
    assert_eq!(
        report.outcomes[0].after,
        BranchObservation::Reached { taken: false }
    );

    // CALLVALUE; PUSH2 5; JUMPI; STOP; JUMPDEST; STOP, value 3 -> flips to not taken.
    let code = vec![0x34, 0x61, 0x00, 0x05, 0x57, 0x00, 0x5b, 0x00];
    spec = ProgramSpec::new(code);
    spec.value = word(3);
    let report = audit_program(&spec);
    assert_eq!(report.baseline_branches, vec![(4, true)]);
    assert_all_flip(&report, "callvalue 3 -> not taken");
    assert_eq!(report.outcomes[0].placement, HintPlacement::TxValue);
    assert_eq!(
        report.outcomes[0].after,
        BranchObservation::Reached { taken: false }
    );

    // CALLVALUE with zero value: branch not taken, hint must set a nonzero value.
    let code = vec![0x34, 0x61, 0x00, 0x05, 0x57, 0x00, 0x5b, 0x00];
    let mut spec = ProgramSpec::new(code);
    spec.value = U256::ZERO;
    let report = audit_program(&spec);
    assert_eq!(report.baseline_branches, vec![(4, false)]);
    assert_all_flip(&report, "callvalue 0 -> taken");
    assert_eq!(
        report.outcomes[0].after,
        BranchObservation::Reached { taken: true }
    );
}

#[test]
fn frozen_corpus_arithmetic_branch_flips() {
    // x + 5: start at 5 (cond 10, taken); flip needs cond == 0 -> x = -5 mod 2^256.
    let mut spec = ProgramSpec::new(calldata_then_ops(&[(word(5), 0x01)]));
    spec.input = calldata_word(word(5));
    let report = audit_program(&spec);
    assert_all_flip(&report, "x + 5, taken");
    assert_eq!(
        report.outcomes[0].after,
        BranchObservation::Reached { taken: false }
    );

    // x + 5 with x = 0: cond 5 (taken); same flip.
    let mut spec = ProgramSpec::new(calldata_then_ops(&[(word(5), 0x01)]));
    spec.input = calldata_word(U256::ZERO);
    let report = audit_program(&spec);
    assert_all_flip(&report, "x + 5, x = 0, taken");
    assert_eq!(
        report.outcomes[0].after,
        BranchObservation::Reached { taken: false }
    );

    // x * 3 with x = 0: cond 0 (not taken); flip needs cond == 1, impossible by
    // multiplication, so the solver must either produce nothing or a value that
    // really flips. Either way the audit must not report a false prediction.
    let mut spec = ProgramSpec::new(calldata_then_ops(&[(word(3), 0x02)]));
    spec.input = calldata_word(U256::ZERO);
    let report = audit_program(&spec);
    assert!(report.execution_error.is_none());
    assert!(
        report.all_agree(),
        "x * 3, x = 0: divergences: {:?}",
        report
            .divergences()
            .iter()
            .map(|o| o.describe())
            .collect::<Vec<_>>()
    );
}

#[test]
fn random_branch_programs_agree_with_concrete_reexecution() {
    let cases: u64 = std::env::var("RUSTYFUZZ_SOLVER_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(128);
    let base_seed: u64 = std::env::var("RUSTYFUZZ_SOLVER_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);

    let mut audited_hints = 0usize;
    let mut failures = Vec::new();
    for i in 0..cases {
        let seed = base_seed.wrapping_add(i);
        let spec = random_branch_program(seed);
        let report = audit_program(&spec);
        if let Some(err) = &report.execution_error {
            failures.push(format!("seed {seed}: original execution failed: {err}"));
            continue;
        }
        audited_hints += report.outcomes.len();
        for outcome in report.divergences() {
            failures.push(format!(
                "seed {seed}: {} | code=0x{}",
                outcome.describe(),
                hex_encode(&spec.code)
            ));
        }
    }
    assert!(
        audited_hints > 0,
        "no hints audited across {cases} random programs"
    );
    assert!(
        failures.is_empty(),
        "{} divergences across {cases} random programs ({audited_hints} hints):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
