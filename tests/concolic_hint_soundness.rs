//! Concolic hint soundness regression.
//!
//! The audit covers two kinds of sites the inspector records:
//! - `Waypoint::BranchPath`: ground truth for one `JUMPI` direction;
//! - `Waypoint::Comparison` with taint: a comparison opcode clears the taint on
//!   its result, so the common `if (x == CONST)` / `if (x < CONST)` shape
//!   emits no `BranchPath` at all, only this waypoint.
//!
//! For each site this test asks the solver for a hint, applies it with the real
//! mutator applier (`apply_concolic_hint`), re-executes the transaction
//! concretely and checks that the branch direction or comparison result went
//! the other way, as the hint predicted.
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
use rusty_fuzz::engine::concolic::ConcolicStrategy;
use rusty_fuzz::engine::soundness_audit::{
    audit_program, random_branch_program, AuditReport, AuditedSite, HintPlacement, ProgramSpec,
    SiteObservation,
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

/// Append `PUSH2 dest; JUMPI; STOP; JUMPDEST; STOP` to `code`.
fn append_branch(code: &mut Vec<u8>) {
    let dest = code.len() + 5;
    code.push(0x61);
    code.push((dest >> 8) as u8);
    code.push(dest as u8);
    code.push(0x57);
    code.push(0x00);
    code.push(0x5b);
    code.push(0x00);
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
    append_branch(&mut code);
    code
}

/// `if (x <opcode> constant)` on the calldata word at offset 4, followed by
/// `JUMPI`. `tainted_on_left` puts the calldata word on the LHS (top of stack
/// at the comparison opcode).
fn calldata_comparison_program(tainted_on_left: bool, opcode: u8, constant: U256) -> Vec<u8> {
    let mut code = Vec::new();
    if tainted_on_left {
        code.push(0x7f);
        code.extend_from_slice(&constant.to_be_bytes::<32>());
        code.extend_from_slice(&[0x60, 0x04, 0x35]);
    } else {
        code.extend_from_slice(&[0x60, 0x04, 0x35]);
        code.push(0x7f);
        code.extend_from_slice(&constant.to_be_bytes::<32>());
    }
    code.push(opcode);
    append_branch(&mut code);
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
    assert_eq!(outcome.after, SiteObservation::Reached { value: true });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(1));

    // Branch taken (word = 7): the hint must make the jump condition zero.
    spec.input = calldata_word(word(7));
    let report = audit_program(&spec);
    assert_eq!(report.baseline_branches, vec![(6, true)]);
    assert_all_flip(&report, "calldata word 7 -> not taken");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.placement, HintPlacement::Calldata(4));
    assert_eq!(outcome.after, SiteObservation::Reached { value: false });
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
        SiteObservation::Reached { value: false }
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
        SiteObservation::Reached { value: false }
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
        SiteObservation::Reached { value: true }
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
        SiteObservation::Reached { value: false }
    );

    // x + 5 with x = 0: cond 5 (taken); same flip.
    let mut spec = ProgramSpec::new(calldata_then_ops(&[(word(5), 0x01)]));
    spec.input = calldata_word(U256::ZERO);
    let report = audit_program(&spec);
    assert_all_flip(&report, "x + 5, x = 0, taken");
    assert_eq!(
        report.outcomes[0].after,
        SiteObservation::Reached { value: false }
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
fn frozen_corpus_comparison_branch_flips() {
    // if (x == 42) with x = 7: the EQ clears the taint on its result, so the
    // inspector emits only a Comparison waypoint (no BranchPath at JUMPI).
    // The audit must exercise FlipComparison end to end.
    let mut spec = ProgramSpec::new(calldata_comparison_program(true, 0x14, word(42)));
    spec.input = calldata_word(word(7));
    let report = audit_program(&spec);
    assert!(report.baseline_branches.is_empty());
    assert_eq!(report.baseline_comparisons.len(), 1);
    assert!(!report.baseline_comparisons[0].1);
    assert_all_flip(&report, "x == 42, false -> true");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.site, AuditedSite::Comparison);
    assert_eq!(outcome.placement, HintPlacement::Calldata(4));
    assert_eq!(
        outcome.hint.strategy,
        ConcolicStrategy::FlipComparison {
            opcode: 0x14,
            target_true: true,
        }
    );
    assert_eq!(outcome.after, SiteObservation::Reached { value: true });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(42));

    // if (x == 42) with x = 42: condition true, flip needs x != 42.
    let mut spec = ProgramSpec::new(calldata_comparison_program(true, 0x14, word(42)));
    spec.input = calldata_word(word(42));
    let report = audit_program(&spec);
    assert_all_flip(&report, "x == 42, true -> false");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.site, AuditedSite::Comparison);
    assert_eq!(
        outcome.hint.strategy,
        ConcolicStrategy::FlipComparison {
            opcode: 0x14,
            target_true: false,
        }
    );
    assert_eq!(outcome.after, SiteObservation::Reached { value: false });
    assert_ne!(U256::from_be_bytes(outcome.hint.word), word(42));

    // if (x < 10) with x = 5: condition true, flip needs x >= 10.
    let mut spec = ProgramSpec::new(calldata_comparison_program(true, 0x10, word(10)));
    spec.input = calldata_word(word(5));
    let report = audit_program(&spec);
    assert_all_flip(&report, "x < 10, true -> false");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.site, AuditedSite::Comparison);
    assert_eq!(outcome.after, SiteObservation::Reached { value: false });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(10));

    // if (x < 10) with x = 15: condition false, flip needs x < 10.
    let mut spec = ProgramSpec::new(calldata_comparison_program(true, 0x10, word(10)));
    spec.input = calldata_word(word(15));
    let report = audit_program(&spec);
    assert_all_flip(&report, "x < 10, false -> true");
    assert_eq!(
        report.outcomes[0].after,
        SiteObservation::Reached { value: true }
    );

    // Tainted operand on the RHS: if (10 < x) with x = 5 is false; flip needs
    // x > 10.
    let mut spec = ProgramSpec::new(calldata_comparison_program(false, 0x10, word(10)));
    spec.input = calldata_word(word(5));
    let report = audit_program(&spec);
    assert!(report.baseline_branches.is_empty());
    assert_eq!(report.baseline_comparisons.len(), 1);
    assert_all_flip(&report, "10 < x, false -> true");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.site, AuditedSite::Comparison);
    assert_eq!(outcome.after, SiteObservation::Reached { value: true });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(11));

    // if (x + 5 == 42) with x = 10: the solver must invert the arithmetic
    // expression on the comparison path, not write the raw constant.
    let mut code = vec![0x60, 0x04, 0x35]; // CALLDATALOAD(4)
    code.push(0x7f);
    code.extend_from_slice(&word(5).to_be_bytes::<32>());
    code.push(0x01); // ADD
    code.push(0x7f);
    code.extend_from_slice(&word(42).to_be_bytes::<32>());
    code.push(0x14); // EQ
    append_branch(&mut code);
    let mut spec = ProgramSpec::new(code);
    spec.input = calldata_word(word(10));
    let report = audit_program(&spec);
    assert!(report.baseline_branches.is_empty());
    assert_eq!(report.baseline_comparisons.len(), 1);
    assert_all_flip(&report, "x + 5 == 42, false -> true");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.site, AuditedSite::Comparison);
    assert_eq!(outcome.placement, HintPlacement::Calldata(4));
    assert_eq!(outcome.after, SiteObservation::Reached { value: true });
    assert_eq!(U256::from_be_bytes(outcome.hint.word), word(37));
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
    let mut audited_branch_hints = 0usize;
    let mut audited_comparison_hints = 0usize;
    let mut flip_branch_hints = 0usize;
    let mut flip_comparison_hints = 0usize;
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
        for outcome in &report.outcomes {
            match outcome.site {
                AuditedSite::Branch => audited_branch_hints += 1,
                AuditedSite::Comparison => audited_comparison_hints += 1,
            }
            match outcome.hint.strategy {
                ConcolicStrategy::FlipBranch { .. } => flip_branch_hints += 1,
                ConcolicStrategy::FlipComparison { .. } => flip_comparison_hints += 1,
                ConcolicStrategy::ArithmeticBoundary { .. } => {}
            }
        }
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
        audited_branch_hints > 0 && flip_branch_hints > 0,
        "no BranchPath/FlipBranch hints audited across {cases} random programs (branch={audited_branch_hints}, flip_branch={flip_branch_hints})"
    );
    assert!(
        audited_comparison_hints > 0 && flip_comparison_hints > 0,
        "no Comparison/FlipComparison hints audited across {cases} random programs (comparison={audited_comparison_hints}, flip_comparison={flip_comparison_hints})"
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
