//! Concolic hint soundness audit.
//!
//! The campaign path records `Waypoint::BranchPath` entries during concrete
//! execution (ground truth: which way a `JUMPI` actually went) and asks
//! [`ConcolicSolver::solve_hint`] for a [`ConcolicHint`] that should flip that
//! branch. `ConcolicHintStats::successful` only counts hints whose mutation led
//! to new coverage or a finding, so nothing in the campaign path checks whether
//! the solver's *specific prediction* came true.
//!
//! The audit also covers `Waypoint::Comparison` entries. A comparison opcode
//! clears the taint on its own result in the inspector, so the common shape
//! `if (x == CONST)` emits only a `Comparison` waypoint (no `BranchPath` at the
//! `JUMPI`). For those waypoints the solver predicts that the comparison
//! result flips (`ConcolicStrategy::FlipComparison`), and the audit checks
//! that result on concrete re-execution.
//!
//! This module performs that check end to end:
//!
//! 1. execute the transaction concretely and collect every branch and tainted
//!    comparison waypoint;
//! 2. ask the solver for a hint for each site;
//! 3. apply the hint with the same applier the mutator uses
//!    (`crate::evm::fuzz::apply_concolic_hint`);
//! 4. re-execute the modified transaction from the same initial state;
//! 5. compare the re-run's outcome at that `pc` with the predicted one (the
//!    opposite of the original): branch direction for a branch site,
//!    comparison result for a comparison site.
//!
//! Any agreement failure means the taint tracking, the symbolic expression
//! model, the SMT encoding, or the inversion heuristic produced a hint that
//! does not do what it claims. It is independent of coverage.
//!
//! The audit is used by `tests/concolic_hint_soundness.rs`:
//! - a frozen corpus of small hand-checked programs (`ProgramSpec::branch_program`
//!   and explicit `ProgramSpec`s) that must always agree;
//! - [`random_branch_program`], a deterministic generator of branch-shaped
//!   bytecode (tainted calldata/caller/call value, arithmetic chain, optional
//!   comparison against a constant, `JUMPI`) that hunts for divergence between
//!   the predicted and the actual outcome.

use crate::common::types::{ChainState, SingletonTx, Waypoint};
use crate::engine::concolic::{ConcolicHint, ConcolicRepairTarget, ConcolicSolver};
use crate::evm::fork::create_offline_fallback_block_env;
use crate::evm::fuzz::{abi_hint_offset, apply_concolic_hint};
use revm::context::BlockEnv;
use revm::database::CacheDB;
use revm::primitives::{Address, U256};
use revm::state::{AccountInfo, Bytecode};
use rustyfuzz_evm::dataflow::DataflowRegistry;
use rustyfuzz_evm::execution::TxExecutionResult;
use rustyfuzz_evm::executor::EvmExecutor;
use rustyfuzz_evm::fork_db::ForkDb;
use rustyfuzz_evm::inspector::MAP_SIZE;
use std::collections::HashMap;

/// A single-transaction EVM program to audit: the deployed code, optional
/// storage slots, and the transaction inputs.
#[derive(Debug, Clone)]
pub struct ProgramSpec {
    pub code: Vec<u8>,
    pub storage: Vec<(U256, U256)>,
    pub target: Address,
    pub caller: Address,
    pub value: U256,
    pub input: Vec<u8>,
}

impl ProgramSpec {
    /// Program with the default audit target (`0x22..22`), caller (`0x11..11`),
    /// zero value and empty calldata.
    pub fn new(code: Vec<u8>) -> Self {
        Self {
            code,
            storage: Vec::new(),
            target: Address::repeat_byte(0x22),
            caller: Address::repeat_byte(0x11),
            value: U256::ZERO,
            input: Vec::new(),
        }
    }

    /// Bytecode of the form:
    /// `PUSH1 4; CALLDATALOAD; PUSH2 dest; JUMPI; STOP; JUMPDEST; STOP`.
    /// `dest` is byte 10, the `JUMPDEST` after the fallthrough `STOP`.
    pub fn calldata_branch_program() -> Vec<u8> {
        vec![
            0x60, 0x04, // PUSH1 4
            0x35, // CALLDATALOAD
            0x61, 0x00, 0x0a, // PUSH2 10
            0x57, // JUMPI
            0x00, // STOP (fallthrough, pc 8)
            0x5b, // JUMPDEST (pc 10)
            0x00, // STOP
        ]
    }
}

/// Where the applier wrote the hint's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintPlacement {
    /// Calldata byte offset that received the 32-byte word.
    Calldata(usize),
    Caller,
    TxValue,
}

impl HintPlacement {
    fn of(tx: &SingletonTx, hint: &ConcolicHint) -> Self {
        match hint.repair_target {
            ConcolicRepairTarget::Caller => HintPlacement::Caller,
            ConcolicRepairTarget::TxValue => HintPlacement::TxValue,
            ConcolicRepairTarget::CalldataWord => {
                let placement = abi_hint_offset(&tx.input, hint.calldata_offset, None)
                    .unwrap_or(hint.calldata_offset);
                HintPlacement::Calldata(placement)
            }
        }
    }
}

/// Kind of waypoint the audit re-executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditedSite {
    /// `Waypoint::BranchPath`: the audit checks the `JUMPI` direction.
    Branch,
    /// `Waypoint::Comparison`: the comparison result cleared its taint, so no
    /// `BranchPath` exists; the audit checks the comparison result itself.
    Comparison,
}

/// What the re-execution did at the audited site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteObservation {
    /// The site was reached and produced this value (branch taken, or
    /// comparison condition held).
    Reached { value: bool },
    /// The site was never reached in the re-run.
    NotReached,
    /// The re-execution itself returned an error.
    ExecutionFailed(String),
}

/// Result of auditing one solver hint against concrete re-execution.
#[derive(Debug, Clone)]
pub struct HintAuditOutcome {
    /// Zero-based occurrence index of this `pc` among the original run's
    /// waypoints of the same kind (a loop can hit the same `pc` more than
    /// once).
    pub occurrence: usize,
    pub pc: usize,
    pub site: AuditedSite,
    /// Ground truth in the original run (branch taken, or comparison held).
    pub before: bool,
    pub hint: ConcolicHint,
    pub placement: HintPlacement,
    /// Ground truth in the re-run with the hint applied.
    pub after: SiteObservation,
}

impl HintAuditOutcome {
    /// True when the re-run reaches the site and produces the opposite value
    /// — exactly what the hint predicted.
    pub fn flipped(&self) -> bool {
        matches!(self.after, SiteObservation::Reached { value } if value != self.before)
    }

    /// True when the solver made a prediction and concrete execution did not
    /// match it.
    pub fn diverged(&self) -> bool {
        !self.flipped()
    }

    pub fn describe(&self) -> String {
        let site = match self.site {
            AuditedSite::Branch => "branch",
            AuditedSite::Comparison => "comparison",
        };
        let after = match &self.after {
            SiteObservation::Reached { value } => format!("value={value}"),
            SiteObservation::NotReached => "not reached".to_string(),
            SiteObservation::ExecutionFailed(err) => format!("re-execution failed: {err}"),
        };
        format!(
            "site={} pc={} occurrence={} before={} -> {} (hint source={:?} target={:?} placement={:?} strategy={:?})",
            site,
            self.pc,
            self.occurrence,
            self.before,
            after,
            self.hint.source,
            self.hint.repair_target,
            self.placement,
            self.hint.strategy,
        )
    }
}

/// Full audit result for one program.
#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    /// Branch waypoints in the original run, in order (`pc`, `taken`).
    pub baseline_branches: Vec<(usize, bool)>,
    /// Tainted comparison waypoints in the original run, in order (`pc`,
    /// `condition`).
    pub baseline_comparisons: Vec<(usize, bool)>,
    /// Number of audited waypoints for which the solver returned no hint.
    pub skipped_no_hint: usize,
    /// One outcome per hint the solver produced.
    pub outcomes: Vec<HintAuditOutcome>,
    /// Set when the original execution itself failed.
    pub execution_error: Option<String>,
}

impl AuditReport {
    pub fn divergences(&self) -> Vec<&HintAuditOutcome> {
        self.outcomes.iter().filter(|o| o.diverged()).collect()
    }

    pub fn all_agree(&self) -> bool {
        self.execution_error.is_none() && self.outcomes.iter().all(|o| o.flipped())
    }
}

fn branches(waypoints: &[Waypoint]) -> Vec<(usize, bool)> {
    waypoints
        .iter()
        .filter_map(|w| match w {
            Waypoint::BranchPath { pc, taken, .. } => Some((*pc, *taken)),
            _ => None,
        })
        .collect()
}

/// Every tainted comparison waypoint, in order (`pc`, `condition`).
fn comparisons(waypoints: &[Waypoint]) -> Vec<(usize, bool)> {
    waypoints
        .iter()
        .filter_map(|w| match w {
            Waypoint::Comparison {
                pc,
                condition,
                taint_source: Some(_),
                ..
            } => Some((*pc, *condition)),
            _ => None,
        })
        .collect()
}

/// One audited waypoint with its occurrence index at that `(site, pc)`.
struct AuditedWaypoint<'a> {
    site: AuditedSite,
    pc: usize,
    occurrence: usize,
    before: bool,
    waypoint: &'a Waypoint,
}

fn audited_waypoints(waypoints: &[Waypoint]) -> Vec<AuditedWaypoint<'_>> {
    let mut seen: HashMap<(AuditedSite, usize), usize> = HashMap::new();
    let mut out = Vec::new();
    for waypoint in waypoints {
        let (site, pc, before) = match waypoint {
            Waypoint::BranchPath { pc, taken, .. } => (AuditedSite::Branch, *pc, *taken),
            Waypoint::Comparison {
                pc,
                condition,
                taint_source: Some(_),
                ..
            } => (AuditedSite::Comparison, *pc, *condition),
            _ => continue,
        };
        let count = seen.entry((site, pc)).or_insert(0);
        out.push(AuditedWaypoint {
            site,
            pc,
            occurrence: *count,
            before,
            waypoint,
        });
        *count += 1;
    }
    out
}

fn observe_at(
    waypoints: &[Waypoint],
    site: AuditedSite,
    pc: usize,
    occurrence: usize,
) -> SiteObservation {
    let values: Vec<bool> = waypoints
        .iter()
        .filter_map(|w| match (site, w) {
            (
                AuditedSite::Branch,
                Waypoint::BranchPath {
                    pc: waypoint_pc,
                    taken,
                    ..
                },
            ) if *waypoint_pc == pc => Some(*taken),
            (
                AuditedSite::Comparison,
                Waypoint::Comparison {
                    pc: waypoint_pc,
                    condition,
                    taint_source: Some(_),
                    ..
                },
            ) if *waypoint_pc == pc => Some(*condition),
            _ => None,
        })
        .collect();
    match values.get(occurrence) {
        Some(&value) => SiteObservation::Reached { value },
        None => SiteObservation::NotReached,
    }
}

fn base_db(spec: &ProgramSpec) -> CacheDB<ForkDb> {
    let mut db = CacheDB::new(ForkDb::empty());
    db.insert_account_info(
        spec.target,
        AccountInfo::default().with_code(Bytecode::new_raw(spec.code.clone().into())),
    );
    for (slot, value) in &spec.storage {
        let _ = db.insert_account_storage(spec.target, *slot, *value);
    }
    db.insert_account_info(
        spec.caller,
        AccountInfo {
            // Any 256-bit `msg.value` the solver predicts must be fundable.
            balance: U256::MAX,
            ..Default::default()
        },
    );
    db
}

fn execute(
    db: &CacheDB<ForkDb>,
    block_env: &BlockEnv,
    tx: &SingletonTx,
) -> Result<TxExecutionResult, String> {
    let mut chain_state = ChainState::Evm(db.clone());
    let mut env = block_env.clone();
    let mut coverage = vec![0u8; MAP_SIZE];
    let mut dataflow = DataflowRegistry::default();
    let mut waypoints = Vec::new();
    EvmExecutor::exploration()
        .execute_with_result(
            &mut chain_state,
            &mut env,
            tx,
            &mut coverage,
            &mut dataflow,
            &mut waypoints,
            0,
        )
        .map_err(|err| format!("{err}"))
}

/// Run the full soundness audit on one program: record ground truth, solve a
/// hint per branch or tainted comparison waypoint, apply it, re-execute, and
/// compare.
pub fn audit_program(spec: &ProgramSpec) -> AuditReport {
    let db = base_db(spec);
    let block_env = create_offline_fallback_block_env(1);
    let tx = SingletonTx {
        caller: spec.caller,
        to: spec.target,
        value: spec.value,
        input: spec.input.clone(),
        is_victim: false,
    };

    let result = match execute(&db, &block_env, &tx) {
        Ok(result) => result,
        Err(err) => {
            return AuditReport {
                execution_error: Some(err),
                ..Default::default()
            };
        }
    };

    let baseline_branches = branches(&result.waypoints);
    let baseline_comparisons = comparisons(&result.waypoints);
    let solver = ConcolicSolver::new();
    let mut report = AuditReport {
        baseline_branches,
        baseline_comparisons,
        ..Default::default()
    };

    for audited in audited_waypoints(&result.waypoints) {
        let Some(hint) = solver.solve_hint(0, audited.waypoint) else {
            report.skipped_no_hint += 1;
            continue;
        };
        let mut mutated = tx.clone();
        let placement = HintPlacement::of(&mutated, &hint);
        let _ = apply_concolic_hint(&mut mutated, &hint, None);

        let after = match execute(&db, &block_env, &mutated) {
            Ok(rerun) => observe_at(
                &rerun.waypoints,
                audited.site,
                audited.pc,
                audited.occurrence,
            ),
            Err(err) => SiteObservation::ExecutionFailed(err),
        };

        report.outcomes.push(HintAuditOutcome {
            occurrence: audited.occurrence,
            pc: audited.pc,
            site: audited.site,
            before: audited.before,
            hint,
            placement,
            after,
        });
    }

    report
}

// ─────────────────────────────────────────────────────────────────────────────
// Fuzz-the-solver mode: deterministic random branch-shaped bytecode.
// ─────────────────────────────────────────────────────────────────────────────

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 32
    }

    fn below(&mut self, n: u64) -> u64 {
        // Multiply-shift uses the high bits of the output; `% n` on the low
        // bits was biased for consecutive seeds (`below(2)` picked one value
        // almost every time), which starved the comparison variant.
        ((u128::from(self.next()) * u128::from(n.max(1))) >> 32) as u64
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

fn push32(out: &mut Vec<u8>, value: U256) {
    out.push(0x7f); // PUSH32
    out.extend_from_slice(&value.to_be_bytes::<32>());
}

/// Build one deterministic random branch-shaped program from `seed`.
///
/// Shape: a tainted value (`CALLDATALOAD` at a word offset, `CALLER`, or
/// `CALLVALUE`), zero to two arithmetic operations with a constant, then
/// either the value itself or a comparison of it against a constant, then
/// `PUSH2 dest; JUMPI; STOP; JUMPDEST; STOP`.
///
/// The comparison variant covers the common `if (x == CONST)` / `if (x < CONST)`
/// shape. Comparison opcodes clear the taint on their result, so the inspector
/// records only a `Waypoint::Comparison` for it, never a `BranchPath`.
pub fn random_branch_program(seed: u64) -> ProgramSpec {
    let mut rng = Lcg(seed ^ 0x9e37_79b9_7f4a_7c15);
    let mut prefix = Vec::new();

    const OPS: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x06, 0x16, 0x17, 0x18];
    const CONSTANTS: [u64; 9] = [0, 1, 2, 7, 10, 255, 256, 65_537, 1_000_000];
    let comparison_op = rng.pick(&[0x10u8, 0x11, 0x12, 0x13, 0x14]);
    let use_comparison = rng.below(2) == 0;
    let tainted_on_left = use_comparison && rng.below(2) == 0;
    let mut comparison_constant = U256::from(rng.pick(&CONSTANTS));
    if rng.below(8) == 0 {
        comparison_constant = U256::MAX - U256::from(rng.below(3));
    }
    if use_comparison && tainted_on_left {
        // Push the comparison RHS first so the tainted value ends up on top of
        // the stack (the LHS) at the comparison opcode. The arithmetic chain
        // below only consumes values above it.
        push32(&mut prefix, comparison_constant);
    }

    let head = rng.below(3);
    let calldata_offset: usize = match head {
        0 => {
            let word = rng.below(4) as u8;
            let offset = 4 + word * 32;
            prefix.push(0x60); // PUSH1 offset
            prefix.push(offset);
            prefix.push(0x35); // CALLDATALOAD
            offset as usize
        }
        1 => {
            prefix.push(0x33); // CALLER
            0
        }
        _ => {
            prefix.push(0x34); // CALLVALUE
            0
        }
    };

    let op_count = rng.below(3);
    for _ in 0..op_count {
        let op = rng.pick(&OPS);
        let mut constant = U256::from(rng.pick(&CONSTANTS));
        if rng.below(8) == 0 {
            constant = U256::MAX - U256::from(rng.below(3));
        }
        if rng.below(16) == 0 {
            constant = U256::from(rng.next()) * U256::from(1_000_000_007u64);
        }
        // DIV/MOD with a zero divisor: EVM returns 0 regardless of the other
        // operand, so no hint can flip such a branch. Keep the divisor nonzero.
        if (op == 0x04 || op == 0x06) && constant.is_zero() {
            constant = U256::from(3);
        }
        push32(&mut prefix, constant);
        prefix.push(op);
    }

    if use_comparison {
        if !tainted_on_left {
            // Tainted value is below the constant, so it becomes the RHS.
            push32(&mut prefix, comparison_constant);
        }
        prefix.push(comparison_op);
    }

    let dest = (prefix.len() + 5) as u16;
    prefix.push(0x61); // PUSH2 dest
    prefix.push((dest >> 8) as u8);
    prefix.push(dest as u8);
    prefix.push(0x57); // JUMPI
    prefix.push(0x00); // STOP (fallthrough)
    prefix.push(0x5b); // JUMPDEST (dest)
    prefix.push(0x00); // STOP

    // Initial calldata: 4-byte selector plus four words. The head word is
    // sometimes zero and sometimes a random nonzero value.
    let mut input = vec![0u8; 4 + 4 * 32];
    if rng.below(2) == 0 {
        let initial = U256::from(rng.next());
        input[calldata_offset..calldata_offset + 32].copy_from_slice(&initial.to_be_bytes::<32>());
    }

    let mut caller_bytes = [0u8; 20];
    for chunk in caller_bytes.chunks_mut(8) {
        let word = rng.next().to_be_bytes();
        let len = chunk.len();
        chunk.copy_from_slice(&word[..len]);
    }
    if caller_bytes.iter().all(|b| *b == 0) {
        caller_bytes[19] = 1;
    }

    let value = match rng.below(3) {
        0 => U256::ZERO,
        1 => U256::from(1 + rng.below(1000)),
        _ => U256::from(rng.next()),
    };

    ProgramSpec {
        code: prefix,
        storage: Vec::new(),
        target: Address::repeat_byte(0x22),
        caller: Address::from(caller_bytes),
        value,
        input,
    }
}
