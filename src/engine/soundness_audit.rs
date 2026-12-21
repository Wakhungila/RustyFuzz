//! Concolic hint soundness audit.
//!
//! The campaign path records `Waypoint::BranchPath` entries during concrete
//! execution (ground truth: which way a `JUMPI` actually went) and asks
//! [`ConcolicSolver::solve_hint`] for a [`ConcolicHint`] that should flip that
//! branch. `ConcolicHintStats::successful` only counts hints whose mutation led
//! to new coverage or a finding, so nothing in the campaign path checks whether
//! the solver's *specific prediction* came true.
//!
//! This module performs that check end to end:
//!
//! 1. execute the transaction concretely and collect every branch waypoint;
//! 2. for each branch, ask the solver for a hint;
//! 3. apply the hint with the same applier the mutator uses
//!    (`crate::evm::fuzz::apply_concolic_hint`);
//! 4. re-execute the modified transaction from the same initial state;
//! 5. compare the re-run's branch direction at that `pc` with the predicted
//!    direction (the opposite of the original).
//!
//! Any agreement failure means the taint tracking, the symbolic expression
//! model, the SMT encoding, or the inversion heuristic produced a hint that
//! does not do what it claims. It is independent of coverage.
//!
//! The audit is used by `tests/concolic_hint_soundness.rs`:
//! - a frozen corpus of small hand-checked programs (`ProgramSpec::branch_program`
//!   and explicit `ProgramSpec`s) that must always agree;
//! - [`random_branch_program`], a deterministic generator of branch-shaped
//!   bytecode (tainted calldata/caller/call value, arithmetic chain, `JUMPI`)
//!   that hunts for divergence between the predicted and the actual direction.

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

/// What the re-execution did at the audited branch `pc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchObservation {
    /// The branch was reached and went this way.
    Reached { taken: bool },
    /// The branch was never reached in the re-run.
    NotReached,
    /// The re-execution itself returned an error.
    ExecutionFailed(String),
}

/// Result of auditing one solver hint against concrete re-execution.
#[derive(Debug, Clone)]
pub struct HintAuditOutcome {
    /// Zero-based occurrence index of this `pc` among the original run's
    /// branch waypoints (a loop can hit the same `pc` more than once).
    pub occurrence: usize,
    pub pc: usize,
    /// Ground truth in the original run.
    pub taken_before: bool,
    pub hint: ConcolicHint,
    pub placement: HintPlacement,
    /// Ground truth in the re-run with the hint applied.
    pub after: BranchObservation,
}

impl HintAuditOutcome {
    /// True when the re-run reaches the branch and takes the opposite
    /// direction — exactly what the hint predicted.
    pub fn flipped(&self) -> bool {
        matches!(self.after, BranchObservation::Reached { taken } if taken != self.taken_before)
    }

    /// True when the solver made a prediction and concrete execution did not
    /// match it.
    pub fn diverged(&self) -> bool {
        !self.flipped()
    }

    pub fn describe(&self) -> String {
        let after = match &self.after {
            BranchObservation::Reached { taken } => format!("taken={taken}"),
            BranchObservation::NotReached => "branch not reached".to_string(),
            BranchObservation::ExecutionFailed(err) => format!("re-execution failed: {err}"),
        };
        format!(
            "pc={} occurrence={} before taken={} -> {} (hint source={:?} target={:?} placement={:?} strategy={:?})",
            self.pc,
            self.occurrence,
            self.taken_before,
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
    /// Number of branch waypoints for which the solver returned no hint.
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

/// Every branch waypoint with its occurrence index at that `pc`.
fn branch_waypoints(waypoints: &[Waypoint]) -> Vec<(usize, usize, bool, &Waypoint)> {
    let mut seen: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for w in waypoints {
        if let Waypoint::BranchPath { pc, taken, .. } = w {
            let count = seen.entry(*pc).or_insert(0);
            out.push((*pc, *count, *taken, w));
            *count += 1;
        }
    }
    out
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
/// hint per branch waypoint, apply it, re-execute, and compare.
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
    let solver = ConcolicSolver::new();
    let mut report = AuditReport {
        baseline_branches: baseline_branches.clone(),
        ..Default::default()
    };

    for (pc, occurrence, taken_before, waypoint) in branch_waypoints(&result.waypoints) {
        let Some(hint) = solver.solve_hint(0, waypoint) else {
            report.skipped_no_hint += 1;
            continue;
        };
        let mut mutated = tx.clone();
        let placement = HintPlacement::of(&mutated, &hint);
        let _ = apply_concolic_hint(&mut mutated, &hint, None);

        let after = match execute(&db, &block_env, &mutated) {
            Ok(rerun) => {
                let at_pc: Vec<bool> = branches(&rerun.waypoints)
                    .into_iter()
                    .filter_map(|(branch_pc, taken)| (branch_pc == pc).then_some(taken))
                    .collect();
                match at_pc.get(occurrence) {
                    Some(&taken) => BranchObservation::Reached { taken },
                    None => BranchObservation::NotReached,
                }
            }
            Err(err) => BranchObservation::ExecutionFailed(err),
        };

        report.outcomes.push(HintAuditOutcome {
            occurrence,
            pc,
            taken_before,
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
        self.next() % n.max(1)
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
/// `PUSH2 dest; JUMPI; STOP; JUMPDEST; STOP`. The branch condition is the
/// tainted value itself (possibly transformed), so the inspector records a
/// `BranchPath` waypoint for it.
pub fn random_branch_program(seed: u64) -> ProgramSpec {
    let mut rng = Lcg(seed ^ 0x9e37_79b9_7f4a_7c15);
    let mut prefix = Vec::new();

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

    const OPS: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x06, 0x16, 0x17, 0x18];
    const CONSTANTS: [u64; 9] = [0, 1, 2, 7, 10, 255, 256, 65_537, 1_000_000];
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
