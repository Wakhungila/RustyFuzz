//! Per-transaction invariant checking, wired into the campaign loop.
//!
//! This is the producer that the predicate layer was built for and that the proof path
//! now has a slot for. Until this existed, a candidate could carry a
//! `ViolationPredicate` only if an oracle happened to emit a `DeniedMint` shape, which
//! almost nothing does.
//!
//! # Why per transaction, not per sequence
//!
//! An accounting bug is usually visible at an intermediate step and invisible at the end:
//! a repair path writes the global accumulator down, a later transaction restores the
//! totals, and the sequence as a whole balances. Checking only the final state would miss
//! it — the same reason Basin's `invariant_*` functions run after every handler call
//! rather than once at teardown.
//!
//! # What it deliberately does not do
//!
//! It does not decide that a finding is real. It produces an outcome plus evidence; the
//! confirmation gate, replay and PoC decide the rest. `Unknown` and a div0-degraded pass
//! are both no-signal (§5.1 of the design) and produce nothing.

use crate::common::types::{PredicateTerm, SequenceExecutionResult, StorageDiff};
use rustyfuzz_predicate::{
    BlockContext, Evidence, InvariantRegistry, Outcome, ReReadBudget, ReadRecord, SequenceView,
    StateReader, WriteRecord,
};

/// Resolves a slot from committed state, for the on-demand re-read.
///
/// The campaign already holds the post-transaction `CacheDB`, which answers a slot lookup
/// from memory. This adapter keeps the predicate crate free of `revm` types.
pub struct ChainStateReader<'a> {
    state: &'a crate::common::types::ChainState,
}

impl<'a> ChainStateReader<'a> {
    pub fn new(state: &'a crate::common::types::ChainState) -> Self {
        Self { state }
    }
}

impl StateReader for ChainStateReader<'_> {
    fn read_slot(&mut self, address: [u8; 20], slot: [u8; 32]) -> Option<[u8; 32]> {
        use revm::DatabaseRef;
        let crate::common::types::ChainState::Evm(db) = self.state;
        let address = revm::primitives::Address::from(address);
        let slot_key = revm::primitives::U256::from_be_bytes(slot);
        // `DatabaseRef` on CacheDB answers from the in-memory cache on a hit, which is the
        // common case because the sequence just touched the slot.
        db.storage_ref(address, slot_key)
            .ok()
            .map(|value| value.to_be_bytes())
    }

    /// Re-reads a `return_value` symbol by executing a read-only call on a
    /// clone of the post-transaction state. Used when no recorded call output
    /// matches the binding (e.g. a view call the transaction sequence never
    /// made, such as `token.balanceOf(vault)` inside a reentrancy invariant).
    fn read_return_with_arg(
        &mut self,
        address: [u8; 20],
        selector: [u8; 4],
        word_index: u16,
        call_arg: Option<[u8; 20]>,
    ) -> Option<[u8; 32]> {
        use crate::common::types::{ChainState, SingletonTx};
        use rustyfuzz_evm::dataflow::DataflowRegistry;
        use rustyfuzz_evm::executor::EvmExecutor;
        use rustyfuzz_evm::inspector::MAP_SIZE;
        let ChainState::Evm(db) = self.state;
        let mut input = selector.to_vec();
        if let Some(arg) = call_arg {
            let mut word = [0u8; 32];
            word[12..].copy_from_slice(&arg);
            input.extend_from_slice(&word);
        }
        let mut state = ChainState::Evm(db.clone());
        let mut block = crate::evm::fork::create_offline_fallback_block_env(0);
        let mut coverage = vec![0u8; MAP_SIZE];
        let mut dataflow = DataflowRegistry::new();
        let mut waypoints = Vec::new();
        let tx = SingletonTx {
            caller: revm::primitives::Address::from([0xaa; 20]),
            to: revm::primitives::Address::from(address),
            value: revm::primitives::U256::ZERO,
            input,
            is_victim: false,
        };
        let result = EvmExecutor::exploration()
            .execute_with_result(
                &mut state,
                &mut block,
                &tx,
                &mut coverage,
                &mut dataflow,
                &mut waypoints,
                0,
            )
            .ok()?;
        if result.status != rustyfuzz_evm::execution::ExecutionStatus::Success {
            return None;
        }
        let start = usize::from(word_index) * 32;
        let end = start.checked_add(32)?;
        let word = result.output.get(start..end)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(word);
        Some(out)
    }
}

/// Adapts the campaign's storage diffs into the predicate layer's record shape.
pub(crate) fn writes_from(diffs: &[StorageDiff]) -> Vec<WriteRecord> {
    diffs
        .iter()
        .map(|diff| WriteRecord {
            tx_index: diff.tx_index,
            address: diff.address.into_array(),
            slot: diff.slot.0,
            old_value: diff.old_value.to_be_bytes(),
            new_value: diff.new_value.to_be_bytes(),
        })
        .collect()
}

/// Adapts observed reads into the predicate layer's record shape.
///
/// A read with no value is dropped rather than recorded as zero. `None` means the read
/// happened but its result was not captured (for example inside a reverted frame); a zero
/// would be a fabricated observation, and a fabricated observation is how a `Unknown`
/// becomes a confident wrong answer.
pub(crate) fn reads_from(reads: &[crate::common::types::StorageAccess]) -> Vec<ReadRecord> {
    reads
        .iter()
        .filter_map(|read| {
            read.value.map(|value| ReadRecord {
                tx_index: read.tx_index,
                address: read.address.into_array(),
                slot: read.slot.0,
                value: value.to_be_bytes(),
            })
        })
        .collect()
}

/// Adapts one transaction's observed calls into the predicate layer's call-output
/// records: the successful top-level call (if any) plus successful nested
/// CALL/STATICCALL/DELEGATECALL/CALLCODE frames.
///
/// This is what makes a `return_value` binding resolvable from replay-derivable
/// evidence, including dependent-contract reads such as `token.balanceOf(vault)`
/// that only happen inside a nested call. Failed calls are dropped because a
/// reverted call has no meaningful return data. Top-level records are ordered
/// first so a top-level transaction output always wins over a nested call with
/// the same selector; remaining records are newest-first.
pub(crate) fn call_outputs_from(
    call_trace: &[crate::common::types::CallObservation],
    tx_index: usize,
) -> Vec<rustyfuzz_predicate::resolve::CallOutputRecord> {
    use crate::common::types::{CallKind, CallPhase};
    let mut top_level = Vec::new();
    let mut nested = Vec::new();
    for call in call_trace {
        if call.tx_index != tx_index
            || call.phase != CallPhase::End
            || !call.success
            || !matches!(
                call.kind,
                CallKind::Transaction
                    | CallKind::Call
                    | CallKind::StaticCall
                    | CallKind::DelegateCall
                    | CallKind::CallCode
            )
        {
            continue;
        }
        let record = rustyfuzz_predicate::resolve::CallOutputRecord::new(
            call.tx_index,
            call.target.into_array(),
            &call.input,
            &call.output,
        );
        if call.kind == CallKind::Transaction {
            top_level.push(record);
        } else {
            nested.push(record);
        }
    }
    // A top-level output is the transaction's own result, so it always wins over
    // a nested call with the same selector. Among nested calls, the last observed
    // (closest to the end of the transaction) is the most current value.
    nested.reverse();
    top_level.extend(nested);
    top_level
}

/// One violation discovered mid-sequence.
#[derive(Debug, Clone)]
pub struct SequenceViolation {
    /// Predicate text, carried verbatim into the finding.
    pub predicate: String,
    /// Transaction after which it failed.
    pub tx_index: usize,
    /// Resolved operands, so the verdict can be recomputed.
    pub terms: Vec<PredicateTerm>,
    /// Full evidence, including counters and provenance.
    pub evidence: Evidence,
}

impl SequenceViolation {
    /// Attach the original predicate configuration before rebuilding the proof.
    pub fn attach_to(
        &self,
        candidate: &mut crate::engine::exploit_path::ExploitPathCandidate,
        execution: &SequenceExecutionResult,
        findings: &[crate::common::oracle::ProtocolFinding],
    ) {
        candidate.violated_invariant = Some(self.predicate.clone());
        candidate.predicate_text = Some(self.predicate.clone());
        candidate.predicate_manifest = Some(self.evidence.binding_manifest.clone());
        candidate.predicate_tx_index = Some(self.tx_index);
        candidate.predicate_terms = self.terms.clone();
        candidate.proof = Some(crate::engine::proof::ProofCarryingFinding::from_candidate(
            candidate, execution, findings,
        ));
    }
}

/// Accumulates a sequence one transaction at a time and checks invariants after each.
///
/// This exists because the live harness produces one `TxExecutionResult` per transaction
/// and has no whole-sequence result to hand over until the sequence is over — which is
/// exactly the moment a per-transaction check is no longer possible. Feeding it
/// incrementally keeps the check inside the loop, so a violation is observed at the
/// transaction that caused it rather than reconstructed afterwards.
///
/// The records are accumulated rather than replaced: the predicate layer resolves a
/// symbol to the **latest** write at or before the queried index, so an earlier write
/// stays observable for later checks. Replacing them would make a step-2 read of a
/// step-1 write look unobserved, i.e. `Unknown`, i.e. no signal.
#[derive(Debug, Default)]
pub struct IncrementalChecker {
    writes: Vec<WriteRecord>,
    reads: Vec<ReadRecord>,
    /// Successful call outputs, at most the top-level one per transaction plus
    /// successful nested calls. Accumulated like the storage records so a
    /// predicate over a `return_value` binding resolves from the same transaction
    /// it names.
    call_outputs: Vec<rustyfuzz_predicate::resolve::CallOutputRecord>,
    /// Violation found, if any. Once set, later transactions are not checked: the first
    /// violating transaction is the shortest counterexample, and re-reporting a
    /// downstream consequence of the same cause adds noise without information.
    violation: Option<SequenceViolation>,
    /// Every distinct predicate violated so far, in the order first violated (the
    /// first entry equals `violation`). A later violation of a *different* predicate is
    /// an independent invariant failing, not a downstream consequence of the first, so
    /// it is kept: otherwise a sequence that trips an easy invariant early hides every
    /// deeper one it also trips.
    violations: Vec<SequenceViolation>,
}

impl IncrementalChecker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one transaction's observations and checks every invariant after it.
    ///
    /// Idempotent once a violation is found: it keeps accumulating so the sequence stays
    /// reproducible, but stops evaluating.
    pub fn observe(
        &mut self,
        registry: &InvariantRegistry,
        result: &crate::common::types::TxExecutionResult,
        state: &crate::common::types::ChainState,
        block: rustyfuzz_predicate::BlockContext,
        budget_per_check: usize,
    ) {
        self.writes.extend(writes_from(&result.storage_diffs));
        self.reads.extend(reads_from(&result.storage_reads));
        self.call_outputs
            .extend(call_outputs_from(&result.call_trace, result.tx_index));
        let view = SequenceView {
            writes: &self.writes,
            reads: &self.reads,
            call_outputs: &self.call_outputs,
            block,
        };
        let mut reader = ChainStateReader::new(state);
        let results = registry.check_all(
            &view,
            result.tx_index,
            &mut reader,
            ReReadBudget::new(budget_per_check),
        );
        for (outcome, evidence) in results {
            // Only a definite `False` is a violation. `Unknown` and `SatisfiedButDiv0`
            // are no-signal by §5.1, and treating either as a finding is the
            // false-positive behaviour the layer exists to prevent.
            if !matches!(outcome, Outcome::False) {
                continue;
            }
            if self
                .violations
                .iter()
                .any(|v| v.predicate == evidence.predicate)
            {
                continue;
            }
            let terms: Vec<PredicateTerm> = evidence
                .terms
                .iter()
                .map(|term| PredicateTerm {
                    symbol: term.symbol.clone(),
                    address: term.address.clone(),
                    slot: term.slot.clone(),
                    offset_bits: term.offset_bits,
                    width_bits: term.width_bits,
                    value: term.value.clone(),
                    provenance: format!("{:?}", term.provenance).to_ascii_lowercase(),
                    tx_index: term.tx_index,
                })
                .collect();
            let found = SequenceViolation {
                predicate: evidence.predicate.clone(),
                tx_index: result.tx_index,
                terms,
                evidence,
            };
            if self.violation.is_none() {
                self.violation = Some(found.clone());
            }
            self.violations.push(found);
        }
    }

    /// All distinct violated predicates, first-violated first.
    pub fn violations(&self) -> &[SequenceViolation] {
        &self.violations
    }

    pub fn violation(&self) -> Option<&SequenceViolation> {
        self.violation.as_ref()
    }

    pub fn take_violation(&mut self) -> Option<SequenceViolation> {
        self.violation.take()
    }
}

/// Checks every registered invariant after each transaction of a completed sequence.
///
/// Used for replay and for callers that already hold a whole sequence. The live harness
/// uses [`IncrementalChecker`] instead, because it cannot wait for the end.
///
/// Returns the first violation in transaction order: a sequence that breaks an invariant
/// at step 2 and again at step 5 has one root cause, and the earlier one is the shorter
/// counterexample.
pub fn check_sequence(
    registry: &InvariantRegistry,
    execution: &SequenceExecutionResult,
    state: &crate::common::types::ChainState,
    block: rustyfuzz_predicate::BlockContext,
    budget_per_check: usize,
) -> Option<SequenceViolation> {
    let mut checker = IncrementalChecker::new();
    for result in &execution.tx_results {
        checker.observe(registry, result, state, block, budget_per_check);
        if checker.violation().is_some() {
            break;
        }
    }
    checker.take_violation()
}

/// Checks only the storage evidence captured by replay, without querying state.
///
/// This is used for cached/offline replays where no provider may be available. A
/// predicate that needs an unobserved slot remains `Unknown`; the checker never
/// invents a zero value or consults recorded discovery terms.
pub(crate) fn check_observed_sequence(
    registry: &InvariantRegistry,
    execution: &SequenceExecutionResult,
    initial_block: &revm::context::BlockEnv,
    time_warp: rustyfuzz_evm::time_warp::TimeWarp,
) -> Option<SequenceViolation> {
    let all_writes = writes_from(&execution.storage_diffs);
    let all_reads = reads_from(&execution.storage_reads);
    for result in &execution.tx_results {
        let writes = all_writes
            .iter()
            .filter(|write| write.tx_index <= result.tx_index)
            .cloned()
            .collect::<Vec<_>>();
        let reads = all_reads
            .iter()
            .filter(|read| read.tx_index <= result.tx_index)
            .cloned()
            .collect::<Vec<_>>();
        let mut block = initial_block.clone();
        time_warp.apply(&mut block, result.tx_index);
        let call_outputs = call_outputs_from(&execution.call_trace, result.tx_index);
        let view = SequenceView {
            writes: &writes,
            reads: &reads,
            call_outputs: &call_outputs,
            block: BlockContext {
                number: rustyfuzz_predicate::Int256(block.number.to_be_bytes()),
                timestamp: rustyfuzz_predicate::Int256(block.timestamp.to_be_bytes()),
            },
        };
        let mut reader = rustyfuzz_predicate::NoReRead;
        for (outcome, evidence) in
            registry.check_all(&view, result.tx_index, &mut reader, ReReadBudget::new(0))
        {
            if matches!(outcome, Outcome::False) {
                let terms = evidence
                    .terms
                    .iter()
                    .map(|term| PredicateTerm {
                        symbol: term.symbol.clone(),
                        address: term.address.clone(),
                        slot: term.slot.clone(),
                        offset_bits: term.offset_bits,
                        width_bits: term.width_bits,
                        value: term.value.clone(),
                        provenance: format!("{:?}", term.provenance).to_ascii_lowercase(),
                        tx_index: term.tx_index,
                    })
                    .collect();
                return Some(SequenceViolation {
                    predicate: evidence.predicate.clone(),
                    tx_index: result.tx_index,
                    terms,
                    evidence,
                });
            }
        }
    }
    None
}

/// Builds a registry from `(name, predicate, manifest)` triples.
///
/// Construction is where a bad manifest or a malformed predicate fails, so an
/// unusable configuration is rejected before a campaign starts rather than after minutes
/// of fuzzing.
pub fn build_registry(
    specs: &[(String, String, String)],
) -> Result<InvariantRegistry, Vec<String>> {
    let mut registry = InvariantRegistry::new();
    let mut errors = Vec::new();
    for (name, predicate, manifest) in specs {
        match rustyfuzz_predicate::PredicateOracle::new(
            rustyfuzz_predicate::InvariantSpec {
                name: name.clone(),
                predicate: predicate.clone(),
            },
            manifest,
        ) {
            Ok(oracle) => registry.register(Box::new(oracle.with_evidence_on_pass(false))),
            Err(error) => errors.push(format!("{name}: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(registry)
    } else {
        Err(errors)
    }
}

/// Names of the registered invariants, for logging a campaign's configuration.
pub fn oracle_names(registry: &InvariantRegistry) -> Vec<String> {
    registry.names().into_iter().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::types::{
        CallKind, CallObservation, CallPhase, ChainState, ExecutionStatus, TxExecutionResult,
    };
    use revm::database::CacheDB;
    use revm::primitives::{Address, Bytes, B256, U256};
    use revm::state::{AccountInfo, Bytecode};

    fn address(last: u8) -> Address {
        let mut bytes = [0u8; 20];
        bytes[19] = last;
        Address::from(bytes)
    }

    fn word(value: u64) -> U256 {
        U256::from(value)
    }

    fn slot(value: u8) -> B256 {
        let mut bytes = [0u8; 32];
        bytes[31] = value;
        B256::from(bytes)
    }

    const MANIFEST: &str = r#"{
        "target": "0x00000000000000000000000000000000000000aa",
        "symbols": {
            "balanced": { "kind": "slot", "slot": "0x1", "offset_bits": 0, "width_bits": 256 },
            "expected": { "kind": "slot", "slot": "0x2", "offset_bits": 0, "width_bits": 256 }
        }
    }"#;

    /// Builds a sequence whose per-transaction results carry their own diffs.
    ///
    /// The diffs go on the transaction, not only on the sequence, because that is what the
    /// engine produces: `sequence_result_from_tx_results` flattens the per-transaction
    /// diffs. An earlier version of this fixture put everything at the sequence level,
    /// which no real execution ever does, and it passed only because the checker then
    /// read the sequence result instead of the transactions.
    fn execution_with(diffs: Vec<StorageDiff>, txs: usize) -> SequenceExecutionResult {
        let mut per_tx: Vec<Vec<StorageDiff>> = vec![Vec::new(); txs];
        for diff in diffs {
            let index = diff.tx_index;
            assert!(
                index < txs,
                "diff names tx {index} but the sequence has {txs} transaction(s)"
            );
            per_tx[index].push(diff);
        }
        let tx_results: Vec<TxExecutionResult> = per_tx
            .into_iter()
            .enumerate()
            .map(|(index, storage_diffs)| TxExecutionResult {
                tx_index: index,
                status: ExecutionStatus::Success,
                gas_used: 21_000,
                output: Vec::new(),
                coverage_hash: 0,
                coverage_edges: 0,
                storage_reads: Vec::new(),
                storage_writes: Vec::new(),
                storage_diffs,
                call_trace: Vec::new(),
                waypoints: Vec::new(),
            })
            .collect();
        let flattened: Vec<StorageDiff> = tx_results
            .iter()
            .flat_map(|result| result.storage_diffs.clone())
            .collect();
        SequenceExecutionResult {
            tx_results,
            total_gas_used: 21_000 * txs as u64,
            final_coverage_hash: 0,
            storage_reads: Vec::new(),
            storage_writes: Vec::new(),
            storage_diffs: flattened,
            call_trace: Vec::new(),
            oracle_observations: Vec::new(),
        }
    }

    fn diff(tx_index: usize, slot_value: u8, old: u64, new: u64) -> StorageDiff {
        StorageDiff {
            tx_index,
            address: address(0xaa),
            slot: slot(slot_value),
            old_value: word(old),
            new_value: word(new),
            pc: 0,
        }
    }

    fn registry() -> InvariantRegistry {
        build_registry(&[(
            "balanced".to_string(),
            "balanced == expected".to_string(),
            MANIFEST.to_string(),
        )])
        .expect("registry builds")
    }

    fn state() -> ChainState {
        ChainState::Evm(CacheDB::new(rustyfuzz_evm::ForkDb::empty()))
    }

    #[test]
    fn a_balanced_sequence_produces_no_violation() {
        let execution = execution_with(vec![diff(0, 1, 0, 100), diff(0, 2, 0, 100)], 1);
        let violation = check_sequence(
            &registry(),
            &execution,
            &state(),
            rustyfuzz_predicate::BlockContext::default(),
            8,
        );
        assert!(violation.is_none(), "balanced books must not report");
    }

    #[test]
    fn an_unbalanced_sequence_produces_a_violation_with_terms() {
        let execution = execution_with(vec![diff(0, 1, 0, 100), diff(0, 2, 0, 40)], 1);
        let violation = check_sequence(
            &registry(),
            &execution,
            &state(),
            rustyfuzz_predicate::BlockContext::default(),
            8,
        )
        .expect("the difference must be reported");
        assert_eq!(violation.predicate, "balanced == expected");
        assert_eq!(violation.terms.len(), 2);
        let values: Vec<&str> = violation.terms.iter().map(|t| t.value.as_str()).collect();
        assert!(values.contains(&"100"));
        assert!(values.contains(&"40"));
        let input = crate::evm::fuzz::EvmInput::new(Vec::new(), 0);
        let score = crate::engine::scoring::CampaignScore {
            invariant_pressure: 100,
            ..Default::default()
        };
        let mut candidate = crate::engine::exploit_path::ExploitPathBuilder::from_execution(
            &input,
            &execution,
            &[],
            &score,
        )
        .expect("invariant pressure produces a candidate");
        violation.attach_to(&mut candidate, &execution, &[]);
        let proof = candidate.proof.as_ref().unwrap();
        let predicate = proof
            .violation_predicate
            .as_ref()
            .expect("bindings reach proof");
        assert!(predicate.holds(&execution));
        let restored = execution_with(vec![diff(0, 1, 0, 100), diff(0, 2, 0, 100)], 1);
        assert!(!predicate.holds(&restored));
    }

    #[test]
    fn an_intermediate_violation_is_reported_even_when_the_end_state_balances() {
        // This is the whole reason for per-transaction checking: tx 0 breaks the books,
        // tx 1 restores them, and a final-state check would see nothing wrong.
        let execution = execution_with(
            vec![
                diff(0, 1, 0, 100),
                diff(0, 2, 0, 40),
                // tx 1 restores the balance.
                diff(1, 2, 40, 100),
            ],
            2,
        );
        let violation = check_sequence(
            &registry(),
            &execution,
            &state(),
            rustyfuzz_predicate::BlockContext::default(),
            8,
        )
        .expect("the intermediate break must be reported");
        assert_eq!(
            violation.tx_index, 0,
            "the earliest offending transaction is the counterexample"
        );
    }

    #[test]
    fn an_unevaluable_sequence_produces_nothing_rather_than_a_false_positive() {
        // No writes at all: every term is Unknown, which is no-signal, not a violation.
        let execution = execution_with(Vec::new(), 1);
        let violation = check_sequence(
            &registry(),
            &execution,
            &state(),
            rustyfuzz_predicate::BlockContext::default(),
            8,
        );
        assert!(
            violation.is_none(),
            "an absence of evidence must never become a finding"
        );
    }

    #[test]
    fn a_bad_manifest_fails_at_registry_build_time() {
        // The manifest omits the mandatory bit range; this must be rejected before a
        // campaign starts, not after minutes of fuzzing.
        let bad = r#"{
            "target": "0x00000000000000000000000000000000000000aa",
            "symbols": { "x": { "kind": "slot", "slot": "0x1" } }
        }"#;
        let errors =
            build_registry(&[("broken".to_string(), "x == 1".to_string(), bad.to_string())])
                .unwrap_err();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("broken"));
        assert!(errors[0].contains("offset_bits"));
    }

    #[test]
    fn a_malformed_predicate_fails_at_registry_build_time() {
        let errors = build_registry(&[(
            "syntax".to_string(),
            "x ==".to_string(),
            MANIFEST.to_string(),
        )])
        .unwrap_err();
        assert!(errors[0].contains("syntax"));
    }

    #[test]
    fn multiple_broken_specs_are_all_reported() {
        // Reporting only the first would make fixing a configuration a sequence of runs.
        let errors = build_registry(&[
            ("a".to_string(), "x ==".to_string(), MANIFEST.to_string()),
            ("b".to_string(), "y == 1".to_string(), MANIFEST.to_string()),
        ])
        .unwrap_err();
        assert_eq!(errors.len(), 2, "both must be reported: {errors:?}");
    }

    fn observation(
        kind: CallKind,
        target: Address,
        selector: [u8; 4],
        output: u64,
        success: bool,
    ) -> CallObservation {
        CallObservation {
            tx_index: 0,
            depth: usize::from(kind != CallKind::Transaction),
            caller: address(0x11),
            target,
            value: U256::ZERO,
            input: selector.to_vec(),
            output: word(output).to_be_bytes::<32>().to_vec(),
            gas_limit: 100_000,
            gas_used: 1_000,
            success,
            kind,
            phase: CallPhase::End,
            created_address: None,
            result: None,
        }
    }

    #[test]
    fn nested_successful_call_outputs_are_kept_and_top_level_comes_first() {
        let token = address(0xbb);
        let balance_of = [0x70, 0xa0, 0x82, 0x31];
        let trace = vec![
            observation(CallKind::StaticCall, token, balance_of, 10, true),
            observation(CallKind::Call, token, balance_of, 20, true),
            observation(CallKind::Call, token, balance_of, 99, false),
            observation(CallKind::Transaction, address(0xaa), [0x01, 0x02, 0x03, 0x04], 1, true),
            observation(CallKind::DelegateCall, token, balance_of, 30, true),
        ];

        let records = call_outputs_from(&trace, 0);
        assert_eq!(records.len(), 4, "the failed nested call is dropped");
        assert_eq!(records[0].address, address(0xaa).into_array());
        assert_eq!(records[0].output, word(1).to_be_bytes::<32>().to_vec());
        // Nested calls are newest-first so the last observed value wins.
        assert_eq!(records[1].output, word(30).to_be_bytes::<32>().to_vec());
        assert_eq!(records[2].output, word(20).to_be_bytes::<32>().to_vec());
        assert_eq!(records[3].output, word(10).to_be_bytes::<32>().to_vec());
        assert!(records[1..]
            .iter()
            .all(|record| record.selector[28..] == balance_of));
    }

    const HOLDING_MANIFEST: &str = r#"{
        "target": "0x00000000000000000000000000000000000000aa",
        "symbols": {
            "holding": { "kind": "return_value", "slot": "0x70a08231",
                         "call_target": "0x00000000000000000000000000000000000000bb",
                         "offset_bits": 0, "width_bits": 256 }
        }
    }"#;

    fn holding_registry() -> InvariantRegistry {
        build_registry(&[(
            "holdingIsFifty".to_string(),
            "holding == 50".to_string(),
            HOLDING_MANIFEST.to_string(),
        )])
        .expect("registry builds")
    }

    fn sequence_with_call_trace(trace: Vec<CallObservation>) -> SequenceExecutionResult {
        let tx_result = TxExecutionResult {
            tx_index: 0,
            status: ExecutionStatus::Success,
            gas_used: 21_000,
            output: Vec::new(),
            coverage_hash: 0,
            coverage_edges: 0,
            storage_reads: Vec::new(),
            storage_writes: Vec::new(),
            storage_diffs: Vec::new(),
            call_trace: trace,
            waypoints: Vec::new(),
        };
        SequenceExecutionResult {
            tx_results: vec![tx_result],
            total_gas_used: 21_000,
            final_coverage_hash: 0,
            storage_reads: Vec::new(),
            storage_writes: Vec::new(),
            storage_diffs: Vec::new(),
            call_trace: Vec::new(),
            oracle_observations: Vec::new(),
        }
    }

    #[test]
    fn a_return_value_predicate_resolves_from_a_nested_successful_call() {
        let token = address(0xbb);
        let balance_of = [0x70, 0xa0, 0x82, 0x31];
        let matching = sequence_with_call_trace(vec![
            observation(CallKind::Transaction, address(0xaa), [0x01, 0x02, 0x03, 0x04], 0, true),
            observation(CallKind::StaticCall, token, balance_of, 50, true),
        ]);
        let violation = check_sequence(
            &holding_registry(),
            &matching,
            &state(),
            rustyfuzz_predicate::BlockContext::default(),
            8,
        );
        assert!(violation.is_none(), "nested output 50 satisfies holding == 50");

        let broken = sequence_with_call_trace(vec![
            observation(CallKind::Transaction, address(0xaa), [0x01, 0x02, 0x03, 0x04], 0, true),
            observation(CallKind::StaticCall, token, balance_of, 40, true),
        ]);
        let violation = check_sequence(
            &holding_registry(),
            &broken,
            &state(),
            rustyfuzz_predicate::BlockContext::default(),
            8,
        )
        .expect("nested output 40 must violate holding == 50");
        assert_eq!(violation.predicate, "holding == 50");
    }

    #[test]
    fn view_re_read_with_an_address_argument_queries_the_given_account() {
        let token = address(0xbb);
        // Runtime code: return calldataload(4), i.e. the first address argument.
        let code = Bytecode::new_raw(Bytes::from(vec![
            0x60, 0x04, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]));
        let mut db = CacheDB::new(rustyfuzz_evm::ForkDb::empty());
        db.insert_account_info(token, AccountInfo::default().with_code(code));
        let state = ChainState::Evm(db);
        let mut reader = ChainStateReader::new(&state);
        let arg = address(0xcc);

        let word = reader
            .read_return_with_arg(
                token.into_array(),
                [0x70, 0xa0, 0x82, 0x31],
                0,
                Some(arg.into_array()),
            )
            .expect("re-read succeeds");
        assert_eq!(&word[12..], arg.as_slice());

        let without_arg = reader
            .read_return_with_arg(token.into_array(), [0x70, 0xa0, 0x82, 0x31], 0, None)
            .expect("argument-free re-read still succeeds");
        assert_eq!(without_arg, [0u8; 32]);
    }
}
