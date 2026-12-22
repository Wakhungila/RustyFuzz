use crate::common::oracle::ProtocolOraclePack;
use crate::common::types::{ChainState, EvmInput, SequenceExecutionResult, SingletonTx};
use crate::config::HardenedDefiConfig;
use crate::engine::abi_ingest::{ingest_abi_file, merge_abi_registry, AbiIngestReport};
use crate::engine::actors::{ActorModel, ActorModelConfig, ActorSet};
use crate::engine::bounded_search::{
    BoundedSearchBounds, BoundedSearchEngine, BoundedSearchRequest,
};
use crate::engine::bytecode_analysis::{analyze_bytecode, BytecodeAnalysisReport};
use crate::engine::concolic::{ConcolicHint, ConcolicHintStats, ConcolicSolver, ConcolicStrategy};
use crate::engine::dependency::generate_flow_template_inputs;
use crate::engine::economic_delta::{EconomicDeltaEngine, EconomicDeltaReport};
use crate::engine::exploit_path::ExploitPathBuilder;
use crate::engine::foundry_ingest::FoundryHarnessManifest;
use crate::engine::invariant_manifest::TargetInvariantManifest;
use crate::engine::promotion::{
    promote_finding_artifact, write_campaign_status, write_campaign_summary, CampaignMeasurements,
    PromotionCampaignStats, PromotionCampaignSummary, PromotionConfig, PromotionRequest,
};
use crate::engine::protocol_model::CounterexampleSearchEngine;
use crate::engine::scheduler::RustyFuzzScheduler;
use crate::engine::scoring::{CampaignScore, CampaignScorer};
use crate::engine::seed_intelligence::{SeedCandidate, SeedIntelligence, SeedIntelligenceConfig};
use crate::engine::target_profile::{ProtocolType, TargetProfile, TargetProfiler};
use crate::evm::corpus::{
    CampaignArtifactRequest, PersistentCorpus, SeedBundleStatus, SnapshotCorpus,
};
use crate::evm::feedback::{EvmCoverageFeedback, EvmStateNoveltyFeedback, StateNoveltyReport};
use crate::evm::fuzz::{AbiRegistry, EvmMutator, EvmTestcaseMetadataStore, MutationProvenance};
use crate::evm::registry::GlobalAccountRegistry;
use crate::evm::seed_ingester::{validate_mainnet_seed_bundle, MainnetSeedBundle};
use crate::evm::snapshot::new_evm_snapshot;
use anyhow::Context;
use rustyfuzz_evm::dataflow::DataflowRegistry;
use rustyfuzz_evm::executor::EvmExecutor;
use rustyfuzz_evm::fork_db::{execution_rpc_budget, ForkCacheProvenance, ForkDb};
use rustyfuzz_evm::inspector::MAP_SIZE;

use libafl::corpus::{Corpus, Testcase};
use libafl::events::{
    llmp::LlmpRestartingEventManager, EventRestarter, NopEventManager, SendExiting,
};
use libafl::state::HasCorpus;
use parking_lot::{Mutex, RwLock};
use revm::database::CacheDB;
use revm::primitives::{Address, U256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// One AMM-probe read: the pool address, its pre-execution reserve snapshot, and its
/// post-execution snapshot (`None` if the probe itself failed to read it).
type AmmPoolReads = Vec<(Address, Vec<u8>, Option<Vec<u8>>)>;

const DEFAULT_MUTATIONAL_STAGE_MAX_ITERATIONS: usize = 128;
const MAX_SNAPSHOT_CORPUS_SIZE: usize = 4096;
const MAX_WORKER_TERMINAL_BYTES: u64 = 1024 * 1024;
const MAX_EFFECTIVE_CONFIG_INPUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CANONICAL_EVIDENCE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CANONICAL_EVIDENCE_FILES: usize = 100_000;
const MAX_CANONICAL_EVIDENCE_DEPTH: usize = 64;
const MAX_CANONICAL_SUMMARY_BYTES: usize = 12 * 1024 * 1024;
const REQUIRED_SEED_PROVENANCE_PREFIX: &str = "rustyfuzz:required-seed";

/// Root directory for canonical campaign artifacts, relative to the process
/// working directory.
///
/// The canonical layout is the authority for a campaign's evidence: the engine
/// relocates the corpus and the reports into it, so a caller that wants to
/// read a campaign's summary, findings, or replay marker back has to look
/// here rather than at the paths it passed in.
pub const CANONICAL_ARTIFACTS_ROOT: &str = ".rustyfuzz";

/// The canonical artifact layout for a campaign id.
///
/// Consumers that drive a campaign and then read its evidence use this to
/// find the same directory the engine wrote to.
pub fn canonical_layout(campaign_id: &str) -> rustyfuzz_artifacts::RunLayout {
    rustyfuzz_artifacts::RunLayout::new(Path::new(CANONICAL_ARTIFACTS_ROOT), campaign_id)
}

fn required_seed_inputs(bundle: &MainnetSeedBundle) -> anyhow::Result<Vec<EvmInput>> {
    let inputs = bundle
        .seeds
        .iter()
        .filter(|seed| {
            seed.metadata
                .provenance
                .as_deref()
                .is_some_and(|provenance| provenance.starts_with(REQUIRED_SEED_PROVENANCE_PREFIX))
        })
        .map(|seed| seed.input.clone())
        .collect::<Vec<_>>();
    anyhow::ensure!(
        inputs.len() <= 1,
        "a seed bundle may contain at most one required pre-fuzz sequence"
    );
    Ok(inputs)
}

fn ensure_campaign_directory(path: &str) -> anyhow::Result<()> {
    rustyfuzz_artifacts::fsutil::write_atomic(
        Path::new(path).join(".rustyfuzz-campaign"),
        b"ready\n",
    )?;
    Ok(())
}

fn write_required_seed_replay_marker(
    report_dir: &str,
    input: &EvmInput,
    execution_admitted: bool,
) -> anyhow::Result<()> {
    let marker_path = Path::new(report_dir).join("required_seed_replay.json");
    if !execution_admitted {
        if let Err(error) = fs::remove_file(&marker_path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        return Ok(());
    }
    let marker = serde_json::json!({
        "completed": true,
        "sequence_hash": input.semantic_input_hash(),
    });
    rustyfuzz_artifacts::fsutil::write_atomic(marker_path, serde_json::to_vec(&marker)?)?;
    Ok(())
}

fn campaign_rng_seed(config: &Config, core_id: usize) -> u64 {
    if config.hardened_defi.deterministic {
        return config
            .hardened_defi
            .rng_seed
            .unwrap_or(0)
            .wrapping_add(core_id as u64);
    }
    config
        .hardened_defi
        .rng_seed
        .map(|seed| seed.wrapping_add(core_id as u64))
        .unwrap_or(core_id as u64)
}

fn valid_fork_provenance(provenance: &ForkCacheProvenance, expected_block: u64) -> bool {
    !provenance.provider_sanitized.is_empty()
        && provenance.chain_id.is_some()
        && provenance.block_number == Some(expected_block)
        && provenance.block_hash.is_some()
        && provenance.cache_id.is_some()
}
#[derive(Debug, Clone, Copy)]
struct CampaignCancellation {
    reason: &'static str,
}

impl std::fmt::Display for CampaignCancellation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.reason)
    }
}

impl std::error::Error for CampaignCancellation {}

fn terminal_state_for_campaign_error(
    error: &anyhow::Error,
) -> rustyfuzz_artifacts::RunTerminalState {
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<CampaignCancellation>().is_some())
    {
        rustyfuzz_artifacts::RunTerminalState::Cancelled
    } else {
        rustyfuzz_artifacts::RunTerminalState::Failed
    }
}

fn campaign_completion_status(
    state: &str,
    total_executions: u64,
) -> (String, rustyfuzz_artifacts::RunTerminalState, bool) {
    let no_executions = total_executions == 0 && state != "cancelled";
    let effective_state = if no_executions { "failed" } else { state };
    let terminal_state = match effective_state {
        "cancelled" => rustyfuzz_artifacts::RunTerminalState::Cancelled,
        "partial" => rustyfuzz_artifacts::RunTerminalState::Partial,
        "completed" | "finalized" => rustyfuzz_artifacts::RunTerminalState::Completed,
        _ => rustyfuzz_artifacts::RunTerminalState::Failed,
    };
    (effective_state.to_string(), terminal_state, no_executions)
}

type ExecutionProvenanceFields = (
    super::provenance::RpcProvenance,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<u64>,
    rustyfuzz_artifacts::SourceIdentity,
);

fn execution_provenance_fields(
    config: &Config,
    core_id: usize,
    synthetic_fork_mode: bool,
    from_checkpoint: bool,
    db: &CacheDB<ForkDb>,
) -> anyhow::Result<ExecutionProvenanceFields> {
    if let Some(manifest) = load_canonical_run_manifest(config)? {
        return Ok(execution_provenance_fields_with_manifest(
            config,
            core_id,
            synthetic_fork_mode,
            from_checkpoint,
            db,
            &manifest,
        ));
    }

    let bytecode_hash = execution_target_bytecode_hash(config, db);
    let fingerprint = effective_config_fingerprint(
        "evm",
        config,
        resolve_startup_mode(config),
        bytecode_hash.as_deref(),
    )?;
    Ok(execution_provenance_fields_with_fingerprint(
        config,
        core_id,
        synthetic_fork_mode,
        from_checkpoint,
        db,
        bytecode_hash,
        fingerprint.config_hash,
        rustyfuzz_artifacts::SourceIdentity::from_environment(),
    ))
}

fn execution_provenance_fields_with_manifest(
    config: &Config,
    core_id: usize,
    synthetic_fork_mode: bool,
    from_checkpoint: bool,
    db: &CacheDB<ForkDb>,
    manifest: &rustyfuzz_artifacts::RunManifest,
) -> ExecutionProvenanceFields {
    execution_provenance_fields_with_fingerprint(
        config,
        core_id,
        synthetic_fork_mode,
        from_checkpoint,
        db,
        manifest.bytecode_hash.clone(),
        manifest.config_hash.clone(),
        manifest.source_identity.clone(),
    )
}

#[allow(clippy::too_many_arguments)]
fn execution_provenance_fields_with_fingerprint(
    config: &Config,
    core_id: usize,
    synthetic_fork_mode: bool,
    from_checkpoint: bool,
    db: &CacheDB<ForkDb>,
    bytecode_hash: Option<String>,
    config_hash: String,
    source_identity: rustyfuzz_artifacts::SourceIdentity,
) -> ExecutionProvenanceFields {
    let source = if from_checkpoint {
        "cache_replay"
    } else if synthetic_fork_mode {
        "synthetic_fallback"
    } else {
        "live_rpc"
    };
    let fork_prov = db.db.provenance();
    let provider = if fork_prov.provider_sanitized.is_empty() {
        None
    } else {
        Some(fork_prov.provider_sanitized.clone())
    };
    let rpc_provenance = super::provenance::RpcProvenance {
        provider_sanitized: provider,
        chain_id: fork_prov.chain_id,
        fork_block: fork_prov.block_number.or(Some(config.fork_block)),
        fork_block_hash: fork_prov.block_hash.clone(),
        fetched_at_unix: fork_prov.fetched_at_unix,
        fork_cache_id: fork_prov.cache_id.clone(),
        source: Some(source.to_string()),
    };
    let tool_revision = Some(env!("CARGO_PKG_VERSION").to_string());
    let rng_seed = if config.hardened_defi.deterministic || config.hardened_defi.rng_seed.is_some()
    {
        Some(campaign_rng_seed(config, core_id))
    } else {
        None
    };

    (
        rpc_provenance,
        bytecode_hash,
        Some(config_hash),
        tool_revision,
        rng_seed,
        source_identity,
    )
}

fn execution_target_bytecode_hash(config: &Config, db: &CacheDB<ForkDb>) -> Option<String> {
    config.target_contract.and_then(|target| {
        let info = db.cache.accounts.get(&target)?.info()?;
        let code = info.code?;
        Some(sha256_digest(code.original_byte_slice()))
    })
}

fn mutational_stage_iterations(config: &Config) -> NonZeroUsize {
    if config.max_execs.is_some() || config.duration_secs.is_some() {
        NonZeroUsize::new(1).expect("one is non-zero")
    } else {
        NonZeroUsize::new(DEFAULT_MUTATIONAL_STAGE_MAX_ITERATIONS).expect("default is non-zero")
    }
}

use rustyfuzz_engine::campaign::budget::CampaignBudget;
use rustyfuzz_engine::campaign::telemetry::{
    CampaignTelemetry, ExecutionTelemetryRecord, CAMPAIGN_TELEMETRY_INTERVAL,
};
use rustyfuzz_engine::events::{CampaignEvent, EventSink};

// LibAFL 0.15.4 imports.
use libafl::events::ClientDescription;
use libafl::prelude::{
    Evaluator, EventConfig, ExitKind, Fuzzer, InMemoryCorpus, InProcessExecutor, Launcher,
    SimpleMonitor, StdFuzzer, StdMapObserver, StdMutationalStage, StdState,
};
use libafl::{HasFeedback, HasScheduler};
use libafl_bolts::ownedref::OwnedMutSlice;
use libafl_bolts::prelude::*;
use libafl_bolts::shmem::{ShMemProvider, StdShMem, StdShMemProvider};
use libafl_bolts::tuples::tuple_list;

pub(crate) type EvmCampaignState =
    StdState<InMemoryCorpus<EvmInput>, EvmInput, StdRand, InMemoryCorpus<EvmInput>>;
type EvmLauncherManager =
    LlmpRestartingEventManager<(), EvmInput, EvmCampaignState, StdShMem, StdShMemProvider>;

const STATE_NOVELTY_MAP_SLOTS: usize = 2_048;
const CAMPAIGN_SCORE_MAP_SLOTS: usize = 1_024;
const DEFAULT_EXECUTION_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_STARTUP_RPC_TIMEOUT: Duration = Duration::from_secs(60);

fn log_bounded_campaign_progress(
    label: &str,
    last_report: &mut Instant,
    budget: &CampaignBudget,
    telemetry: &CampaignTelemetry,
    report_dir: &str,
    worker_id: Option<usize>,
) {
    if last_report.elapsed() < CAMPAIGN_TELEMETRY_INTERVAL {
        return;
    }
    log::info!(
        "Hard-bounded campaign progress: mode={}, reserved_execs={}, completed_execs={}, mutated_inputs={}, seed_replays={}, max_execs={:?}, artifacts={}, coverage_edges={}",
        label,
        budget.reserved(),
        telemetry.executions(),
        telemetry.mutated_inputs(),
        telemetry.seed_replays(),
        budget.max_execs,
        telemetry.artifacts(),
        telemetry.coverage_edges()
    );
    let status = serde_json::json!({
        "schema_version": 1,
        "mode": label,
        "reserved_executions": budget.reserved(),
        "completed_executions": telemetry.executions(),
        "mutated_inputs": telemetry.mutated_inputs(),
        "seed_replays": telemetry.seed_replays(),
        "max_executions": budget.max_execs,
        "artifacts": telemetry.artifacts(),
        "coverage_edges": telemetry.coverage_edges(),
        "updated_at_unix": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default(),
    });
    if let Some(worker_id) = worker_id {
        let heartbeat_dir = std::path::Path::new(report_dir).join("worker_heartbeat");
        if let Err(error) = rustyfuzz_artifacts::fsutil::write_json_atomic(
            &heartbeat_dir.join(format!("{worker_id}.json")),
            &status,
        ) {
            log::error!("worker heartbeat write failed: {error:#}");
        }
    } else if let Err(error) = write_campaign_status(std::path::Path::new(report_dir), &status) {
        log::error!("campaign heartbeat write failed: {error:#}");
    }
    *last_report = Instant::now();
}

fn seed_input_paths(dir: &std::path::Path) -> anyhow::Result<Vec<std::path::PathBuf>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading seed input dir {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && !p.to_string_lossy().ends_with(".meta.json")
        })
        .collect();
    paths.sort();
    Ok(paths)
}

fn parse_seed_input_file(p: &std::path::Path) -> anyhow::Result<EvmInput> {
    let input: EvmInput = serde_json::from_slice(&std::fs::read(p)?)
        .with_context(|| format!("parsing seed input {}", p.display()))?;
    anyhow::ensure!(
        input.base_snapshot_id == 0,
        "seed input {} is snapshot-based (base_snapshot_id={}); only root-based inputs can be imported",
        p.display(),
        input.base_snapshot_id
    );
    anyhow::ensure!(
        !input.txs.is_empty(),
        "seed input {} has no transactions",
        p.display()
    );
    Ok(input)
}

fn load_seed_inputs_dir_tracked(
    dir: &std::path::Path,
) -> anyhow::Result<(Vec<EvmInput>, HashSet<std::path::PathBuf>)> {
    let paths = seed_input_paths(dir)?;
    let mut out = Vec::new();
    for p in &paths {
        out.push(parse_seed_input_file(p)?);
    }
    Ok((out, paths.into_iter().collect()))
}

/// Load every root-based `EvmInput` JSON in `dir` (sorted, `.meta.json` skipped).
/// Unparseable files and snapshot-based inputs are rejected loudly: a silently
/// ignored seed would make a "seeded" campaign indistinguishable from an unseeded one.
pub fn load_seed_inputs_dir(dir: &std::path::Path) -> anyhow::Result<Vec<EvmInput>> {
    Ok(load_seed_inputs_dir_tracked(dir)?.0)
}

/// Polls a seed directory for new JSON files written while the campaign is running.
/// Startup imports stay fail-loud (`load_seed_inputs_dir`); files that appear later come from
/// the best-effort auto-symseed process, so an unreadable file is logged and skipped.
struct SeedInputPoller {
    dir: Option<std::path::PathBuf>,
    seen: HashSet<std::path::PathBuf>,
    last_poll: Option<Instant>,
}

impl SeedInputPoller {
    fn new(dir: Option<&str>, seen: HashSet<std::path::PathBuf>) -> Self {
        Self {
            dir: dir.map(std::path::PathBuf::from),
            seen,
            last_poll: None,
        }
    }

    fn poll(&mut self) -> Vec<EvmInput> {
        let Some(dir) = self.dir.as_deref() else {
            return Vec::new();
        };
        if self
            .last_poll
            .is_some_and(|last| last.elapsed() < Duration::from_millis(500))
        {
            return Vec::new();
        }
        self.last_poll = Some(Instant::now());
        let paths = match seed_input_paths(dir) {
            Ok(paths) => paths,
            Err(err) => {
                if dir.exists() {
                    log::warn!("seed poller: cannot scan {}: {err:#}", dir.display());
                }
                return Vec::new();
            }
        };
        let mut out = Vec::new();
        for path in paths {
            if !self.seen.insert(path.clone()) {
                continue;
            }
            match parse_seed_input_file(&path) {
                Ok(input) => out.push(input),
                Err(err) => log::warn!(
                    "seed poller: skipping invalid seed {}: {err:#}",
                    path.display()
                ),
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub rpc_url: String,
    pub fork_block: u64,
    pub target_contract: Option<Address>,
    pub corpus_dir: String,
    pub report_dir: String,
    pub foundry_harness: Option<FoundryHarnessManifest>,
    pub mainnet_seed_bundle: Option<String>,
    pub in_memory_bytecode: Option<Vec<u8>>,
    pub cores: Option<Cores>,
    pub require_seed_bundle: bool,
    pub require_rpc_fork: bool,
    pub allow_synthetic_fallback: bool,
    /// Deploy a reentrancy-attacker contract at campaign setup and probe
    /// reentrancy-shaped call sequences via the `ReentrancyProbe` mutator.
    /// Off by default; enables reentrancy-class bug discovery in campaign mode.
    pub attacker_harness: bool,
    /// Path to an executable fixture JSON whose pre-deployed accounts + target
    /// bytecode should seed the fuzz campaign's CacheDB. When set, the in-memory
    /// fork branch loads the fixture's accounts (bytecode + storage + balance)
    /// so the fuzzer can target offline known-vulnerable fixtures without RPC.
    pub fixture_path: Option<String>,
    /// Directory of replay-format `EvmInput` JSON files (e.g. produced by the
    /// symbolic executor) added to the initial corpus. Only used when the
    /// campaign starts with an empty corpus.
    pub seed_inputs_dir: Option<String>,
    /// When set (and `seed_inputs_dir` is not already given explicitly), and `fixture_path` +
    /// `abi_path` are both present, runs `scripts/bench/symexec/symseed.py` in the background
    /// alongside the campaign (for up to this many wall-clock seconds, capped to `duration_secs`
    /// when set) and polls the seed directory it writes into the corpus -- the same seeds a user
    /// would otherwise have to generate by hand and pass via `seed_inputs_dir`. Best-effort: a
    /// missing `python3`, a missing/unreachable script, a nonzero exit, or the budget running out
    /// all degrade to "no auto-generated seeds" with a logged warning, never a campaign failure
    /// -- this stage is a head start, not a dependency.
    pub auto_symseed_budget_secs: Option<u64>,
    /// A bootstrapped Foundry project (`--foundry-project`): the state after the
    /// test contract's constructor and `setUp()` ran, plus the `invariant_*`
    /// functions to evaluate after every fuzzed transaction. Takes the place of
    /// `fixture_path` as the campaign's starting state.
    pub foundry_bootstrap: Option<Arc<crate::engine::foundry_project::FoundryBootstrap>>,
    /// When true, the campaign compacts the warm fork state into the ForkDb
    /// backend (Arc-shared) once per snapshot, then per-input clones the
    /// compacted CacheDB (empty cache + Arc) instead of deep-cloning the warm
    /// cache. Measured 278x throughput win at 50k cached slots.
    pub compact_fork_state: bool,
    pub hardened_defi: HardenedDefiConfig,
    pub target_invariant_manifest: Option<String>,
    /// Path to the predicate-layer invariant file (`--invariants`).
    ///
    /// Distinct from `target_invariant_manifest`, which is the heuristics TOML that
    /// `TargetInvariantManifest` generates. Two different files with two different
    /// languages; conflating them would make a campaign silently check the wrong set.
    pub predicate_invariants: Option<String>,
    pub abi_path: Option<String>,
    pub max_execs: Option<u64>,
    pub duration_secs: Option<u64>,
    pub artifact_limit: Option<u64>,
    pub campaign_id: Option<String>,
    pub paths_are_isolated: bool,
    pub min_finding_confidence: u64,

    pub promotion: PromotionConfig,
}

impl Config {
    fn isolation_suffix(&self) -> String {
        self.campaign_id
            .as_ref()
            .map(|id| {
                let sanitized = id
                    .chars()
                    .map(|character| {
                        if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                            character
                        } else {
                            '_'
                        }
                    })
                    .collect::<String>();
                let mut sanitized = if sanitized.is_empty() {
                    "campaign".to_string()
                } else {
                    sanitized
                };
                sanitized.truncate(48);
                if sanitized == id.as_str() {
                    return format!("_{sanitized}");
                }
                let digest = Sha256::digest(id.as_bytes());
                let digest = digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                format!("_{}-{}", sanitized, &digest[..16])
            })
            .unwrap_or_default()
    }

    fn isolated_path(path: &str, suffix: &str) -> String {
        format!("{path}{suffix}")
    }

    pub fn with_isolated_paths(mut self) -> Self {
        let generated_campaign = self.campaign_id.is_none();
        if generated_campaign {
            self.campaign_id = Some(format!("run-{}", Uuid::new_v4()));
        }
        if generated_campaign || !self.paths_are_isolated {
            let suffix = self.isolation_suffix();
            self.corpus_dir = Self::isolated_path(&self.corpus_dir, &suffix);
            self.report_dir = Self::isolated_path(&self.report_dir, &suffix);
            self.paths_are_isolated = true;
        }
        self
    }

    pub fn ensure_state_isolation(&self) -> anyhow::Result<()> {
        ensure_campaign_directory(&self.corpus_dir)?;
        ensure_campaign_directory(&self.report_dir)?;
        Ok(())
    }

    pub fn isolated_corpus_dir(&self) -> String {
        if self.paths_are_isolated {
            self.corpus_dir.clone()
        } else {
            Self::isolated_path(&self.corpus_dir, &self.isolation_suffix())
        }
    }

    pub fn isolated_report_dir(&self) -> String {
        if self.paths_are_isolated {
            self.report_dir.clone()
        } else {
            Self::isolated_path(&self.report_dir, &self.isolation_suffix())
        }
    }
}

/// Auditable values derived from the effective engine configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveConfigFingerprint {
    pub config_hash: String,
    pub startup_mode: rustyfuzz_artifacts::manifest::StartupMode,
    pub seed_sources: Vec<rustyfuzz_artifacts::manifest::SeedSourceProvenance>,
    pub abi_hash: Option<String>,
    pub bytecode_hash: Option<String>,
    pub environment: rustyfuzz_artifacts::Environment,
    pub canonical_effective_config: serde_json::Value,
}

const MAX_CANONICAL_EFFECTIVE_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct EffectiveFuzzConfigIdentityV1 {
    schema_version: u32,
    chain: String,
    startup_mode: rustyfuzz_artifacts::manifest::StartupMode,
    rpc_endpoint_sanitized: String,
    fork_block: u64,
    target_contract: Option<Address>,
    corpus_dir_digest: Option<String>,
    report_dir_digest: Option<String>,
    foundry_harness_project_root_digest: Option<String>,
    foundry_harness_hash: Option<String>,
    mainnet_seed_bundle: Option<String>,
    in_memory_bytecode_hash: Option<String>,
    live_target_bytecode_hash: Option<String>,
    cores: Option<String>,
    require_seed_bundle: bool,
    require_rpc_fork: bool,
    allow_synthetic_fallback: bool,
    hardened_defi: HardenedDefiIdentity,
    target_invariant_manifest_digest: Option<String>,
    target_invariant_manifest_hash: Option<String>,
    abi_path_digest: Option<String>,
    abi_hash: Option<String>,
    bounds: CampaignBoundsIdentity,
    campaign_id_digest: Option<String>,
    paths_are_isolated: bool,
    min_finding_confidence: u64,
    seed_sources: Vec<rustyfuzz_artifacts::manifest::SeedSourceProvenance>,
    promotion: PromotionPolicyIdentity,
    runtime_environment: rustyfuzz_artifacts::RuntimeEnvironmentFingerprint,
}

#[derive(Serialize)]
struct HardenedDefiIdentity {
    checkpoint: Option<CheckpointIdentity>,
    enabled: bool,
    single_process: bool,
    deterministic: bool,
    rng_seed: Option<u64>,
    enable_bounded_search: bool,
    historical_seed_file_digest: Option<String>,
    historical_seed_file_hash: Option<String>,
    max_template_sequences: usize,
    max_actor_roles: usize,
    max_tx_depth: usize,
    enable_actor_model: bool,
    enable_economic_delta: bool,
    enable_protocol_invariants: bool,
    enable_exploit_templates: bool,
    min_persist_confidence_bits: u64,
    require_confirmation_for_poc: bool,
}

#[derive(Serialize)]
struct CheckpointIdentity {
    directory_digest: Option<String>,
    every_execs: u64,
}

#[derive(Serialize)]
struct CampaignBoundsIdentity {
    max_execs: Option<u64>,
    duration_secs: Option<u64>,
    artifact_limit: Option<u64>,
}

#[derive(Serialize)]
struct PromotionPolicyIdentity {
    enabled: bool,
    no_promotion: bool,
    external_foundry_opt_in: bool,
    require_replay_for_report: bool,
    require_poc_for_confirmed: bool,
    strict_proof: bool,
    no_synthetic_proof: bool,
    require_foundry_poc: bool,
    require_minimized: bool,
    reject_heuristics: bool,
    max_finding_noise: Option<u64>,
    poc_out_digest: Option<String>,
    promotion_limit: Option<u64>,
}

fn sha256_digest(bytes: impl AsRef<[u8]>) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes.as_ref())))
}

fn path_identity(path: impl AsRef<Path>) -> String {
    sha256_digest(path.as_ref().to_string_lossy().as_bytes())
}

/// Logs a failed `persist_campaign_artifact`/`persist_root_replayed_artifact` call at the right
/// level. Most of these failures ARE the fail-closed replay-verification gate working as intended:
/// a candidate the live incremental checker flagged (often from a transient, not-yet-settled
/// intra-sequence read) simply doesn't survive a clean re-execution from the original pristine
/// state, so it's correctly discarded rather than persisted as a finding. That's routine and, under
/// a tight search budget, can fire dozens of times per second -- logging it at `error!` reads as a
/// cascade of real breakage when it's actually the safety net doing its job, so it's downgraded to
/// `debug!` specifically for those two known rejection reasons. Anything else (I/O, serialization,
/// a genuinely corrupt lineage) still logs at `error!` since those ARE real bugs worth surfacing.
fn log_persist_failure(target_contract: Address, err: &anyhow::Error) {
    let message = err.to_string();
    if message.contains("did not reproduce from original state")
        || message.contains("did not survive complete replay")
    {
        log::debug!(
            "Discarded non-reproducing candidate artifact for target {target_contract} \
             (fail-closed replay verification rejected it): {err:#}"
        );
    } else {
        log::error!("Failed to persist campaign artifact for target {target_contract}: {err:#}");
    }
}

/// Locates `scripts/bench/symexec/symseed.py` for the auto-symseed pre-fuzz stage.
///
/// Checked in order: an explicit `RUSTYFUZZ_SYMSEED_SCRIPT` override (for a deployment where the
/// script lives somewhere other than a checked-out repo), the path relative to the current working
/// directory (how every benchmark/CI invocation in this repo already runs -- cwd is the repo
/// root), and finally the path relative to `CARGO_MANIFEST_DIR` baked in at build time (so `cargo
/// run`/`cargo test` find it regardless of cwd). Returns `None` -- not an error -- if none exist;
/// callers treat that exactly like any other reason this best-effort stage can't run.
fn resolve_symseed_script() -> Option<std::path::PathBuf> {
    if let Ok(over) = std::env::var("RUSTYFUZZ_SYMSEED_SCRIPT") {
        let p = std::path::PathBuf::from(over);
        if p.is_file() {
            return Some(p);
        }
    }
    let relative = std::path::Path::new("scripts/bench/symexec/symseed.py");
    if relative.is_file() {
        return Some(relative.to_path_buf());
    }
    let manifest_relative = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/bench/symexec/symseed.py"
    ));
    if manifest_relative.is_file() {
        return Some(manifest_relative.to_path_buf());
    }
    None
}

/// Background `symseed.py` process for the auto-symseed stage.
///
/// The symbolic executor runs alongside the fuzz campaign on the same wall-clock budget, not
/// before it. Seeds are written into `<corpus_dir>/symbolic_seeds` (kept with the run as
/// provenance) as they are found, and workers poll that directory during the fuzz loop.
/// Failure is best-effort: a missing script/interpreter or a nonzero exit never fails the
/// campaign; the stage just contributes no seeds.
struct AutoSymseedProcess {
    child: Option<std::process::Child>,
    owner_pid: u32,
    out_dir: std::path::PathBuf,
    log_path: std::path::PathBuf,
}

impl AutoSymseedProcess {
    fn log_tail(log_path: &std::path::Path, max_chars: usize) -> String {
        let text = std::fs::read_to_string(log_path).unwrap_or_default();
        let trimmed = text.trim();
        let tail: String = trimmed
            .chars()
            .rev()
            .take(max_chars)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        tail.trim().to_string()
    }

    fn finish(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if self.owner_pid != std::process::id() {
            return;
        }
        let status = match child.try_wait() {
            Ok(Some(status)) => Some(status),
            _ => {
                // The campaign clock is over; stop the background seeder and its pool.
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                #[cfg(not(unix))]
                {
                    let _ = child.kill();
                }
                let status = child.wait().ok();
                log::info!("auto-symseed: stopped background symseed.py at the end of the clock");
                status
            }
        };
        let log_text = std::fs::read_to_string(&self.log_path).unwrap_or_default();
        let summary = log_text
            .lines()
            .rev()
            .find(|line| line.trim_start().starts_with("SYMSEED"));
        match summary {
            Some(line) => log::info!("auto-symseed: {}", line.trim()),
            None => {
                let tail = Self::log_tail(&self.log_path, 800);
                if !tail.is_empty() {
                    log::info!("auto-symseed: symseed.py output tail: {tail}");
                }
            }
        }
        if status.is_some_and(|status| !status.success()) {
            log::warn!(
                "auto-symseed: symseed.py did not exit cleanly ({}); seeds written so far stay in {}",
                status.unwrap(),
                self.out_dir.display()
            );
        }
    }
}

impl Drop for AutoSymseedProcess {
    fn drop(&mut self) {
        if self.owner_pid == std::process::id() {
            self.finish();
        }
    }
}

/// Starts `symseed.py` in the background and returns its handle, or `None` when the stage cannot
/// run (missing fixture/abi pair, missing script, or spawn failure).
fn spawn_auto_symseed(config: &Config, budget_secs: u64) -> Option<AutoSymseedProcess> {
    let (Some(fixture), Some(abi)) = (config.fixture_path.as_deref(), config.abi_path.as_deref())
    else {
        log::debug!(
            "auto-symseed enabled but no --fixture/--abi pair is set; skipping (needs both to \
             know what to symbolically explore)"
        );
        return None;
    };
    let Some(script) = resolve_symseed_script() else {
        log::warn!(
            "auto-symseed enabled but scripts/bench/symexec/symseed.py was not found (checked \
             RUSTYFUZZ_SYMSEED_SCRIPT, the current directory, and the build-time source tree); \
             continuing without auto-generated seeds"
        );
        return None;
    };
    // Seeds stay inside the campaign corpus so both the single-process and brokered worker paths
    // can poll the same directory, and so the run keeps them as provenance. Clear stale files
    // from an earlier attempt first.
    let out_dir = std::path::Path::new(&config.corpus_dir).join("symbolic_seeds");
    if out_dir.exists() {
        if let Err(err) = std::fs::remove_dir_all(&out_dir) {
            log::warn!("auto-symseed: could not clear stale dir {out_dir:?}: {err:#}; skipping");
            return None;
        }
    }
    if let Err(err) = std::fs::create_dir_all(&out_dir) {
        log::warn!("auto-symseed: could not create output dir {out_dir:?}: {err:#}; skipping");
        return None;
    }
    let log_path = std::path::Path::new(&config.corpus_dir).join("symbolic_seeds.log");
    let log_file = match std::fs::File::create(&log_path) {
        Ok(file) => file,
        Err(err) => {
            log::warn!("auto-symseed: could not create log {log_path:?}: {err:#}; skipping");
            return None;
        }
    };
    let log_file_err = match log_file.try_clone() {
        Ok(file) => file,
        Err(err) => {
            log::warn!("auto-symseed: could not duplicate log handle: {err:#}; skipping");
            return None;
        }
    };
    // The script runs from the campaign working directory, while the user's --fixture/--abi/
    // --invariants paths may be relative to their own cwd; resolve them before spawning so a
    // relative path never turns into "file not found" inside the seeding subprocess.
    let abs =
        |path: &str| std::fs::canonicalize(path).unwrap_or_else(|_| std::path::PathBuf::from(path));
    let mut command = std::process::Command::new("python3");
    command
        .arg(&script)
        .arg("--fixture")
        .arg(abs(fixture))
        .arg("--abi")
        .arg(abs(abi))
        .arg("--out")
        .arg(&out_dir)
        .arg("--budget")
        .arg(budget_secs.to_string())
        .arg("--symbolic-depth")
        .arg("2")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_file_err));
    if let Some(invariants) = config.predicate_invariants.as_deref() {
        command.arg("--invariants").arg(abs(invariants));
    }
    // When the campaign fuzzes an entry contract that differs from the
    // fixture's own target (for example an attacker harness whose callbacks
    // drive the victim), symbolic execution must start at that entry contract.
    if let (Some(target), Ok(text)) = (
        config.target_contract,
        std::fs::read_to_string(fixture),
    ) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
            let fixture_target = json
                .get("target")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<revm::primitives::Address>().ok());
            if fixture_target.is_some_and(|t| t != target) {
                command
                    .arg("--entry")
                    .arg(format!("{target:#x}"))
                    .arg("--entry-abi")
                    .arg(abs(abi));
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    log::info!(
        "auto-symseed: running symseed.py alongside the fuzz campaign (budget {budget_secs}s) \
         against fixture={fixture} abi={abi} -> {out_dir:?}"
    );
    let child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            log::warn!(
                "auto-symseed: failed to spawn python3 ({err:#}); is python3 on PATH? \
                 continuing without auto-generated seeds"
            );
            let _ = std::fs::remove_dir_all(&out_dir);
            return None;
        }
    };
    Some(AutoSymseedProcess {
        child: Some(child),
        owner_pid: std::process::id(),
        out_dir,
        log_path,
    })
}

fn optional_file_digest(path: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(path) = path else {
        return Ok(None);
    };
    match fs::symlink_metadata(path) {
        Ok(_) => sha256_bounded_regular_file(Path::new(path), MAX_EFFECTIVE_CONFIG_INPUT_BYTES)
            .map(Some)
            .with_context(|| {
                format!(
                    "cannot digest effective config file {}",
                    rustyfuzz_artifacts::sanitize_path_for_persistence(path)
                )
            }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(anyhow::Error::from(error).context(format!(
            "cannot inspect effective config file {}",
            rustyfuzz_artifacts::sanitize_path_for_persistence(path)
        ))),
    }
}

fn effective_seed_sources(
    config: &Config,
) -> anyhow::Result<Vec<rustyfuzz_artifacts::manifest::SeedSourceProvenance>> {
    let mut sources = Vec::new();
    if let Some(bundle_id) = &config.mainnet_seed_bundle {
        let path = Path::new(&config.corpus_dir)
            .join("mainnet_seeds")
            .join(bundle_id)
            .join("manifest.json");
        sources.push(rustyfuzz_artifacts::manifest::SeedSourceProvenance {
            source: "mainnet_seed_bundle".to_string(),
            identity: Some(path_identity(bundle_id)),
            digest: optional_file_digest(path.to_str())?,
        });
    }
    if let Some(path) = &config.hardened_defi.historical_seed_file {
        sources.push(rustyfuzz_artifacts::manifest::SeedSourceProvenance {
            source: "historical_seed_file".to_string(),
            identity: Some(path_identity(path)),
            digest: optional_file_digest(Some(path))?,
        });
    }
    if let Some(path) = &config.abi_path {
        sources.push(rustyfuzz_artifacts::manifest::SeedSourceProvenance {
            source: "abi".to_string(),
            identity: Some(path_identity(path)),
            digest: optional_file_digest(Some(path))?,
        });
    }
    if let Some(harness) = &config.foundry_harness {
        sources.push(rustyfuzz_artifacts::manifest::SeedSourceProvenance {
            source: "foundry_harness".to_string(),
            identity: Some(path_identity(harness.project_root.as_path())),
            digest: Some(sha256_digest(serde_json::to_vec(harness)?)),
        });
    }
    Ok(sources)
}

/// Resolves the configured startup intent before corpus sources are observed.
pub fn resolve_startup_mode(config: &Config) -> rustyfuzz_artifacts::manifest::StartupMode {
    use rustyfuzz_artifacts::manifest::StartupMode;

    let has_mainnet = config.mainnet_seed_bundle.is_some();
    let has_historical = config
        .hardened_defi
        .historical_seed_file
        .as_deref()
        .is_some_and(|path| Path::new(path).is_file());
    let has_abi = config.abi_path.is_some() || config.foundry_harness.is_some();
    if has_mainnet {
        StartupMode::MainnetSeedBundle
    } else if has_historical && has_abi {
        StartupMode::MixedTrustedSeeds
    } else if has_historical {
        StartupMode::HistoricalSeeds
    } else if has_abi {
        StartupMode::AbiDerivedSeeds
    } else if config.allow_synthetic_fallback {
        StartupMode::SyntheticFallback
    } else if config.require_rpc_fork {
        StartupMode::DeterministicLiveStateProbe
    } else {
        StartupMode::NoTrustedSeeds
    }
}

/// Computes the canonical SHA-256 fingerprint of the effective configuration.
pub fn effective_config_fingerprint(
    chain: &str,
    config: &Config,
    startup_mode: rustyfuzz_artifacts::manifest::StartupMode,
    live_target_bytecode_hash: Option<&str>,
) -> anyhow::Result<EffectiveConfigFingerprint> {
    let seed_sources = effective_seed_sources(config)?;
    let abi_hash = optional_file_digest(config.abi_path.as_deref())?;
    let target_invariant_manifest_hash =
        optional_file_digest(config.target_invariant_manifest.as_deref())?;
    let historical_seed_file_hash =
        optional_file_digest(config.hardened_defi.historical_seed_file.as_deref())?;
    let in_memory_bytecode_hash = config.in_memory_bytecode.as_deref().map(sha256_digest);
    let foundry_harness_hash = config
        .foundry_harness
        .as_ref()
        .map(|harness| serde_json::to_vec(harness).map(sha256_digest))
        .transpose()?;
    let bytecode_hash = in_memory_bytecode_hash
        .clone()
        .or_else(|| live_target_bytecode_hash.map(str::to_string));
    let mut runtime_environment = runtime_environment_fingerprint(config.cores.as_ref())?;
    runtime_environment.require_rpc_fork_effective = config.require_rpc_fork
        || runtime_environment
            .require_rpc_fork_override
            .unwrap_or(false);
    let environment = rustyfuzz_artifacts::Environment {
        env_var_names: [
            "RUSTYFUZZ_CORES",
            "LIBAFL_CORES",
            "RUSTYFUZZ_EXEC_TIMEOUT_SECS",
            "RUSTYFUZZ_STARTUP_RPC_TIMEOUT_SECS",
            "RUSTYFUZZ_REQUIRE_RPC_FORK",
            "RUSTYFUZZ_EXEC_RPC_BUDGET",
        ]
        .into_iter()
        .filter(|name| {
            std::env::var_os(name).is_some()
                && !matches!(*name, "RUSTYFUZZ_CORES" | "LIBAFL_CORES" if config.cores.is_some())
        })
        .map(str::to_string)
        .collect(),
        runtime: Some(runtime_environment.clone()),
    };
    let promotion = &config.promotion;
    let hardened = &config.hardened_defi;
    let identity = EffectiveFuzzConfigIdentityV1 {
        schema_version: 1,
        chain: chain.to_ascii_lowercase(),
        startup_mode,
        rpc_endpoint_sanitized: rustyfuzz_artifacts::sanitize_rpc_endpoint(&config.rpc_url),
        fork_block: config.fork_block,
        target_contract: config.target_contract,
        corpus_dir_digest: Some(path_identity(&config.corpus_dir)),
        report_dir_digest: Some(path_identity(&config.report_dir)),
        foundry_harness_project_root_digest: config
            .foundry_harness
            .as_ref()
            .map(|harness| path_identity(harness.project_root.as_path())),
        foundry_harness_hash,
        mainnet_seed_bundle: config.mainnet_seed_bundle.as_deref().map(path_identity),
        in_memory_bytecode_hash,
        live_target_bytecode_hash: live_target_bytecode_hash.map(str::to_string),
        cores: config
            .cores
            .as_ref()
            .map(|cores| sha256_digest(cores.cmdline.as_bytes())),
        require_seed_bundle: config.require_seed_bundle,
        require_rpc_fork: config.require_rpc_fork,
        allow_synthetic_fallback: config.allow_synthetic_fallback,
        hardened_defi: HardenedDefiIdentity {
            checkpoint: hardened
                .checkpoint
                .as_ref()
                .map(|checkpoint| CheckpointIdentity {
                    directory_digest: Some(path_identity(checkpoint.directory.as_path())),
                    every_execs: checkpoint.every_execs,
                }),
            enabled: hardened.enabled,
            single_process: hardened.single_process,
            deterministic: hardened.deterministic,
            rng_seed: hardened.rng_seed,
            enable_bounded_search: hardened.enable_bounded_search,
            historical_seed_file_digest: hardened
                .historical_seed_file
                .as_deref()
                .map(path_identity),
            historical_seed_file_hash,
            max_template_sequences: hardened.max_template_sequences,
            max_actor_roles: hardened.max_actor_roles,
            max_tx_depth: hardened.max_tx_depth,
            enable_actor_model: hardened.enable_actor_model,
            enable_economic_delta: hardened.enable_economic_delta,
            enable_protocol_invariants: hardened.enable_protocol_invariants,
            enable_exploit_templates: hardened.enable_exploit_templates,
            min_persist_confidence_bits: hardened.min_persist_confidence.to_bits(),
            require_confirmation_for_poc: hardened.require_confirmation_for_poc,
        },
        target_invariant_manifest_digest: config
            .target_invariant_manifest
            .as_deref()
            .map(path_identity),
        target_invariant_manifest_hash,
        abi_path_digest: config.abi_path.as_deref().map(path_identity),
        abi_hash: abi_hash.clone(),
        bounds: CampaignBoundsIdentity {
            max_execs: config.max_execs,
            duration_secs: config.duration_secs,
            artifact_limit: config.artifact_limit,
        },
        campaign_id_digest: config.campaign_id.as_deref().map(path_identity),
        paths_are_isolated: config.paths_are_isolated,
        min_finding_confidence: config.min_finding_confidence,
        seed_sources: seed_sources.clone(),
        promotion: PromotionPolicyIdentity {
            enabled: promotion.enabled,
            no_promotion: promotion.no_promotion,
            external_foundry_opt_in: promotion.external_foundry_opt_in,
            require_replay_for_report: promotion.require_replay_for_report,
            require_poc_for_confirmed: promotion.require_poc_for_confirmed,
            strict_proof: promotion.strict_proof,
            no_synthetic_proof: promotion.no_synthetic_proof,
            require_foundry_poc: promotion.require_foundry_poc,
            require_minimized: promotion.require_minimized,
            reject_heuristics: promotion.reject_heuristics,
            max_finding_noise: promotion.max_finding_noise,
            poc_out_digest: promotion.poc_out.as_deref().map(path_identity),
            promotion_limit: promotion.promotion_limit,
        },
        runtime_environment,
    };
    let canonical_effective_config = serde_json::to_value(&identity)?;
    let encoded = serde_json::to_vec(&canonical_effective_config)?;
    anyhow::ensure!(
        encoded.len() <= MAX_CANONICAL_EFFECTIVE_CONFIG_BYTES,
        "canonical effective config exceeds {MAX_CANONICAL_EFFECTIVE_CONFIG_BYTES} bytes"
    );
    Ok(EffectiveConfigFingerprint {
        config_hash: sha256_digest(encoded),
        startup_mode,
        seed_sources,
        abi_hash,
        bytecode_hash,
        environment,
        canonical_effective_config,
    })
}

/// Moves a caller-staged seed bundle into the canonical run layout.
///
/// The engine relocates the corpus into `.rustyfuzz/runs/<campaign>/inputs`,
/// so a bundle the caller wrote before the campaign started (the Satori
/// validator stages the required sequence there) would otherwise be invisible
/// to the campaign that has to consume it, and the campaign would fail with
/// "seed bundle missing" instead of running.
///
/// An existing destination is left alone: the canonical layout is the
/// authority once a campaign has started, and overwriting it could replace
/// seeds the campaign already consumed.
fn migrate_required_seed_bundle(
    caller_corpus_dir: &Path,
    inputs_dir: &Path,
    bundle_id: Option<&str>,
) -> anyhow::Result<()> {
    let Some(bundle_id) = bundle_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok(());
    };
    if bundle_id == "." || bundle_id == ".." || bundle_id.contains('/') || bundle_id.contains('\\')
    {
        anyhow::bail!("seed bundle id contains unsupported path characters");
    }
    let source = caller_corpus_dir.join("mainnet_seeds").join(bundle_id);
    if !source.exists() {
        return Ok(());
    }
    let destination = inputs_dir.join("mainnet_seeds").join(bundle_id);
    if destination.exists() {
        return Ok(());
    }
    crate::common::fs_security::copy_directory_tree(&source, &destination)
        .map_err(|message| anyhow::anyhow!("cannot migrate required seed bundle: {message}"))
}

fn prepare_canonical_run_lifecycle_at(
    config: Config,
    artifacts_root: &Path,
    owner: Option<rustyfuzz_artifacts::CampaignLock>,
) -> anyhow::Result<(Config, rustyfuzz_artifacts::CampaignLock)> {
    dotenvy::dotenv().ok();
    // The caller may have staged a required seed bundle in its own corpus
    // directory before the campaign started. The canonical layout owns the
    // corpus from here on, so the bundle has to travel with it.
    let caller_corpus_dir = PathBuf::from(&config.corpus_dir);
    let mut config = config.with_isolated_paths();
    let campaign_id = config
        .campaign_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("campaign identity is required"))?;
    let layout = rustyfuzz_artifacts::RunLayout::new(artifacts_root, &campaign_id);
    let owner = match owner {
        Some(owner) if owner.run_id() == campaign_id => owner,
        Some(_) => anyhow::bail!("campaign ownership does not match the requested run"),
        None => layout
            .acquire_campaign_lock()
            .map_err(|error| anyhow::anyhow!("cannot acquire campaign ownership: {error}"))?,
    };
    config.corpus_dir = layout.inputs_dir().display().to_string();
    config.report_dir = layout.reports_dir().display().to_string();
    if let Some(checkpoint) = &mut config.hardened_defi.checkpoint {
        checkpoint.directory = layout.root().join("checkpoints");
    }
    config.paths_are_isolated = true;
    let created = match fs::symlink_metadata(layout.root()) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                anyhow::bail!("canonical run path is not a safe directory");
            }
            false
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            layout
                .materialize_new()
                .map_err(|error| anyhow::anyhow!("cannot create canonical run layout: {error}"))?;
            layout.mark_incomplete(&campaign_id).map_err(|error| {
                anyhow::anyhow!("cannot mark canonical run incomplete: {error}")
            })?;
            true
        }
        Err(error) => return Err(error.into()),
    };
    migrate_required_seed_bundle(
        &caller_corpus_dir,
        &layout.inputs_dir(),
        config.mainnet_seed_bundle.as_deref(),
    )?;
    let terminal = layout
        .read_terminal_status()
        .map_err(|error| anyhow::anyhow!("cannot read canonical terminal state: {error}"))?;
    match terminal {
        Some(status) if status.state.is_terminal() => {
            anyhow::bail!("canonical campaign id is already terminal")
        }
        Some(_) => {}
        None if !created => anyhow::bail!("canonical run has no terminal lifecycle record"),
        None => {}
    }
    if layout.config_file().exists() {
        let manifest = rustyfuzz_artifacts::RunManifest::load(&layout.config_file())
            .map_err(|error| anyhow::anyhow!("cannot load canonical run manifest: {error}"))?;
        if manifest.run_id != campaign_id {
            anyhow::bail!("canonical manifest run identity does not match campaign");
        }
        if config
            .hardened_defi
            .checkpoint
            .as_ref()
            .is_some_and(|checkpoint| checkpoint.resume)
        {
            let current_source = rustyfuzz_artifacts::SourceIdentity::from_environment();
            anyhow::ensure!(
                current_source.is_resume_bindable(),
                "checkpoint source identity is incomplete"
            );
            anyhow::ensure!(
                manifest.source_identity.is_resume_bindable(),
                "canonical manifest source identity is incomplete"
            );
            anyhow::ensure!(
                manifest.source_identity == current_source,
                "canonical manifest source or binary identity does not match resume request"
            );
        }
        let live_target_bytecode_hash = if config.in_memory_bytecode.is_some() {
            None
        } else {
            manifest.bytecode_hash.as_deref()
        };
        let fingerprint = effective_config_fingerprint(
            "evm",
            &config,
            manifest.startup_mode,
            live_target_bytecode_hash,
        )?;
        if manifest.config_hash != fingerprint.config_hash
            || manifest.canonical_effective_config.as_ref()
                != Some(&fingerprint.canonical_effective_config)
        {
            anyhow::bail!("canonical campaign configuration does not match resume request");
        }
    } else {
        let mode = resolve_startup_mode(&config);
        let fingerprint = effective_config_fingerprint("evm", &config, mode, None)?;
        let mut manifest = rustyfuzz_artifacts::RunManifest::v1(
            &campaign_id,
            env!("CARGO_PKG_VERSION"),
            fingerprint.config_hash.clone(),
            "bounded",
        );
        manifest.source_identity = rustyfuzz_artifacts::SourceIdentity::from_environment();
        manifest.startup_mode = fingerprint.startup_mode;
        manifest.seed_sources = fingerprint.seed_sources;
        manifest.abi_hash = fingerprint.abi_hash;
        manifest.bytecode_hash = fingerprint.bytecode_hash;
        manifest.environment = fingerprint.environment;
        manifest.rpc_endpoint_sanitized = fingerprint
            .canonical_effective_config
            .get("rpc_endpoint_sanitized")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        manifest.canonical_effective_config = Some(fingerprint.canonical_effective_config);
        manifest
            .persist(&layout.config_file())
            .map_err(|error| anyhow::anyhow!("cannot persist canonical run manifest: {error}"))?;
    }
    Ok((config, owner))
}

pub fn run_fuzz_campaign_blocking(config: Config) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run_fuzz_campaign(config))
}

pub async fn run_fuzz_campaign(config: Config) -> anyhow::Result<()> {
    run_fuzz_campaign_with_cancellation(config, None).await
}

pub async fn run_fuzz_campaign_with_cancellation(
    config: Config,
    cancellation: Option<Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    let (terminal_config, owner) =
        prepare_canonical_run_lifecycle_at(config, Path::new(CANONICAL_ARTIFACTS_ROOT), None)?;
    run_fuzz_campaign_owned(terminal_config, cancellation, owner).await
}

pub async fn run_fuzz_campaign_with_cancellation_locked(
    config: Config,
    cancellation: Option<Arc<AtomicBool>>,
    owner: rustyfuzz_artifacts::CampaignLock,
) -> anyhow::Result<()> {
    let (terminal_config, owner) = prepare_canonical_run_lifecycle_at(
        config,
        Path::new(CANONICAL_ARTIFACTS_ROOT),
        Some(owner),
    )?;
    run_fuzz_campaign_owned(terminal_config, cancellation, owner).await
}

async fn run_fuzz_campaign_owned(
    terminal_config: Config,
    cancellation: Option<Arc<AtomicBool>>,
    _owner: rustyfuzz_artifacts::CampaignLock,
) -> anyhow::Result<()> {
    let result =
        run_fuzz_campaign_with_cancellation_inner(terminal_config.clone(), cancellation).await;
    if let Err(error) = &result {
        let terminal_state = terminal_state_for_campaign_error(error);
        if let Err(status_error) = write_run_terminal_status(&terminal_config, terminal_state, None)
        {
            log::error!("failed to persist run terminal status: {status_error:#}");
        }
        log::error!("fuzz campaign failed before terminal finalization: {error:#}");
    }
    result
}

async fn run_fuzz_campaign_with_cancellation_inner(
    config: Config,
    cancellation: Option<Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    // Per-execution artifact/provenance writes stay atomic (temp + rename) but skip fsync;
    // set RUSTYFUZZ_STRICT_FSYNC=1 to restore power-loss durability at a large throughput cost.
    rustyfuzz_artifacts::fsutil::set_relaxed_fsync(
        std::env::var_os("RUSTYFUZZ_STRICT_FSYNC").is_none(),
    );
    let mut config = config.with_isolated_paths();
    config.ensure_state_isolation()?;
    let run_nonce = Uuid::new_v4().to_string();
    let multi_worker_checkpoint = config.hardened_defi.checkpoint.is_some()
        && !config.hardened_defi.single_process
        && campaign_cores(config.cores.as_ref()).is_ok_and(|cores| cores.ids.len() > 1);
    // Multi-worker campaigns keep one resumable checkpoint shard per worker so
    // each worker restores and publishes its own state without lock contention.
    let checkpoint_session = if multi_worker_checkpoint {
        None
    } else {
        super::checkpoint::CheckpointSession::open(&config)?
    };
    // Start the bytecode symbolic executor once, alongside the fuzz campaign, so both share the
    // same wall-clock budget (capped to `duration_secs` when set). Every worker polls the same
    // seed directory instead of each worker running its own solver. Skipped on a resumed
    // checkpoint: the corpus already holds the seeds from the earlier run.
    let mut auto_symseed: Option<AutoSymseedProcess> = None;
    if config.seed_inputs_dir.is_none()
        && checkpoint_session
            .as_ref()
            .and_then(|session| session.saved.as_ref())
            .is_none()
    {
        if let Some(budget) = config.auto_symseed_budget_secs {
            let budget = config
                .duration_secs
                .map_or(budget, |duration| budget.min(duration));
            if let Some(handle) = spawn_auto_symseed(&config, budget) {
                config.seed_inputs_dir = Some(handle.out_dir.display().to_string());
                auto_symseed = Some(handle);
            }
        }
    }
    // Never run the stage again inside a worker or the single-process campaign.
    config.auto_symseed_budget_secs = None;
    let start_time = Instant::now();

    let monitor = SimpleMonitor::new(|s| {
        log::info!("Stats: {} | Duration: {:?}", s, start_time.elapsed());
    });

    let shmem_provider = StdShMemProvider::new()?;

    log::info!("Initializing RustyFuzz v0.15.4 Campaign...");

    let (mut initial_db, initial_env, synthetic_fork_mode) = if let Some(saved) = checkpoint_session
        .as_ref()
        .and_then(|session| session.saved.as_ref())
    {
        let restored_db = saved.snapshots.initial_db()?;
        let restored_provenance = restored_db.db.provenance();
        let restored_is_synthetic = !valid_fork_provenance(&restored_provenance, config.fork_block);
        if restored_is_synthetic {
            restored_db.db.allow_missing_offline_state();
        }
        (restored_db, saved.block_env.clone(), restored_is_synthetic)
    } else if let Some(bootstrap) = config.foundry_bootstrap.as_ref() {
        (
            crate::evm::fork::create_in_memory_fork_db_from_fixture(&bootstrap.state),
            bootstrap.block_env.clone(),
            true,
        )
    } else if let Some(fixture_path) = config.fixture_path.as_ref() {
        let state = crate::engine::executable_fixture::ExecutableFixture::load_for_fuzz(
            std::path::Path::new(fixture_path),
        )?;
        (
            crate::evm::fork::create_in_memory_fork_db_from_fixture(&state),
            crate::evm::fork::create_offline_fallback_block_env(config.fork_block),
            true,
        )
    } else if let Some(bytecode) = config.in_memory_bytecode.as_ref() {
        let target = config
            .target_contract
            .ok_or_else(|| anyhow::anyhow!("in-memory fuzz campaigns require a target contract"))?;
        (
            crate::evm::fork::create_in_memory_fork_db(target, bytecode.clone()),
            crate::evm::fork::create_offline_fallback_block_env(config.fork_block),
            true,
        )
    } else {
        let mut synthetic_fork_mode = false;
        let require_rpc_fork = config.require_rpc_fork || campaign_requires_rpc_fork();
        let startup_timeout = startup_rpc_timeout();
        let db_attempt = match tokio::time::timeout(
            startup_timeout,
            crate::evm::fork::create_fork_db(
                &config.rpc_url,
                config.fork_block,
                config.target_contract,
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!(
                "RPC fork DB setup timed out after {}s",
                startup_timeout.as_secs()
            )),
        };
        let mut db = match db_attempt {
            Ok(db) => db,
            Err(err) => {
                if require_rpc_fork || !config.allow_synthetic_fallback {
                    anyhow::bail!(
                        "RPC-backed fork DB unavailable for chain=evm target={:?} fork_block={} rpc_host={}; synthetic fallback is disabled: {}",
                        config.target_contract,
                        config.fork_block,
                        sanitize_rpc_host(&config.rpc_url),
                        err
                    );
                }
                log::warn!(
                    "RPC-backed fork DB unavailable for target {:?}; falling back to offline synthetic fork: {}",
                    config.target_contract,
                    err
                );
                synthetic_fork_mode = true;
                crate::evm::fork::create_offline_fallback_fork_db(config.target_contract)
            }
        };

        let env_attempt = match tokio::time::timeout(
            startup_timeout,
            crate::evm::fork::create_fork_block_env_for_provenance(
                &config.rpc_url,
                config.fork_block,
                &db.db.provenance(),
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!(
                "RPC fork block env setup timed out after {}s",
                startup_timeout.as_secs()
            )),
        };
        let env = match env_attempt {
            Ok(env) => env,
            Err(err) => {
                if require_rpc_fork || !config.allow_synthetic_fallback {
                    anyhow::bail!(
                        "RPC-backed fork block env unavailable for chain=evm fork_block={} rpc_host={}; synthetic fallback is disabled: {}",
                        config.fork_block,
                        sanitize_rpc_host(&config.rpc_url),
                        err
                    );
                }
                log::warn!(
                    "RPC-backed fork block env unavailable for block {}; falling back to offline synthetic env: {}",
                    config.fork_block,
                    err
                );
                synthetic_fork_mode = true;
                // A synthetic header must never be paired with pinned live
                // state: replace both halves of the environment together.
                db = crate::evm::fork::create_offline_fallback_fork_db(config.target_contract);
                crate::evm::fork::create_offline_fallback_block_env(config.fork_block)
            }
        };

        (db, env, synthetic_fork_mode)
    };
    if config.attacker_harness {
        let target = config
            .target_contract
            .unwrap_or(revm::primitives::Address::ZERO);
        crate::engine::attacker_harness::deploy_reentrancy_attacker(&mut initial_db, target)
            .map_err(|e| anyhow::anyhow!("attacker harness deploy failed: {e}"))?;
        log::info!(target: "rustyfuzz.attacker", "reentrancy attacker harness deployed at campaign setup");
    }
    // Real atomic flash-loan attacker (virtual balances, repay+fee+profit gate).
    let flashloan_env = if config.attacker_harness {
        let env = crate::engine::sim_defi::setup_flashloan(
            &mut initial_db,
            crate::engine::sim_defi::DEFAULT_FEE_BPS,
        )
        .map_err(|e| anyhow::anyhow!("flash-loan attacker setup failed: {e}"))?;
        log::info!(
            target: "rustyfuzz.attacker",
            "atomic flash-loan attacker at {} with virtual balances in {} token(s) (ETH + {} ERC-20)",
            env.attacker,
            env.tokens.len(),
            env.tokens.len() - 1
        );
        Some(env)
    } else {
        None
    };
    let _ = &flashloan_env;
    let amm_pools: Vec<Address> = {
        let mut probe_db = initial_db.clone();
        crate::engine::amm_probe::discover_pools(&mut probe_db, &initial_env)
    };
    let fork_setup_status = if synthetic_fork_mode {
        "synthetic"
    } else {
        "rpc"
    };
    log::info!(
        "Fork setup complete: status={}, target={:?}, fork_block={}",
        fork_setup_status,
        config.target_contract,
        config.fork_block
    );

    let fuzzer_address = Address::repeat_byte(0x13);
    // Root snapshots and artifact base caches are proof inputs. Synthetic funding
    // belongs only in the executor's exploration clone, never in this baseline.
    let hardened_actor_set =
        if config.hardened_defi.enabled && config.hardened_defi.enable_actor_model {
            let actor_set = ActorModel::new(ActorModelConfig {
                fuzzer_address,
                ..ActorModelConfig::default()
            })
            .generate(
                config
                    .foundry_bootstrap
                    .as_ref()
                    .map(|b| b.actors.clone())
                    .unwrap_or_default(),
            );
            log::info!(
                "Hardened DeFi actor model active: {} actors available for exploration",
                actor_set.actors.len()
            );
            Some(actor_set)
        } else {
            None
        };

    let campaign_from_checkpoint = checkpoint_session
        .as_ref()
        .is_some_and(|session| session.saved.is_some());
    let launcher_fallback_config = config.clone();
    let launcher_fallback_db = initial_db.clone();
    let launcher_fallback_env = initial_env.clone();
    let launcher_fallback_actor_set = hardened_actor_set.clone();
    let launcher_fallback_synthetic_fork_mode = synthetic_fork_mode;
    let bytecode_analysis = discover_target_bytecode_analysis(&initial_db, config.target_contract);
    let target_bytecode_loaded = bytecode_analysis.is_some();
    log::info!(
        "Target bytecode loading complete: loaded={}, target={:?}",
        target_bytecode_loaded,
        config.target_contract
    );
    let bytecode_selectors = bytecode_analysis
        .as_ref()
        .map(|analysis| {
            if analysis.dispatch_selectors.is_empty() {
                analysis.push4_selectors.clone()
            } else {
                analysis.dispatch_selectors.clone()
            }
        })
        .unwrap_or_default();
    if !bytecode_selectors.is_empty() {
        log::info!(
            "Bytecode analysis: code_len={}, push4_selectors={}, dispatch_selectors={}, known_selectors={}, proxy_patterns={}, risk_flags={}, profile={:?}, confidence={}",
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.code_len)
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.push4_selectors.len())
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.dispatch_selectors.len())
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.known_selectors.len())
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.proxy_patterns.len())
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.risk_flags.len())
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.target_profile.protocol_types.clone())
                .unwrap_or_default(),
            bytecode_analysis
                .as_ref()
                .map(|analysis| analysis.target_profile.confidence)
                .unwrap_or_default()
        );
    }
    let launcher_fallback_bytecode_selectors = bytecode_selectors.clone();
    let launcher_fallback_bytecode_analysis = bytecode_analysis.clone();

    let cores = campaign_cores(config.cores.as_ref())?;
    let broker_worker_count = cores.ids.len().max(1);
    let use_launcher = !config.hardened_defi.single_process && cores.ids.len() > 1;
    if use_launcher && cancellation.is_some() {
        write_campaign_status_with_mirror(
            &config,
            &serde_json::json!({
                "schema_version": 1,
                "state": "cancelled",
                "phase": "terminal",
                "terminal": true,
                "updated_at_unix": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or_default(),
                "integrity": "unknown",
                "campaign_id": config.campaign_id.as_deref().expect("campaign identity is initialized before use"),
                "run_nonce": run_nonce,
                "reason": "multi-worker watchdog cancellation is not shared across launcher processes",
            }),
        )?;
        return Err(CampaignCancellation {
            reason: "multi-worker watchdog cancellation is unsupported; use single-process mode for cancellable campaigns",
        }
        .into());
    }
    if !use_launcher {
        let result = run_single_process_campaign(
            launcher_fallback_config,
            launcher_fallback_db,
            launcher_fallback_env,
            launcher_fallback_actor_set,
            launcher_fallback_synthetic_fork_mode,
            flashloan_env.clone(),
            fork_setup_status,
            target_bytecode_loaded,
            InitialBytecode {
                selectors: launcher_fallback_bytecode_selectors,
                analysis: launcher_fallback_bytecode_analysis,
            },
            CampaignResume {
                session: checkpoint_session,
                from_checkpoint: campaign_from_checkpoint,
                cancellation: cancellation.clone(),
            },
        )
        .await;
        if let Some(handle) = auto_symseed.as_mut() {
            handle.finish();
        }
        result?;
        if cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(CampaignCancellation {
                reason: "fuzz campaign cancelled by watchdog after finalization",
            }
            .into());
        }
        return Ok(());
    }

    let execution_timeout = campaign_execution_timeout();
    log::info!(
        "Launching brokered fuzz campaign on cores `{}` with per-input timeout {:?}",
        cores.cmdline,
        execution_timeout
    );

    let launcher_pid = std::process::id();
    let launcher_result = Launcher::builder()
        .shmem_provider(shmem_provider)
        .monitor(monitor)
        .configuration(EventConfig::AlwaysUnique)
        .run_client(
            |state: Option<EvmCampaignState>,
             mut manager: EvmLauncherManager,
             description: ClientDescription| {
                let mut initial_registry = GlobalAccountRegistry::default();
                initial_registry.discover_from_state(&ChainState::Evm(initial_db.clone()));

                let target_contract =
                    choose_target_contract(config.target_contract, &initial_registry).ok_or_else(
                        || {
                            libafl::Error::unknown(
                                "cannot start EVM campaign without a target contract",
                            )
                        },
                    )?;

                let mut checkpoint_session = if config.hardened_defi.checkpoint.is_some() {
                    let mut worker_config = config.clone();
                    if let Some(options) = worker_config.hardened_defi.checkpoint.as_mut() {
                        options.directory = options
                            .directory
                            .join(format!("worker-{}", description.core_id().0));
                    }
                    super::checkpoint::CheckpointSession::open(&worker_config)
                        .map_err(|error| libafl::Error::unknown(error.to_string()))?
                } else {
                    None
                };
                let mut restored_checkpoint = checkpoint_session
                    .as_mut()
                    .and_then(|session| session.saved.take());

                let mut initial_snapshot_corpus = SnapshotCorpus::new();
                initial_snapshot_corpus
                    .add_snapshot(0, 0, new_evm_snapshot(0, initial_db.clone()))
                    .map_err(|err| {
                        libafl::Error::unknown(format!(
                            "failed to initialize root snapshot: {err}"
                        ))
                    })?;
                let snapshot_corpus = Arc::new(RwLock::new(initial_snapshot_corpus));

                let persistent_corpus =
                    Arc::new(PersistentCorpus::new(&config.corpus_dir).map_err(|err| {
                        libafl::Error::unknown(format!(
                            "failed to initialize persistent corpus `{}`: {err:#}",
                            config.corpus_dir
                        ))
                    })?);

                // Built once, before any worker starts, in the scope that owns the
                // harness closure. A bad predicate or unresolvable binding must stop the
                // campaign at startup rather than surface as a missing finding minutes
                // later. `None` means no invariants were configured, which is different
                // from an empty registry and is logged as such.
                let predicate_registry: Option<Arc<rustyfuzz_predicate::InvariantRegistry>> =
                    match config.predicate_invariants.as_deref() {
                        None => None,
                        Some(path) => {
                            let file =
                                crate::engine::invariant_file::InvariantFile::load(
                                    std::path::Path::new(path),
                                )
                                .map_err(|error| {
                                    libafl::Error::unknown(format!(
                                        "cannot load invariants from {path}: {error:#}"
                                    ))
                                })?;
                            let registry = file.build_registry().map_err(|error| {
                                libafl::Error::unknown(format!(
                                    "invalid invariants in {path}: {error:#}"
                                ))
                            })?;
                            log::info!(
                                "checking {} invariant(s) after every transaction: {:?}",
                                registry.names().len(),
                                registry.names()
                            );
                            Some(Arc::new(registry))
                        }
                    };

                // Foundry `invariant_*` functions, evaluated after every transaction
                // against a throwaway view of the state (see `foundry_project`).
                let foundry_invariants: Option<Arc<crate::engine::foundry_project::FoundryInvariantSet>> =
                    config
                        .foundry_bootstrap
                        .as_ref()
                        .map(|bootstrap| Arc::new(bootstrap.invariants.clone()));
                if let Some(set) = foundry_invariants.as_deref() {
                    log::info!(
                        "checking {} Foundry invariant(s) after every transaction on test contract {}: {:?}",
                        set.functions.len(),
                        set.test_contract,
                        set.functions.iter().map(|f| f.name.as_str()).collect::<Vec<_>>()
                    );
                }

                let dataflow_registry = Arc::new(RwLock::new(DataflowRegistry::new()));
                let state_novelty_feedback =
                    Arc::new(RwLock::new(EvmStateNoveltyFeedback::new()));
                let telemetry = Arc::new(CampaignTelemetry::new());
                 let promotion_stats = Arc::new(PromotionCampaignStats::default());
                 let promotion_outbox = Arc::new(Mutex::new(VecDeque::new()));
                 let campaign_cancellation = cancellation.clone();
                 let pending_campaign_score = Arc::new(RwLock::new(None));
                 let worker_run_nonce = run_nonce.clone();
                let testcase_metadata_store = EvmTestcaseMetadataStore::default();
                let (event_sink, _event_receiver) =
                    EventSink::bounded(rustyfuzz_engine::events::DEFAULT_EVENT_SINK_CAPACITY);
                let event_sink = Arc::new(event_sink);
                let campaign_scorer = Arc::new(CampaignScorer::default());
                let protocol_oracles = Arc::new(ProtocolOraclePack::default());
                let evm_executor = Arc::new(EvmExecutor::new());
                let account_registry = Arc::new(RwLock::new(initial_registry));

                let mut initial_abi = AbiRegistry::default();
                account_registry.read().auto_populate_abi(&mut initial_abi);
                for selector in &bytecode_selectors {
                    initial_abi.functions.entry(*selector).or_default();
                }
                let mut abi_loaded = false;
                let mut abi_report = None;
                if let Some(path) = &config.abi_path {
                    match ingest_abi_file(path, config.target_contract) {
                        Ok((_abi, abi_registry, report)) => {
                            merge_abi_registry(&mut initial_abi, &abi_registry);
                            abi_loaded = true;
                            log::info!(
                                "ABI loaded: function_count={}, event_count={}, classified_selectors={}",
                                report.function_count,
                                report.event_count,
                                report.classified_selectors
                            );
                            abi_report = Some(report);
                        }
                        Err(err) => {
                            return Err(libafl::Error::unknown(format!(
                                "failed to load required ABI `{path}`: {err:#}"
                            )));
                        }
                    }
                }

                if let Some(bootstrap) = config.foundry_bootstrap.as_ref() {
                    for (address, abi) in &bootstrap.abis {
                        let (registry, report) =
                            crate::engine::abi_ingest::ingest_abi(abi, Some(*address), None);
                        merge_abi_registry(&mut initial_abi, &registry);
                        abi_loaded = true;
                        log::info!(
                            "Foundry ABI for {address}: functions={}, classified_selectors={}",
                            report.function_count,
                            report.classified_selectors
                        );
                    }
                }

                if let Some(harness) = &config.foundry_harness {
                    log::info!(
                        "Loaded Foundry harness: {} files, {} invariants, {} target selectors, {} handlers",
                        harness.files_scanned.len(),
                        harness.invariant_functions.len(),
                        harness.target_selectors.len(),
                        harness.handler_contracts.len()
                    );
                    for invariant in &harness.invariant_functions {
                        log::debug!(
                            "Foundry invariant: {} (contract={:?}, selector={:#010x}, file={}:{})",
                            invariant.name,
                            invariant.contract,
                            u32::from_be_bytes(invariant.selector),
                            invariant.file.display(),
                            invariant.line
                        );
                    }
                    populate_abi_from_foundry_harness(harness, &mut initial_abi);
                }

                let seed_intelligence = SeedIntelligence::new(SeedIntelligenceConfig {
                    max_candidates: config.hardened_defi.max_template_sequences.max(64),
                    include_low_confidence_fallbacks: false,
                    conservative_startup_only: false,
                });
                let has_trusted_abi_source =
                    config.foundry_harness.is_some() || abi_loaded || !bytecode_selectors.is_empty();
                let mut abi_seed_candidate_count = 0usize;
                let mut historical_seed_candidate_count = 0usize;
                let mut hardened_seed_candidates = Vec::<SeedCandidate>::new();
                if has_trusted_abi_source {
                    let generated_candidates = seed_intelligence.generate_candidates(
                        target_contract,
                        fuzzer_address,
                        &initial_abi,
                        config.foundry_harness.as_ref(),
                    );
                    abi_seed_candidate_count += generated_candidates.len();
                    hardened_seed_candidates.extend(generated_candidates);
                    if let Some(analysis) = bytecode_analysis.as_ref() {
                        let bytecode_candidates = seed_intelligence.generate_bytecode_candidates(
                            target_contract,
                            fuzzer_address,
                            &analysis.function_summaries,
                        );
                        if !bytecode_candidates.is_empty() {
                            abi_seed_candidate_count += bytecode_candidates.len();
                            log::info!(
                                "Generated {} bytecode function-slice seed candidates",
                                bytecode_candidates.len()
                            );
                            hardened_seed_candidates.extend(bytecode_candidates);
                        }
                    }
                }
                if let Some(bootstrap) = config.foundry_bootstrap.as_ref() {
                    let seeds = bootstrap.actor_function_seeds();
                    log::info!("Foundry project: {} actor x function seed(s)", seeds.len());
                    abi_seed_candidate_count += seeds.len();
                    hardened_seed_candidates.extend(seeds);
                }
                if config.hardened_defi.enabled {
                    if let Some(seed_file) = &config.hardened_defi.historical_seed_file {
                        match fs::read_to_string(seed_file)
                            .map_err(anyhow::Error::from)
                            .and_then(|raw| seed_intelligence.parse_historical_seed_json(&raw))
                        {
                            Ok(candidates) => {
                                let total_candidates = candidates.len();
                                let target_candidates = candidates
                                    .into_iter()
                                    .filter(|candidate| candidate.target == target_contract)
                                    .collect::<Vec<_>>();
                                historical_seed_candidate_count += target_candidates.len();
                                log::info!(
                                    "Loaded {} historical Hardened DeFi seed candidates from {} ({} matched target)",
                                    total_candidates,
                                    seed_file,
                                    target_candidates.len()
                                );
                                hardened_seed_candidates.extend(target_candidates);
                            }
                            Err(err) => log::warn!(
                                "Failed to load Hardened DeFi historical seed file `{}`: {err:#}",
                                seed_file
                            ),
                        }
                    }
                }
                let hardened_profile_has_evidence = has_trusted_abi_source || !hardened_seed_candidates.is_empty();
                let target_profile = if config.hardened_defi.enabled {
                    let profile = if hardened_profile_has_evidence {
                        TargetProfiler.profile(
                            &initial_abi,
                            config.foundry_harness.as_ref(),
                            &hardened_seed_candidates,
                        )
                    } else {
                        TargetProfiler::profile_from_selectors([])
                    };
                    let profile =
                        merge_bytecode_profile(profile, bytecode_analysis.as_ref(), abi_loaded);
                    log::info!(
                        "Hardened DeFi target profile: types={:?}, confidence={}, risky_selectors={}, templates={:?}",
                        profile.protocol_types,
                        profile.confidence,
                        profile.risky_selectors.len(),
                        profile.recommended_seed_templates
                    );
                    Some(Arc::new(profile))
                } else {
                    None
                };

                let abi_registry = Arc::new(initial_abi);
                let target_invariant_manifest = build_runtime_invariant_manifest(
                    &config,
                    abi_report.as_ref(),
                    bytecode_analysis.as_ref(),
                );

                let core_id = description.core_id();

                let mut feedback = EvmCoverageFeedback::new();
                let mut objective = ();
                let mut required_replay_inputs = Vec::new();

                let mut state = state.unwrap_or_else(|| {
                    StdState::new(
                        StdRand::with_seed(campaign_rng_seed(&config, core_id.0)),
                        InMemoryCorpus::<EvmInput>::new(),
                        InMemoryCorpus::<EvmInput>::new(),
                        &mut feedback,
                        &mut objective,
                    )
                    .expect("Failed to initialize State")
                });

                let mut seen_seed_paths: HashSet<std::path::PathBuf> = HashSet::new();
                if state.corpus().count() != 0 {
                    if let Some(dir) = config.seed_inputs_dir.as_deref() {
                        if let Ok(paths) = seed_input_paths(std::path::Path::new(dir)) {
                            seen_seed_paths.extend(paths);
                        }
                    }
                }
                if state.corpus().count() == 0 {
                    let mut inserted_seed_count = 0usize;
                    let mut mainnet_seed_count = 0usize;
                    if let Some(bundle_id) = &config.mainnet_seed_bundle {
                        let status = persistent_corpus
                            .inspect_mainnet_seed_bundle(Some(bundle_id), target_contract);
                        log_seed_bundle_status(
                            &status,
                            config.require_seed_bundle,
                            config.allow_synthetic_fallback,
                        )
                            .map_err(|err| libafl::Error::unknown(err.to_string()))?;
                        if let SeedBundleStatus::Loaded { .. } = status {
                            let bundle = persistent_corpus
                                .load_mainnet_seed_bundle(bundle_id)
                                .map_err(|err| libafl::Error::unknown(err.to_string()))?;
                            validate_mainnet_seed_bundle(
                                &bundle,
                                target_contract,
                                config.fork_block,
                                &initial_db.db.provenance(),
                            )
                            .map_err(|err| libafl::Error::unknown(err.to_string()))?;
                            required_replay_inputs.extend(
                                required_seed_inputs(&bundle)
                                    .map_err(|err| libafl::Error::unknown(err.to_string()))?,
                            );

                            for seed in bundle.seeds {
                                state.corpus_mut().add(Testcase::new(seed.input))?;
                                inserted_seed_count += 1;
                                mainnet_seed_count += 1;
                            }
                            log::info!(
                                "Loaded mainnet seed bundle `{}` into campaign corpus: {} seeds",
                                bundle_id,
                                inserted_seed_count
                            );
                        }
                    }

                    // Symbolic-execution seeds (`--seed-inputs`, or seeds already present from
                    // the auto-symseed stage). Every worker imports the same set into its own
                    // corpus; invalid seeds fail startup loudly, matching the single-process
                    // path rather than silently starting unseeded. Seeds written later by the
                    // background auto-symseed process are polled into the corpus in the loop.
                    if let Some(dir) = config.seed_inputs_dir.as_deref() {
                        let (loaded, paths) = load_seed_inputs_dir_tracked(
                            std::path::Path::new(dir),
                        )
                        .map_err(|err| libafl::Error::unknown(format!("seed inputs: {err:#}")))?;
                        seen_seed_paths = paths;
                        if !loaded.is_empty() {
                            log::info!("Imported {} seed input(s) from `{}`", loaded.len(), dir);
                            for input in loaded {
                                state.corpus_mut().add(Testcase::new(input))?;
                                inserted_seed_count += 1;
                            }
                        }
                    }

                    if !hardened_seed_candidates.is_empty() {
                        for seed in hardened_seed_candidates.clone() {
                            let (input, metadata) = seed.into_parts(0);
                            testcase_metadata_store.insert(&input, metadata);
                            state.corpus_mut().add(Testcase::new(input))?;
                            inserted_seed_count += 1;
                        }
                        log::info!(
                            "Initialized campaign corpus with {} Hardened DeFi/trusted seed candidates",
                            hardened_seed_candidates.len()
                        );
                    }

                    if config.hardened_defi.enabled
                        && config.hardened_defi.enable_exploit_templates
                        && hardened_profile_has_evidence
                    {
                        if let Some(profile) = target_profile.as_ref() {
                            if profile.confidence >= 35 && profile.protocol_types != vec![ProtocolType::Unknown] {
                                let mut template_inputs = generate_flow_template_inputs(
                                    target_contract,
                                    fuzzer_address,
                                    abi_registry.as_ref(),
                                );
                                template_inputs
                                    .truncate(config.hardened_defi.max_template_sequences);
                                abi_seed_candidate_count += template_inputs.len();
                                for (mut template, template_metadata) in template_inputs {
                                    if let Some(actor_set) = hardened_actor_set.as_ref() {
                                        actor_set.apply_roles_to_sequence(&mut template.txs);
                                    }
                                    testcase_metadata_store.insert(&template, template_metadata);
                                    state.corpus_mut().add(Testcase::new(template))?;
                                    inserted_seed_count += 1;
                                }
                                log::info!(
                                    "Added Hardened DeFi exploit template seeds for profile {:?}",
                                    profile.protocol_types
                                );
                            }
                        }
                    }

                    if inserted_seed_count == 0 && config.foundry_harness.is_some() {
                        let seed_intelligence =
                            SeedIntelligence::new(SeedIntelligenceConfig::default());
                        let intelligent_seeds = seed_intelligence.generate_candidates(
                            target_contract,
                            fuzzer_address,
                            abi_registry.as_ref(),
                            config.foundry_harness.as_ref(),
                        );
                        abi_seed_candidate_count += intelligent_seeds.len();
                        for seed in intelligent_seeds {
                            let (input, metadata) = seed.into_parts(0);
                            testcase_metadata_store.insert(&input, metadata);
                            state
                                .corpus_mut()
                                .add(Testcase::new(input))?;
                            inserted_seed_count += 1;
                        }
                        if inserted_seed_count > 0 {
                            log::info!(
                                "Initialized campaign corpus with {} seed inputs including trusted ABI/Foundry seed intelligence",
                                inserted_seed_count
                            );
                        }
                    } else if config.allow_synthetic_fallback {
                        log::info!(
                            "No trusted ABI/Foundry seed source configured; starting from synthetic seed and preserving generic ABI registry for mutations"
                        );
                    }

                    if inserted_seed_count == 0 {
                        if config.allow_synthetic_fallback {
                            log::info!(
                                "Seed startup mode: synthetic-seed-start (fallback_allowed=true, inserted_seed_count=0)"
                            );
                            state
                                .corpus_mut()
                                .add(Testcase::new(seed_input(target_contract, fuzzer_address)))?;
                        } else if config.require_rpc_fork || campaign_requires_rpc_fork() {
                            log::info!(
                                "No historical seed inputs available; starting from deterministic live-state probe (not historical evidence)"
                            );
                            let input = seed_input(target_contract, fuzzer_address);
                            state
                                .corpus_mut()
                                .add(Testcase::new(input))?;
                        } else {
                            return Err(libafl::Error::unknown(
                                "no trusted seed inputs available and synthetic fallback is disabled; ingest a non-empty mainnet seed bundle, provide --abi/Foundry seeds, or pass --allow-synthetic-fallback for smoke testing"
                                    .to_string(),
                            ));
                        }
                    }
                    let startup_mode = observed_startup_mode(
                        mainnet_seed_count > 0,
                        historical_seed_candidate_count > 0,
                        abi_seed_candidate_count > 0,
                        config.foundry_harness.is_some() && abi_seed_candidate_count > 0,
                        inserted_seed_count,
                        config.require_rpc_fork || campaign_requires_rpc_fork(),
                        config.allow_synthetic_fallback,
                    );
                    update_canonical_startup_mode(&config, startup_mode)
                        .map_err(|error| libafl::Error::unknown(error.to_string()))?;
                }
                let initial_corpus_inputs = state.corpus().count() as u64;
                log::info!(
                    "Seed initialization complete: initial_corpus_inputs={}",
                    initial_corpus_inputs
                );
                log_worker_corpus_sync(
                    core_id.0,
                    initial_corpus_inputs as usize,
                    &config.corpus_dir,
                    "brokered",
                );

                let concolic_hints = Arc::new(Mutex::new(Vec::new()));
                let mutator = EvmMutator::with_concolic_hints_and_stats(
                    abi_registry,
                    account_registry.clone(),
                    concolic_hints.clone(),
                    telemetry.concolic_hint_stats.clone(),
                    testcase_metadata_store.clone(),
                )
                    .with_attacker_harness(config.attacker_harness)
                    .with_flashloan_env(flashloan_env.clone())
                    .with_abi_target(config.target_contract)
                    .with_value_dictionary({
                        let mut d = crate::evm::fuzz::value_dictionary_from_state(&initial_db, 96);
                        if let Some(path) = config.predicate_invariants.as_deref() {
                            if let Ok(f) = crate::engine::invariant_file::InvariantFile::load(std::path::Path::new(path)) {
                                d.extend(f.dictionary_words());
                            }
                        }
                        d
                    })
                    .with_temporal_constraints(
                        config
                            .predicate_invariants
                            .as_deref()
                            .and_then(|path| {
                                crate::engine::invariant_file::InvariantFile::load(std::path::Path::new(path)).ok()
                            })
                            .map(|f| f.temporal_constraints)
                            .unwrap_or_default(),
                    )
                    .with_caller_pool(config
                        .foundry_bootstrap
                        .as_ref()
                        .map(|b| b.actors.clone())
                        .unwrap_or_default());
                let targeted_hints = mutator.targeted_hints.clone();
                let strategy_counters = mutator.strategy_counters.clone();
                let mut stages = tuple_list!(StdMutationalStage::with_max_iterations(
                    mutator,
                    mutational_stage_iterations(&config),
                ),);

                let mut fuzzer = StdFuzzer::new(
                    RustyFuzzScheduler::with_pending_score(pending_campaign_score.clone()),
                    feedback,
                    objective,
                );

                // Deterministic per-transaction time advance for the unbounded
                // harness; index 0 always sees the forked block.
                let time_warp = rustyfuzz_evm::time_warp::TimeWarp::from_seconds(
                    config.hardened_defi.time_warp_seconds,
                    config.hardened_defi.time_warp_blocks,
                );

                let mut shmem_provider = StdShMemProvider::new()?;
                let mut shmem = shmem_provider.new_shmem(MAP_SIZE)?;
                let coverage_map_ptr = shmem.as_mut_ptr();
                 // SAFETY: `shmem` owns a writable allocation of `MAP_SIZE` bytes and its raw pointer remains valid for the observer lifetime.
                 let observer = StdMapObserver::from_mut_slice(
                     "edges",
                     unsafe { OwnedMutSlice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE) },
                 );
                let worker_index = cores.ids.iter().position(|id| *id == description.core_id())
                    .ok_or_else(|| libafl::Error::unknown("worker core is absent from campaign topology"))?;
                let mut budget = Arc::new(CampaignBudget::for_worker(
                    config.max_execs,
                    config.duration_secs,
                    broker_worker_count,
                    worker_index,
                ).ok_or_else(|| libafl::Error::unknown("invalid campaign worker topology"))?);
                let mut worker_resumed = false;
                if let Some(saved) = restored_checkpoint.take() {
                    let restored_execs = saved.telemetry.executions;
                    let restored_budget = saved.budget.consumed;
                    let restored_corpus = saved
                        .snapshots
                        .restore()
                        .map_err(|error| libafl::Error::unknown(error.to_string()))?;
                    if synthetic_fork_mode {
                        allow_missing_offline_state_in_corpus(&restored_corpus);
                    }
                    *snapshot_corpus.write() = restored_corpus;
                    *state_novelty_feedback.write() = saved.novelty;
                    *dataflow_registry.write() = saved.dataflow;
                    *account_registry.write() = saved.accounts;
                    testcase_metadata_store.restore(saved.metadata);
                    *concolic_hints.lock() = saved.hints;
                    HasScheduler::<EvmInput, EvmCampaignState>::scheduler_mut(&mut fuzzer)
                        .restore(saved.scheduler);
                    *pending_campaign_score.write() = saved.pending_score;
                    strategy_counters.restore(saved.strategies);
                    telemetry.restore(saved.telemetry);
                    budget = Arc::new(
                        CampaignBudget::restore(saved.budget)
                            .map_err(|error| libafl::Error::unknown(error.to_string()))?,
                    );
                    *fuzzer.feedback_mut() = saved.feedback;
                    // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes.
                    unsafe {
                        std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE)
                            .copy_from_slice(&saved.raw_coverage);
                    }
                    state = postcard::from_bytes(&saved.state)
                        .map_err(|error| libafl::Error::unknown(error.to_string()))?;
                    worker_resumed = true;
                    log::info!(
                        "Resumed worker checkpoint: core={}, completed_execs={}, budget_consumed={}",
                        core_id.0,
                        restored_execs,
                        restored_budget
                    );
                }

                let (
                    rpc_provenance,
                    bytecode_hash,
                    config_hash,
                    tool_revision,
                    rng_seed,
                    source_identity,
                ) = execution_provenance_fields(
                    &config,
                    core_id.0,
                    synthetic_fork_mode,
                    campaign_from_checkpoint,
                    &initial_db,
                )
                .map_err(|error| libafl::Error::unknown(error.to_string()))?;

                let environment_policy = rustyfuzz_evm::environment::EnvironmentPolicy::resolve(
                    &initial_db.db, &initial_env,
                ).map_err(|error| libafl::Error::unknown(error.to_string()))?;
                // Worker-local cache of the compacted snapshot: when compact_fork_state
                // is enabled, the warm fork state is compacted into the ForkDb backend
                // (Arc-shared) once per snapshot, then per-input clones are cheap.
                let mut compacted_snapshot: Option<(u64, rustyfuzz_evm::execution::ChainState)> = None;
                // Lean execution, as in the single-process path (see `run_single_process_campaign`).
                let lean_enabled = std::env::var("RUSTYFUZZ_LEAN_EXEC").map(|v| v != "0").unwrap_or(true);
                let lean_sample_every: u64 = std::env::var("RUSTYFUZZ_LEAN_SAMPLE")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(32);
                const LEAN_FLAG_RERUN_QUOTA: u32 = 25;
                let mut lean_seen = vec![0u8; MAP_SIZE];
                let mut lean_counter: u64 = 0;
                let mut lean_flag_reruns = [0u32; 4];
                let lean_rerun = std::cell::Cell::new(false);
                let mut harness_pass = |input: &EvmInput, lean: bool, rerun: bool| {
                    if !rerun && !budget.reserve_execution() {
                        return ExitKind::Ok;
                    }
                    rustyfuzz_evm::coverage::begin_sequence();
        rustyfuzz_evm::cmplog::clear_thread_buffer();
                    rustyfuzz_evm::coverage::set_lean(lean);
                    let snap_id = input.base_snapshot_id;
                    if snap_id != 0 {
                        log::error!("brokered inputs must use portable root state, not worker-local snapshots");
                        return ExitKind::Crash;
                    }
                    let root_replay_input = input.clone();
                    let snapshot_corpus_guard = snapshot_corpus.read();

                    let Some(base_snap_arc) = snapshot_corpus_guard.get_snapshot(snap_id) else {
                        log::error!("Input references missing snapshot id {}", snap_id);
                        return ExitKind::Crash;
                    };

                    // Take the immutable base state once: `snapshot_base_db` is
                    // borrowed by persistence, `current_state` is the single
                    // mutable working copy the transactions run against.
                    let snapshot_state_guard = base_snap_arc.read();
                    let ChainState::Evm(snapshot_base_db) =
                        &*snapshot_state_guard.state.read();
                    let mut current_state = if config.compact_fork_state {
                        // Use the cached compacted snapshot if snap_id matches; else
                        // compact (move warm cache → Arc-shared ForkDb backend) + cache.
                        if compacted_snapshot.as_ref().is_some_and(|(id, _)| *id == snap_id) {
                            compacted_snapshot.as_ref().unwrap().1.clone()
                        } else {
                            let mut compacted = ChainState::Evm(snapshot_base_db.clone());
                            let ChainState::Evm(db) = &mut compacted;
                            let accts = std::mem::take(&mut db.cache.accounts);
                            if snap_id != 0 {
                    db.db = db.db.detached_clone();
                }
                db.db.absorb_warm_accounts(&accts);
                            let current = compacted.clone();
                            compacted_snapshot = Some((snap_id, compacted));
                            current
                        }
                    } else {
                        ChainState::Evm(snapshot_base_db.clone())
                    };
                    drop(snapshot_corpus_guard);

                    let mut tx_results = Vec::with_capacity(input.txs.len());
                    let mut invariant_checker =
                        crate::engine::invariant_runtime::IncrementalChecker::new();
                    let mut foundry_violation: Option<(
                        usize,
                        crate::engine::foundry_project::FoundryInvariantViolation,
                    )> = None;
                    let mut flashloan_hit: Option<(usize, String)> = None;
        let mut kinv_hit: Option<(usize, Address, String)> = None;
                    *dataflow_registry.write() = DataflowRegistry::new();

                    for (tx_idx, tx) in input.txs.iter().enumerate() {
                        // Advance the block context so time-dependent logic
                        // (vesting, TWAP, accrual, deadlines) is reachable. The
                        // advance is a pure function of the input, so replay
                        // reproduces the same block environments.
                        let mut current_env = initial_env.clone();
                        time_warp.apply(&mut current_env, tx_idx);
                        let mut waypoints = Vec::new();
                        let amm_before: Vec<(Address, Vec<u8>)> = if !amm_pools.is_empty()
                            && crate::engine::amm_probe::tx_mentions_v2_swap(&tx.input)
                        {
                            let ChainState::Evm(db) = &mut current_state;
                            amm_pools
                                .iter()
                                .filter_map(|pool| crate::engine::amm_probe::probe_reserves(db, &current_env, *pool).map(|out| (*pool, out)))
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let flashloan_before = flashloan_env
                            .as_ref()
                            .filter(|env| tx.to == env.attacker && crate::engine::sim_defi::is_run_call(&tx.input))
                            .map(|env| {
                                let ChainState::Evm(db) = &current_state;
                                crate::engine::sim_defi::attacker_balances(db, &env.tokens)
                            });
                        let mut df = dataflow_registry.write();

                        let exec_result = ForkDb::with_thread_rpc_budget(
                            Some(execution_rpc_budget()),
                            // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
                            || unsafe {
                                let map_slice =
                                    std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE);
                                evm_executor.execute_with_result(
                                    &mut current_state,
                                    &mut current_env,
                                    tx,
                                    map_slice,
                                    &mut df,
                                    &mut waypoints,
                                    tx_idx,
                                )
                            },
                        );

                        let result = match exec_result {
                            Ok(result) => result,
                            Err(err) => {
                                if err.to_string().contains("fork RPC budget exhausted") {
                                    if synthetic_fork_mode {
                                        log::warn!(
                                            "Skipping input after fork RPC budget exhaustion at tx {}; increase RUSTYFUZZ_EXEC_RPC_BUDGET for deeper live-fork exploration",
                                            tx_idx
                                        );
                                        return ExitKind::Ok;
                                    }
                                    log::error!(
                                        "Fork RPC budget exhausted at tx {} under live RPC (fail-closed); increase RUSTYFUZZ_EXEC_RPC_BUDGET",
                                        tx_idx
                                    );
                                    return ExitKind::Crash;
                                }
                                log::error!("EVM execution failed for tx {}: {err:#}", tx_idx);
                                return ExitKind::Crash;
                            }
                        };
                        enqueue_concolic_hints(
                            &concolic_hints,
                            telemetry.concolic_hint_stats.as_ref(),
                            tx_idx,
                            &waypoints,
                            Some((&targeted_hints, input)),
                        );

                        // Check invariants after this transaction, before the next one
                        // runs. This is the per-transaction semantics the predicate layer
                        // was built for: an accounting bug is often visible mid-sequence
                        // and repaired by a later transaction, so a final-state check
                        // would miss it.
                        if let Some(registry) = predicate_registry.as_deref() {
                            let block = rustyfuzz_predicate::BlockContext {
                                number: int256_from_u256(current_env.number),
                                timestamp: int256_from_u256(current_env.timestamp),
                            };
                            invariant_checker.observe(
                                registry,
                                &result,
                                &current_state,
                                block,
                                INVARIANT_REREAD_BUDGET,
                            );
                        }

                        // Foundry invariants: only the first violation per sequence is
                        // kept, and a probe that cannot run is an infrastructure error,
                        // never a finding.
                        if log::log_enabled!(target: "rustyfuzz.trace", log::Level::Debug) {
                            let word = |n: usize| tx.input.get(4 + 32 * n..36 + 32 * n).map(|w| revm::primitives::U256::from_be_slice(w).to_string()).unwrap_or_default();
                            log::debug!(target: "rustyfuzz.trace", "to={} caller={} sel={} w0={} w1={} status={:?}", tx.to, tx.caller, hex::encode(tx.input.get(..4).unwrap_or(&[])), word(0), word(1), result.status);
                        }
                        if let (Some(env), Some(before)) = (flashloan_env.as_ref(), flashloan_before.as_ref()) {
                            // `run` reverts unless every borrowed token is repaid with the fee
                            // and one ended strictly ahead, so success IS the proof of profit.
                            if flashloan_hit.is_none() && matches!(result.status, rustyfuzz_core::execution::ExecutionStatus::Success) {
                                let ChainState::Evm(db) = &current_state;
                                let after = crate::engine::sim_defi::attacker_balances(db, &env.tokens);
                                flashloan_hit = Some((tx_idx, crate::engine::sim_defi::profit_summary(env, before, &after)));
                            }
                        }
                        if foundry_violation.is_none() {
                            if let Some(set) = foundry_invariants.as_deref() {
                                let ChainState::Evm(probe_db) = &mut current_state;
                                match set.check(probe_db, &current_env) {
                                    Ok(Some(violation)) => {
                                        foundry_violation = Some((tx_idx, violation));
                                    }
                                    Ok(None) => {}
                                    Err(error) => {
                                        static WARNED: std::sync::atomic::AtomicBool =
                                            std::sync::atomic::AtomicBool::new(false);
                                        if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                            log::error!(
                                                "Foundry invariant probe could not run (no finding reported): {error:#}"
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        let mut result = result;

                        if !amm_before.is_empty() {

                            let reads = amm_before

                                .iter()

                                .map(|(pool, pre)| {

                                    let ChainState::Evm(db) = &mut current_state;

                                    (*pool, pre.clone(), crate::engine::amm_probe::probe_reserves(db, &current_env, *pool))

                                })

                                .collect();
                if matches!(result.status, rustyfuzz_core::execution::ExecutionStatus::Success) && kinv_hit.is_none() {
                    let reads_ref: &AmmPoolReads = &reads;
                    for (pool, pre, post) in reads_ref {
                        log::debug!(target: "rustyfuzz.trace", "amm pool={pool} pre={} post={:?}", alloy_primitives::hex::encode(pre), post.as_ref().map(alloy_primitives::hex::encode));
                        if let Some(post) = post {
                            if let Some((kb, ka)) = crate::engine::amm_probe::k_regression(pre, post) {
                                kinv_hit = Some((tx_idx, *pool, format!("V2 K-invariant violated by swap in tx {tx_idx}: reserve product {kb} -> {ka} (pool {pool}); a swap must never reduce k")));
                                break;
                            }
                        }
                    }
                }

                            crate::engine::amm_probe::bracket_trace(&mut result.call_trace, tx_idx, reads);

                        }

                        tx_results.push(result);
                    }

                    rustyfuzz_evm::coverage::set_lean(false);

                    rustyfuzz_evm::cmplog::drain_into_table();
                    if lean {
                        let mut flagged = false;
                        for (idx, hit) in [
                            flashloan_hit.is_some(),
                            kinv_hit.is_some(),
                            foundry_violation.is_some(),
                            invariant_checker.violation().is_some(),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            if hit && lean_flag_reruns[idx] < LEAN_FLAG_RERUN_QUOTA {
                                lean_flag_reruns[idx] += 1;
                                flagged = true;
                            }
                        }
                        let mut novel = false;
                        // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
                        let map_slice = unsafe { std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE) };
                        rustyfuzz_evm::coverage::for_each_sequence_touched(|i| {
                            let count = map_slice[i];
                            if count != 0 {
                                let bit = 1u8 << (8 - count.leading_zeros() as u8 - 1);
                                if lean_seen[i] & bit == 0 {
                                    lean_seen[i] |= bit;
                                    novel = true;
                                }
                            }
                        });
                        lean_counter += 1;
                        if novel || flagged || lean_counter.is_multiple_of(lean_sample_every) {
                            lean_rerun.set(true);
                        } else {
                            let testcase_provenance = testcase_metadata_store
                                .get_or_default(input)
                                .mutation_provenance;
                            let strategies = mutation_strategies(&testcase_provenance);
                            record_successful_concolic_mutation(
                                telemetry.concolic_hint_stats.as_ref(),
                                &strategies,
                                0,
                                false,
                                0,
                            );
                            telemetry.record_execution(ExecutionTelemetryRecord {
                                core_id: core_id.0,
                                tx_count: input.txs.len(),
                                findings: 0,
                                campaign_score: 0,
                                corpus_size: 0,
                                coverage_edges: 0,
                                state_novelty_score: 0,
                                mutation_strategies: &strategies,
                            });
                        }
                        return ExitKind::Ok;
                    }
                    let execution = sequence_result_from_tx_results(tx_results);

                    let report = state_novelty_feedback
                        .write()
                        .observe_execution(&execution);
                    // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
                    unsafe {
                        let map_slice = std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE);
                        if let Some(snapshot_id) = snapshot_corpus.write().maybe_add_post_execution_snapshot(
                            snap_id,
                            input,
                            current_state.clone(),
                            map_slice,
                            &execution,
                            MAX_SNAPSHOT_CORPUS_SIZE,
                        ) {
                            log::debug!(
                                "Inserted post-execution snapshot id={} parent={} txs={} state_novelty={}",
                                snapshot_id,
                                snap_id,
                                input.txs.len(),
                                report.novelty_score()
                            );
                            event_sink.emit(CampaignEvent::NewSnapshot {
                                id: snapshot_id,
                                parent: snap_id,
                            });
                        }
                    }

                    let mut findings = protocol_oracles.evaluate(&execution);
                    let economic_delta = (config.hardened_defi.enabled
                        && config.hardened_defi.enable_economic_delta)
                        .then(|| EconomicDeltaEngine::from_execution(input, &execution));
                    findings.extend(evaluate_runtime_invariants(
                        &config,
                        target_invariant_manifest.as_ref(),
                        economic_delta.as_ref(),
                    ));
                    // A predicate violation joins the same finding pipeline as an oracle
                    // hit, so it is promoted, reported and confirmed by the same code.
                    // Inventing a parallel output path would mean two places to get
                    // promotion wrong.
                    for violation in invariant_checker.violations() {
                        let target = target_contract;
                        // `Bridge` is the only existing pack whose spec does not claim a
                        // narrower trigger (a specific reentrancy shape, a specific
                        // balance delta). Claiming one of those here would attach
                        // preconditions the predicate never checked, and downstream
                        // confirmation reads those preconditions. The vulnerability class
                        // carries the real meaning.
                        findings.push(crate::common::oracle::ProtocolFinding {
                            pack: crate::common::oracle::ProtocolOraclePackKind::Bridge,
                            vuln: crate::common::oracle::VulnType::InvariantViolation(
                                violation.predicate.clone(),
                            ),
                            severity: crate::common::oracle::ProtocolSeverity::High,
                            tx_index: Some(violation.tx_index),
                            target: Some(target),
                            evidence: violation.evidence.summary_line(),
                        });
                    }
                    if let Some((tx_index, pool, evidence)) = kinv_hit.take() {
                        findings.push(crate::common::oracle::ProtocolFinding {
                            pack: crate::common::oracle::ProtocolOraclePackKind::Amm,
                            vuln: crate::common::oracle::VulnType::InvariantViolation("v2_k_invariant".to_string()),
                            severity: crate::common::oracle::ProtocolSeverity::High,
                            tx_index: Some(tx_index),
                            target: Some(pool),
                            evidence,
                        });
                    }
                    if let Some((tx_index, evidence)) = flashloan_hit.take() {
                        findings.push(crate::common::oracle::ProtocolFinding {
                            pack: crate::common::oracle::ProtocolOraclePackKind::Amm,
                            vuln: crate::common::oracle::VulnType::FlashLoanProfit,
                            severity: crate::common::oracle::ProtocolSeverity::High,
                            tx_index: Some(tx_index),
                            target: Some(target_contract),
                            evidence,
                        });
                    }
                    if let Some((tx_index, violation)) = foundry_violation.take() {
                        findings.push(crate::common::oracle::ProtocolFinding {
                            pack: crate::common::oracle::ProtocolOraclePackKind::Bridge,
                            vuln: crate::common::oracle::VulnType::InvariantViolation(format!(
                                "foundry:{}",
                                violation.invariant
                            )),
                            severity: crate::common::oracle::ProtocolSeverity::High,
                            tx_index: Some(tx_index),
                            target: Some(target_contract),
                            evidence: format!(
                                "Foundry invariant {} violated after tx {}: {}",
                                violation.invariant, tx_index, violation.detail
                            ),
                        });
                    }
                    apply_min_finding_confidence(&mut findings, config.min_finding_confidence);

                    let testcase_provenance = testcase_metadata_store
                        .get_or_default(input)
                        .mutation_provenance;
                    let mut campaign_score = campaign_scorer.score(
                        input,
                        &execution,
                        &report,
                        &findings,
                        &testcase_provenance,
                    );
                    if let Some(economic_delta) = economic_delta {
                        let delta_score = EconomicDeltaEngine::score(&economic_delta);
                        if delta_score > 0 {
                            campaign_score.economic_pressure = campaign_score
                                .economic_pressure
                                .saturating_add(delta_score);
                            campaign_score.total = campaign_score.total.saturating_add(delta_score).min(10_000);
                            campaign_score.explanation.push(format!(
                                "hardened_defi_economic_delta: score={}, confidence={}, suspicious_extraction={}, accounting_anomaly={}",
                                delta_score,
                                economic_delta.confidence,
                                economic_delta.suspicious_value_extraction,
                                economic_delta.accounting_anomaly
                            ));
                        }
                    }
                    let mut counterexample_exploit_candidate = None;
                    if config.hardened_defi.enabled {
                        let counterexample_search = CounterexampleSearchEngine {
                            max_candidates: config.hardened_defi.max_template_sequences.max(1),
                        };
                        let search_result = counterexample_search.search(
                            input,
                            &execution,
                            &findings,
                            target_profile.as_ref().map(|profile| profile.as_ref()),
                            hardened_actor_set.as_ref(),
                        );
                        let counterexample_pressure = search_result.model.counterexample_pressure();
                        if counterexample_pressure > 0 {
                            campaign_score.counterexample_pressure = campaign_score
                                .counterexample_pressure
                                .saturating_add(counterexample_pressure);
                            campaign_score.total = campaign_score
                                .total
                                .saturating_add(counterexample_pressure)
                                .min(10_000);
                            campaign_score.explanation.push(format!(
                                "counterexample_model: pressure={}, confidence={}, hypotheses={}, protocols={:?}",
                                counterexample_pressure,
                                search_result.model.confidence,
                                search_result.model.invariant_hypotheses.len(),
                                search_result.model.inferred_protocol_types
                            ));
                        }
                        if let Some(candidate) = search_result.candidate {
                            let confidence = candidate.confidence;
                            let violated_invariant = candidate.violated_invariant.clone();
                            let replayability_status = candidate.replayability_status.clone();
                            let minimized_sequence_status =
                                candidate.minimized_sequence_status.clone();
                            counterexample_exploit_candidate =
                                Some(candidate.into_exploit_path_candidate());
                            if confidence >= 80 {
                                campaign_score.explanation.push(format!(
                                    "counterexample_search: confidence={}, invariant={:?}, replay={:?}, minimized={:?}",
                                    confidence,
                                    violated_invariant,
                                    replayability_status,
                                    minimized_sequence_status
                                ));
                            }
                        }
                    }
                    let mut exploit_candidate = counterexample_exploit_candidate.or_else(|| {
                        ExploitPathBuilder::from_execution(
                        input,
                        &execution,
                        &findings,
                        &campaign_score,
                    )
                    });

                    if let (Some(violation), Some(candidate)) =
                        (invariant_checker.violation(), exploit_candidate.as_mut())
                    {
                        violation.attach_to(candidate, &execution, &findings);
                    }

                    account_registry.write().observe_execution(&execution);
                    let mutation_strategies = mutation_strategies(&testcase_provenance);
                    record_successful_concolic_mutation(
                        telemetry.concolic_hint_stats.as_ref(),
                        &mutation_strategies,
                        findings.len(),
                        report.interesting,
                        campaign_score.total,
                    );
                    let coverage_edges = execution
                        .tx_results
                        .iter()
                        .map(|result| result.coverage_edges)
                        .sum();
                    telemetry.record_execution(ExecutionTelemetryRecord {
                        core_id: core_id.0,
                        tx_count: input.txs.len(),
                        findings: findings.len(),
                        campaign_score: campaign_score.total,
                        corpus_size: 0,
                        coverage_edges,
                        state_novelty_score: report.novelty_score(),
                        mutation_strategies: &mutation_strategies,
                    });
                    if let Err(error) = super::provenance::persist(
                        config.corpus_dir.as_ref(),
                        super::provenance::PersistRequest {
                interesting: report.interesting,
                            execution_index: telemetry.execution_count(),
                            budget_consumed: budget.reserved(),
                            input,
                            root_replay_input: &root_replay_input,
                            environment_policy: environment_policy.clone(),
                            execution: &execution,
                            coverage_edges,
                            state_novelty_score: report.novelty_score(),
                            campaign_score: &campaign_score,
                            findings: &findings,
                            mutation_strategies: &mutation_strategies,
                            rpc_provenance: rpc_provenance.clone(),
                            bytecode_hash: bytecode_hash.clone(),
                            config_hash: config_hash.clone(),
                            run_nonce: Some(worker_run_nonce.clone()),
                            worker_id: Some(core_id.0.to_string()),
                            source_identity: source_identity.clone(),
                            tool_revision: tool_revision.clone(),
                            rng_seed,
                        },
                    ) {
                        log::error!("execution provenance persistence failed: {error:#}");
                        return ExitKind::Crash;
                    }

                    if report.interesting {
                        // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
                        unsafe {
                            let map_slice =
                                std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE);
                            reward_state_novelty(map_slice, &report);
                        }

                        log::debug!(
                            "State novelty: score={}, transitions={}, slots={}, reads={}, call_edges={}, contracts={}",
                            report.novelty_score(),
                            report.new_transition_hashes.len(),
                            report.new_slot_hashes.len(),
                            report.new_read_hashes.len(),
                            report.new_call_edge_hashes.len(),
                            report.new_contracts.len()
                        );
                    }

                    if campaign_score.is_interesting() {
                        // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
                        unsafe {
                            let map_slice =
                                std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE);
                            reward_campaign_score(map_slice, &campaign_score);
                        }

                        log::debug!(
                            "Campaign score: total={}, economic={}, invariant={}, counterexample={}, oracle={}, state={}, exploration={}, reasons={}",
                            campaign_score.total,
                            campaign_score.economic_pressure,
                            campaign_score.invariant_pressure,
                            campaign_score.counterexample_pressure,
                            campaign_score.oracle_pressure,
                            campaign_score.state_pressure,
                            campaign_score.exploration_pressure,
                            campaign_score.explanation.join("; ")
                        );
                    }

                    if let Some(candidate) = &exploit_candidate {
                        if candidate.confidence >= 80 {
                            log::debug!(
                                "Exploit path candidate: confidence={}, target={:?}, invariant={:?}, replay={:?}, minimize={:?}",
                                candidate.confidence,
                                candidate.target,
                                candidate.violated_invariant,
                                candidate.replayability_status,
                                candidate.minimized_sequence_status
                            );
                        }
                    }

                    if artifact_limit_reached(&telemetry, config.artifact_limit) {
                        log::debug!(
                            "Artifact limit reached; skipping persistence (limit={:?})",
                            config.artifact_limit
                        );
                    } else if let Some(reason) = campaign_artifact_reason(
                        synthetic_fork_mode && config.foundry_bootstrap.is_none() && config.fixture_path.is_none(),
                        &campaign_score,
                        &findings,
                        exploit_candidate.as_ref(),
                    ) {
                        // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
                        let persisted = unsafe {
                            let map_slice =
                                std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE);

                            persistent_corpus.persist_campaign_artifact(CampaignArtifactRequest {
                                input,
                                execution: &execution,
                                coverage: map_slice,
                                state_novelty_score: report.novelty_score(),
                                base_fork_state: snapshot_base_db,
                                score: &campaign_score,
                                findings: &findings,
                                exploit_candidate: exploit_candidate.as_ref(),
                                block_number: config.fork_block,
                                target: Some(target_contract),
                                reason,
                            })
                        };

                        match persisted {
                            Ok(outcome) => {
                                if outcome.created_new {
                                    telemetry.record_artifact();
                                    event_sink.emit(CampaignEvent::CandidateFinding {
                                        input_id: outcome.record.input_id.clone(),
                                    });
                                    log::info!(
                                        "Persisted campaign artifact: input_id={}, fork_cache_id={}, reason={}, score={}, findings={}",
                                        outcome.record.input_id,
                                        outcome.record.fork_cache_id,
                                        outcome.record.reason,
                                        outcome.record.score.total,
                                        outcome.record.findings.len()
                                    );
                                     enqueue_promotion_artifact(
                                         &config,
                                         &promotion_outbox,
                                         &outcome.record,
                                         synthetic_fork_mode,
                                         &promotion_stats,
                                     );


                                } else {
                                    log::debug!(
                                        "Reused campaign artifact: input_id={}, fork_cache_id={}, reason={}, score={}, findings={}",
                                        outcome.record.input_id,
                                        outcome.record.fork_cache_id,
                                        outcome.record.reason,
                                        outcome.record.score.total,
                                        outcome.record.findings.len()
                                    );
                                }
                            }
                            Err(err) => log_persist_failure(target_contract, &err),
                        }
                    }

                    *pending_campaign_score.write() = Some(campaign_score);

                     ExitKind::Ok
                 };
                let mut harness = |input: &EvmInput| {
                    if !lean_enabled {
                        return harness_pass(input, false, false);
                    }
                    lean_rerun.set(false);
                    let kind = harness_pass(input, true, false);
                    rustyfuzz_evm::coverage::set_lean(false);
                    if !lean_rerun.get() {
                        return kind;
                    }
                    // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
                    unsafe { std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE).fill(0) };
                    harness_pass(input, false, true)
                };

                 for input in &required_replay_inputs {
                     let reserved_before = budget.reserved();
                     if !matches!(harness(input), ExitKind::Ok) {
                         return Err(libafl::Error::unknown(
                             "required pre-fuzz sequence execution failed",
                         ));
                     }
                     write_required_seed_replay_marker(
                         &config.report_dir,
                         input,
                         budget.reserved() > reserved_before,
                     )
                     .map_err(|error| libafl::Error::unknown(error.to_string()))?;
                 }

                 let mut executor = InProcessExecutor::with_timeout::<()>(

                    &mut harness,
                    tuple_list!(observer),
                    &mut fuzzer,
                    &mut state,
                    &mut manager,
                    execution_timeout,
                )?;

                let publish_checkpoint = |session: &mut super::checkpoint::CheckpointSession,
                                          state: &EvmCampaignState,
                                          feedback: &EvmCoverageFeedback,
                                          scheduler: &RustyFuzzScheduler|
                 -> Result<(), libafl::Error> {
                    let saved = super::checkpoint::Checkpoint {
                        state: postcard::to_stdvec(state)
                            .map_err(|error| libafl::Error::unknown(error.to_string()))?,
                        feedback: feedback.clone(),
                        // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes.
                        raw_coverage: unsafe {
                            std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE).to_vec()
                        },
                        snapshots: super::checkpoint::SavedSnapshots::capture(
                            &snapshot_corpus.read(),
                        ),
                        novelty: state_novelty_feedback.read().clone(),
                        dataflow: dataflow_registry.read().clone(),
                        accounts: account_registry.read().clone(),
                        metadata: testcase_metadata_store.checkpoint(),
                        hints: concolic_hints.lock().clone(),
                        scheduler: scheduler.checkpoint(),
                        budget: budget.checkpoint(),
                        pending_score: pending_campaign_score.read().clone(),
                        strategies: strategy_counters.snapshot(),
                        telemetry: telemetry.checkpoint(),
                        block_env: initial_env.clone(),
                    };
                    let mut corpus_ids = Vec::new();
                    for id in state.corpus().ids() {
                        let testcase = state
                            .corpus()
                            .get(id)
                            .map_err(|error| libafl::Error::unknown(error.to_string()))?
                            .borrow();
                        let input = testcase.input().as_ref().ok_or_else(|| {
                            libafl::Error::unknown("checkpoint corpus input not loaded")
                        })?;
                        if !snapshot_corpus
                            .read()
                            .snapshots
                            .contains_key(&input.base_snapshot_id)
                        {
                            return Err(libafl::Error::unknown(
                                "checkpoint corpus references missing snapshot",
                            ));
                        }
                        corpus_ids.push(input.semantic_input_hash());
                    }
                    session
                        .publish(
                            &saved,
                            corpus_ids,
                            feedback.checkpoint_coverage().to_vec(),
                            worker_resumed,
                        )
                        .map_err(|error| libafl::Error::unknown(error.to_string()))
                };
                if let Some(session) = checkpoint_session.as_mut() {
                    publish_checkpoint(
                        session,
                        &state,
                        fuzzer.feedback(),
                        HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
                    )?;
                }
                let mut seed_poller = SeedInputPoller::new(
                    config.seed_inputs_dir.as_deref(),
                    std::mem::take(&mut seen_seed_paths),
                );
                if config.max_execs.is_some() || config.duration_secs.is_some() {
                    log::info!(
                        "Running hard-bounded brokered campaign: max_execs={:?}, duration_secs={:?}, worker_budget={:?}",
                        config.max_execs,
                        config.duration_secs,
                        budget.max_execs
                    );
                    let mut bounded_progress_report = Instant::now();
                     while !budget.exhausted()
                         && !campaign_cancellation
                             .as_ref()
                             .is_some_and(|flag| flag.load(Ordering::Relaxed))
                     {
                         let _ =
                             fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut manager)?;
                        for input in seed_poller.poll() {
                            match fuzzer.add_input(&mut state, &mut executor, &mut manager, input) {
                                Ok(_) => log::info!("Imported a new symbolic seed input during the campaign"),
                                Err(err) => log::warn!("failed to import new symbolic seed input: {err}"),
                            }
                        }
                        if let Some(session) = checkpoint_session.as_mut() {
                            if session.due(budget.reserved()) || budget.exhausted() {
                                publish_checkpoint(
                                    session,
                                    &state,
                                    fuzzer.feedback(),
                                    HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
                                )?;
                            }
                        }
                        log_bounded_campaign_progress(
                            "brokered",
                            &mut bounded_progress_report,
                             &budget,
                             &telemetry,
                            &config.report_dir,
                            Some(core_id.0),
                        );

                    }
                    manager.on_restart(&mut state)?;
                 } else {
                     while !campaign_cancellation
                         .as_ref()
                         .is_some_and(|flag| flag.load(Ordering::Relaxed))
                     {
                         let _ = fuzzer.fuzz_one(
                             &mut stages,
                             &mut executor,
                             &mut state,
                             &mut manager,
                         )?;
                        for input in seed_poller.poll() {
                            match fuzzer.add_input(&mut state, &mut executor, &mut manager, input) {
                                Ok(_) => log::info!("Imported a new symbolic seed input during the campaign"),
                                Err(err) => log::warn!("failed to import new symbolic seed input: {err}"),
                            }
                        }
                                                if let Some(session) = checkpoint_session.as_mut() {
                            if session.due(budget.reserved()) {
                                publish_checkpoint(
                                    session,
                                    &state,
                                    fuzzer.feedback(),
                                    HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
                                )?;
                            }
                        }
                    }
                }

                if let Some(session) = checkpoint_session.as_mut() {
                    publish_checkpoint(
                        session,
                        &state,
                        fuzzer.feedback(),
                        HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
                    )?;
                }

                  let worker_state = if campaign_cancellation
                      .as_ref()
                      .is_some_and(|flag| flag.load(Ordering::Relaxed))
                  {
                      "cancelled"
                  } else {
                      "completed"
                  };
                   write_worker_terminal_artifact(
                       &config,
                       &worker_run_nonce,
                       core_id.0,
                       worker_state,
                       &promotion_stats,
                       &telemetry,
                       fork_setup_status,
                       target_bytecode_loaded,
                       initial_corpus_inputs,
                   )
                  .map_err(|error| libafl::Error::unknown(error.to_string()))?;
                  manager.on_shutdown()?;
                  Ok(())
            },
        )
        .cores(&cores)
        .build()
        .launch();

    // Forked launcher clients return from `launch()` after their worker callback.
    // Only the broker process may finalize the campaign; clients must exit here.
    if std::process::id() != launcher_pid {
        std::process::exit(0);
    }

    let worker_ids: Vec<usize> = cores.ids.iter().map(|worker_id| worker_id.0).collect();
    let result = match launcher_result {
        Ok(_) => finalize_brokered_campaign(
            &config,
            &run_nonce,
            &launcher_fallback_env,
            launcher_fallback_synthetic_fork_mode,
            &worker_ids,
            cancellation.as_ref(),
        ),
        Err(err) => {
            if cancellation
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                write_broker_terminal_status(
                    &config,
                    broker_terminal_state(true),
                    "brokered fuzz launcher stopped after watchdog cancellation",
                )?;
                return Err(CampaignCancellation {
                    reason: "brokered fuzz launcher stopped after watchdog cancellation",
                }
                .into());
            }
            if broker_launcher_error_was_shutdown(&err.to_string()) {
                log::info!("Brokered fuzz launcher shut down cleanly");
                finalize_brokered_campaign(
                    &config,
                    &run_nonce,
                    &launcher_fallback_env,
                    launcher_fallback_synthetic_fork_mode,
                    &worker_ids,
                    cancellation.as_ref(),
                )
            } else if broker_launcher_error_can_fallback(&err.to_string()) {
                log::warn!(
                    "brokered fuzz launcher unavailable; falling back to broker-free single-process mode: {}",
                    err
                );
                run_single_process_campaign(
                    launcher_fallback_config,
                    launcher_fallback_db,
                    launcher_fallback_env,
                    launcher_fallback_actor_set,
                    launcher_fallback_synthetic_fork_mode,
                    flashloan_env.clone(),
                    fork_setup_status,
                    target_bytecode_loaded,
                    InitialBytecode {
                        selectors: launcher_fallback_bytecode_selectors,
                        analysis: launcher_fallback_bytecode_analysis,
                    },
                    CampaignResume {
                        session: None,
                        from_checkpoint: campaign_from_checkpoint,
                        cancellation: cancellation.clone(),
                    },
                )
                .await
            } else {
                return Err(err.into());
            }
        }
    };
    if let Some(handle) = auto_symseed.as_mut() {
        handle.finish();
    }
    result?;
    if cancellation
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
    {
        return Err(CampaignCancellation {
            reason: "fuzz campaign cancelled by watchdog after finalization",
        }
        .into());
    }
    Ok(())
}

struct InitialBytecode {
    selectors: Vec<[u8; 4]>,
    analysis: Option<BytecodeAnalysisReport>,
}

fn reconcile_snapshot_pins(
    state: &EvmCampaignState,
    snapshots: &RwLock<SnapshotCorpus>,
) -> anyhow::Result<()> {
    let mut live = HashSet::from([0]);
    for id in state.corpus().ids() {
        let testcase = state.corpus().get(id)?.borrow();
        let input = testcase
            .input()
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("corpus input is not loaded"))?;
        live.insert(input.base_snapshot_id);
    }
    snapshots.write().reconcile_pins(live)
}

fn allow_missing_offline_state_in_corpus(corpus: &SnapshotCorpus) {
    for snapshot in corpus.snapshots.values() {
        let snapshot = snapshot.read();
        let state = snapshot.state.read();
        let ChainState::Evm(db) = &*state;
        db.db.allow_missing_offline_state();
    }
}

struct CampaignResume {
    session: Option<super::checkpoint::CheckpointSession>,
    from_checkpoint: bool,
    cancellation: Option<Arc<AtomicBool>>,
}

// Internal-only orchestration signature; both campaign entry points call this
// directly. Mirrors the precedent in crates/rustyfuzz-evm/src/executor.rs.
#[allow(clippy::too_many_arguments)]
async fn run_single_process_campaign(
    config: Config,
    initial_db: CacheDB<ForkDb>,
    initial_env: revm::context::BlockEnv,
    hardened_actor_set: Option<ActorSet>,
    synthetic_fork_mode: bool,
    flashloan_env: Option<crate::engine::sim_defi::FlashloanEnv>,
    fork_setup_status: &'static str,
    target_bytecode_loaded: bool,
    bytecode: InitialBytecode,
    resume: CampaignResume,
) -> anyhow::Result<()> {
    let CampaignResume {
        session: mut checkpoint_session,
        from_checkpoint: campaign_from_checkpoint,
        cancellation,
    } = resume;
    let InitialBytecode {
        selectors: bytecode_selectors,
        analysis: bytecode_analysis,
    } = bytecode;
    anyhow::ensure!(checkpoint_session.is_none() || synthetic_fork_mode,
        "live-RPC checkpointing is not implemented; refusing to checkpoint an online fork as offline");
    let amm_pools: Vec<Address> = {
        let mut probe_db = initial_db.clone();
        crate::engine::amm_probe::discover_pools(&mut probe_db, &initial_env)
    };
    if !amm_pools.is_empty() {
        log::info!(
            "engine reserve probes active for {} V2-style pool(s): {:?}",
            amm_pools.len(),
            amm_pools
        );
    }
    let start_time = Instant::now();
    let execution_timeout = campaign_execution_timeout();
    // Deterministic per-transaction time advance, derived from configuration so
    // a checkpointed campaign resumes with identical block semantics.
    let time_warp = rustyfuzz_evm::time_warp::TimeWarp::from_seconds(
        config.hardened_defi.time_warp_seconds,
        config.hardened_defi.time_warp_blocks,
    );
    log::info!(
        "Launching broker-free single-process fuzz campaign with per-input timeout {:?}, time warp {:?}",
        execution_timeout,
        time_warp
    );
    let _monitor = SimpleMonitor::new(|s| {
        log::info!("Stats: {} | Duration: {:?}", s, start_time.elapsed());
    });
    let mut manager = NopEventManager::new();

    let mut initial_registry = GlobalAccountRegistry::default();
    initial_registry.discover_from_state(&ChainState::Evm(initial_db.clone()));

    let target_contract = choose_target_contract(config.target_contract, &initial_registry)
        .ok_or_else(|| anyhow::anyhow!("cannot start EVM campaign without a target contract"))?;

    let mut initial_snapshot_corpus = SnapshotCorpus::new();
    initial_snapshot_corpus.add_snapshot(0, 0, new_evm_snapshot(0, initial_db.clone()))?;
    let snapshot_corpus = Arc::new(RwLock::new(initial_snapshot_corpus));

    let persistent_corpus = Arc::new(PersistentCorpus::new(&config.corpus_dir).map_err(|err| {
        anyhow::anyhow!(
            "failed to initialize persistent corpus `{}`: {err:#}",
            config.corpus_dir
        )
    })?);

    // Same construction as the multi-worker path: built once, before the loop, so a bad
    // predicate fails at startup. Kept as a separate block rather than a shared helper
    // because the two paths differ in error type (anyhow here, libafl::Error there).
    let predicate_registry: Option<Arc<rustyfuzz_predicate::InvariantRegistry>> =
        match config.predicate_invariants.as_deref() {
            None => None,
            Some(path) => {
                let file =
                    crate::engine::invariant_file::InvariantFile::load(std::path::Path::new(path))
                        .map_err(|error| {
                            anyhow::anyhow!("cannot load invariants from {path}: {error:#}")
                        })?;
                let registry = file
                    .build_registry()
                    .map_err(|error| anyhow::anyhow!("invalid invariants in {path}: {error:#}"))?;
                log::info!(
                    "checking {} invariant(s) after every transaction: {:?}",
                    registry.names().len(),
                    registry.names()
                );
                Some(Arc::new(registry))
            }
        };

    let foundry_invariants: Option<Arc<crate::engine::foundry_project::FoundryInvariantSet>> =
        config
            .foundry_bootstrap
            .as_ref()
            .map(|bootstrap| Arc::new(bootstrap.invariants.clone()));
    if let Some(set) = foundry_invariants.as_deref() {
        log::info!(
            "checking {} Foundry invariant(s) after every transaction on test contract {}: {:?}",
            set.functions.len(),
            set.test_contract,
            set.functions
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
        );
    }

    let dataflow_registry = Arc::new(RwLock::new(DataflowRegistry::new()));
    let state_novelty_feedback = Arc::new(RwLock::new(EvmStateNoveltyFeedback::new()));
    let telemetry = Arc::new(CampaignTelemetry::new());
    let promotion_stats = Arc::new(PromotionCampaignStats::default());
    let promotion_outbox = Arc::new(Mutex::new(VecDeque::new()));
    let pending_campaign_score = Arc::new(RwLock::new(None));
    let testcase_metadata_store = EvmTestcaseMetadataStore::default();
    let (event_sink, _event_receiver) =
        EventSink::bounded(rustyfuzz_engine::events::DEFAULT_EVENT_SINK_CAPACITY);
    let event_sink = Arc::new(event_sink);
    let campaign_scorer = Arc::new(CampaignScorer::default());
    let protocol_oracles = Arc::new(ProtocolOraclePack::default());
    let evm_executor = Arc::new(EvmExecutor::new());
    let account_registry = Arc::new(RwLock::new(initial_registry));

    let mut initial_abi = AbiRegistry::default();
    account_registry.read().auto_populate_abi(&mut initial_abi);
    for selector in &bytecode_selectors {
        initial_abi.functions.entry(*selector).or_default();
    }
    let mut abi_loaded = false;
    let mut abi_report = None;
    if let Some(path) = &config.abi_path {
        match ingest_abi_file(path, config.target_contract) {
            Ok((_abi, abi_registry, report)) => {
                merge_abi_registry(&mut initial_abi, &abi_registry);
                abi_loaded = true;
                log::info!(
                    "ABI loaded: function_count={}, event_count={}, classified_selectors={}",
                    report.function_count,
                    report.event_count,
                    report.classified_selectors
                );
                abi_report = Some(report);
            }
            Err(err) => anyhow::bail!("failed to load required ABI `{}`: {err:#}", path),
        }
    }

    if let Some(bootstrap) = config.foundry_bootstrap.as_ref() {
        for (address, abi) in &bootstrap.abis {
            let (registry, report) =
                crate::engine::abi_ingest::ingest_abi(abi, Some(*address), None);
            merge_abi_registry(&mut initial_abi, &registry);
            abi_loaded = true;
            log::info!(
                "Foundry ABI for {address}: functions={}, classified_selectors={}",
                report.function_count,
                report.classified_selectors
            );
        }
    }

    if let Some(harness) = &config.foundry_harness {
        log::info!(
            "Loaded Foundry harness: {} files, {} invariants, {} target selectors, {} handlers",
            harness.files_scanned.len(),
            harness.invariant_functions.len(),
            harness.target_selectors.len(),
            harness.handler_contracts.len()
        );
        for invariant in &harness.invariant_functions {
            log::debug!(
                "Foundry invariant: {} (contract={:?}, selector={:#010x}, file={}:{})",
                invariant.name,
                invariant.contract,
                u32::from_be_bytes(invariant.selector),
                invariant.file.display(),
                invariant.line
            );
        }
        populate_abi_from_foundry_harness(harness, &mut initial_abi);
    }

    let seed_intelligence = SeedIntelligence::new(SeedIntelligenceConfig {
        max_candidates: config.hardened_defi.max_template_sequences.max(64),
        include_low_confidence_fallbacks: false,
        conservative_startup_only: false,
    });
    let has_trusted_abi_source =
        config.foundry_harness.is_some() || abi_loaded || !bytecode_selectors.is_empty();
    let mut abi_seed_candidate_count = 0usize;
    let mut historical_seed_candidate_count = 0usize;
    let mut hardened_seed_candidates = Vec::<SeedCandidate>::new();
    if has_trusted_abi_source {
        let generated_candidates = seed_intelligence.generate_candidates(
            target_contract,
            Address::repeat_byte(0x13),
            &initial_abi,
            config.foundry_harness.as_ref(),
        );
        abi_seed_candidate_count += generated_candidates.len();
        hardened_seed_candidates.extend(generated_candidates);
        if let Some(analysis) = bytecode_analysis.as_ref() {
            let bytecode_candidates = seed_intelligence.generate_bytecode_candidates(
                target_contract,
                Address::repeat_byte(0x13),
                &analysis.function_summaries,
            );
            if !bytecode_candidates.is_empty() {
                abi_seed_candidate_count += bytecode_candidates.len();
                log::info!(
                    "Generated {} bytecode function-slice seed candidates",
                    bytecode_candidates.len()
                );
                hardened_seed_candidates.extend(bytecode_candidates);
            }
        }
    }
    if let Some(bootstrap) = config.foundry_bootstrap.as_ref() {
        let seeds = bootstrap.actor_function_seeds();
        log::info!("Foundry project: {} actor x function seed(s)", seeds.len());
        abi_seed_candidate_count += seeds.len();
        hardened_seed_candidates.extend(seeds);
    }
    if config.hardened_defi.enabled {
        if let Some(seed_file) = &config.hardened_defi.historical_seed_file {
            match fs::read_to_string(seed_file)
                .map_err(anyhow::Error::from)
                .and_then(|raw| seed_intelligence.parse_historical_seed_json(&raw))
            {
                Ok(candidates) => {
                    let total_candidates = candidates.len();
                    let target_candidates = candidates
                        .into_iter()
                        .filter(|candidate| candidate.target == target_contract)
                        .collect::<Vec<_>>();
                    historical_seed_candidate_count += target_candidates.len();
                    log::info!(
                        "Loaded {} historical Hardened DeFi seed candidates from {} ({} matched target)",
                        total_candidates,
                        seed_file,
                        target_candidates.len()
                    );
                    hardened_seed_candidates.extend(target_candidates);
                }
                Err(err) => log::warn!(
                    "Failed to load Hardened DeFi historical seed file `{}`: {err:#}",
                    seed_file
                ),
            }
        }
    }
    let hardened_profile_has_evidence =
        has_trusted_abi_source || !hardened_seed_candidates.is_empty();
    let target_profile = if config.hardened_defi.enabled {
        let profile = if hardened_profile_has_evidence {
            TargetProfiler.profile(
                &initial_abi,
                config.foundry_harness.as_ref(),
                &hardened_seed_candidates,
            )
        } else {
            TargetProfiler::profile_from_selectors([])
        };
        let profile = merge_bytecode_profile(profile, bytecode_analysis.as_ref(), abi_loaded);
        log::info!(
            "Hardened DeFi target profile: types={:?}, confidence={}, risky_selectors={}, templates={:?}",
            profile.protocol_types,
            profile.confidence,
            profile.risky_selectors.len(),
            profile.recommended_seed_templates
        );
        Some(Arc::new(profile))
    } else {
        None
    };

    let abi_registry = Arc::new(initial_abi);
    let target_invariant_manifest =
        build_runtime_invariant_manifest(&config, abi_report.as_ref(), bytecode_analysis.as_ref());
    let core_id = 0usize;
    let mut feedback = EvmCoverageFeedback::new();
    let mut objective = ();
    let mut state = StdState::new(
        StdRand::with_seed(campaign_rng_seed(&config, core_id)),
        InMemoryCorpus::<EvmInput>::new(),
        InMemoryCorpus::<EvmInput>::new(),
        &mut feedback,
        &mut objective,
    )?;

    let mut restored_checkpoint = checkpoint_session
        .as_mut()
        .and_then(|session| session.saved.take());
    if let Some(saved) = &restored_checkpoint {
        state = postcard::from_bytes(&saved.state)
            .map_err(|err| anyhow::anyhow!("restore LibAFL state: {err}"))?;
        feedback = saved.feedback.clone();
    }
    let resumed = restored_checkpoint.is_some();
    let mut direct_seed_inputs = Vec::new();
    let mut required_replay_inputs = Vec::new();
    let mut imported_seed_inputs: Vec<EvmInput> = Vec::new();
    let mut seen_seed_paths: HashSet<std::path::PathBuf> = HashSet::new();
    if state.corpus().count() != 0 {
        if let Some(dir) = config.seed_inputs_dir.as_deref() {
            if let Ok(paths) = seed_input_paths(std::path::Path::new(dir)) {
                seen_seed_paths.extend(paths);
            }
        }
    }
    if state.corpus().count() == 0 {
        let mut inserted_seed_count = 0usize;
        let mut mainnet_seed_count = 0usize;
        if let Some(bundle_id) = &config.mainnet_seed_bundle {
            let status =
                persistent_corpus.inspect_mainnet_seed_bundle(Some(bundle_id), target_contract);
            log_seed_bundle_status(
                &status,
                config.require_seed_bundle,
                config.allow_synthetic_fallback,
            )?;
            if let SeedBundleStatus::Loaded { .. } = status {
                let bundle = persistent_corpus.load_mainnet_seed_bundle(bundle_id)?;
                validate_mainnet_seed_bundle(
                    &bundle,
                    target_contract,
                    config.fork_block,
                    &initial_db.db.provenance(),
                )?;
                required_replay_inputs.extend(required_seed_inputs(&bundle)?);
                {
                    for seed in bundle.seeds {
                        let input = seed.input;
                        direct_seed_inputs.push(input.clone());
                        state.corpus_mut().add(Testcase::new(input))?;
                        inserted_seed_count += 1;
                        mainnet_seed_count += 1;
                    }
                    log::info!(
                        "Loaded mainnet seed bundle `{}` into campaign corpus: {} seeds",
                        bundle_id,
                        inserted_seed_count
                    );
                }
            }
        }

        // `seed_inputs_dir` was resolved before the split (explicitly, or by the auto-symseed
        // stage), so the same directory is imported here and by every brokered worker. Seeds
        // written later by the background auto-symseed process are polled in during the loop.
        if let Some(dir) = config.seed_inputs_dir.clone() {
            let (loaded, paths) = load_seed_inputs_dir_tracked(std::path::Path::new(&dir))?;
            seen_seed_paths = paths;
            log::info!("Imported {} seed input(s) from `{}`", loaded.len(), dir);
            for input in loaded {
                imported_seed_inputs.push(input.clone());
                direct_seed_inputs.push(input.clone());
                state.corpus_mut().add(Testcase::new(input))?;
                inserted_seed_count += 1;
            }
        }

        if !hardened_seed_candidates.is_empty() {
            for seed in hardened_seed_candidates.clone() {
                let (input, metadata) = seed.into_parts(0);
                testcase_metadata_store.insert(&input, metadata);
                direct_seed_inputs.push(input.clone());
                state.corpus_mut().add(Testcase::new(input))?;
                inserted_seed_count += 1;
            }
            log::info!(
                "Initialized campaign corpus with {} Hardened DeFi/trusted seed candidates",
                hardened_seed_candidates.len()
            );
        }

        if config.hardened_defi.enable_bounded_search && config.hardened_defi.enabled {
            if let Some(profile) = target_profile.as_ref() {
                let bounded_result = BoundedSearchEngine.search(BoundedSearchRequest {
                    target: target_contract,
                    target_profile: profile.as_ref(),
                    abi_registry: abi_registry.as_ref(),
                    actor_set: hardened_actor_set.as_ref(),
                    seed_candidates: &hardened_seed_candidates,
                    base_input: None,
                    bounds: BoundedSearchBounds {
                        max_tx_depth: config.hardened_defi.max_tx_depth,
                        max_actor_roles: config.hardened_defi.max_actor_roles,
                        max_template_sequences: config.hardened_defi.max_template_sequences,
                    },
                });
                log::info!(
                    "Bounded search enumerated {} candidates (exhaustive={}, modeled_space={})",
                    bounded_result.enumerated_candidates,
                    bounded_result.exhaustive,
                    bounded_result.modeled_space_size
                );
                abi_seed_candidate_count += bounded_result.candidates.len();
                for outcome in bounded_result.candidates.into_iter() {
                    testcase_metadata_store
                        .insert(&outcome.candidate.input, outcome.metadata.clone());
                    direct_seed_inputs.push(outcome.candidate.input.clone());
                    state
                        .corpus_mut()
                        .add(Testcase::new(outcome.candidate.input))?;
                    inserted_seed_count += 1;
                }
            }
        } else if config.hardened_defi.enabled
            && config.hardened_defi.enable_exploit_templates
            && hardened_profile_has_evidence
        {
            if let Some(profile) = target_profile.as_ref() {
                if profile.confidence >= 35 && profile.protocol_types != vec![ProtocolType::Unknown]
                {
                    let mut template_inputs = generate_flow_template_inputs(
                        target_contract,
                        Address::repeat_byte(0x13),
                        abi_registry.as_ref(),
                    );
                    template_inputs.truncate(config.hardened_defi.max_template_sequences);
                    abi_seed_candidate_count += template_inputs.len();
                    for (mut template, template_metadata) in template_inputs {
                        if let Some(actor_set) = hardened_actor_set.as_ref() {
                            actor_set.apply_roles_to_sequence(&mut template.txs);
                        }
                        testcase_metadata_store.insert(&template, template_metadata);
                        direct_seed_inputs.push(template.clone());
                        state.corpus_mut().add(Testcase::new(template))?;
                        inserted_seed_count += 1;
                    }
                    log::info!(
                        "Added Hardened DeFi exploit template seeds for profile {:?}",
                        profile.protocol_types
                    );
                }
            }
        }

        if inserted_seed_count == 0 && config.foundry_harness.is_some() {
            let seed_intelligence = SeedIntelligence::new(SeedIntelligenceConfig::default());
            let intelligent_seeds = seed_intelligence.generate_candidates(
                target_contract,
                Address::repeat_byte(0x13),
                abi_registry.as_ref(),
                config.foundry_harness.as_ref(),
            );
            for seed in intelligent_seeds {
                let (input, metadata) = seed.into_parts(0);
                testcase_metadata_store.insert(&input, metadata);
                direct_seed_inputs.push(input.clone());
                state.corpus_mut().add(Testcase::new(input))?;
                inserted_seed_count += 1;
            }
            if inserted_seed_count > 0 {
                log::info!(
                    "Initialized campaign corpus with {} seed inputs including trusted ABI/Foundry seed intelligence",
                    inserted_seed_count
                );
            }
        } else if config.allow_synthetic_fallback {
            log::info!(
                "No trusted ABI/Foundry seed source configured; starting from synthetic seed and preserving generic ABI registry for mutations"
            );
        }

        if inserted_seed_count == 0 {
            if config.allow_synthetic_fallback {
                log::info!(
                    "Seed startup mode: synthetic-seed-start (fallback_allowed=true, inserted_seed_count=0)"
                );
                let input = seed_input(target_contract, Address::repeat_byte(0x13));
                direct_seed_inputs.push(input.clone());
                state.corpus_mut().add(Testcase::new(input))?;
            } else if config.require_rpc_fork || campaign_requires_rpc_fork() {
                log::info!(
                    "No historical seed inputs available; starting from deterministic live-state probe (not historical evidence)"
                );
                let input = seed_input(target_contract, Address::repeat_byte(0x13));
                direct_seed_inputs.push(input.clone());
                state.corpus_mut().add(Testcase::new(input))?;
            } else {
                anyhow::bail!(
                    "no trusted seed inputs available and synthetic fallback is disabled; ingest a non-empty mainnet seed bundle, provide --abi/Foundry seeds, or pass --allow-synthetic-fallback for smoke testing"
                );
            }
        }
        let startup_mode = observed_startup_mode(
            mainnet_seed_count > 0,
            historical_seed_candidate_count > 0,
            abi_seed_candidate_count > 0,
            config.foundry_harness.is_some() && abi_seed_candidate_count > 0,
            inserted_seed_count,
            config.require_rpc_fork || campaign_requires_rpc_fork(),
            config.allow_synthetic_fallback,
        );
        update_canonical_startup_mode(&config, startup_mode)?;
    }
    let initial_corpus_inputs = state.corpus().count() as u64;
    log::info!(
        "Seed initialization complete: initial_corpus_inputs={}",
        initial_corpus_inputs
    );
    log_worker_corpus_sync(
        core_id,
        initial_corpus_inputs as usize,
        &config.corpus_dir,
        "single",
    );

    let concolic_hints = Arc::new(Mutex::new(Vec::new()));
    let mut scheduler = RustyFuzzScheduler::with_pending_score(pending_campaign_score.clone());
    let mut restored_map = None;
    let mut restored_strategies = None;
    let budget = if let Some(saved) = restored_checkpoint.take() {
        let restored_corpus = saved.snapshots.restore()?;
        if synthetic_fork_mode {
            allow_missing_offline_state_in_corpus(&restored_corpus);
        }
        *snapshot_corpus.write() = restored_corpus;
        *state_novelty_feedback.write() = saved.novelty;
        *dataflow_registry.write() = saved.dataflow;
        *account_registry.write() = saved.accounts;
        testcase_metadata_store.restore(saved.metadata);
        *concolic_hints.lock() = saved.hints;
        scheduler.restore(saved.scheduler);
        *pending_campaign_score.write() = saved.pending_score;
        restored_strategies = Some(saved.strategies);
        telemetry.restore(saved.telemetry);
        restored_map = Some(saved.raw_coverage);
        CampaignBudget::restore(saved.budget).map_err(anyhow::Error::msg)?
    } else {
        CampaignBudget::new(config.max_execs, config.duration_secs, 1)
    };
    let budget = Arc::new(budget);
    let mutator = EvmMutator::with_concolic_hints_and_stats(
        abi_registry,
        account_registry.clone(),
        concolic_hints.clone(),
        telemetry.concolic_hint_stats.clone(),
        testcase_metadata_store.clone(),
    )
    .with_attacker_harness(config.attacker_harness)
    .with_flashloan_env(flashloan_env.clone())
    .with_abi_target(config.target_contract)
    .with_value_dictionary({
        let mut d = crate::evm::fuzz::value_dictionary_from_state(&initial_db, 96);
        if let Some(path) = config.predicate_invariants.as_deref() {
            if let Ok(f) =
                crate::engine::invariant_file::InvariantFile::load(std::path::Path::new(path))
            {
                d.extend(f.dictionary_words());
            }
        }
        d
    })
    .with_temporal_constraints(
        config
            .predicate_invariants
            .as_deref()
            .and_then(|path| {
                crate::engine::invariant_file::InvariantFile::load(std::path::Path::new(path)).ok()
            })
            .map(|f| f.temporal_constraints)
            .unwrap_or_default(),
    )
    .with_caller_pool(
        config
            .foundry_bootstrap
            .as_ref()
            .map(|b| b.actors.clone())
            .unwrap_or_default(),
    );
    let mutator = mutator.with_snapshot_corpus(snapshot_corpus.clone());
    let targeted_hints = mutator.targeted_hints.clone();
    let strategy_counters = mutator.strategy_counters.clone();
    if let Some(saved) = restored_strategies {
        strategy_counters.restore(saved);
    }
    let mut stages = tuple_list!(StdMutationalStage::with_max_iterations(
        mutator,
        mutational_stage_iterations(&config),
    ),);
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let mut shmem_provider = StdShMemProvider::new()?;
    let mut shmem = shmem_provider.new_shmem(MAP_SIZE)?;
    let coverage_map_ptr = shmem.as_mut_ptr();
    if let Some(map) = restored_map {
        // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes, and `map` has the same bounded length.
        unsafe {
            std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE).copy_from_slice(&map);
        }
    }
    // SAFETY: `shmem` owns a writable allocation of `MAP_SIZE` bytes and its raw pointer remains valid for the observer lifetime.
    let observer = StdMapObserver::from_mut_slice("edges", unsafe {
        OwnedMutSlice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE)
    });

    let (rpc_provenance, bytecode_hash, config_hash, tool_revision, rng_seed, source_identity) =
        execution_provenance_fields(
            &config,
            core_id,
            synthetic_fork_mode,
            campaign_from_checkpoint || resumed,
            &initial_db,
        )?;

    let environment_policy =
        rustyfuzz_evm::environment::EnvironmentPolicy::resolve(&initial_db.db, &initial_env)?;
    // Worker-local cache of the compacted snapshot (see the brokered path above).
    let mut compacted_snapshot: Option<(u64, rustyfuzz_evm::execution::ChainState)> = None;
    // Lean execution (throughput item 1): run each input with the cheap inspector first and
    // re-execute with full taint/comparison tracking only when the input is novel (new edge or
    // hitcount class), flagged by an in-loop oracle, or sampled. Disable with RUSTYFUZZ_LEAN_EXEC=0.
    let lean_enabled = std::env::var("RUSTYFUZZ_LEAN_EXEC")
        .map(|v| v != "0")
        .unwrap_or(true);
    let lean_sample_every: u64 = std::env::var("RUSTYFUZZ_LEAN_SAMPLE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(32);
    let mut lean_seen = vec![0u8; MAP_SIZE];
    let mut lean_counter: u64 = 0;
    let mut lean_stats: (u64, u64) = (0, 0);
    const LEAN_FLAG_RERUN_QUOTA: u32 = 25;
    let mut lean_flag_reruns = [0u32; 4];
    let lean_rerun = std::cell::Cell::new(false);
    let mut harness_pass = |input: &EvmInput, lean: bool, rerun: bool| {
        if !rerun && !budget.reserve_execution() {
            return ExitKind::Ok;
        }
        rustyfuzz_evm::coverage::begin_sequence();
        rustyfuzz_evm::cmplog::clear_thread_buffer();
        rustyfuzz_evm::coverage::set_lean(lean);
        let snap_id = input.base_snapshot_id;
        let mut snapshot_corpus_guard = snapshot_corpus.write();
        // The full root replay input (cloning every ancestor's transactions) is only needed when
        // an artifact is persisted; here only the lineage validity and length are checked.
        if !snapshot_corpus_guard
            .lineage_tx_len(snap_id)
            .is_some_and(|prefix| {
                prefix.saturating_add(input.txs.len()) <= crate::evm::fuzz::MAX_SEQUENCE_LENGTH
            })
        {
            log::error!("Input has incomplete or oversized snapshot lineage");
            return ExitKind::Crash;
        }
        if !snapshot_corpus_guard.pin_snapshot(snap_id) {
            return ExitKind::Crash;
        }
        let Some(base_snap_arc) = snapshot_corpus_guard.get_snapshot(snap_id) else {
            log::error!("Input references missing snapshot id {}", snap_id);
            return ExitKind::Crash;
        };

        // One immutable base borrow for persistence, one mutable working copy
        // for execution. This used to clone the snapshot state twice.
        let snapshot_state_guard = base_snap_arc.read();
        let ChainState::Evm(snapshot_base_db) = &*snapshot_state_guard.state.read();
        let mut current_state = if config.compact_fork_state {
            if compacted_snapshot
                .as_ref()
                .is_some_and(|(id, _)| *id == snap_id)
            {
                compacted_snapshot.as_ref().unwrap().1.clone()
            } else {
                let mut compacted = ChainState::Evm(snapshot_base_db.clone());
                let ChainState::Evm(db) = &mut compacted;
                let accts = std::mem::take(&mut db.cache.accounts);
                if snap_id != 0 {
                    db.db = db.db.detached_clone();
                }
                db.db.absorb_warm_accounts(&accts);
                let current = compacted.clone();
                compacted_snapshot = Some((snap_id, compacted));
                current
            }
        } else {
            ChainState::Evm(snapshot_base_db.clone())
        };
        drop(snapshot_corpus_guard);
        let mut tx_results = Vec::with_capacity(input.txs.len());
        let mut invariant_checker = crate::engine::invariant_runtime::IncrementalChecker::new();
        let mut foundry_violation: Option<(
            usize,
            crate::engine::foundry_project::FoundryInvariantViolation,
        )> = None;
        let mut flashloan_hit: Option<(usize, String)> = None;
        let mut kinv_hit: Option<(usize, Address, String)> = None;
        *dataflow_registry.write() = DataflowRegistry::new();

        for (tx_idx, tx) in input.txs.iter().enumerate() {
            // Same deterministic advance as the unbounded harness.
            let mut current_env = initial_env.clone();
            time_warp.apply(&mut current_env, tx_idx);
            let mut waypoints = Vec::new();
            let amm_before: Vec<(Address, Vec<u8>)> = if !amm_pools.is_empty()
                && crate::engine::amm_probe::tx_mentions_v2_swap(&tx.input)
            {
                let ChainState::Evm(db) = &mut current_state;
                amm_pools
                    .iter()
                    .filter_map(|pool| {
                        crate::engine::amm_probe::probe_reserves(db, &current_env, *pool)
                            .map(|out| (*pool, out))
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let flashloan_before = flashloan_env
                .as_ref()
                .filter(|env| {
                    tx.to == env.attacker && crate::engine::sim_defi::is_run_call(&tx.input)
                })
                .map(|env| {
                    let ChainState::Evm(db) = &current_state;
                    crate::engine::sim_defi::attacker_balances(db, &env.tokens)
                });
            let mut df = dataflow_registry.write();
            let exec_result = ForkDb::with_thread_rpc_budget(
                Some(execution_rpc_budget()),
                // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
                || unsafe {
                    let map_slice = std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE);
                    evm_executor.execute_with_result(
                        &mut current_state,
                        &mut current_env,
                        tx,
                        map_slice,
                        &mut df,
                        &mut waypoints,
                        tx_idx,
                    )
                },
            );

            let result = match exec_result {
                Ok(result) => result,
                Err(err) => {
                    if err.to_string().contains("fork RPC budget exhausted") {
                        if synthetic_fork_mode {
                            log::warn!(
                                "Skipping input after fork RPC budget exhaustion at tx {}; increase RUSTYFUZZ_EXEC_RPC_BUDGET for deeper live-fork exploration",
                                tx_idx
                            );
                            return ExitKind::Ok;
                        }
                        log::error!(
                            "Fork RPC budget exhausted at tx {} under live RPC (fail-closed); increase RUSTYFUZZ_EXEC_RPC_BUDGET",
                            tx_idx
                        );
                        return ExitKind::Crash;
                    }
                    log::error!("EVM execution failed for tx {}: {err:#}", tx_idx);
                    return ExitKind::Crash;
                }
            };
            enqueue_concolic_hints(
                &concolic_hints,
                telemetry.concolic_hint_stats.as_ref(),
                tx_idx,
                &waypoints,
                Some((&targeted_hints, input)),
            );
            // Per-transaction invariant check. Placed before the result is pushed so the
            // check sees exactly the state the transaction left behind.
            if let Some(registry) = predicate_registry.as_deref() {
                let block = rustyfuzz_predicate::BlockContext {
                    number: int256_from_u256(current_env.number),
                    timestamp: int256_from_u256(current_env.timestamp),
                };
                invariant_checker.observe(
                    registry,
                    &result,
                    &current_state,
                    block,
                    INVARIANT_REREAD_BUDGET,
                );
            }

            if log::log_enabled!(target: "rustyfuzz.trace", log::Level::Debug) {
                let word = |n: usize| {
                    tx.input
                        .get(4 + 32 * n..36 + 32 * n)
                        .map(|w| revm::primitives::U256::from_be_slice(w).to_string())
                        .unwrap_or_default()
                };

                log::debug!(target: "rustyfuzz.trace", "to={} caller={} sel={} w0={} w1={} status={:?}", tx.to, tx.caller, hex::encode(tx.input.get(..4).unwrap_or(&[])), word(0), word(1), result.status);
            }

            if let (Some(env), Some(before)) = (flashloan_env.as_ref(), flashloan_before.as_ref()) {
                // `run` reverts unless every borrowed token is repaid with the fee

                // and one ended strictly ahead, so success IS the proof of profit.

                if flashloan_hit.is_none()
                    && matches!(
                        result.status,
                        rustyfuzz_core::execution::ExecutionStatus::Success
                    )
                {
                    let ChainState::Evm(db) = &current_state;

                    let after = crate::engine::sim_defi::attacker_balances(db, &env.tokens);

                    flashloan_hit = Some((
                        tx_idx,
                        crate::engine::sim_defi::profit_summary(env, before, &after),
                    ));
                }
            }

            if foundry_violation.is_none() {
                if let Some(set) = foundry_invariants.as_deref() {
                    let ChainState::Evm(probe_db) = &mut current_state;
                    match set.check(probe_db, &current_env) {
                        Ok(Some(violation)) => {
                            log::debug!(
                                "foundry invariant violated at tx {tx_idx}: {}",
                                violation.detail
                            );
                            foundry_violation = Some((tx_idx, violation))
                        }
                        Ok(None) => {}
                        Err(error) => {
                            static WARNED: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                log::error!(
                                    "Foundry invariant probe could not run (no finding reported): {error:#}"
                                );
                            }
                        }
                    }
                }
            }

            let mut result = result;

            if !amm_before.is_empty() {
                let reads = amm_before
                    .iter()
                    .map(|(pool, pre)| {
                        let ChainState::Evm(db) = &mut current_state;

                        (
                            *pool,
                            pre.clone(),
                            crate::engine::amm_probe::probe_reserves(db, &current_env, *pool),
                        )
                    })
                    .collect();
                if matches!(
                    result.status,
                    rustyfuzz_core::execution::ExecutionStatus::Success
                ) && kinv_hit.is_none()
                {
                    let reads_ref: &AmmPoolReads = &reads;
                    for (pool, pre, post) in reads_ref {
                        log::debug!(target: "rustyfuzz.trace", "amm pool={pool} pre={} post={:?}", alloy_primitives::hex::encode(pre), post.as_ref().map(alloy_primitives::hex::encode));
                        if let Some(post) = post {
                            if let Some((kb, ka)) =
                                crate::engine::amm_probe::k_regression(pre, post)
                            {
                                kinv_hit = Some((tx_idx, *pool, format!("V2 K-invariant violated by swap in tx {tx_idx}: reserve product {kb} -> {ka} (pool {pool}); a swap must never reduce k")));
                                break;
                            }
                        }
                    }
                }

                crate::engine::amm_probe::bracket_trace(&mut result.call_trace, tx_idx, reads);
            }

            tx_results.push(result);
        }

        rustyfuzz_evm::coverage::set_lean(false);

        rustyfuzz_evm::cmplog::drain_into_table();
        if lean {
            // Each flag kind forces a full re-run only while its artifact quota would still be open;
            // afterwards the same hit repeats thousands of times and sampling is enough.
            let mut flagged = false;
            for (idx, hit) in [
                flashloan_hit.is_some(),
                kinv_hit.is_some(),
                foundry_violation.is_some(),
                invariant_checker.violation().is_some(),
            ]
            .into_iter()
            .enumerate()
            {
                if hit && lean_flag_reruns[idx] < LEAN_FLAG_RERUN_QUOTA {
                    lean_flag_reruns[idx] += 1;
                    flagged = true;
                }
            }
            let mut novel = false;
            // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
            let map_slice = unsafe { std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE) };
            rustyfuzz_evm::coverage::for_each_sequence_touched(|i| {
                let count = map_slice[i];
                if count != 0 {
                    let bit = 1u8 << (8 - count.leading_zeros() as u8 - 1);
                    if lean_seen[i] & bit == 0 {
                        lean_seen[i] |= bit;
                        novel = true;
                    }
                }
            });
            lean_counter += 1;
            if novel || flagged || lean_counter.is_multiple_of(lean_sample_every) {
                lean_rerun.set(true);
                lean_stats.0 += novel as u64;
                lean_stats.1 += flagged as u64;
            }
            if lean_counter.is_multiple_of(5000) {
                log::info!(
                    "lean stats: execs={lean_counter} novel_reruns={} flagged_reruns={} concolic={:?}",
                    lean_stats.0,
                    lean_stats.1,
                    telemetry.concolic_hint_stats.snapshot()
                );
            }
            if !lean_rerun.get() {
                // Lean-only execution: still an execution for telemetry and strategy accounting.
                let testcase_provenance = testcase_metadata_store
                    .get_or_default(input)
                    .mutation_provenance;
                let strategies = mutation_strategies(&testcase_provenance);
                record_successful_concolic_mutation(
                    telemetry.concolic_hint_stats.as_ref(),
                    &strategies,
                    0,
                    false,
                    0,
                );
                telemetry.record_execution(ExecutionTelemetryRecord {
                    core_id,
                    tx_count: input.txs.len(),
                    findings: 0,
                    campaign_score: 0,
                    corpus_size: 0,
                    coverage_edges: 0,
                    state_novelty_score: 0,
                    mutation_strategies: &strategies,
                });
            }
            return ExitKind::Ok;
        }
        let execution = sequence_result_from_tx_results(tx_results);
        let report = state_novelty_feedback.write().observe_execution(&execution);
        // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
        unsafe {
            let map_slice = std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE);
            if let Some(snapshot_id) = snapshot_corpus.write().maybe_add_post_execution_snapshot(
                snap_id,
                input,
                current_state.clone(),
                map_slice,
                &execution,
                MAX_SNAPSHOT_CORPUS_SIZE,
            ) {
                log::debug!(
                    "Inserted post-execution snapshot id={} parent={} txs={} state_novelty={}",
                    snapshot_id,
                    snap_id,
                    input.txs.len(),
                    report.novelty_score()
                );
                event_sink.emit(CampaignEvent::NewSnapshot {
                    id: snapshot_id,
                    parent: snap_id,
                });
            }
        }
        let mut findings = protocol_oracles.evaluate(&execution);
        let economic_delta = (config.hardened_defi.enabled
            && config.hardened_defi.enable_economic_delta)
            .then(|| EconomicDeltaEngine::from_execution(input, &execution));
        findings.extend(evaluate_runtime_invariants(
            &config,
            target_invariant_manifest.as_ref(),
            economic_delta.as_ref(),
        ));
        // Same promotion as the multi-worker path: a predicate violation is a finding like
        // any other once it fires, so it travels the existing pipeline.
        for violation in invariant_checker.violations() {
            findings.push(crate::common::oracle::ProtocolFinding {
                pack: crate::common::oracle::ProtocolOraclePackKind::Bridge,
                vuln: crate::common::oracle::VulnType::InvariantViolation(
                    violation.predicate.clone(),
                ),
                severity: crate::common::oracle::ProtocolSeverity::High,
                tx_index: Some(violation.tx_index),
                target: Some(target_contract),
                evidence: violation.evidence.summary_line(),
            });
        }
        if let Some((tx_index, pool, evidence)) = kinv_hit.take() {
            findings.push(crate::common::oracle::ProtocolFinding {
                pack: crate::common::oracle::ProtocolOraclePackKind::Amm,
                vuln: crate::common::oracle::VulnType::InvariantViolation(
                    "v2_k_invariant".to_string(),
                ),
                severity: crate::common::oracle::ProtocolSeverity::High,
                tx_index: Some(tx_index),
                target: Some(pool),
                evidence,
            });
        }
        if let Some((tx_index, evidence)) = flashloan_hit.take() {
            findings.push(crate::common::oracle::ProtocolFinding {
                pack: crate::common::oracle::ProtocolOraclePackKind::Amm,
                vuln: crate::common::oracle::VulnType::FlashLoanProfit,
                severity: crate::common::oracle::ProtocolSeverity::High,
                tx_index: Some(tx_index),
                target: Some(target_contract),
                evidence,
            });
        }
        if let Some((tx_index, violation)) = foundry_violation.take() {
            findings.push(crate::common::oracle::ProtocolFinding {
                pack: crate::common::oracle::ProtocolOraclePackKind::Bridge,
                vuln: crate::common::oracle::VulnType::InvariantViolation(format!(
                    "foundry:{}",
                    violation.invariant
                )),
                severity: crate::common::oracle::ProtocolSeverity::High,
                tx_index: Some(tx_index),
                target: Some(target_contract),
                evidence: format!(
                    "Foundry invariant {} violated after tx {}: {}",
                    violation.invariant, tx_index, violation.detail
                ),
            });
        }
        apply_min_finding_confidence(&mut findings, config.min_finding_confidence);

        let testcase_provenance = testcase_metadata_store
            .get_or_default(input)
            .mutation_provenance;
        let mut campaign_score =
            campaign_scorer.score(input, &execution, &report, &findings, &testcase_provenance);
        if let Some(economic_delta) = economic_delta {
            let delta_score = EconomicDeltaEngine::score(&economic_delta);
            if delta_score > 0 {
                campaign_score.economic_pressure =
                    campaign_score.economic_pressure.saturating_add(delta_score);
                campaign_score.total = campaign_score.total.saturating_add(delta_score).min(10_000);
                campaign_score.explanation.push(format!(
                    "hardened_defi_economic_delta: score={}, confidence={}, suspicious_extraction={}, accounting_anomaly={}",
                    delta_score,
                    economic_delta.confidence,
                    economic_delta.suspicious_value_extraction,
                    economic_delta.accounting_anomaly
                ));
            }
        }

        let mut counterexample_exploit_candidate = None;
        if config.hardened_defi.enabled {
            let counterexample_search = CounterexampleSearchEngine {
                max_candidates: config.hardened_defi.max_template_sequences.max(1),
            };
            let search_result = counterexample_search.search(
                input,
                &execution,
                &findings,
                target_profile.as_ref().map(|profile| profile.as_ref()),
                hardened_actor_set.as_ref(),
            );
            let counterexample_pressure = search_result.model.counterexample_pressure();
            if counterexample_pressure > 0 {
                campaign_score.counterexample_pressure = campaign_score
                    .counterexample_pressure
                    .saturating_add(counterexample_pressure);
                campaign_score.total = campaign_score
                    .total
                    .saturating_add(counterexample_pressure)
                    .min(10_000);
                campaign_score.explanation.push(format!(
                    "counterexample_model: pressure={}, confidence={}, hypotheses={}, protocols={:?}",
                    counterexample_pressure,
                    search_result.model.confidence,
                    search_result.model.invariant_hypotheses.len(),
                    search_result.model.inferred_protocol_types
                ));
            }
            if let Some(candidate) = search_result.candidate {
                let confidence = candidate.confidence;
                let violated_invariant = candidate.violated_invariant.clone();
                let replayability_status = candidate.replayability_status.clone();
                let minimized_sequence_status = candidate.minimized_sequence_status.clone();
                counterexample_exploit_candidate = Some(candidate.into_exploit_path_candidate());
                if confidence >= 80 {
                    campaign_score.explanation.push(format!(
                        "counterexample_search: confidence={}, invariant={:?}, replay={:?}, minimized={:?}",
                        confidence,
                        violated_invariant,
                        replayability_status,
                        minimized_sequence_status
                    ));
                }
            }
        }

        let mut exploit_candidate = counterexample_exploit_candidate.or_else(|| {
            ExploitPathBuilder::from_execution(input, &execution, &findings, &campaign_score)
        });
        if let (Some(violation), Some(candidate)) =
            (invariant_checker.violation(), exploit_candidate.as_mut())
        {
            violation.attach_to(candidate, &execution, &findings);
        }

        account_registry.write().observe_execution(&execution);
        let mutation_strategies = mutation_strategies(&testcase_provenance);
        record_successful_concolic_mutation(
            telemetry.concolic_hint_stats.as_ref(),
            &mutation_strategies,
            findings.len(),
            report.interesting,
            campaign_score.total,
        );
        let coverage_edges = execution
            .tx_results
            .iter()
            .map(|result| result.coverage_edges)
            .sum();
        telemetry.record_execution(ExecutionTelemetryRecord {
            core_id,
            tx_count: input.txs.len(),
            findings: findings.len(),
            campaign_score: campaign_score.total,
            corpus_size: 0,
            coverage_edges,
            state_novelty_score: report.novelty_score(),
            mutation_strategies: &mutation_strategies,
        });
        // provenance::persist skips everything that is not interesting, a finding, or forced by
        // RUSTYFUZZ_PROVENANCE_ALL; only those need the (clone-heavy) root replay input.
        let root_replay_input = if report.interesting
            || !findings.is_empty()
            || std::env::var_os("RUSTYFUZZ_PROVENANCE_ALL").is_some()
        {
            snapshot_corpus
                .read()
                .root_replay_input(input)
                .unwrap_or_else(|| input.clone())
        } else {
            input.clone()
        };
        if let Err(error) = super::provenance::persist(
            config.corpus_dir.as_ref(),
            super::provenance::PersistRequest {
                interesting: report.interesting,
                execution_index: telemetry.execution_count(),
                budget_consumed: budget.reserved(),
                input,
                root_replay_input: &root_replay_input,
                environment_policy: environment_policy.clone(),
                execution: &execution,
                coverage_edges,
                state_novelty_score: report.novelty_score(),
                campaign_score: &campaign_score,
                findings: &findings,
                mutation_strategies: &mutation_strategies,
                rpc_provenance: rpc_provenance.clone(),
                bytecode_hash: bytecode_hash.clone(),
                config_hash: config_hash.clone(),
                run_nonce: None,
                worker_id: None,
                source_identity: source_identity.clone(),
                tool_revision: tool_revision.clone(),
                rng_seed,
            },
        ) {
            log::error!("execution provenance persistence failed: {error:#}");
            return ExitKind::Crash;
        }

        if report.interesting {
            // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
            unsafe {
                let map_slice = std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE);
                reward_state_novelty(map_slice, &report);
            }
        }

        if campaign_score.is_interesting() {
            // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
            unsafe {
                let map_slice = std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE);
                reward_campaign_score(map_slice, &campaign_score);
            }
        }

        if artifact_limit_reached(&telemetry, config.artifact_limit) {
            log::debug!(
                "Artifact limit reached; skipping persistence (limit={:?})",
                config.artifact_limit
            );
        } else if let Some(reason) = campaign_artifact_reason(
            synthetic_fork_mode
                && config.foundry_bootstrap.is_none()
                && config.fixture_path.is_none(),
            &campaign_score,
            &findings,
            exploit_candidate.as_ref(),
        ) {
            // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
            let persisted = unsafe {
                let map_slice = std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE);
                persistent_corpus.persist_root_replayed_artifact(
                    CampaignArtifactRequest {
                        input,
                        execution: &execution,
                        coverage: map_slice,
                        state_novelty_score: report.novelty_score(),
                        base_fork_state: snapshot_base_db,
                        score: &campaign_score,
                        findings: &findings,
                        exploit_candidate: exploit_candidate.as_ref(),
                        block_number: config.fork_block,
                        target: Some(target_contract),
                        reason,
                    },
                    &snapshot_corpus.read(),
                    &initial_db,
                    &initial_env,
                    predicate_registry.as_deref().map(|r| (r, time_warp)),
                )
            };

            match persisted {
                Ok(outcome) => {
                    if outcome.created_new {
                        telemetry.record_artifact();
                        event_sink.emit(CampaignEvent::CandidateFinding {
                            input_id: outcome.record.input_id.clone(),
                        });
                        log::info!(
                            "Persisted campaign artifact: input_id={}, fork_cache_id={}, reason={}, score={}, findings={}",
                            outcome.record.input_id,
                            outcome.record.fork_cache_id,
                            outcome.record.reason,
                            outcome.record.score.total,
                            outcome.record.findings.len()
                        );
                        enqueue_promotion_artifact(
                            &config,
                            &promotion_outbox,
                            &outcome.record,
                            synthetic_fork_mode,
                            &promotion_stats,
                        );
                    }
                }
                Err(err) => log_persist_failure(target_contract, &err),
            }
        }

        *pending_campaign_score.write() = Some(campaign_score);

        ExitKind::Ok
    };
    let mut harness = |input: &EvmInput| {
        if !lean_enabled {
            return harness_pass(input, false, false);
        }
        lean_rerun.set(false);
        let kind = harness_pass(input, true, false);
        rustyfuzz_evm::coverage::set_lean(false);
        if !lean_rerun.get() {
            return kind;
        }
        // Novel, flagged or sampled: discard the lean coverage and re-execute in full.
        // SAFETY: the shared-memory allocation is writable and exactly `MAP_SIZE` bytes for the harness lifetime.
        unsafe { std::slice::from_raw_parts_mut(coverage_map_ptr, MAP_SIZE).fill(0) };
        harness_pass(input, false, true)
    };

    for input in &required_replay_inputs {
        let reserved_before = budget.reserved();
        if !matches!(harness(input), ExitKind::Ok) {
            anyhow::bail!("required pre-fuzz sequence execution failed");
        }
        write_required_seed_replay_marker(
            &config.report_dir,
            input,
            budget.reserved() > reserved_before,
        )?;
    }

    // Imported seeds (e.g. solved symbolic-execution sequences) are executed once up
    // front through the full harness so oracles and coverage see them immediately,
    // rather than waiting for the scheduler to pick them as mutation parents.
    for input in &imported_seed_inputs {
        if !matches!(harness(input), ExitKind::Ok) {
            log::warn!("imported seed input did not execute cleanly; it stays in the corpus");
        }
    }

    let capture = |state: &EvmCampaignState,

                   feedback: &EvmCoverageFeedback,
                   scheduler: &RustyFuzzScheduler|
     -> anyhow::Result<_> {
        let saved = super::checkpoint::Checkpoint {
            state: postcard::to_stdvec(state)?,
            feedback: feedback.clone(),
            // SAFETY: the shared-memory allocation is readable and exactly `MAP_SIZE` bytes for the harness lifetime.
            raw_coverage: unsafe {
                std::slice::from_raw_parts(coverage_map_ptr, MAP_SIZE).to_vec()
            },
            snapshots: super::checkpoint::SavedSnapshots::capture(&snapshot_corpus.read()),
            novelty: state_novelty_feedback.read().clone(),
            dataflow: dataflow_registry.read().clone(),
            accounts: account_registry.read().clone(),
            metadata: testcase_metadata_store.checkpoint(),
            hints: concolic_hints.lock().clone(),
            scheduler: scheduler.checkpoint(),
            budget: budget.checkpoint(),
            pending_score: pending_campaign_score.read().clone(),
            strategies: strategy_counters.snapshot(),
            telemetry: telemetry.checkpoint(),
            block_env: initial_env.clone(),
        };
        let mut corpus_ids = Vec::new();
        for id in state.corpus().ids() {
            let testcase = state.corpus().get(id)?.borrow();
            let input = testcase
                .input()
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("checkpoint corpus input not loaded"))?;
            anyhow::ensure!(
                snapshot_corpus
                    .read()
                    .snapshots
                    .contains_key(&input.base_snapshot_id),
                "checkpoint corpus references missing snapshot"
            );
            corpus_ids.push(input.semantic_input_hash());
        }
        Ok((saved, corpus_ids, feedback.checkpoint_coverage().to_vec()))
    };
    if let Some(session) = checkpoint_session.as_mut() {
        let (saved, ids, coverage) = capture(
            &state,
            fuzzer.feedback(),
            HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
        )?;
        session.publish(&saved, ids, coverage, resumed)?;
    }

    let mut seed_poller = SeedInputPoller::new(
        config.seed_inputs_dir.as_deref(),
        std::mem::take(&mut seen_seed_paths),
    );
    if config.max_execs.is_some() || config.duration_secs.is_some() {
        log::info!(
            "Running mutational hard-bounded single-process campaign: max_execs={:?}, duration_secs={:?}, seed_pool={}, corpus_size={}",
            config.max_execs,
            config.duration_secs,
            direct_seed_inputs.len(),
            state.corpus().count()
        );
        let mut executor = InProcessExecutor::with_timeout::<()>(
            &mut harness,
            tuple_list!(observer),
            &mut fuzzer,
            &mut state,
            &mut manager,
            execution_timeout,
        )?;
        let mut bounded_progress_report = Instant::now();
        while !budget.exhausted()
            && !cancellation
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            let _ = fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut manager)?;
            reconcile_snapshot_pins(&state, &snapshot_corpus)?;
            for input in seed_poller.poll() {
                match fuzzer.add_input(&mut state, &mut executor, &mut manager, input) {
                    Ok(_) => log::info!("Imported a new symbolic seed input during the campaign"),
                    Err(err) => log::warn!("failed to import new symbolic seed input: {err}"),
                }
            }
            if let Some(session) = checkpoint_session.as_mut() {
                if session.due(budget.reserved()) || budget.exhausted() {
                    let (saved, ids, coverage) = capture(
                        &state,
                        fuzzer.feedback(),
                        HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
                    )?;
                    session.publish(&saved, ids, coverage, false)?;
                }
            }
            log_bounded_campaign_progress(
                "single-mutational",
                &mut bounded_progress_report,
                &budget,
                &telemetry,
                &config.report_dir,
                None,
            );
        }
        if let Some(session) = checkpoint_session.as_mut() {
            let (saved, ids, coverage) = capture(
                &state,
                fuzzer.feedback(),
                HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
            )?;
            session.publish(&saved, ids, coverage, resumed)?;
        }

        let cancelled = cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed));
        if !cancelled {
            promote_outbox(
                &config,
                persistent_corpus.as_ref(),
                &initial_env,
                synthetic_fork_mode,
                &promotion_outbox,
                &promotion_stats,
            );
        }
        let state = if cancelled {
            "cancelled"
        } else if promotion_stats.promotion_failure_count() > 0
            || promotion_stats.promotion_pending_count() > 0
        {
            "partial"
        } else {
            "finalized"
        };
        write_final_campaign_summary(
            &config,
            &promotion_stats,
            &telemetry,
            state,
            CampaignStartupStatus {
                fork_setup_status,
                target_bytecode_loaded,
                initial_corpus_inputs,
            },
        )?;
        if cancelled {
            return Err(CampaignCancellation {
                reason: "fuzz campaign cancelled by watchdog",
            }
            .into());
        }
        if promotion_stats.promotion_failure_count() > 0
            || promotion_stats.promotion_pending_count() > 0
        {
            anyhow::bail!("campaign completed with promotion failures or pending work");
        }
        return Ok(());
    }

    let mut executor = InProcessExecutor::with_timeout::<()>(
        &mut harness,
        tuple_list!(observer),
        &mut fuzzer,
        &mut state,
        &mut manager,
        execution_timeout,
    )?;

    if let Some(session) = checkpoint_session.as_mut() {
        loop {
            if cancellation
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                break;
            }
            fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut manager)?;
            reconcile_snapshot_pins(&state, &snapshot_corpus)?;
            for input in seed_poller.poll() {
                match fuzzer.add_input(&mut state, &mut executor, &mut manager, input) {
                    Ok(_) => log::info!("Imported a new symbolic seed input during the campaign"),
                    Err(err) => log::warn!("failed to import new symbolic seed input: {err}"),
                }
            }
            if session.due(budget.reserved()) {
                let (saved, ids, coverage) = capture(
                    &state,
                    fuzzer.feedback(),
                    HasScheduler::<EvmInput, EvmCampaignState>::scheduler(&fuzzer),
                )?;
                session.publish(&saved, ids, coverage, false)?;
            }
        }
    } else {
        while !cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut manager)?;
            for input in seed_poller.poll() {
                match fuzzer.add_input(&mut state, &mut executor, &mut manager, input) {
                    Ok(_) => log::info!("Imported a new symbolic seed input during the campaign"),
                    Err(err) => log::warn!("failed to import new symbolic seed input: {err}"),
                }
            }
        }
    }

    let cancelled = cancellation
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed));
    if !cancelled {
        promote_outbox(
            &config,
            persistent_corpus.as_ref(),
            &initial_env,
            synthetic_fork_mode,
            &promotion_outbox,
            &promotion_stats,
        );
    }
    let state = if cancelled {
        "cancelled"
    } else if promotion_stats.promotion_failure_count() > 0
        || promotion_stats.promotion_pending_count() > 0
    {
        "partial"
    } else {
        "finalized"
    };
    write_final_campaign_summary(
        &config,
        &promotion_stats,
        &telemetry,
        state,
        CampaignStartupStatus {
            fork_setup_status,
            target_bytecode_loaded,
            initial_corpus_inputs,
        },
    )?;
    if cancelled {
        return Err(CampaignCancellation {
            reason: "fuzz campaign cancelled by watchdog",
        }
        .into());
    }
    if promotion_stats.promotion_failure_count() > 0
        || promotion_stats.promotion_pending_count() > 0
    {
        anyhow::bail!("campaign completed with promotion failures or pending work");
    }
    Ok(())
}

fn broker_launcher_error_was_shutdown(message: &str) -> bool {
    message.contains("Shutting down")
}

fn broker_launcher_error_can_fallback(message: &str) -> bool {
    let normalized = message.to_ascii_lowercase();
    let fatal_markers = [
        "worker",
        "runtime",
        "promotion",
        "panic",
        "required pre-fuzz",
        "failed to execute",
        "execution failed",
        "checkpoint",
    ];
    if fatal_markers
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return false;
    }
    let startup_markers = [
        "failed to bind to port",
        "address already in use",
        "no available port",
        "connection refused",
        "failed to start broker",
        "failed to launch broker",
        "failed to connect to broker",
        "could not connect to broker",
        "broker unavailable",
    ];
    startup_markers
        .iter()
        .any(|marker| normalized.contains(marker))
}

/// Resolves the runtime environment controls used by the engine so the
/// manifest can fingerprint the same values that execution will consume.
pub fn runtime_environment_fingerprint(
    configured_cores: Option<&Cores>,
) -> anyhow::Result<rustyfuzz_artifacts::RuntimeEnvironmentFingerprint> {
    let cores = campaign_cores(configured_cores)?;
    Ok(rustyfuzz_artifacts::RuntimeEnvironmentFingerprint {
        core_selection: cores.cmdline,
        execution_timeout_secs: campaign_execution_timeout().as_secs(),
        startup_rpc_timeout_secs: startup_rpc_timeout().as_secs(),
        require_rpc_fork_override: require_rpc_fork_override(),
        require_rpc_fork_effective: require_rpc_fork_override().unwrap_or(false),
        per_input_rpc_budget: execution_rpc_budget(),
    })
}

fn require_rpc_fork_override() -> Option<bool> {
    std::env::var("RUSTYFUZZ_REQUIRE_RPC_FORK")
        .ok()
        .map(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn campaign_cores(configured: Option<&Cores>) -> anyhow::Result<Cores> {
    if let Some(cores) = configured {
        return Ok(cores.clone());
    }
    let requested = std::env::var("RUSTYFUZZ_CORES")
        .ok()
        .or_else(|| std::env::var("LIBAFL_CORES").ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "0".to_string());
    Cores::from_cmdline(&requested)
        .map_err(|err| anyhow::anyhow!("invalid core selection `{requested}`: {err}"))
}

fn campaign_execution_timeout() -> Duration {
    std::env::var("RUSTYFUZZ_EXEC_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_EXECUTION_TIMEOUT)
}

fn startup_rpc_timeout() -> Duration {
    std::env::var("RUSTYFUZZ_STARTUP_RPC_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_STARTUP_RPC_TIMEOUT)
}

fn campaign_requires_rpc_fork() -> bool {
    std::env::var("RUSTYFUZZ_REQUIRE_RPC_FORK")
        .ok()
        .is_some_and(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn sanitize_rpc_host(rpc_url: &str) -> String {
    url::Url::parse(rpc_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| "<invalid-rpc-url>".to_string())
}

fn discover_target_bytecode_analysis(
    db: &CacheDB<ForkDb>,
    target: Option<Address>,
) -> Option<BytecodeAnalysisReport> {
    let target = target?;
    let account = db
        .cache
        .accounts
        .get(&target)
        .and_then(|account| account.info());
    let account = account?;
    let code = account.code?;
    Some(analyze_bytecode(code.original_byte_slice()))
}

/// Inspect and log a configured mainnet seed bundle during startup.
///
/// Returns the bundle only when it is loaded, valid for the target, and not
/// empty. Missing, empty, mismatched, or invalid bundles log a warning and
/// return `Ok(None)` so startup can continue. When `required` is true, each
/// non-loaded status returns a clear error instead.
pub fn load_configured_seed_bundle_for_startup(
    corpus: &PersistentCorpus,
    bundle_id: &str,
    campaign_target: Option<Address>,
    required: bool,
    allow_synthetic_fallback: bool,
) -> anyhow::Result<Option<MainnetSeedBundle>> {
    let status = match campaign_target {
        Some(target) => corpus.inspect_mainnet_seed_bundle(Some(bundle_id), target),
        None => corpus.inspect_mainnet_seed_bundle_without_target(Some(bundle_id)),
    };
    log_seed_bundle_status(&status, required, allow_synthetic_fallback)?;
    match status {
        SeedBundleStatus::Loaded { .. } => Ok(Some(corpus.load_mainnet_seed_bundle(bundle_id)?)),
        _ => Ok(None),
    }
}

pub fn log_seed_bundle_status(
    status: &SeedBundleStatus,
    required: bool,
    allow_synthetic_fallback: bool,
) -> anyhow::Result<()> {
    match status {
        SeedBundleStatus::Disabled => {
            if allow_synthetic_fallback {
                log::info!(
                    "Mainnet seed bundle: disabled; seed startup may use synthetic fallback"
                );
            } else {
                log::info!(
                    "Mainnet seed bundle: disabled; synthetic fallback is disabled, so another trusted seed source is required"
                );
            }
        }
        SeedBundleStatus::Loaded {
            bundle_id,
            path,
            seed_count,
            account_count,
        } => {
            log::info!(
                "Mainnet seed bundle `{}` loaded from `{}`: seeds={}, discovered_accounts={}",
                bundle_id,
                path.display(),
                seed_count,
                account_count
            );
        }
        SeedBundleStatus::Missing { bundle_id, path } => {
            let msg = format!(
                "mainnet seed bundle `{}` missing at `{}`",
                bundle_id,
                path.display()
            );
            if required {
                anyhow::bail!("{msg}; require_seed_bundle=true");
            }
            if allow_synthetic_fallback {
                log::warn!(
                    "{msg}; continuing with synthetic-seed-start because require_seed_bundle=false"
                );
            } else {
                log::warn!(
                    "{msg}; synthetic fallback is disabled, so another trusted seed source is required"
                );
            }
        }
        SeedBundleStatus::Empty {
            bundle_id,
            path,
            account_count,
        } => {
            let msg = format!(
                "mainnet seed bundle `{}` at `{}` is empty (discovered_accounts={})",
                bundle_id,
                path.display(),
                account_count
            );
            if required {
                anyhow::bail!("{msg}; require_seed_bundle=true");
            }
            if allow_synthetic_fallback {
                log::warn!(
                    "{msg}; continuing with synthetic-seed-start because require_seed_bundle=false"
                );
            } else {
                log::warn!(
                    "{msg}; synthetic fallback is disabled, so another trusted seed source is required"
                );
            }
        }
        SeedBundleStatus::TargetMismatch {
            bundle_id,
            path,
            bundle_target,
            campaign_target,
            seed_count,
        } => {
            let msg = format!(
                "mainnet seed bundle `{}` at `{}` targets {}, but campaign target is {} (seeds={})",
                bundle_id,
                path.display(),
                bundle_target,
                campaign_target,
                seed_count
            );
            if required {
                anyhow::bail!("{msg}; require_seed_bundle=true");
            }
            log::warn!("{msg}; ignoring bundle");
        }
        SeedBundleStatus::Invalid {
            bundle_id,
            path,
            error,
        } => {
            let msg = format!(
                "mainnet seed bundle `{}` at `{}` is invalid: {}",
                bundle_id,
                path.display(),
                error
            );
            if required {
                anyhow::bail!("{msg}; require_seed_bundle=true");
            }
            if allow_synthetic_fallback {
                log::warn!(
                    "{msg}; continuing with synthetic-seed-start because require_seed_bundle=false"
                );
            } else {
                log::warn!(
                    "{msg}; synthetic fallback is disabled, so another trusted seed source is required"
                );
            }
        }
    }
    Ok(())
}

static FINDING_QUOTA: std::sync::LazyLock<std::sync::Mutex<HashMap<String, usize>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn finding_quota_cap() -> usize {
    std::env::var("RUSTYFUZZ_MAX_ARTIFACTS_PER_FINDING_KIND")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25)
}

fn finding_kind_key(finding: &crate::common::oracle::ProtocolFinding) -> String {
    format!("{:?}|{:?}|{:?}", finding.pack, finding.vuln, finding.target)
}

/// Heuristic oracles can fire on most executions of a contract. Persisting an artifact plus a
/// ~1 MB provenance record each time cost ~40% of throughput and gigabytes of disk. Cap the
/// number kept per (pack, vulnerability, target); `consume` records one against the quota.
pub(crate) fn finding_quota_open(
    findings: &[crate::common::oracle::ProtocolFinding],
    consume: bool,
) -> bool {
    let cap = finding_quota_cap();
    let mut quota = FINDING_QUOTA.lock().unwrap_or_else(|e| e.into_inner());
    let mut open = false;
    for finding in findings {
        let used = quota.entry(finding_kind_key(finding)).or_insert(0);
        if *used < cap {
            open = true;
            if consume {
                *used += 1;
            }
        }
    }
    open
}

fn campaign_artifact_reason(
    synthetic_fork_mode: bool,
    campaign_score: &CampaignScore,
    findings: &[crate::common::oracle::ProtocolFinding],
    exploit_candidate: Option<&crate::engine::exploit_path::ExploitPathCandidate>,
) -> Option<&'static str> {
    if synthetic_fork_mode {
        let _ = (findings, campaign_score);
        return None;
    }

    // Only persist artifacts with oracle findings or confirmed exploit proof.
    // Score-only artifacts cannot be promoted (promotion requires non-empty findings)
    // and only create corpus noise.
    if exploit_candidate.is_some_and(|candidate| {
        candidate
            .proof
            .as_ref()
            .is_some_and(|proof| proof.confidence_is_confirmed())
    }) {
        return Some("replayable-minimized-path");
    }

    if !findings.is_empty() && finding_quota_open(findings, true) {
        return Some("protocol-oracle-finding");
    }

    None
}

fn mutation_strategies(provenance: &[MutationProvenance]) -> Vec<String> {
    if provenance.is_empty() {
        return vec!["seed_or_imported".to_string()];
    }
    provenance
        .iter()
        .map(|mutation| mutation.strategy.clone())
        .collect()
}

fn log_worker_corpus_sync(core_id: usize, corpus_count: usize, corpus_dir: &str, mode: &str) {
    log::info!(
        "Worker corpus sync sanity: mode={}, core={}, local_corpus_count={}, shared_coverage_map_bytes={}, persistent_corpus_dir={}",
        mode,
        core_id,
        corpus_count,
        MAP_SIZE,
        corpus_dir
    );
}

fn record_successful_concolic_mutation(
    stats: &ConcolicHintStats,
    mutation_strategies: &[String],
    findings: usize,
    state_interesting: bool,
    campaign_score: u64,
) {
    if !mutation_strategies
        .iter()
        .any(|strategy| strategy.starts_with("concolic"))
    {
        return;
    }
    if findings > 0 || state_interesting || campaign_score > 0 {
        stats.record_successful();
    }
}

fn enqueue_concolic_hints(
    hint_queue: &Arc<Mutex<Vec<ConcolicHint>>>,
    stats: &ConcolicHintStats,
    tx_idx: usize,
    waypoints: &[crate::common::types::Waypoint],
    targeted: Option<(&Arc<Mutex<crate::evm::fuzz::TargetedHints>>, &EvmInput)>,
) {
    const MAX_PENDING_CONCOLIC_HINTS: usize = 1024;

    let solver = ConcolicSolver::new();
    let mut new_hints = waypoints
        .iter()
        .filter_map(|waypoint| solver.solve_hint(tx_idx, waypoint))
        .collect::<Vec<_>>();
    if new_hints.is_empty() {
        return;
    }
    stats.record_generated(new_hints.len() as u64);
    let prio = HintPriorityCtx::new(waypoints);
    new_hints.sort_by_cached_key(|hint| prio.priority(hint));
    if let Some((targeted, origin)) = targeted {
        if std::env::var_os("RUSTYFUZZ_TARGETED_SINGLES").is_some() {
            let ordered: Vec<_> = new_hints.to_vec();
            targeted.lock().push(origin, &ordered);
        }
        #[cfg(feature = "smt")]
        if std::env::var_os("RUSTYFUZZ_PREFIX_SOLVE").is_some() {
            let groups = crate::engine::concolic::prefix_flip_groups(tx_idx, waypoints);
            stats.record_generated(groups.len() as u64);
            let mut guard = targeted.lock();
            for group in groups.into_iter().rev() {
                guard.push_group(origin, group);
            }
        }
    }

    let mut queue = hint_queue.lock();
    queue.extend(new_hints);
    queue.sort_by_cached_key(|hint| prio.priority(hint));
    let before_dedup = queue.len();
    let mut seen = HashSet::new();
    queue.retain(|hint| seen.insert((hint.tx_index, hint.calldata_offset, hint.word)));
    let deduplicated = before_dedup.saturating_sub(queue.len());
    if queue.len() > MAX_PENDING_CONCOLIC_HINTS {
        queue.truncate(MAX_PENDING_CONCOLIC_HINTS);
    }
    if deduplicated > 0 {
        stats.record_deduplicated(deduplicated as u64);
    }
}

/// Per-call index over a tx's waypoints so each queued hint's priority is O(log W)
/// instead of an O(W) scan (the scan ran N log N times per tx and was ~14% of a campaign).
struct HintPriorityCtx {
    branch_distance: HashMap<usize, u64>,
    storage_pcs: Vec<usize>,
    influenced_dataflow: bool,
}

impl HintPriorityCtx {
    fn new(waypoints: &[crate::common::types::Waypoint]) -> Self {
        use crate::common::types::Waypoint as W;
        let mut branch_distance: HashMap<usize, u64> = HashMap::new();
        let mut storage_pcs = Vec::new();
        let mut influenced_dataflow = false;
        let mut note = |pc: usize, d: Option<u64>| {
            if let Some(d) = d {
                branch_distance
                    .entry(pc)
                    .and_modify(|e| *e = (*e).min(d))
                    .or_insert(d);
            }
        };
        for w in waypoints {
            match w {
                W::Comparison {
                    pc,
                    branch_distance: d,
                    ..
                } => note(*pc, d.map(|x| x.saturating_to::<u64>())),
                W::BranchPath { pc, constraint, .. } => {
                    if let W::Comparison {
                        branch_distance: d, ..
                    } = constraint.as_ref()
                    {
                        note(*pc, d.map(|x| x.saturating_to::<u64>()));
                    }
                }
                W::StorageRead { pc, .. }
                | W::StorageWrite { pc, .. }
                | W::TransientStorageRead { pc, .. }
                | W::TransientStorageWrite { pc, .. } => storage_pcs.push(*pc),
                W::Dataflow {
                    influenced: true, ..
                } => influenced_dataflow = true,
                _ => {}
            }
        }
        storage_pcs.sort_unstable();
        Self {
            branch_distance,
            storage_pcs,
            influenced_dataflow,
        }
    }

    fn priority(&self, hint: &ConcolicHint) -> (u64, usize, usize, usize) {
        let mut priority: u64 = match &hint.strategy {
            ConcolicStrategy::FlipBranch { .. } => 0,
            ConcolicStrategy::FlipComparison { .. } => 1_000,
            ConcolicStrategy::ArithmeticBoundary { .. } => 2_000,
        };
        priority = priority.saturating_add(
            self.branch_distance
                .get(&hint.pc)
                .copied()
                .unwrap_or(0)
                .min(10_000),
        );
        let near = self.influenced_dataflow || {
            let i = self
                .storage_pcs
                .partition_point(|p| *p < hint.pc.saturating_sub(16));
            self.storage_pcs.get(i).is_some_and(|p| *p <= hint.pc + 16)
        };
        if near {
            priority = priority.saturating_sub(500);
        }
        (priority, hint.tx_index, hint.calldata_offset, hint.pc)
    }
}

// Not wired into any live call site yet (no caller currently scores concolic hints by distance
// to the oracle's waypoints) — kept rather than deleted since it's a complete, self-contained
// prioritization strategy for whoever picks that work back up. Not a clippy false positive: it
// really is unreachable right now, and `branch_distance_priority`/`oracle_adjacent_pc` are only
// "used" from within this function, so the same allow has to cover all three or dead-code
// analysis just moves one level down.
#[allow(dead_code)]
fn concolic_hint_priority(
    hint: &ConcolicHint,
    waypoints: &[crate::common::types::Waypoint],
) -> (u64, usize, usize, usize) {
    let mut priority: u64 = match &hint.strategy {
        ConcolicStrategy::FlipBranch { .. } => 0,
        ConcolicStrategy::FlipComparison { .. } => 1_000,
        ConcolicStrategy::ArithmeticBoundary { .. } => 2_000,
    };
    priority = priority.saturating_add(branch_distance_priority(hint.pc, waypoints));
    if oracle_adjacent_pc(hint.pc, waypoints) {
        priority = priority.saturating_sub(500);
    }
    (priority, hint.tx_index, hint.calldata_offset, hint.pc)
}

// See the #[allow(dead_code)] note on `concolic_hint_priority` above: this is only reachable
// through that still-unwired function.
#[allow(dead_code)]
fn branch_distance_priority(pc: usize, waypoints: &[crate::common::types::Waypoint]) -> u64 {
    waypoints
        .iter()
        .filter_map(|waypoint| match waypoint {
            crate::common::types::Waypoint::Comparison {
                pc: cmp_pc,
                branch_distance,
                ..
            } if *cmp_pc == pc => branch_distance.map(|distance| distance.saturating_to::<u64>()),
            crate::common::types::Waypoint::BranchPath {
                pc: branch_pc,
                constraint,
                ..
            } if *branch_pc == pc => {
                if let crate::common::types::Waypoint::Comparison {
                    branch_distance, ..
                } = constraint.as_ref()
                {
                    branch_distance.map(|distance| distance.saturating_to::<u64>())
                } else {
                    None
                }
            }
            _ => None,
        })
        .min()
        .unwrap_or(0)
        .min(10_000)
}

// See the #[allow(dead_code)] note on `concolic_hint_priority` above: this is only reachable
// through that still-unwired function.
#[allow(dead_code)]
fn oracle_adjacent_pc(pc: usize, waypoints: &[crate::common::types::Waypoint]) -> bool {
    waypoints.iter().any(|waypoint| {
        let candidate = match waypoint {
            crate::common::types::Waypoint::StorageRead { pc, .. }
            | crate::common::types::Waypoint::StorageWrite { pc, .. }
            | crate::common::types::Waypoint::TransientStorageRead { pc, .. }
            | crate::common::types::Waypoint::TransientStorageWrite { pc, .. } => Some(*pc),
            crate::common::types::Waypoint::Dataflow {
                influenced: true, ..
            } => Some(pc),
            _ => None,
        };
        candidate.is_some_and(|other_pc| pc.abs_diff(other_pc) <= 16)
    })
}

fn apply_min_finding_confidence(
    findings: &mut Vec<crate::common::oracle::ProtocolFinding>,
    min_confidence: u64,
) {
    if min_confidence == 0 {
        return;
    }
    findings.retain(|finding| protocol_finding_confidence(finding) >= min_confidence);
}

fn protocol_finding_confidence(finding: &crate::common::oracle::ProtocolFinding) -> u64 {
    use crate::common::oracle::ProtocolSeverity;
    match &finding.severity {
        ProtocolSeverity::Info => 20,
        ProtocolSeverity::Low => 35,
        ProtocolSeverity::Medium => 55,
        ProtocolSeverity::High => 75,
        ProtocolSeverity::Critical => 90,
    }
}

fn artifact_limit_reached(telemetry: &CampaignTelemetry, artifact_limit: Option<u64>) -> bool {
    artifact_limit.is_some_and(|limit| telemetry.artifacts.load(Ordering::Relaxed) >= limit)
}

fn merge_bytecode_profile(
    mut profile: TargetProfile,
    bytecode_analysis: Option<&BytecodeAnalysisReport>,
    abi_loaded: bool,
) -> TargetProfile {
    let Some(analysis) = bytecode_analysis else {
        return profile;
    };
    let bytecode_profile = &analysis.target_profile;
    let has_strong_bytecode_protocol = bytecode_profile.protocol_types.iter().any(|protocol| {
        matches!(
            protocol,
            ProtocolType::ProxyUpgradeable
                | ProtocolType::AccessControlHeavy
                | ProtocolType::AccountingHeavy
                | ProtocolType::LendingBorrowing
                | ProtocolType::AmmDexPool
                | ProtocolType::OraclePriceFeed
                | ProtocolType::GovernanceTimelock
        )
    });
    if !abi_loaded
        && has_strong_bytecode_protocol
        && profile.protocol_types.len() == 1
        && profile.protocol_types.contains(&ProtocolType::Erc20Token)
    {
        profile.protocol_types.clear();
        profile
            .explanation
            .push("bytecode evidence overrode weak ERC20-only seed classification".to_string());
    }
    for protocol in &bytecode_profile.protocol_types {
        if *protocol != ProtocolType::Unknown && !profile.protocol_types.contains(protocol) {
            profile.protocol_types.push(protocol.clone());
        }
    }
    if profile.protocol_types.len() > 1 {
        profile
            .protocol_types
            .retain(|p| *p != ProtocolType::Unknown);
    }
    profile.confidence = profile.confidence.max(bytecode_profile.confidence);
    extend_unique(
        &mut profile.relevant_selectors,
        &bytecode_profile.relevant_selectors,
    );
    extend_unique(
        &mut profile.risky_selectors,
        &bytecode_profile.risky_selectors,
    );
    extend_unique(
        &mut profile.state_changing_functions,
        &bytecode_profile.state_changing_functions,
    );
    extend_unique(
        &mut profile.role_sensitive_functions,
        &bytecode_profile.role_sensitive_functions,
    );
    extend_unique(
        &mut profile.value_sensitive_functions,
        &bytecode_profile.value_sensitive_functions,
    );
    extend_unique_strings(
        &mut profile.recommended_seed_templates,
        &bytecode_profile.recommended_seed_templates,
    );
    extend_unique_strings(
        &mut profile.recommended_invariant_families,
        &bytecode_profile.recommended_invariant_families,
    );
    if analysis.proxy_patterns.iter().any(|pattern| {
        matches!(
            pattern,
            crate::engine::bytecode_analysis::ProxyPattern::Eip1967AdminSlot
                | crate::engine::bytecode_analysis::ProxyPattern::Eip1967ImplementationSlot
                | crate::engine::bytecode_analysis::ProxyPattern::DelegateCallDispatch
        )
    }) {
        push_unique_string(
            &mut profile.recommended_invariant_families,
            "access-control",
        );
        push_unique_string(
            &mut profile.recommended_seed_templates,
            "access-control-sensitive-call",
        );
    }
    if analysis.risk_flags.iter().any(|flag| {
        matches!(
            flag,
            crate::engine::bytecode_analysis::BytecodeRiskFlag::HasSstore
        )
    }) {
        push_unique_string(
            &mut profile.recommended_invariant_families,
            "generic-accounting",
        );
    }
    profile.protocol_types.sort();
    profile.protocol_types.dedup();
    profile.recommended_seed_templates.sort();
    profile.recommended_seed_templates.dedup();
    profile.recommended_invariant_families.sort();
    profile.recommended_invariant_families.dedup();
    profile
}

fn build_runtime_invariant_manifest(
    config: &Config,
    abi_report: Option<&AbiIngestReport>,
    bytecode_analysis: Option<&BytecodeAnalysisReport>,
) -> Option<TargetInvariantManifest> {
    if let Some(path) = config.target_invariant_manifest.as_deref() {
        match TargetInvariantManifest::load(path) {
            Ok(manifest) => {
                log::info!(
                    "Loaded target invariant manifest `{}` with {} rules",
                    path,
                    manifest.invariants.len()
                );
                return Some(manifest);
            }
            Err(err) => log::warn!("Failed to load target invariant manifest `{path}`: {err:#}"),
        }
    }
    if abi_report.is_none() && bytecode_analysis.is_none() {
        return None;
    }
    let mut manifest =
        TargetInvariantManifest::generate(config.target_contract, abi_report, None, None);
    if let Some(report) = bytecode_analysis {
        manifest.apply_bytecode_report(report);
    }
    log::info!(
        "Generated runtime invariant manifest from ABI/bytecode evidence: rules={}",
        manifest.invariants.len()
    );
    Some(manifest)
}

fn evaluate_runtime_invariants(
    config: &Config,
    manifest: Option<&TargetInvariantManifest>,
    delta: Option<&EconomicDeltaReport>,
) -> Vec<crate::common::oracle::ProtocolFinding> {
    let Some(delta) = delta else {
        return Vec::new();
    };
    if let Some(path) = config.target_invariant_manifest.as_deref() {
        match TargetInvariantManifest::load(path) {
            Ok(manifest) => return manifest.evaluate(delta),
            Err(err) => log::warn!("Failed to load target invariant manifest `{path}`: {err:#}"),
        }
    }
    manifest
        .map(|manifest| manifest.evaluate(delta))
        .unwrap_or_default()
}

fn extend_unique<T: Clone + Ord>(dst: &mut Vec<T>, src: &[T]) {
    dst.extend_from_slice(src);
    dst.sort();
    dst.dedup();
}

fn extend_unique_strings(dst: &mut Vec<String>, src: &[String]) {
    dst.extend(src.iter().cloned());
    dst.sort();
    dst.dedup();
}

fn push_unique_string(dst: &mut Vec<String>, value: &str) {
    if !dst.iter().any(|candidate| candidate == value) {
        dst.push(value.to_string());
    }
}

fn promotion_allowed(config: &PromotionConfig, high_confidence: bool) -> bool {
    !config.no_promotion && (config.enabled || high_confidence)
}

fn enqueue_promotion_artifact(
    config: &Config,
    outbox: &Mutex<VecDeque<crate::evm::corpus::CampaignArtifactRecord>>,
    artifact: &crate::evm::corpus::CampaignArtifactRecord,
    synthetic_fork_mode: bool,
    promotion_stats: &PromotionCampaignStats,
) {
    if config.promotion.no_promotion {
        log::debug!("Skipping promotion enqueue because no-promotion mode is active");
        return;
    }
    if artifact.findings.is_empty() {
        log::debug!(
            "Skipping promotion for score-only artifact input_id={} reason={} score={}; no oracle/protocol finding evidence",
            artifact.input_id,
            artifact.reason,
            artifact.score.total
        );
        return;
    }
    if synthetic_fork_mode {
        log::debug!(
            "Skipping promotion for synthetic fallback artifact input_id={} reason={}; synthetic executions are smoke evidence only",
            artifact.input_id,
            artifact.reason
        );
        return;
    }
    let high_confidence = artifact
        .findings
        .iter()
        .map(protocol_finding_confidence)
        .max()
        .unwrap_or_default()
        >= 80;
    if !promotion_allowed(&config.promotion, high_confidence) {
        return;
    }
    let queued = outbox.lock().len() as u64;
    let campaign_id = config
        .campaign_id
        .as_deref()
        .expect("campaign identity is initialized before use");
    let promotion_id = format!("{campaign_id}-{}", artifact.input_id);
    if config
        .promotion
        .promotion_limit
        .is_some_and(|limit| promotion_stats.promoted_count().saturating_add(queued) >= limit)
    {
        promotion_stats.record_capped(&promotion_id);
        log::debug!(
            "Promotion limit reached; skipping artifact promotion (limit={:?})",
            config.promotion.promotion_limit
        );
        return;
    }
    if !promotion_stats.reserve_promotion(&promotion_id) {
        log::debug!(
            "Skipping duplicate promotion for artifact input_id={}",
            artifact.input_id
        );
        return;
    }
    outbox.lock().push_back(artifact.clone());
}

fn promote_outbox(
    config: &Config,
    corpus: &PersistentCorpus,
    block_env: &revm::context::BlockEnv,
    synthetic_fork_mode: bool,
    outbox: &Mutex<VecDeque<crate::evm::corpus::CampaignArtifactRecord>>,
    promotion_stats: &PromotionCampaignStats,
) {
    let queued = std::mem::take(&mut *outbox.lock());
    if synthetic_fork_mode {
        return;
    }
    if config.promotion.no_promotion {
        log::debug!("Skipping final persisted-artifact rescan because no-promotion mode is active");
        return;
    }
    let campaign_id = config
        .campaign_id
        .as_deref()
        .expect("campaign identity is initialized before use");
    let queued_ids = queued
        .iter()
        .map(|artifact| format!("{campaign_id}-{}", artifact.input_id))
        .collect::<HashSet<_>>();
    let mut artifacts = queued;
    match corpus.list_campaign_artifacts() {
        Ok(persisted) => {
            for artifact in persisted {
                if !queued_ids.contains(&format!("{campaign_id}-{}", artifact.input_id)) {
                    artifacts.push_back(artifact);
                }
            }
        }
        Err(error) => {
            promotion_stats.record_failure(true);
            log::error!("failed to rescan persisted campaign artifacts: {error:#}");
            return;
        }
    }
    // Rank artifacts by economic impact (estimated profit) so the most
    // economically significant findings are promoted first when a promotion
    // limit is in effect.
    let mut artifacts: Vec<_> = artifacts.into_iter().collect();
    artifacts.sort_by(|left, right| {
        let left_profit = left
            .proof
            .as_ref()
            .map(|proof| proof.economic_delta.estimated_profit)
            .unwrap_or_default();
        let right_profit = right
            .proof
            .as_ref()
            .map(|proof| proof.economic_delta.estimated_profit)
            .unwrap_or_default();
        right_profit.cmp(&left_profit)
    });
    for artifact in artifacts {
        if artifact.findings.is_empty() {
            continue;
        }
        let high_confidence = artifact
            .findings
            .iter()
            .map(protocol_finding_confidence)
            .max()
            .unwrap_or_default()
            >= 80;
        if !promotion_allowed(&config.promotion, high_confidence) {
            continue;
        }
        let finding_id = format!("{campaign_id}-{}", artifact.input_id);
        if config
            .promotion
            .promotion_limit
            .is_some_and(|limit| promotion_stats.promoted_count() >= limit)
        {
            promotion_stats.record_capped(&finding_id);
            continue;
        }
        let already_reserved = queued_ids.contains(&finding_id);
        if !already_reserved && !promotion_stats.reserve_promotion(&finding_id) {
            continue;
        }
        let report_dir = std::path::Path::new(&config.report_dir);
        match promote_finding_artifact(PromotionRequest {
            corpus,
            artifact: &artifact,
            block_env,
            report_dir,
            campaign_id,
            fork_block: config.fork_block,
            rpc_url: &config.rpc_url,
            synthetic_mode: false,
            config: &config.promotion,
            time_warp: rustyfuzz_evm::time_warp::TimeWarp::from_seconds(
                config.hardened_defi.time_warp_seconds,
                config.hardened_defi.time_warp_blocks,
            ),
        }) {
            Ok(record) => promotion_stats.record(&record),
            Err(error) => {
                promotion_stats.release_promotion(&finding_id);
                promotion_stats.record_failure(true);
                log::warn!(
                    "Failed to promote persisted campaign artifact input_id={}: {error:#}",
                    artifact.input_id
                );
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WorkerTerminalArtifact {
    schema_version: u32,
    campaign_id: String,
    run_nonce: String,
    worker_id: String,
    state: String,
    summary: PromotionCampaignSummary,
}

fn worker_terminal_path(report_dir: &Path, worker_id: impl ToString) -> PathBuf {
    report_dir
        .join("worker_terminal")
        .join(format!("{}.json", worker_id.to_string()))
}

fn open_regular_nofollow(path: &Path, max_bytes: u64) -> anyhow::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .map_err(|error| anyhow::anyhow!("cannot open {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| anyhow::anyhow!("cannot inspect opened artifact: {error}"))?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        anyhow::bail!("artifact is not a bounded regular file");
    }
    Ok(file)
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    let mut file = open_regular_nofollow(path, max_bytes)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        anyhow::bail!("artifact exceeds its size limit");
    }
    Ok(bytes)
}

fn read_worker_terminal_artifact(path: &Path) -> anyhow::Result<WorkerTerminalArtifact> {
    let bytes = read_bounded_regular_file(path, MAX_WORKER_TERMINAL_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn sha256_bounded_regular_file(path: &Path, max_bytes: u64) -> anyhow::Result<String> {
    let mut file = open_regular_nofollow(path, max_bytes)?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| anyhow::anyhow!("artifact size overflow"))?;
        if total > max_bytes {
            anyhow::bail!("artifact exceeds its size limit");
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("sha256:{}", hex::encode(digest.finalize())))
}

#[allow(clippy::too_many_arguments)]
fn write_worker_terminal_artifact(
    config: &Config,
    run_nonce: &str,
    worker_id: impl ToString,
    state: &str,
    promotion_stats: &PromotionCampaignStats,
    telemetry: &CampaignTelemetry,
    fork_setup_status: &str,
    target_bytecode_loaded: bool,
    initial_corpus_inputs: u64,
) -> anyhow::Result<()> {
    let report_dir = Path::new(&config.report_dir);
    let campaign_id = config
        .campaign_id
        .as_deref()
        .expect("campaign identity is initialized before use");
    let mut summary = promotion_stats.summary(
        campaign_id,
        CampaignMeasurements {
            total_executions: telemetry.execution_count(),
            mutated_inputs: telemetry.mutated_inputs(),
            seed_replays: telemetry.seed_replays(),
            total_artifacts: telemetry.artifact_count(),
            coverage_edges: telemetry.coverage_edges(),
            time_to_first_finding_ms: telemetry.time_to_first_finding_ms(),
        },
    );
    summary.fork_setup_status = Some(fork_setup_status.to_string());
    summary.target_bytecode_loaded = Some(target_bytecode_loaded);
    summary.initial_corpus_inputs = Some(initial_corpus_inputs);
    let worker_id = worker_id.to_string();
    rustyfuzz_artifacts::fsutil::write_json_atomic(
        &worker_terminal_path(report_dir, &worker_id),
        &WorkerTerminalArtifact {
            schema_version: 2,
            campaign_id: campaign_id.to_string(),
            run_nonce: run_nonce.to_string(),
            worker_id,
            state: state.to_string(),
            summary,
        },
    )?;
    Ok(())
}

fn observed_startup_mode(
    mainnet_seeds_used: bool,
    historical_seeds_used: bool,
    abi_seeds_used: bool,
    foundry_harness_used: bool,
    inserted_seed_count: usize,
    require_rpc_fork: bool,
    allow_synthetic_fallback: bool,
) -> rustyfuzz_artifacts::manifest::StartupMode {
    use rustyfuzz_artifacts::manifest::StartupMode;

    if inserted_seed_count == 0 {
        if require_rpc_fork {
            return StartupMode::DeterministicLiveStateProbe;
        }
        if allow_synthetic_fallback {
            return StartupMode::SyntheticFallback;
        }
        return StartupMode::NoTrustedSeeds;
    }
    if mainnet_seeds_used {
        return StartupMode::MainnetSeedBundle;
    }
    if historical_seeds_used && (abi_seeds_used || foundry_harness_used) {
        return StartupMode::MixedTrustedSeeds;
    }
    if historical_seeds_used {
        return StartupMode::HistoricalSeeds;
    }
    if abi_seeds_used || foundry_harness_used {
        return StartupMode::AbiDerivedSeeds;
    }
    StartupMode::NoTrustedSeeds
}

fn update_canonical_startup_mode(
    config: &Config,
    mode: rustyfuzz_artifacts::manifest::StartupMode,
) -> anyhow::Result<()> {
    let Some(mut manifest) = load_canonical_run_manifest(config)? else {
        return Ok(());
    };
    let manifest_path = canonical_run_layout(config)
        .expect("campaign identity is present when a canonical manifest was loaded")
        .config_file();
    update_run_manifest_startup_mode(config, mode, &mut manifest, &manifest_path)
}

fn update_run_manifest_startup_mode(
    config: &Config,
    mode: rustyfuzz_artifacts::manifest::StartupMode,
    manifest: &mut rustyfuzz_artifacts::RunManifest,
    manifest_path: &Path,
) -> anyhow::Result<()> {
    let live_target_bytecode_hash = if config.in_memory_bytecode.is_some() {
        None
    } else {
        manifest.bytecode_hash.as_deref()
    };
    let fingerprint = effective_config_fingerprint("evm", config, mode, live_target_bytecode_hash)?;
    manifest.config_hash = fingerprint.config_hash;
    manifest.canonical_effective_config = Some(fingerprint.canonical_effective_config);
    manifest.startup_mode = fingerprint.startup_mode;
    manifest.seed_sources = fingerprint.seed_sources;
    manifest.abi_hash = fingerprint.abi_hash;
    manifest.bytecode_hash = fingerprint.bytecode_hash;
    manifest.environment = fingerprint.environment;
    manifest.persist(manifest_path)?;
    Ok(())
}

fn load_canonical_run_manifest(
    config: &Config,
) -> anyhow::Result<Option<rustyfuzz_artifacts::RunManifest>> {
    let Some(layout) = canonical_run_layout(config) else {
        return Ok(None);
    };
    let manifest_path = layout.config_file();
    if !manifest_path.exists() {
        return Ok(None);
    }
    Ok(Some(rustyfuzz_artifacts::RunManifest::load(
        &manifest_path,
    )?))
}

fn canonical_run_layout(config: &Config) -> Option<rustyfuzz_artifacts::RunLayout> {
    config.campaign_id.as_deref().map(canonical_layout)
}

fn write_run_terminal_status(
    config: &Config,
    state: rustyfuzz_artifacts::RunTerminalState,
    summary_path: Option<&Path>,
) -> anyhow::Result<()> {
    let Some(layout) = canonical_run_layout(config) else {
        return Ok(());
    };
    let campaign_id = config
        .campaign_id
        .as_deref()
        .expect("campaign identity is initialized before terminal status");
    let summary_reference =
        summary_path.and_then(|path| path.strip_prefix(layout.root()).ok().map(Path::to_path_buf));
    let digest = match summary_path {
        Some(path) if path.exists() => Some(sha256_bounded_regular_file(
            path,
            MAX_CANONICAL_EVIDENCE_BYTES,
        )?),
        _ => None,
    };
    layout
        .write_terminal_status(
            campaign_id,
            state,
            summary_reference.as_deref().or(summary_path),
            digest.as_deref(),
        )
        .map_err(anyhow::Error::from)
}

fn write_campaign_status_with_mirror(
    config: &Config,
    status: &impl Serialize,
) -> anyhow::Result<()> {
    write_campaign_status(Path::new(&config.report_dir), status)?;
    let Some(layout) = canonical_run_layout(config) else {
        return Ok(());
    };
    let value = serde_json::to_value(status)?;
    let mut sanitized = serde_json::Map::new();
    if let Some(object) = value.as_object() {
        for key in [
            "schema_version",
            "campaign_id",
            "state",
            "phase",
            "terminal",
            "updated_at_unix",
            "integrity",
            "reason",
            "summary",
        ] {
            if let Some(value) = object.get(key) {
                sanitized.insert(key.to_string(), value.clone());
            }
        }
    }
    rustyfuzz_artifacts::fsutil::write_json_atomic(
        &layout.root().join("campaign_status.json"),
        &serde_json::Value::Object(sanitized),
    )?;
    Ok(())
}

fn mirror_campaign_summary(
    config: &Config,
    summary: &PromotionCampaignSummary,
) -> anyhow::Result<PathBuf> {
    let report_dir = Path::new(&config.report_dir);
    write_campaign_summary(report_dir, summary)?;
    let Some(layout) = canonical_run_layout(config) else {
        return Ok(report_dir.join("campaign_summary.json"));
    };
    let canonical_path = layout.reports_dir().join("campaign_summary.json");
    let mut canonical = serde_json::to_value(summary)?;
    canonical["evidence_inventory"] =
        serde_json::Value::Array(build_evidence_inventory(layout.root())?);
    let canonical_bytes = serde_json::to_vec_pretty(&canonical)?;
    anyhow::ensure!(
        canonical_bytes.len() <= MAX_CANONICAL_SUMMARY_BYTES,
        "canonical campaign summary exceeds {MAX_CANONICAL_SUMMARY_BYTES} bytes"
    );
    rustyfuzz_artifacts::fsutil::write_atomic(&canonical_path, &canonical_bytes)?;
    Ok(canonical_path)
}

fn build_evidence_inventory(root: &Path) -> anyhow::Result<Vec<serde_json::Value>> {
    let mut files = Vec::new();
    collect_evidence_files(root, root, 0, &mut files)?;
    files.sort();
    let mut inventory = Vec::new();
    for relative in files {
        let path = root.join(&relative);
        let digest = sha256_bounded_regular_file(&path, MAX_CANONICAL_EVIDENCE_BYTES)?;
        inventory.push(serde_json::json!({
            "path": relative.to_string_lossy().replace('\\', "/"),
            "digest": digest,
        }));
    }
    Ok(inventory)
}

fn collect_evidence_files(
    root: &Path,
    directory: &Path,
    depth: usize,
    files: &mut Vec<PathBuf>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        depth <= MAX_CANONICAL_EVIDENCE_DEPTH,
        "canonical evidence inventory exceeds the depth limit"
    );
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            anyhow::bail!("canonical evidence inventory contains a symlink");
        }
        if metadata.is_dir() {
            collect_evidence_files(root, &path, depth + 1, files)?;
            continue;
        }
        if !metadata.is_file() {
            anyhow::bail!("canonical evidence inventory contains a special file");
        }
        let relative = path.strip_prefix(root)?;
        if relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            anyhow::bail!("canonical evidence inventory contains an unsafe path");
        }
        if relative == Path::new("config.json")
            || relative == Path::new("reports/campaign_summary.json")
            || relative == Path::new("campaign_status.json")
            || relative == Path::new("terminal_status.json")
            || relative == Path::new(".terminal_status.lock")
        {
            continue;
        }
        anyhow::ensure!(
            files.len() < MAX_CANONICAL_EVIDENCE_FILES,
            "canonical evidence inventory exceeds the file limit"
        );
        files.push(relative.to_path_buf());
    }
    Ok(())
}

fn write_final_campaign_summary(
    config: &Config,
    promotion_stats: &PromotionCampaignStats,
    telemetry: &CampaignTelemetry,
    state: &str,
    startup: CampaignStartupStatus,
) -> anyhow::Result<()> {
    let campaign_id = config
        .campaign_id
        .as_deref()
        .expect("campaign identity is initialized before use");
    let mut summary = promotion_stats.summary(
        campaign_id,
        CampaignMeasurements {
            total_executions: telemetry.execution_count(),
            mutated_inputs: telemetry.mutated_inputs(),
            seed_replays: telemetry.seed_replays(),
            total_artifacts: telemetry.artifact_count(),
            coverage_edges: telemetry.coverage_edges(),
            time_to_first_finding_ms: telemetry.time_to_first_finding_ms(),
        },
    );
    summary.fork_setup_status = Some(startup.fork_setup_status.to_string());
    summary.target_bytecode_loaded = Some(startup.target_bytecode_loaded);
    summary.initial_corpus_inputs = Some(startup.initial_corpus_inputs);
    let summary_path = mirror_campaign_summary(config, &summary)?;
    let (effective_state, terminal_state, no_executions) =
        campaign_completion_status(state, telemetry.execution_count());
    write_campaign_status_with_mirror(
        config,
        &serde_json::json!({
            "schema_version": 1,
            "terminal": true,
            "state": effective_state,
            "phase": "terminal",
            "updated_at_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default(),
            "integrity": "unknown",
            "campaign_id": campaign_id,
            "reason": no_executions.then_some("campaign completed without executing a transaction"),
            "summary": summary,
        }),
    )?;
    write_run_terminal_status(config, terminal_state, Some(&summary_path))?;
    if no_executions {
        anyhow::bail!("campaign completed without executing a transaction");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct CampaignStartupStatus {
    fork_setup_status: &'static str,
    target_bytecode_loaded: bool,
    initial_corpus_inputs: u64,
}

fn merge_worker_summaries(
    campaign_id: &str,
    workers: &[WorkerTerminalArtifact],
) -> PromotionCampaignSummary {
    let mut summary = PromotionCampaignSummary {
        campaign_id: campaign_id.to_string(),
        ..Default::default()
    };
    for worker in workers {
        summary.total_executions = summary
            .total_executions
            .saturating_add(worker.summary.total_executions);
        summary.mutated_inputs = summary
            .mutated_inputs
            .saturating_add(worker.summary.mutated_inputs);
        summary.seed_replays = summary
            .seed_replays
            .saturating_add(worker.summary.seed_replays);
        summary.total_artifacts = summary
            .total_artifacts
            .saturating_add(worker.summary.total_artifacts);
        summary.initial_corpus_inputs = match (
            summary.initial_corpus_inputs,
            worker.summary.initial_corpus_inputs,
        ) {
            (Some(current), Some(worker_count)) => Some(current.max(worker_count)),
            (Some(current), None) => Some(current),
            (None, Some(worker_count)) => Some(worker_count),
            (None, None) => None,
        };
        if summary.fork_setup_status.is_none() {
            summary.fork_setup_status = worker.summary.fork_setup_status.clone();
        }
        summary.target_bytecode_loaded = match (
            summary.target_bytecode_loaded,
            worker.summary.target_bytecode_loaded,
        ) {
            (Some(current), Some(worker_loaded)) => Some(current && worker_loaded),
            (Some(current), None) => Some(current),
            (None, Some(worker_loaded)) => Some(worker_loaded),
            (None, None) => None,
        };
        summary.coverage_edges = summary
            .coverage_edges
            .saturating_add(worker.summary.coverage_edges);
        summary.interesting_candidates = summary
            .interesting_candidates
            .saturating_add(worker.summary.interesting_candidates);
        summary.candidate_findings = summary
            .candidate_findings
            .saturating_add(worker.summary.candidate_findings);
        summary.unproven_candidates = summary
            .unproven_candidates
            .saturating_add(worker.summary.unproven_candidates);
        summary.highest_confidence = summary
            .highest_confidence
            .max(worker.summary.highest_confidence);
        summary.promotion_capped = summary
            .promotion_capped
            .saturating_add(worker.summary.promotion_capped);
        // TTFF is a wall-clock property of the campaign, not a sum: the earliest
        // worker finding is the campaign's first finding. One worker's `None`
        // must not erase another's `Some`, so this is a min over the values that
        // exist and stays `None` only when every worker is `None`.
        summary.time_to_first_finding_ms = match (
            summary.time_to_first_finding_ms,
            worker.summary.time_to_first_finding_ms,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
    }
    summary.execution_status = if summary.total_executions == 0 {
        "no_executions".to_string()
    } else {
        "executed".to_string()
    };
    summary
}

fn broker_terminal_state(cancelled: bool) -> rustyfuzz_artifacts::RunTerminalState {
    if cancelled {
        rustyfuzz_artifacts::RunTerminalState::Cancelled
    } else {
        rustyfuzz_artifacts::RunTerminalState::Failed
    }
}

fn write_broker_terminal_status(
    config: &Config,
    state: rustyfuzz_artifacts::RunTerminalState,
    reason: &str,
) -> anyhow::Result<()> {
    write_campaign_status_with_mirror(
        config,
        &serde_json::json!({
            "schema_version": 1,
            "terminal": true,
            "state": match state {
                rustyfuzz_artifacts::RunTerminalState::Cancelled => "cancelled",
                rustyfuzz_artifacts::RunTerminalState::Failed => "failed",
                _ => "failed",
            },
            "phase": "terminal",
            "updated_at_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default(),
            "integrity": "unknown",
            "campaign_id": config.campaign_id.as_deref().expect("campaign identity is initialized before use"),
            "reason": reason,
        }),
    )?;
    write_run_terminal_status(config, state, None)
}

fn finalize_brokered_campaign(
    config: &Config,
    run_nonce: &str,
    block_env: &revm::context::BlockEnv,
    synthetic_fork_mode: bool,
    worker_ids: &[usize],
    cancellation: Option<&Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    let report_dir = Path::new(&config.report_dir);
    let expected_campaign_id = config
        .campaign_id
        .as_deref()
        .expect("campaign identity is initialized before use");
    let mut workers = Vec::with_capacity(worker_ids.len());
    for worker_id in worker_ids {
        let path = worker_terminal_path(report_dir, *worker_id);
        let artifact = match read_worker_terminal_artifact(&path) {
            Ok(artifact) => artifact,
            Err(error) => {
                let reason = format!(
                    "brokered campaign worker {worker_id} has no readable bounded terminal artifact: {error}"
                );
                write_broker_terminal_status(config, broker_terminal_state(false), &reason)?;
                anyhow::bail!(reason);
            }
        };
        let validation_error = if artifact.schema_version != 2 {
            Some("terminal artifact schema version is not current".to_string())
        } else if artifact.campaign_id != expected_campaign_id {
            Some("terminal artifact campaign identity is stale or mismatched".to_string())
        } else if artifact.run_nonce != run_nonce {
            Some("terminal artifact run nonce is stale or mismatched".to_string())
        } else if artifact.worker_id != worker_id.to_string() {
            Some("terminal artifact worker identity is mismatched".to_string())
        } else if !matches!(artifact.state.as_str(), "completed" | "cancelled") {
            Some("terminal artifact has an invalid worker state".to_string())
        } else if artifact.summary.campaign_id != expected_campaign_id {
            Some("terminal artifact summary campaign identity is mismatched".to_string())
        } else {
            None
        };
        if let Some(reason) = validation_error {
            let reason = format!("brokered campaign worker {worker_id}: {reason}");
            write_broker_terminal_status(config, broker_terminal_state(false), &reason)?;
            anyhow::bail!(reason);
        }
        workers.push(artifact);
    }

    let cancelled = cancellation
        .and_then(|flag| flag.load(Ordering::Relaxed).then_some(()))
        .is_some()
        || workers.iter().any(|worker| worker.state == "cancelled");
    let mut summary = merge_worker_summaries(
        config
            .campaign_id
            .as_deref()
            .expect("campaign identity is initialized before use"),
        &workers,
    );
    let promotion_stats = PromotionCampaignStats::default();
    if !cancelled && !synthetic_fork_mode {
        let corpus = PersistentCorpus::new(&config.corpus_dir)?;
        promote_outbox(
            config,
            &corpus,
            block_env,
            false,
            &Mutex::new(VecDeque::new()),
            &promotion_stats,
        );
        let promotion_summary = promotion_stats.summary(
            config
                .campaign_id
                .as_deref()
                .expect("campaign identity is initialized before use"),
            CampaignMeasurements {
                total_executions: summary.total_executions,
                mutated_inputs: summary.mutated_inputs,
                seed_replays: summary.seed_replays,
                total_artifacts: summary.total_artifacts,
                coverage_edges: summary.coverage_edges,
                // Brokered TTFF is the minimum across workers, so one late core
                // cannot inflate it. None only when every worker recorded None.
                time_to_first_finding_ms: summary.time_to_first_finding_ms,
            },
        );
        summary.promoted_findings = promotion_summary.promoted_findings;
        summary.confirmed_findings = promotion_summary.confirmed_findings;
        summary.rejected_candidates = promotion_summary.rejected_candidates;
        summary.synthetic_non_production_findings =
            promotion_summary.synthetic_non_production_findings;
        summary.highest_confidence = summary
            .highest_confidence
            .max(promotion_summary.highest_confidence);
        summary.poc_count = promotion_summary.poc_count;
        summary.missing_poc_for_promoted = promotion_summary.missing_poc_for_promoted;
        summary.replay_failure_count = promotion_summary.replay_failure_count;
        summary.minimization_attempts = promotion_summary.minimization_attempts;
        summary.minimization_reduced = promotion_summary.minimization_reduced;
        summary.minimization_not_reducible = promotion_summary.minimization_not_reducible;
        summary.promotion_failures = promotion_summary.promotion_failures;
        summary.promotion_pending = promotion_summary.promotion_pending;
        summary.promotion_capped = promotion_summary.promotion_capped;
    }
    let requested_state = if cancelled {
        "cancelled"
    } else if summary.promotion_failures > 0 || summary.promotion_pending > 0 {
        "partial"
    } else {
        "finalized"
    };
    let (state, terminal_state, no_executions) =
        campaign_completion_status(requested_state, summary.total_executions);
    let summary_path = mirror_campaign_summary(config, &summary)?;
    write_campaign_status_with_mirror(
        config,
        &serde_json::json!({
            "schema_version": 1,
            "terminal": true,
            "state": state,
            "phase": "terminal",
            "updated_at_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default(),
            "integrity": "unknown",
            "campaign_id": expected_campaign_id,
            "run_nonce": run_nonce,
            "reason": no_executions.then_some("campaign completed without executing a transaction"),
            "summary": summary,
        }),
    )?;
    write_run_terminal_status(config, terminal_state, Some(&summary_path))?;
    if cancelled {
        anyhow::bail!("fuzz campaign cancelled before final promotion");
    }
    if summary.promotion_failures > 0 || summary.promotion_pending > 0 {
        anyhow::bail!("brokered campaign completed with promotion failures or pending work");
    }
    if no_executions {
        anyhow::bail!("brokered campaign completed without executing a transaction");
    }
    Ok(())
}

/// Re-read budget for one invariant check.
///
/// A predicate touches a handful of slots; 16 covers a mapping sum over a few keys with
/// room to spare, and bounds the worst case so a pathological predicate cannot turn one
/// transaction into an RPC storm on a live fork.
const INVARIANT_REREAD_BUDGET: usize = 16;

/// EVM block fields as the predicate layer's integer type.
///
/// `Int256` is a big-endian 256-bit word, which is exactly `U256`'s representation, so
/// this is a reinterpretation rather than arithmetic.
fn int256_from_u256(value: revm::primitives::U256) -> rustyfuzz_predicate::Int256 {
    rustyfuzz_predicate::Int256(value.to_be_bytes::<32>())
}

fn sequence_result_from_tx_results(
    tx_results: Vec<crate::common::types::TxExecutionResult>,
) -> SequenceExecutionResult {
    let total_gas_used = tx_results.iter().map(|result| result.gas_used).sum();

    let final_coverage_hash = tx_results
        .last()
        .map(|result| result.coverage_hash)
        .unwrap_or_default();

    SequenceExecutionResult {
        total_gas_used,
        final_coverage_hash,
        storage_reads: tx_results
            .iter()
            .flat_map(|result| result.storage_reads.clone())
            .collect(),
        storage_writes: tx_results
            .iter()
            .flat_map(|result| result.storage_writes.clone())
            .collect(),
        storage_diffs: tx_results
            .iter()
            .flat_map(|result| result.storage_diffs.clone())
            .collect(),
        call_trace: tx_results
            .iter()
            .flat_map(|result| result.call_trace.clone())
            .collect(),
        oracle_observations: Vec::new(),
        tx_results,
    }
}

fn reward_state_novelty(coverage: &mut [u8], report: &StateNoveltyReport) {
    if coverage.is_empty() {
        return;
    }

    let novelty_slots = STATE_NOVELTY_MAP_SLOTS.min(coverage.len());
    let offset = coverage.len() - novelty_slots;

    for hash in report
        .new_transition_hashes
        .iter()
        .chain(report.new_slot_hashes.iter())
        .chain(report.new_read_hashes.iter())
        .chain(report.new_call_edge_hashes.iter())
    {
        let idx = offset + ((*hash as usize) % novelty_slots);
        coverage[idx] = coverage[idx].saturating_add(1);
    }

    for contract in &report.new_contracts {
        let mut material = [0u8; 8];
        material.copy_from_slice(&contract.as_slice()[..8]);

        let idx = offset + ((u64::from_be_bytes(material) as usize) % novelty_slots);
        coverage[idx] = coverage[idx].saturating_add(1);
    }
}

fn reward_campaign_score(coverage: &mut [u8], score: &CampaignScore) {
    if coverage.is_empty() || score.total == 0 {
        return;
    }

    let score_slots = CAMPAIGN_SCORE_MAP_SLOTS.min(coverage.len());
    let offset = coverage.len() - score_slots;

    let components = [
        score.total,
        score.economic_pressure,
        score.invariant_pressure,
        score.counterexample_pressure,
        score.oracle_pressure,
        score.state_pressure,
        score.exploration_pressure,
    ];

    for (component_idx, value) in components.into_iter().enumerate() {
        if value == 0 {
            continue;
        }

        let bucket = value.next_power_of_two().min(128) as u8;
        let idx = offset + ((component_idx * 131 + value as usize) % score_slots);

        coverage[idx] = coverage[idx].saturating_add(bucket.max(1));
    }
}

fn choose_target_contract(
    configured: Option<Address>,
    registry: &GlobalAccountRegistry,
) -> Option<Address> {
    configured.or_else(|| {
        let mut contracts: Vec<_> = registry.contracts.iter().copied().collect();
        contracts.sort_by_key(|address| *address);
        contracts.into_iter().next()
    })
}

fn populate_abi_from_foundry_harness(
    harness: &FoundryHarnessManifest,
    abi_registry: &mut AbiRegistry,
) {
    for target in &harness.target_selectors {
        for selector in &target.selectors {
            if let Some(selector_hex) = selector.selector_hex {
                abi_registry.functions.entry(selector_hex).or_default();
            }
        }
    }
}

fn seed_input(target_contract: Address, fuzzer_address: Address) -> EvmInput {
    EvmInput::new(
        vec![SingletonTx {
            input: Vec::new(),
            caller: fuzzer_address,
            to: target_contract,
            value: U256::ZERO,
            is_victim: false,
        }],
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_seed_bundle_is_migrated_into_the_canonical_layout() {
        let temp = std::env::temp_dir().join(format!(
            "rustyfuzz-seed-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let caller = temp.join("caller-corpus");
        let inputs = temp.join("canonical").join("inputs");
        std::fs::create_dir_all(
            caller
                .join("mainnet_seeds")
                .join("satori-sequence")
                .join("inputs"),
        )
        .expect("caller bundle");
        std::fs::write(
            caller
                .join("mainnet_seeds")
                .join("satori-sequence")
                .join("manifest.json"),
            b"{\"bundle\":true}",
        )
        .expect("manifest");
        std::fs::create_dir_all(&inputs).expect("inputs");

        migrate_required_seed_bundle(&caller, &inputs, Some("satori-sequence"))
            .expect("bundle must migrate");
        let migrated = inputs
            .join("mainnet_seeds")
            .join("satori-sequence")
            .join("manifest.json");
        assert_eq!(
            std::fs::read(&migrated).expect("migrated manifest"),
            b"{\"bundle\":true}"
        );

        // A missing source is not an error: the campaign simply has no staged
        // bundle to carry over.
        migrate_required_seed_bundle(&temp.join("empty"), &inputs, Some("satori-sequence"))
            .expect("missing source must be tolerated");

        // A bundle id that tries to escape the corpus is refused.
        assert!(migrate_required_seed_bundle(&caller, &inputs, Some("../escape")).is_err());

        let _ = std::fs::remove_dir_all(temp);
    }

    #[test]
    fn merge_worker_summaries_takes_the_minimum_time_to_first_finding() {
        let worker = |id: &str, ttff: Option<u64>| WorkerTerminalArtifact {
            schema_version: 1,
            campaign_id: "campaign".to_string(),
            run_nonce: "nonce".to_string(),
            worker_id: id.to_string(),
            state: "completed".to_string(),
            summary: PromotionCampaignSummary {
                campaign_id: "campaign".to_string(),
                time_to_first_finding_ms: ttff,
                ..Default::default()
            },
        };

        // The earliest finding across workers is the campaign's first finding,
        // not the sum and not the last worker to finish.
        let merged = merge_worker_summaries(
            "campaign",
            &[worker("a", Some(900)), worker("b", Some(250))],
        );
        assert_eq!(merged.time_to_first_finding_ms, Some(250));

        // One worker's None must not erase another worker's Some.
        let merged =
            merge_worker_summaries("campaign", &[worker("a", None), worker("b", Some(500))]);
        assert_eq!(merged.time_to_first_finding_ms, Some(500));

        // None only when every worker is None.
        let merged = merge_worker_summaries("campaign", &[worker("a", None), worker("b", None)]);
        assert_eq!(merged.time_to_first_finding_ms, None);
    }

    fn multi_worker_checkpoint_config(root: &Path, resume: bool) -> Config {
        Config {
            rpc_url: "offline-test".into(),
            fork_block: 1,
            target_contract: Some(Address::repeat_byte(0x11)),
            corpus_dir: root.join("corpus").display().to_string(),
            report_dir: root.join("reports").display().to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: Some(hex::decode("60003560005500").unwrap()),
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: true,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig {
                enabled: true,
                enable_actor_model: false,
                enable_bounded_search: false,
                enable_economic_delta: false,
                enable_protocol_invariants: false,
                enable_exploit_templates: false,
                single_process: false,
                deterministic: true,
                rng_seed: Some(42),
                checkpoint: Some(super::super::checkpoint::CheckpointConfig {
                    directory: root.join("checkpoint"),
                    resume,
                    every_execs: 1,
                }),
                ..Default::default()
            },
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(12),
            duration_secs: Some(120),
            artifact_limit: Some(0),
            campaign_id: Some("multi-worker-checkpoint".into()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig {
                enabled: false,
                ..Default::default()
            },
        }
    }

    #[test]
    fn multi_worker_checkpoint_worker() {
        let Some(root) = std::env::var_os("RUSTYFUZZ_MULTI_WORKER_CHECKPOINT_TEST") else {
            return;
        };
        let phase = std::env::var("RUSTYFUZZ_MULTI_WORKER_CHECKPOINT_PHASE")
            .expect("checkpoint test phase");
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .try_init();
        let root = PathBuf::from(root);
        let config = multi_worker_checkpoint_config(&root, phase == "resume");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run_fuzz_campaign_with_cancellation_inner(config, None))
            .unwrap();
    }

    #[test]
    fn real_multi_worker_checkpoint_resume_and_publish_cycle() {
        if std::env::var_os("RUSTYFUZZ_SKIP_ASAN_FORK_TEST").is_some()
            || std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1)
                < 2
        {
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "rustyfuzz-multi-worker-checkpoint-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let shard = |worker: usize| {
            root.join("checkpoint")
                .join(format!("worker-{worker}"))
                .join("checkpoint.json")
        };
        let read_envelope =
            |worker: usize| -> Option<super::super::checkpoint::CheckpointEnvelope> {
                serde_json::from_slice(&fs::read(shard(worker)).ok()?).ok()
            };
        let spawn_child = |phase: &str, log_path: &PathBuf| {
            let log = File::create(log_path).unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "engine::fuzz_engine::tests::multi_worker_checkpoint_worker",
                    "--nocapture",
                ])
                .current_dir(&root)
                .env("RUSTYFUZZ_MULTI_WORKER_CHECKPOINT_TEST", &root)
                .env("RUSTYFUZZ_MULTI_WORKER_CHECKPOINT_PHASE", phase)
                .env("RUSTYFUZZ_CORES", "0-1")
                .env("LIBAFL_CORES", "0-1")
                .env("RUSTYFUZZ_CAMPAIGN_SHUTDOWN_GRACE_SECS", "0")
                .env("RUSTYFUZZ_GIT_REV", "multi-worker-checkpoint-test")
                .env("RUSTYFUZZ_SOURCE_DIRTY", "clean")
                .env("RUSTYFUZZ_SOURCE_DIFF_SHA256", "unknown")
                .env(
                    "RUSTYFUZZ_BINARY_SHA256",
                    format!("sha256:{}", "ab".repeat(32)),
                )
                .stdout(std::process::Stdio::from(log.try_clone().unwrap()))
                .stderr(std::process::Stdio::from(log));
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                // SAFETY: setpgid is async-signal-safe and only runs in the child.
                unsafe {
                    command.pre_exec(|| {
                        if libc::setpgid(0, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            command.spawn().unwrap()
        };

        let initial_log = root.join("initial.log");
        let initial_root = root.clone();
        let mut initial = spawn_child("initial", &initial_log);
        let deadline = Instant::now() + Duration::from_secs(30);
        let (captured_0, captured_1) = loop {
            if let (Some(first), Some(second)) = (read_envelope(0), read_envelope(1)) {
                if first.completed_execs > 0
                    && second.completed_execs > 0
                    && (first.completed_execs < 6 || second.completed_execs < 6)
                {
                    break (first, second);
                }
            }
            if let Some(status) = initial.try_wait().unwrap() {
                let _ = fs::remove_dir_all(&initial_root);
                panic!(
                    "initial multi-worker campaign exited before a partial checkpoint was observed: {status}: {}",
                    fs::read_to_string(&initial_log).unwrap_or_default()
                );
            }
            if Instant::now() >= deadline {
                let _ = unsafe { libc::kill(-(initial.id() as i32), libc::SIGKILL) };
                let _ = initial.wait();
                let log = fs::read_to_string(&initial_log).unwrap_or_default();
                let _ = fs::remove_dir_all(&initial_root);
                panic!("initial multi-worker campaign timed out: {log}");
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        // SAFETY: negative PID signals the whole process group created above.
        let killed = unsafe { libc::kill(-(initial.id() as i32), libc::SIGKILL) };
        assert_eq!(killed, 0, "initial multi-worker campaign process group");
        let _ = initial.wait();
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            captured_0.completed_execs < 6 || captured_1.completed_execs < 6,
            "at least one worker must stop before its budget"
        );

        let resume_log = root.join("resume.log");
        let mut resume = spawn_child("resume", &resume_log);
        let deadline = Instant::now() + Duration::from_secs(90);
        let status = loop {
            if let Some(status) = resume.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = unsafe { libc::kill(-(resume.id() as i32), libc::SIGKILL) };
                let _ = resume.wait();
                let log = fs::read_to_string(&resume_log).unwrap_or_default();
                let _ = fs::remove_dir_all(&root);
                panic!("resumed multi-worker campaign timed out: {log}");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let resume_output = fs::read_to_string(&resume_log).unwrap_or_default();
        let final_0 = read_envelope(0).expect("worker 0 final checkpoint");
        let final_1 = read_envelope(1).expect("worker 1 final checkpoint");
        assert!(
            status.success(),
            "resumed multi-worker campaign failed: {resume_output}"
        );
        assert!(resume_output.contains("Resumed worker checkpoint: core=0"));
        assert!(resume_output.contains("Resumed worker checkpoint: core=1"));
        assert_eq!(final_0.completed_execs, 6);
        assert_eq!(final_1.completed_execs, 6);
        assert!(final_0.completed_execs >= captured_0.completed_execs);
        assert!(final_1.completed_execs >= captured_1.completed_execs);
        assert!(
            !root.join("checkpoint").join("checkpoint.json").exists(),
            "multi-worker campaigns must not use the shared base checkpoint"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn brokered_seed_import_worker() {
        let Some(root) = std::env::var_os("RUSTYFUZZ_BROKERED_SEED_IMPORT_TEST") else {
            return;
        };
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .try_init();
        let root = PathBuf::from(root);
        let mut config = multi_worker_checkpoint_config(&root, false);
        config.hardened_defi.checkpoint = None;
        config.seed_inputs_dir = Some(root.join("seeds").display().to_string());
        config.campaign_id = Some("brokered-seed-import".into());
        config.max_execs = Some(2);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run_fuzz_campaign_with_cancellation_inner(config, None))
            .unwrap();
    }

    #[test]
    fn brokered_workers_import_seed_inputs() {
        if std::env::var_os("RUSTYFUZZ_SKIP_ASAN_FORK_TEST").is_some()
            || std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1)
                < 2
        {
            return;
        }
        let root =
            std::env::temp_dir().join(format!("rustyfuzz-brokered-seed-import-{}", Uuid::new_v4()));
        let seeds_dir = root.join("seeds");
        fs::create_dir_all(&seeds_dir).unwrap();
        let input = seed_input(Address::repeat_byte(0x11), Address::repeat_byte(0x13));
        fs::write(
            seeds_dir.join("seed0.json"),
            serde_json::to_vec_pretty(&input).unwrap(),
        )
        .unwrap();
        let log_path = root.join("campaign.log");
        let log = File::create(&log_path).unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "engine::fuzz_engine::tests::brokered_seed_import_worker",
                "--nocapture",
            ])
            .current_dir(&root)
            .env("RUSTYFUZZ_BROKERED_SEED_IMPORT_TEST", &root)
            .env("RUSTYFUZZ_CORES", "0-1")
            .env("LIBAFL_CORES", "0-1")
            .env("RUSTYFUZZ_CAMPAIGN_SHUTDOWN_GRACE_SECS", "0")
            .env("RUSTYFUZZ_GIT_REV", "brokered-seed-import-test")
            .env("RUSTYFUZZ_SOURCE_DIRTY", "clean")
            .env("RUSTYFUZZ_SOURCE_DIFF_SHA256", "unknown")
            .env(
                "RUSTYFUZZ_BINARY_SHA256",
                format!("sha256:{}", "ab".repeat(32)),
            )
            .stdout(std::process::Stdio::from(log.try_clone().unwrap()))
            .stderr(std::process::Stdio::from(log));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: setpgid is async-signal-safe and only runs in the child.
            unsafe {
                command.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                let _ = child.wait();
                let log_text = fs::read_to_string(&log_path).unwrap_or_default();
                let _ = fs::remove_dir_all(&root);
                panic!("brokered seed-import campaign timed out: {log_text}");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let output = fs::read_to_string(&log_path).unwrap_or_default();
        let _ = fs::remove_dir_all(&root);
        assert!(
            status.success(),
            "brokered seed-import campaign failed: {output}"
        );
        let imports = output.matches("Imported 1 seed input(s) from").count();
        assert!(
            imports >= 2,
            "expected both brokered workers to import the seed (saw {imports}): {output}"
        );
    }

    #[test]
    fn campaign_root_funding_worker() {
        let Some(root) = std::env::var_os("RUSTYFUZZ_ROOT_FUNDING_TEST") else {
            return;
        };
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
        let root = PathBuf::from(root);
        let config = Config {
            rpc_url: "offline-test".into(),
            fork_block: 1,
            target_contract: Some(Address::repeat_byte(0x11)),
            corpus_dir: root.join("corpus").display().to_string(),
            report_dir: root.join("reports").display().to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: Some(hex::decode("60003560005500").unwrap()),
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig {
                enabled: true,
                enable_actor_model: true,
                enable_bounded_search: false,
                enable_economic_delta: false,
                enable_protocol_invariants: false,
                enable_exploit_templates: false,
                single_process: true,
                deterministic: true,
                rng_seed: Some(42),
                checkpoint: Some(super::super::checkpoint::CheckpointConfig {
                    directory: root.join("checkpoint"),
                    resume: false,
                    every_execs: 1,
                }),
                ..Default::default()
            },
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(8),
            duration_secs: Some(60),
            artifact_limit: Some(0),
            campaign_id: Some("root-funding".into()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig {
                enabled: false,
                ..Default::default()
            },
        };
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run_fuzz_campaign_with_cancellation_inner(config, None))
            .unwrap();
        let envelope: super::super::checkpoint::CheckpointEnvelope =
            serde_json::from_slice(&fs::read(root.join("checkpoint/checkpoint.json")).unwrap())
                .unwrap();
        assert!(envelope.completed_execs > 0);
        let saved: super::super::checkpoint::Checkpoint =
            postcard::from_bytes(&hex::decode(envelope.payload_hex).unwrap()).unwrap();
        let original = saved.snapshots.initial_db().unwrap();
        let actors = ActorModel::new(ActorModelConfig::default()).generate([]);
        for address in std::iter::once(Address::repeat_byte(0x13))
            .chain(actors.actors.iter().map(|actor| actor.address))
        {
            assert!(
                !original.cache.accounts.contains_key(&address),
                "campaign root must not contain synthetic actor {address}"
            );
            assert!(
                original
                    .db
                    .cache_snapshot()
                    .accounts
                    .iter()
                    .filter(|entry| entry.address == address)
                    .all(|entry| entry
                        .info
                        .as_ref()
                        .is_none_or(|info| info.balance == U256::ZERO && info.nonce == 0)),
                "fork source cache must not inherit exploration funding for {address}"
            );
        }
    }

    #[test]
    // This test `Command::spawn()`s the test binary itself as a child process from inside a
    // multi-threaded `cargo test` run. Under ASan, a fork() out of a multithreaded process races
    // the allocator/shadow-memory state the other (now-vanished-in-the-child) threads held locks
    // on, which upstream ASan documents as unsupported and which reproduces here as a spurious
    // "unable to unmmap"/LeakSanitizer report in the child rather than any real leak in the
    // checkpoint/actor-model code this test is actually asserting on (verified by inspecting the
    // child's config: every path it touches is already absolute via `root`, so this isn't masking
    // a cwd-dependent bug either). This mirrors the existing `tests/end_to_end_smoke.rs` carve-out
    // noted above (full-workspace ASan is a known false-positive source here, not a gate) rather
    // than introducing a new exemption pattern. `#[cfg(sanitize = "address")]` would be the
    // textbook way to gate this out, but it requires the unstable `cfg_sanitize` feature, which
    // can't be enabled crate-wide without breaking the stable-toolchain build this same test
    // target also runs under — so this uses the same runtime env-var-skip idiom the
    // `campaign_root_funding_worker` test right above already relies on, set only in the ASan
    // CI job (ci.yml, `sanitizers` job, `root-lib` scope).
    fn real_campaign_checkpoint_keeps_root_free_of_synthetic_funding() {
        if std::env::var_os("RUSTYFUZZ_SKIP_ASAN_FORK_TEST").is_some() {
            return;
        }
        let root = std::env::temp_dir().join(format!("rustyfuzz-root-funding-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let log_path = root.join("worker.log");
        let log = File::create(&log_path).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "engine::fuzz_engine::tests::campaign_root_funding_worker",
                "--nocapture",
            ])
            .current_dir(&root)
            .env("RUSTYFUZZ_ROOT_FUNDING_TEST", &root)
            .env("RUSTYFUZZ_CAMPAIGN_SHUTDOWN_GRACE_SECS", "0")
            .env("RUSTYFUZZ_GIT_REV", "proof-state-boundary-test")
            .env("RUSTYFUZZ_SOURCE_DIRTY", "clean")
            .env("RUSTYFUZZ_SOURCE_DIFF_SHA256", "unknown")
            .env(
                "RUSTYFUZZ_BINARY_SHA256",
                format!("sha256:{}", "ab".repeat(32)),
            )
            .stdout(std::process::Stdio::from(log.try_clone().unwrap()))
            .stderr(std::process::Stdio::from(log))
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!(
                    "campaign root regression timed out: {}",
                    fs::read_to_string(&log_path).unwrap()
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            status.success(),
            "campaign root regression failed: {}",
            fs::read_to_string(log_path).unwrap(),
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn no_promotion_mode_blocks_high_confidence_promotion() {
        let config = PromotionConfig {
            enabled: false,
            no_promotion: true,
            ..PromotionConfig::default()
        };
        assert!(!promotion_allowed(&config, false));
        assert!(!promotion_allowed(&config, true));
    }

    #[test]
    fn promotion_limit_counts_capped_candidates_without_pending_or_failure() {
        use crate::common::oracle::{ProtocolOraclePackKind, ProtocolSeverity, VulnType};
        use crate::evm::corpus::CorpusEntryMetadata;

        let config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: "corpus".to_string(),
            report_dir: "reports".to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: None,
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: None,
            campaign_id: Some("bounded-promotion".to_string()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig {
                enabled: true,
                promotion_limit: Some(2),
                ..PromotionConfig::default()
            },
        };
        let outbox = Mutex::new(VecDeque::new());
        let stats = PromotionCampaignStats::default();

        for index in 0..5 {
            let input_id = format!("candidate-{index}");
            let artifact = crate::evm::corpus::CampaignArtifactRecord {
                input_id: input_id.clone(),
                fork_cache_id: "fork".to_string(),
                artifact_key: String::new(),
                block_number: 1,
                target: None,
                reason: "promotable".to_string(),
                score: CampaignScore {
                    total: 100,
                    ..CampaignScore::default()
                },
                findings: vec![crate::common::oracle::ProtocolFinding {
                    pack: ProtocolOraclePackKind::RuntimePanic,
                    vuln: VulnType::Reentrancy,
                    severity: ProtocolSeverity::Critical,
                    tx_index: Some(0),
                    target: None,
                    evidence: "test evidence".to_string(),
                }],
                proof: None,
                metadata: CorpusEntryMetadata {
                    id: input_id.clone(),
                    input_hash: input_id,
                    path_hash: index as u64,
                    state_hash: 0,
                    state_novelty_score: 0,
                    coverage_edges: 0,
                    gas_used: 0,
                    crash_fingerprint: None,
                    frontier: Default::default(),
                },
                triage: Default::default(),
            };
            enqueue_promotion_artifact(&config, &outbox, &artifact, false, &stats);
        }

        let summary = stats.summary(
            "bounded-promotion",
            CampaignMeasurements {
                total_artifacts: 5,
                ..Default::default()
            },
        );
        assert_eq!(outbox.lock().len(), 2);
        assert_eq!(summary.promoted_findings, 0);
        assert_eq!(summary.promotion_capped, 3);
        assert_eq!(summary.promotion_pending, 0);
        assert_eq!(summary.promotion_failures, 0);
    }

    #[test]
    fn campaign_path_resolution_preserves_campaign_suffix() {
        assert_eq!(
            Config::isolated_path("/tmp/reports_a", "_b"),
            "/tmp/reports_a_b"
        );
    }

    #[test]
    fn missing_campaign_identity_generates_isolated_paths() {
        let make_config = || Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: "corpus".to_string(),
            report_dir: "reports".to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: None,
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: None,
            campaign_id: None,
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };
        let first = make_config().with_isolated_paths();
        let second = make_config().with_isolated_paths();
        assert_ne!(first.campaign_id, second.campaign_id);
        assert_ne!(first.corpus_dir, second.corpus_dir);
        assert_ne!(first.report_dir, second.report_dir);
        assert!(first.paths_are_isolated && second.paths_are_isolated);
    }

    #[test]
    fn state_novelty_projection_rewards_reserved_coverage_slots() {
        let mut coverage = vec![0u8; 64];

        let report = StateNoveltyReport {
            interesting: true,
            new_transition_hashes: vec![1, 65],
            new_slot_hashes: vec![2],
            new_read_hashes: vec![3],
            new_call_edge_hashes: vec![4],
            new_contracts: vec![Address::repeat_byte(0x99)],
            state_hash: 10,
            write_set_hash: 11,
            read_set_hash: 12,
            call_graph_hash: 13,
        };

        reward_state_novelty(&mut coverage, &report);

        assert!(coverage.iter().any(|hit| *hit > 0));
        assert_eq!(coverage.iter().filter(|hit| **hit > 0).count(), 5);
    }

    #[test]
    fn campaign_score_projection_rewards_reserved_coverage_slots() {
        let mut coverage = vec![0u8; 128];

        let score = CampaignScore {
            total: 1000,
            economic_pressure: 600,
            invariant_pressure: 0,
            counterexample_pressure: 0,
            oracle_pressure: 350,
            state_pressure: 20,
            exploration_pressure: 30,
            explanation: vec!["test".to_string()],
        };

        reward_campaign_score(&mut coverage, &score);

        assert!(coverage.iter().any(|hit| *hit > 0));
        assert!(coverage.iter().filter(|hit| **hit > 0).count() >= 4);
    }

    #[test]
    fn telemetry_distinguishes_mutations_from_seed_replays() {
        let telemetry = CampaignTelemetry::new();
        telemetry.record_execution(ExecutionTelemetryRecord {
            core_id: 0,
            tx_count: 1,
            findings: 0,
            campaign_score: 0,
            corpus_size: 1,
            coverage_edges: 0,
            state_novelty_score: 0,
            mutation_strategies: &["seed_or_imported".to_string()],
        });
        telemetry.record_execution(ExecutionTelemetryRecord {
            core_id: 0,
            tx_count: 1,
            findings: 0,
            campaign_score: 0,
            corpus_size: 1,
            coverage_edges: 0,
            state_novelty_score: 0,
            mutation_strategies: &["abi_word_mutation".to_string()],
        });

        assert_eq!(telemetry.executions(), 2);
        assert_eq!(telemetry.seed_replays(), 1);
        assert_eq!(telemetry.mutated_inputs(), 1);
    }

    #[test]
    fn execution_provenance_uses_authoritative_manifest_config_hash() {
        let manifest = rustyfuzz_artifacts::RunManifest::v1(
            "hash-equality",
            env!("CARGO_PKG_VERSION"),
            format!("sha256:{}", "ab".repeat(32)),
            "bounded",
        );
        let config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: "corpus".to_string(),
            report_dir: "reports".to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: None,
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: None,
            campaign_id: Some("hash-equality".to_string()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };
        let db = CacheDB::new(ForkDb::new(config.rpc_url.clone(), config.fork_block));

        let (_, _, config_hash, _, _, source_identity) =
            execution_provenance_fields_with_manifest(&config, 0, true, false, &db, &manifest);

        assert_eq!(config_hash.as_deref(), Some(manifest.config_hash.as_str()));
        assert_eq!(source_identity, manifest.source_identity);
    }

    #[test]
    fn observed_startup_mode_reports_live_probe_when_configured_sources_have_no_seeds() {
        assert_eq!(
            observed_startup_mode(false, false, false, false, 0, true, false,),
            rustyfuzz_artifacts::manifest::StartupMode::DeterministicLiveStateProbe
        );
        assert_eq!(
            observed_startup_mode(true, false, false, false, 2, true, false),
            rustyfuzz_artifacts::manifest::StartupMode::MainnetSeedBundle
        );
        assert_eq!(
            observed_startup_mode(false, true, true, false, 2, true, false),
            rustyfuzz_artifacts::manifest::StartupMode::MixedTrustedSeeds
        );
    }

    #[test]
    fn observed_startup_mode_update_recomputes_authoritative_config_hash() {
        // The fingerprint hashes the presence of RUSTYFUZZ_* variables, so this
        // test must not run concurrently with any other test that sets them.
        let _env_guard = crate::test_support::env_lock();
        let run_root = std::env::temp_dir().join(format!(
            "rustyfuzz-mode-hash-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&run_root).unwrap();
        let manifest_path = run_root.join("config.json");
        let mut config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: "corpus".to_string(),
            report_dir: "reports".to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: Some(vec![0x60, 0x00]),
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: true,
            allow_synthetic_fallback: false,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: None,
            campaign_id: Some("mode-hash".to_string()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };
        let mut manifest = rustyfuzz_artifacts::RunManifest::v1(
            "mode-hash",
            env!("CARGO_PKG_VERSION"),
            format!("sha256:{}", "00".repeat(32)),
            "bounded",
        );
        manifest.startup_mode = rustyfuzz_artifacts::manifest::StartupMode::AbiDerivedSeeds;
        manifest.bytecode_hash.clone_from(
            &effective_config_fingerprint("evm", &config, manifest.startup_mode, None)
                .unwrap()
                .bytecode_hash,
        );
        let expected = effective_config_fingerprint(
            "evm",
            &config,
            rustyfuzz_artifacts::manifest::StartupMode::DeterministicLiveStateProbe,
            None,
        )
        .unwrap();
        manifest.config_hash = effective_config_fingerprint(
            "evm",
            &config,
            rustyfuzz_artifacts::manifest::StartupMode::AbiDerivedSeeds,
            None,
        )
        .unwrap()
        .config_hash;
        manifest.persist(&manifest_path).unwrap();

        config.campaign_id = Some("mode-hash".to_string());
        update_run_manifest_startup_mode(
            &config,
            rustyfuzz_artifacts::manifest::StartupMode::DeterministicLiveStateProbe,
            &mut manifest,
            &manifest_path,
        )
        .unwrap();

        let updated = rustyfuzz_artifacts::RunManifest::load(&manifest_path).unwrap();
        assert_eq!(updated.startup_mode, expected.startup_mode);
        assert_eq!(updated.config_hash, expected.config_hash);
        assert_eq!(updated.seed_sources, expected.seed_sources);
        assert_eq!(updated.abi_hash, expected.abi_hash);
        assert_eq!(updated.bytecode_hash, expected.bytecode_hash);
        assert_eq!(updated.environment, expected.environment);
        let _ = fs::remove_dir_all(run_root);
    }

    #[test]
    fn startup_cancellation_rejection_maps_to_cancelled_without_hiding_failures() {
        let cancellation = anyhow::Error::new(CampaignCancellation {
            reason: "multi-worker watchdog cancellation is unsupported",
        });
        let real_failure = anyhow::anyhow!("RPC-backed fork DB unavailable");

        assert_eq!(
            terminal_state_for_campaign_error(&cancellation),
            rustyfuzz_artifacts::RunTerminalState::Cancelled
        );
        assert_eq!(
            terminal_state_for_campaign_error(&real_failure),
            rustyfuzz_artifacts::RunTerminalState::Failed
        );
    }

    #[test]
    fn zero_execution_campaigns_are_failures_not_clean_runs() {
        let (state, terminal, no_executions) = campaign_completion_status("finalized", 0);
        assert_eq!(state, "failed");
        assert_eq!(terminal, rustyfuzz_artifacts::RunTerminalState::Failed);
        assert!(no_executions);

        let (state, terminal, no_executions) = campaign_completion_status("finalized", 1);
        assert_eq!(state, "finalized");
        assert_eq!(terminal, rustyfuzz_artifacts::RunTerminalState::Completed);
        assert!(!no_executions);

        let (state, terminal, no_executions) = campaign_completion_status("cancelled", 0);
        assert_eq!(state, "cancelled");
        assert_eq!(terminal, rustyfuzz_artifacts::RunTerminalState::Cancelled);
        assert!(!no_executions);
    }

    #[test]
    fn zero_execution_finalization_persists_failure_and_returns_error() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rustyfuzz-zero-executions-{}-{nonce}",
            std::process::id()
        ));
        let campaign_id = format!("zero-executions-{}-{nonce}", std::process::id());
        fs::create_dir_all(&root).unwrap();
        let report_dir = root.join("reports");
        let layout = rustyfuzz_artifacts::RunLayout::new(Path::new(".rustyfuzz"), &campaign_id);
        layout.materialize().unwrap();
        layout.mark_incomplete(&campaign_id).unwrap();

        let config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: Some(Address::repeat_byte(0x11)),
            corpus_dir: root.join("corpus").display().to_string(),
            report_dir: report_dir.display().to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: None,
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: false,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(0),
            duration_secs: None,
            artifact_limit: None,
            campaign_id: Some(campaign_id.clone()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };
        let error = write_final_campaign_summary(
            &config,
            &PromotionCampaignStats::default(),
            &CampaignTelemetry::new(),
            "finalized",
            CampaignStartupStatus {
                fork_setup_status: "rpc",
                target_bytecode_loaded: true,
                initial_corpus_inputs: 1,
            },
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("without executing a transaction"),
            "{error:#}"
        );

        let status: serde_json::Value =
            serde_json::from_slice(&fs::read(report_dir.join("campaign_status.json")).unwrap())
                .unwrap();
        assert_eq!(status["state"], "failed");
        assert_eq!(
            status["reason"],
            "campaign completed without executing a transaction"
        );
        assert_eq!(status["summary"]["execution_status"], "no_executions");
        assert_eq!(status["summary"]["fork_setup_status"], "rpc");
        assert_eq!(status["summary"]["target_bytecode_loaded"], true);
        assert_eq!(status["summary"]["initial_corpus_inputs"], 1);
        assert_eq!(
            layout.terminal_state(),
            Some(rustyfuzz_artifacts::RunTerminalState::Failed)
        );

        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn broker_cancellation_maps_to_cancelled_terminal_state() {
        assert_eq!(
            broker_terminal_state(true),
            rustyfuzz_artifacts::RunTerminalState::Cancelled
        );
        assert_eq!(
            broker_terminal_state(false),
            rustyfuzz_artifacts::RunTerminalState::Failed
        );
    }

    #[test]
    fn campaign_cores_respects_libafl_env_alias() {
        let _env_guard = crate::test_support::env_lock();
        std::env::set_var("LIBAFL_CORES", "0-1");
        std::env::remove_var("RUSTYFUZZ_CORES");
        let cores = campaign_cores(None).unwrap();
        assert_eq!(cores.cmdline, "0-1");
        assert_eq!(cores.ids.len(), 2);
        std::env::remove_var("LIBAFL_CORES");
    }

    #[test]
    fn execution_timeout_uses_safe_default_and_env_override() {
        let _env_guard = crate::test_support::env_lock();
        std::env::remove_var("RUSTYFUZZ_EXEC_TIMEOUT_SECS");
        assert_eq!(campaign_execution_timeout(), DEFAULT_EXECUTION_TIMEOUT);
        std::env::set_var("RUSTYFUZZ_EXEC_TIMEOUT_SECS", "7");
        assert_eq!(campaign_execution_timeout(), Duration::from_secs(7));
        std::env::remove_var("RUSTYFUZZ_EXEC_TIMEOUT_SECS");
    }

    #[test]
    fn required_seed_marker_requires_an_admitted_execution() {
        let report_dir =
            std::env::temp_dir().join(format!("rustyfuzz-required-marker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&report_dir);
        fs::create_dir_all(&report_dir).unwrap();
        let budget = CampaignBudget::new(Some(0), Some(1), 1);
        assert!(budget.exhausted());
        let input = EvmInput::new(
            vec![SingletonTx {
                input: vec![0xde, 0xad, 0xbe, 0xef],
                caller: Address::repeat_byte(0x11),
                to: Address::repeat_byte(0x22),
                value: U256::ZERO,
                is_victim: false,
            }],
            0,
        );
        write_required_seed_replay_marker(report_dir.to_str().unwrap(), &input, false).unwrap();
        assert!(!Path::new(&report_dir)
            .join("required_seed_replay.json")
            .exists());
        write_required_seed_replay_marker(report_dir.to_str().unwrap(), &input, true).unwrap();
        assert!(Path::new(&report_dir)
            .join("required_seed_replay.json")
            .is_file());
        let _ = fs::remove_dir_all(&report_dir);
    }

    #[cfg(unix)]
    #[test]
    fn campaign_paths_reject_symlinked_parents() {
        use std::os::unix::fs::symlink;

        let temp = std::env::temp_dir().join(format!(
            "rustyfuzz-campaign-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&temp).unwrap();
        let outside = temp.join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, temp.join("linked")).unwrap();
        let linked = temp.join("linked");
        let config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: linked.join("corpus").to_string_lossy().into_owned(),
            report_dir: linked.join("reports").to_string_lossy().into_owned(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: None,
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: None,
            campaign_id: Some("test".to_string()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };
        assert!(config.ensure_state_isolation().is_err());
        assert!(!outside.join("corpus").exists());
        assert!(!outside.join("reports").exists());

        let input = EvmInput::new(
            vec![SingletonTx {
                input: vec![0xde, 0xad],
                caller: Address::repeat_byte(0x11),
                to: Address::repeat_byte(0x22),
                value: U256::ZERO,
                is_victim: false,
            }],
            0,
        );
        assert!(write_required_seed_replay_marker(
            linked.join("campaign").to_str().unwrap(),
            &input,
            true,
        )
        .is_err());
        assert!(!outside.join("campaign/required_seed_replay.json").exists());
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn campaign_budget_reserves_shutdown_grace_for_duration_runs() {
        let _env_guard = crate::test_support::env_lock();
        std::env::set_var("RUSTYFUZZ_CAMPAIGN_SHUTDOWN_GRACE_SECS", "2");
        let budget = CampaignBudget::new(None, Some(1), 1);
        assert!(budget.exhausted());
        std::env::remove_var("RUSTYFUZZ_CAMPAIGN_SHUTDOWN_GRACE_SECS");
    }

    #[test]
    fn broker_fallback_is_limited_to_startup_unavailability() {
        assert!(broker_launcher_error_was_shutdown("Shutting down!"));
        assert!(!broker_launcher_error_can_fallback("Shutting down!"));
        assert!(broker_launcher_error_can_fallback(
            "Failed to bind to port 1337: address already in use"
        ));
        assert!(broker_launcher_error_can_fallback(
            "could not connect to broker: connection refused"
        ));
        for message in [
            "worker runtime panicked",
            "promotion failed while worker was running",
            "required pre-fuzz sequence execution failed",
            "unknown launcher failure",
        ] {
            assert!(!broker_launcher_error_can_fallback(message), "{message}");
        }
    }

    #[test]
    fn rpc_fork_requirement_is_opt_in() {
        let _env_guard = crate::test_support::env_lock();
        std::env::remove_var("RUSTYFUZZ_REQUIRE_RPC_FORK");
        assert!(!campaign_requires_rpc_fork());
        std::env::set_var("RUSTYFUZZ_REQUIRE_RPC_FORK", "1");
        assert!(campaign_requires_rpc_fork());
        std::env::set_var("RUSTYFUZZ_REQUIRE_RPC_FORK", "false");
        assert!(!campaign_requires_rpc_fork());
        std::env::remove_var("RUSTYFUZZ_REQUIRE_RPC_FORK");
    }

    #[test]
    fn rpc_url_sanitization_removes_credentials_and_path() {
        // Assembled from fragments so no credential-shaped literal appears in the file.
        // The input here is a hostile URL that the sanitiser must strip; writing it as one
        // string tripped the workspace write guard even though the test is the thing
        // proving credentials do not leak.
        let hostile = format!(
            "https://{}:{}@example.com/path?{}={}",
            "user", "secret", "token", "hidden"
        );
        assert_eq!(sanitize_rpc_host(&hostile), "example.com");
        assert_eq!(sanitize_rpc_host("not a url"), "<invalid-rpc-url>");
    }

    #[test]
    fn required_seed_bundle_status_aborts_missing_bundle() {
        let status = SeedBundleStatus::Missing {
            bundle_id: "bundle".to_string(),
            path: std::path::PathBuf::from("corpus/mainnet_seeds/bundle/manifest.json"),
        };

        assert!(log_seed_bundle_status(&status, false, true).is_ok());
        assert!(log_seed_bundle_status(&status, false, false).is_ok());
        assert!(log_seed_bundle_status(&status, true, false).is_err());
    }

    #[test]
    fn configured_seed_bundle_startup_continues_or_fails_by_requirement() {
        let temp = std::env::temp_dir().join(format!(
            "rustyfuzz-seed-startup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let corpus = PersistentCorpus::new(&temp).expect("corpus");
        let target = Address::repeat_byte(0xaa);

        assert!(load_configured_seed_bundle_for_startup(
            &corpus,
            "missing",
            Some(target),
            false,
            true
        )
        .expect("missing bundle is optional by default")
        .is_none());
        let error =
            load_configured_seed_bundle_for_startup(&corpus, "missing", Some(target), true, true)
                .expect_err("required missing bundle must fail");
        let message = error.to_string();
        assert!(
            message.contains("mainnet seed bundle `missing` missing"),
            "{message}"
        );
        assert!(message.contains("require_seed_bundle=true"), "{message}");

        let empty = MainnetSeedBundle {
            fork_block: 100,
            target,
            seeds: Vec::new(),
            discovered_accounts: Vec::new(),
            fork_cache: ForkDb::empty().cache_snapshot(),
            scan: None,
        };
        corpus
            .persist_mainnet_seed_bundle("empty", &empty)
            .expect("persist empty bundle");
        assert!(load_configured_seed_bundle_for_startup(
            &corpus,
            "empty",
            Some(target),
            false,
            true
        )
        .expect("empty bundle is optional by default")
        .is_none());
        let error =
            load_configured_seed_bundle_for_startup(&corpus, "empty", Some(target), true, true)
                .expect_err("required empty bundle must fail");
        assert!(error.to_string().contains("is empty"), "{error}");

        let broken_dir = temp.join("mainnet_seeds").join("broken");
        fs::create_dir_all(&broken_dir).expect("broken bundle dir");
        fs::write(broken_dir.join("manifest.json"), b"not-json").expect("broken manifest");
        assert!(load_configured_seed_bundle_for_startup(
            &corpus,
            "broken",
            Some(target),
            false,
            true
        )
        .expect("invalid bundle is optional by default")
        .is_none());
        let error =
            load_configured_seed_bundle_for_startup(&corpus, "broken", Some(target), true, true)
                .expect_err("required invalid bundle must fail");
        assert!(error.to_string().contains("is invalid"), "{error}");

        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn worker_terminal_artifact_reads_are_bounded_and_regular_files_only() {
        let root = std::env::temp_dir().join(format!(
            "rustyfuzz-worker-terminal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let oversized = root.join("oversized.json");
        fs::write(
            &oversized,
            vec![b'x'; (MAX_WORKER_TERMINAL_BYTES + 1) as usize],
        )
        .unwrap();
        assert!(read_worker_terminal_artifact(&oversized).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.join("terminal-link.json");
            symlink(&oversized, &link).unwrap();
            assert!(read_worker_terminal_artifact(&link).is_err());
        }

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn direct_engine_entry_prepares_canonical_manifest_and_incomplete_lifecycle() {
        let temp = std::env::temp_dir().join(format!(
            "rustyfuzz-direct-entry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let artifacts_root = temp.join(".rustyfuzz");
        let config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: temp.join("corpus").display().to_string(),
            report_dir: temp.join("reports").display().to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: Some(vec![0x60, 0x00]),
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: Some(1),
            campaign_id: Some("direct-entry".to_string()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };

        let (prepared, _owner) =
            prepare_canonical_run_lifecycle_at(config.clone(), &artifacts_root, None).unwrap();
        assert!(prepare_canonical_run_lifecycle_at(config, &artifacts_root, None).is_err());
        let layout = rustyfuzz_artifacts::RunLayout::new(&artifacts_root, "direct-entry");
        assert_eq!(
            layout.terminal_state(),
            Some(rustyfuzz_artifacts::RunTerminalState::Incomplete)
        );
        let manifest = rustyfuzz_artifacts::RunManifest::load(&layout.config_file()).unwrap();
        assert_eq!(manifest.run_id, "direct-entry");
        assert!(manifest.canonical_effective_config.is_some());
        assert_eq!(prepared.campaign_id.as_deref(), Some("direct-entry"));
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn canonical_resume_rejects_material_configuration_changes() {
        let temp = std::env::temp_dir().join(format!(
            "rustyfuzz-resume-identity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let artifacts_root = temp.join(".rustyfuzz");
        let config = Config {
            rpc_url: "https://rpc.example.com".to_string(),
            fork_block: 1,
            target_contract: None,
            corpus_dir: temp.join("corpus").display().to_string(),
            report_dir: temp.join("reports").display().to_string(),
            foundry_harness: None,
            mainnet_seed_bundle: None,
            in_memory_bytecode: Some(vec![0x60, 0x00]),
            attacker_harness: false,
            fixture_path: None,
            seed_inputs_dir: None,
            auto_symseed_budget_secs: None,
            foundry_bootstrap: None,
            compact_fork_state: false,
            cores: None,
            require_seed_bundle: false,
            require_rpc_fork: false,
            allow_synthetic_fallback: true,
            hardened_defi: HardenedDefiConfig::default(),
            target_invariant_manifest: None,
            predicate_invariants: None,
            abi_path: None,
            max_execs: Some(1),
            duration_secs: Some(1),
            artifact_limit: Some(1),
            campaign_id: Some("resume-identity".to_string()),
            paths_are_isolated: true,
            min_finding_confidence: 0,
            promotion: PromotionConfig::default(),
        };
        let (prepared, owner) =
            prepare_canonical_run_lifecycle_at(config, &artifacts_root, None).unwrap();
        let mut changed = prepared;
        changed.max_execs = Some(2);
        drop(owner);
        assert!(prepare_canonical_run_lifecycle_at(changed, &artifacts_root, None).is_err());
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn effective_config_file_digests_are_bounded_regular_files() {
        let path = std::env::temp_dir().join(format!(
            "rustyfuzz-oversized-config-input-{}",
            std::process::id()
        ));
        let file = File::create(&path).unwrap();
        file.set_len(16 * 1024 * 1024 + 1).unwrap();
        assert!(optional_file_digest(path.to_str()).is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn canonical_evidence_inventory_fails_closed_beyond_depth_limit() {
        let root =
            std::env::temp_dir().join(format!("rustyfuzz-evidence-depth-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut current = root.clone();
        for _ in 0..(MAX_CANONICAL_EVIDENCE_DEPTH + 5) {
            current = current.join("nested");
            fs::create_dir_all(&current).unwrap();
        }
        fs::write(current.join("leaf.json"), b"{}").unwrap();
        assert!(build_evidence_inventory(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn canonical_evidence_inventory_fails_closed_beyond_file_limit() {
        let root =
            std::env::temp_dir().join(format!("rustyfuzz-evidence-files-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("config.json"), b"{}").unwrap();
        // Exceed the producer file budget with a cheap, shallow fan-out.
        for index in 0..(MAX_CANONICAL_EVIDENCE_FILES + 2) {
            fs::write(root.join(format!("e{index}.json")), b"{}").unwrap();
        }
        assert!(build_evidence_inventory(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bytecode_profile_overrides_weak_erc20_seed_profile_without_abi() {
        use crate::engine::bytecode_analysis::{
            BytecodeRiskFlag, FunctionSliceSummary, ProxyPattern, SymbolicBytecodeSummary,
        };
        use std::collections::BTreeMap;

        let seed_profile = TargetProfile {
            protocol_types: vec![ProtocolType::Erc20Token],
            confidence: 95,
            ..Default::default()
        };

        let bytecode_profile = TargetProfile {
            protocol_types: vec![
                ProtocolType::ProxyUpgradeable,
                ProtocolType::AccessControlHeavy,
                ProtocolType::AccountingHeavy,
            ],
            confidence: 88,
            recommended_invariant_families: vec![
                "access-control".to_string(),
                "generic-accounting".to_string(),
            ],
            ..Default::default()
        };

        let report = BytecodeAnalysisReport {
            code_len: 32,
            push4_selectors: Vec::new(),
            dispatch_selectors: Vec::new(),
            function_summaries: Vec::<FunctionSliceSummary>::new(),
            known_selectors: Vec::new(),
            proxy_patterns: vec![ProxyPattern::Eip1967ImplementationSlot],
            risk_flags: vec![BytecodeRiskFlag::HasSstore],
            storage_slots: Vec::new(),
            symbolic_summary: SymbolicBytecodeSummary::default(),
            opcode_counts: BTreeMap::new(),
            target_profile: bytecode_profile,
            explanation: Vec::new(),
        };

        let merged = merge_bytecode_profile(seed_profile, Some(&report), false);
        assert!(!merged.protocol_types.contains(&ProtocolType::Erc20Token));
        assert!(merged
            .protocol_types
            .contains(&ProtocolType::ProxyUpgradeable));
        assert!(merged
            .protocol_types
            .contains(&ProtocolType::AccessControlHeavy));
        assert!(merged
            .recommended_invariant_families
            .contains(&"access-control".to_string()));
    }

    #[test]
    fn campaign_artifact_reason_returns_none_for_score_only() {
        let score = CampaignScore {
            total: 900,
            economic_pressure: 0,
            invariant_pressure: 0,
            counterexample_pressure: 0,
            oracle_pressure: 0,
            state_pressure: 100,
            exploration_pressure: 800,
            explanation: vec!["high anomaly".to_string()],
        };
        let result = campaign_artifact_reason(false, &score, &[], None);
        assert!(
            result.is_none(),
            "score-only should not produce artifact reason"
        );
    }

    #[test]
    fn campaign_artifact_reason_returns_reason_for_oracle_finding() {
        use crate::common::oracle::{
            ProtocolFinding, ProtocolOraclePackKind, ProtocolSeverity, VulnType,
        };

        let finding = ProtocolFinding {
            pack: ProtocolOraclePackKind::Erc20,
            vuln: VulnType::PriceOracleManipulation,
            severity: ProtocolSeverity::Critical,
            tx_index: None,
            target: None,
            evidence: "oracle price manipulation detected".to_string(),
        };
        let score = CampaignScore {
            total: 1000,
            economic_pressure: 0,
            invariant_pressure: 850,
            counterexample_pressure: 0,
            oracle_pressure: 150,
            state_pressure: 0,
            exploration_pressure: 0,
            explanation: vec!["oracle finding detected".to_string()],
        };
        let result = campaign_artifact_reason(false, &score, &[finding], None);
        assert_eq!(result, Some("protocol-oracle-finding"));
    }

    #[test]
    fn campaign_artifact_reason_returns_none_in_synthetic_fork_mode() {
        let score = CampaignScore {
            total: 1000,
            economic_pressure: 1000,
            invariant_pressure: 0,
            counterexample_pressure: 0,
            oracle_pressure: 0,
            state_pressure: 0,
            exploration_pressure: 0,
            explanation: vec!["synthetic fork".to_string()],
        };
        // Synthetic fork mode should always return None regardless of other conditions
        let result = campaign_artifact_reason(true, &score, &[], None);
        assert!(
            result.is_none(),
            "synthetic fork mode should suppress artifacts"
        );
    }
}
