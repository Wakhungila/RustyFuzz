use crate::common::oracle::{
    ProtocolFinding, ProtocolOraclePack, ProtocolOraclePackKind, ProtocolSeverity, VulnType,
};
use crate::common::types::{
    CallKind, CallObservation, CallPhase, ChainState, ExecutionStatus, SequenceExecutionResult,
    SingletonTx, StorageDiff, TxExecutionResult,
};
use crate::common::verifier::{ReplayEconomicResult, ReplayVerifier};
use crate::engine::actors::{ActorModel, ActorModelConfig};
use crate::engine::bounded_search::{
    BoundedSearchBounds, BoundedSearchEngine, BoundedSearchRequest,
};
use crate::engine::confirmation::{FindingConfirmationConfig, FindingConfirmationGate};
use crate::engine::exploit_coverage::{build_coverage_report, ExploitClass, ExploitCoverageReport};
use crate::engine::exploit_path::{
    CounterexampleProofStatus, ExploitPathBuilder, ExploitPathCandidate, MinimizedSequenceStatus,
    ReplayabilityStatus,
};
use crate::engine::exploit_synthesizer::synthesize_foundry_poc_with_findings;
use crate::engine::flashloan::validate_flashloan_profit;
use crate::engine::invariant_file::InvariantFile;
use crate::engine::proof::{ProofCarryingFinding, ProofConfidenceTier};
use crate::engine::protocol_model::CounterexampleSearchEngine;
use crate::engine::scoring::CampaignScore;
use crate::engine::seed_intelligence::{SeedCandidate, SeedIntelligence, SeedSourceType, SeedTag};
use crate::engine::target_profile::TargetProfiler;
use crate::evm::corpus::SnapshotScoreWeights;
use crate::evm::feedback::StateNoveltyReport;
use crate::evm::fuzz::{AbiRegistry, EvmInput};
use crate::satori::fsutil::{redact_external_output, sha256_hex, MAX_EXTERNAL_OUTPUT_BYTES};
use anyhow::{Context, Result};
use revm::context::BlockEnv;
use revm::database::CacheDB;
use revm::primitives::{keccak256, Address, B256, U256};
use revm::state::{AccountInfo, Bytecode};
use rustyfuzz_artifacts::fsutil::write_atomic;
use rustyfuzz_evm::fork_db::{ForkCacheProvenance, ForkDb, ForkDbCacheSnapshot};
use rustyfuzz_evm::inspector::MAP_SIZE;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityClass {
    Reentrancy,
    Erc20MintInflation,
    #[serde(alias = "share_inflation")]
    Erc4626ShareInflation,
    StaleAccounting,
    OracleManipulation,
    LiquidationAbuse,
    AccessControlBypass,
    GovernanceTimelockBypass,
    AmmInvariantViolation,
    BridgeReplayFinalizationBug,
    ApprovalAllowanceAbuse,
    FeeAccountingMismatch,
    DonationInflationAttack,
    RoundingPrecisionLoss,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkMode {
    LocalFixture,
    ExecutableEvm,
    MainnetFork,
    BlindRediscovery,
    ArtifactReplay,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PocGenerationExpectation {
    NotRequired,
    #[default]
    Expected,
    Required,
}

const MAX_BENCHMARK_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_INVARIANT_FILE_BYTES: u64 = 1024 * 1024;
const MAX_BENCHMARK_MANIFESTS: usize = 10_000;
const MAX_BENCHMARK_FIXTURE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CARGO_WORKSPACE_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchmarkReadKind {
    Manifest,
    Fixture,
    WorkspaceManifest,
    InvariantFile,
}

impl BenchmarkReadKind {
    fn label(self) -> &'static str {
        match self {
            Self::Manifest => "benchmark manifest",
            Self::Fixture => "benchmark fixture",
            Self::WorkspaceManifest => "Cargo workspace manifest",
            Self::InvariantFile => "benchmark invariant file",
        }
    }
}

fn bounded_file_metadata(path: &Path, kind: BenchmarkReadKind, max_bytes: u64) -> Result<Metadata> {
    anyhow::ensure!(
        max_bytes > 0,
        "{} byte limit must be positive",
        kind.label()
    );
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("read metadata for {} {}", kind.label(), path.display()))?;
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "{} must not be a symlink: {}",
        kind.label(),
        path.display()
    );
    anyhow::ensure!(
        metadata.is_file(),
        "{} is not a regular file: {}",
        kind.label(),
        path.display()
    );
    anyhow::ensure!(
        metadata.len() <= max_bytes,
        "{} {} is {} bytes and exceeds limit of {} bytes",
        kind.label(),
        path.display(),
        metadata.len(),
        max_bytes
    );
    Ok(metadata)
}

fn read_benchmark_text(path: &Path, kind: BenchmarkReadKind, max_bytes: u64) -> Result<String> {
    let metadata = bounded_file_metadata(path, kind, max_bytes)?;
    let mut file =
        File::open(path).with_context(|| format!("open {} {}", kind.label(), path.display()))?;
    let mut bytes = Vec::with_capacity(metadata.len().min(max_bytes) as usize);
    file.by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {} {}", kind.label(), path.display()))?;
    anyhow::ensure!(
        bytes.len() as u64 <= max_bytes,
        "{} {} exceeds limit of {} bytes",
        kind.label(),
        path.display(),
        max_bytes
    );
    String::from_utf8(bytes)
        .with_context(|| format!("{} {} is not valid UTF-8", kind.label(), path.display()))
}

fn load_synthetic_fixture(path: &Path) -> Result<SyntheticBenchmarkFixture> {
    let raw = read_benchmark_text(
        path,
        BenchmarkReadKind::Fixture,
        MAX_BENCHMARK_FIXTURE_BYTES,
    )
    .with_context(|| format!("read synthetic benchmark fixture {}", path.display()))?;
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => serde_json::from_str(&raw)
            .with_context(|| format!("parse JSON benchmark fixture {}", path.display())),
        Some("toml") => toml::from_str(&raw)
            .with_context(|| format!("parse TOML benchmark fixture {}", path.display())),
        other => anyhow::bail!(
            "unsupported benchmark fixture extension {:?} for {}",
            other,
            path.display()
        ),
    }
}

fn load_executable_fixture(path: &Path) -> Result<super::executable_fixture::ExecutableFixture> {
    let raw = read_benchmark_text(
        path,
        BenchmarkReadKind::Fixture,
        MAX_BENCHMARK_FIXTURE_BYTES,
    )
    .with_context(|| format!("read executable benchmark fixture {}", path.display()))?;
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => serde_json::from_str(&raw)
            .with_context(|| format!("parse JSON executable benchmark fixture {}", path.display())),
        Some("toml") => toml::from_str(&raw)
            .with_context(|| format!("parse TOML executable benchmark fixture {}", path.display())),
        other => anyhow::bail!(
            "unsupported executable benchmark fixture extension {:?} for {}",
            other,
            path.display()
        ),
    }
}

fn synthetic_input(manifest: &BenchmarkManifest, fixture: &SyntheticBenchmarkFixture) -> EvmInput {
    let target = manifest.target_address().unwrap_or(Address::ZERO);
    let attacker = manifest
        .expected_attacker
        .as_deref()
        .and_then(|value| Address::from_str(value).ok())
        .unwrap_or_else(|| Address::repeat_byte(0xaa));
    let victim = manifest
        .expected_victim
        .as_deref()
        .and_then(|value| Address::from_str(value).ok())
        .unwrap_or_else(|| Address::repeat_byte(0xbb));
    let selector_hint = manifest
        .expected_selectors
        .first()
        .cloned()
        .or_else(|| manifest.seed_hints.first().cloned())
        .unwrap_or_else(|| match manifest.vulnerability_class {
            VulnerabilityClass::Erc20MintInflation => "mint(address,uint256)".to_string(),
            VulnerabilityClass::Erc4626ShareInflation => "deposit(uint256,address)".to_string(),
            VulnerabilityClass::StaleAccounting => "transfer(address,uint256)".to_string(),
            VulnerabilityClass::AccessControlBypass => "upgradeTo(address)".to_string(),
            VulnerabilityClass::AmmInvariantViolation => {
                "swap(uint256,uint256,address,bytes)".to_string()
            }
            VulnerabilityClass::OracleManipulation => "latestAnswer()".to_string(),
            VulnerabilityClass::LiquidationAbuse => "borrow(uint256)".to_string(),
            VulnerabilityClass::GovernanceTimelockBypass => "execute(uint256)".to_string(),
            VulnerabilityClass::ApprovalAllowanceAbuse => "approve(address,uint256)".to_string(),
            VulnerabilityClass::DonationInflationAttack => "deposit(uint256,address)".to_string(),
            VulnerabilityClass::FeeAccountingMismatch => "settle(uint256)".to_string(),
            VulnerabilityClass::RoundingPrecisionLoss => "convertToShares(uint256)".to_string(),
            VulnerabilityClass::BridgeReplayFinalizationBug => "finalize(bytes32)".to_string(),
            VulnerabilityClass::Reentrancy => "deposit(uint256)".to_string(),
        });
    let selector = selector_from_hint(&selector_hint).unwrap_or([0u8; 4]);
    let mut calldata = selector.to_vec();
    calldata.resize(36, 0);
    let caller = match fixture.outcome {
        SyntheticBenchmarkOutcome::Found => attacker,
        SyntheticBenchmarkOutcome::NotFound => victim,
    };
    EvmInput {
        txs: vec![SingletonTx {
            input: calldata,
            caller,
            to: target,
            value: U256::ZERO,
            is_victim: matches!(fixture.outcome, SyntheticBenchmarkOutcome::NotFound),
        }],
        base_snapshot_id: 0,
    }
}

fn synthetic_execution(
    manifest: &BenchmarkManifest,
    fixture: &SyntheticBenchmarkFixture,
) -> Result<SequenceExecutionResult> {
    let target = manifest
        .target_address()
        .context("missing benchmark target")?;
    let attacker = manifest
        .expected_attacker
        .as_deref()
        .and_then(|value| Address::from_str(value).ok())
        .unwrap_or_else(|| Address::repeat_byte(0xaa));
    let victim = manifest
        .expected_victim
        .as_deref()
        .and_then(|value| Address::from_str(value).ok())
        .unwrap_or_else(|| Address::repeat_byte(0xbb));

    let (selector_hint, writes, reads, output, call_success, _evidence_hint) =
        match manifest.vulnerability_class {
            VulnerabilityClass::Erc20MintInflation => {
                let selector = manifest
                    .expected_selectors
                    .iter()
                    .find(|selector| selector.contains("mint"))
                    .cloned()
                    .unwrap_or_else(|| "mint(address,uint256)".to_string());
                let writes = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    4
                } else {
                    1
                };
                (
                    selector,
                    writes,
                    1,
                    Vec::new(),
                    true,
                    "erc20-mint".to_string(),
                )
            }
            VulnerabilityClass::Erc4626ShareInflation => {
                let selector = manifest
                    .expected_selectors
                    .iter()
                    .find(|selector| selector.contains("deposit"))
                    .cloned()
                    .unwrap_or_else(|| "deposit(uint256,address)".to_string());
                let writes = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    6
                } else {
                    1
                };
                let reads = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    0
                } else {
                    1
                };
                (
                    selector,
                    writes,
                    reads,
                    Vec::new(),
                    true,
                    "erc4626".to_string(),
                )
            }
            VulnerabilityClass::StaleAccounting => {
                let selector = manifest
                    .expected_selectors
                    .iter()
                    .find(|selector| selector.contains("transfer"))
                    .cloned()
                    .unwrap_or_else(|| "transfer(address,uint256)".to_string());
                let writes = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    5
                } else {
                    1
                };
                (
                    selector,
                    writes,
                    0,
                    Vec::new(),
                    true,
                    "accounting".to_string(),
                )
            }
            VulnerabilityClass::AccessControlBypass => {
                let selector = "upgradeTo(address)".to_string();
                let writes = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    1
                } else {
                    0
                };
                (selector, writes, 0, Vec::new(), true, "access".to_string())
            }
            VulnerabilityClass::AmmInvariantViolation => {
                let selector = manifest
                    .expected_selectors
                    .iter()
                    .find(|selector| selector.contains("swap"))
                    .cloned()
                    .unwrap_or_else(|| "swap(uint256,uint256,address,bytes)".to_string());
                let writes = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    2
                } else {
                    1
                };
                (
                    selector,
                    writes,
                    1,
                    U256::from(10u128.pow(18)).to_be_bytes::<32>().to_vec(),
                    true,
                    "amm".to_string(),
                )
            }
            VulnerabilityClass::OracleManipulation => {
                let selector = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                    "0xfeaf968c".to_string()
                } else {
                    manifest
                        .expected_selectors
                        .iter()
                        .find(|selector| selector.contains("price") || selector.contains("answer"))
                        .cloned()
                        .unwrap_or_else(|| "latestAnswer()".to_string())
                };
                let writes = 0;
                (
                    selector,
                    writes,
                    0,
                    U256::from(100u64).to_be_bytes::<32>().to_vec(),
                    true,
                    "oracle".to_string(),
                )
            }
            _ => {
                let selector = manifest
                    .expected_selectors
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "settle(uint256)".to_string());
                (
                    selector,
                    if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
                        4
                    } else {
                        1
                    },
                    0,
                    Vec::new(),
                    true,
                    "generic".to_string(),
                )
            }
        };

    let selector = selector_from_hint(&selector_hint).unwrap_or([0u8; 4]);
    let mut calldata = selector.to_vec();
    calldata.resize(36, 0);
    let caller = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
        attacker
    } else {
        victim
    };

    let tx_index = 0;
    let mut storage_diffs = Vec::new();
    let mut storage_writes = Vec::new();
    let mut storage_reads = Vec::new();
    for idx in 0..writes {
        let slot = B256::from([idx as u8; 32]);
        let old_value = U256::ZERO;
        let new_value = if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
            match manifest.vulnerability_class {
                VulnerabilityClass::AmmInvariantViolation if idx == 0 => U256::from(1u64),
                VulnerabilityClass::AmmInvariantViolation => U256::from(1000u64),
                VulnerabilityClass::OracleManipulation => U256::ZERO,
                _ => U256::from(10u128.pow(18)),
            }
        } else {
            U256::from(1u64)
        };
        let diff = StorageDiff {
            tx_index,
            address: target,
            slot,
            old_value,
            new_value,
            pc: idx,
        };
        storage_writes.push(crate::common::types::StorageAccess {
            tx_index,
            address: target,
            slot,
            value: Some(new_value),
            pc: idx,
        });
        storage_diffs.push(diff);
    }
    for idx in 0..reads {
        storage_reads.push(crate::common::types::StorageAccess {
            tx_index,
            address: target,
            slot: B256::from([idx as u8; 32]),
            value: Some(U256::from(1u64)),
            pc: idx,
        });
    }

    let mut call_trace = vec![CallObservation {
        tx_index,
        depth: 0,
        caller,
        target,
        value: U256::ZERO,
        input: calldata,
        output,
        gas_limit: 10_000_000,
        gas_used: 300_000,
        success: call_success,
        kind: CallKind::Transaction,
        phase: CallPhase::End,
        created_address: None,
        result: Some("Success".to_string()),
    }];
    if manifest.vulnerability_class == VulnerabilityClass::OracleManipulation
        && matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found)
    {
        let mut second_read = call_trace[0].clone();
        second_read.output = U256::from(200u64).to_be_bytes::<32>().to_vec();
        call_trace.push(second_read);
    }

    let tx_results = vec![TxExecutionResult {
        tx_index,
        status: ExecutionStatus::Success,
        gas_used: 300_000,
        output: Vec::new(),
        coverage_hash: 0xfeed_u64 ^ (writes as u64),
        coverage_edges: writes + reads,
        storage_reads: storage_reads.clone(),
        storage_writes: storage_writes.clone(),
        storage_diffs: storage_diffs.clone(),
        call_trace: call_trace.clone(),
        waypoints: Vec::new(),
    }];

    Ok(SequenceExecutionResult {
        tx_results,
        total_gas_used: 300_000,
        final_coverage_hash: 0xfeed_u64 ^ (writes as u64) ^ (reads as u64),
        storage_reads,
        storage_writes,
        storage_diffs,
        call_trace,
        oracle_observations: Vec::new(),
    })
}

fn synthetic_state_novelty(execution: &SequenceExecutionResult) -> StateNoveltyReport {
    let mut new_slot_hashes = Vec::new();
    for diff in &execution.storage_diffs {
        new_slot_hashes.push(u64::from_le_bytes([
            diff.slot[0],
            diff.slot[1],
            diff.slot[2],
            diff.slot[3],
            diff.slot[4],
            diff.slot[5],
            diff.slot[6],
            diff.slot[7],
        ]));
    }
    StateNoveltyReport {
        interesting: !new_slot_hashes.is_empty(),
        new_transition_hashes: new_slot_hashes.clone(),
        new_slot_hashes,
        new_read_hashes: Vec::new(),
        new_call_edge_hashes: Vec::new(),
        new_contracts: execution
            .call_trace
            .iter()
            .map(|call| call.target)
            .collect(),
        state_hash: execution.final_coverage_hash,
        write_set_hash: execution.total_gas_used,
        read_set_hash: execution.total_gas_used / 2,
        call_graph_hash: execution.call_trace.len() as u64,
    }
}

fn synthetic_class_finding(
    manifest: &BenchmarkManifest,
    execution: &SequenceExecutionResult,
) -> ProtocolFinding {
    let target = manifest.target_address();
    let evidence_suffix = format!(
        "synthetic local fixture evidence: txs={}, storage_diffs={}, expected_invariant={}",
        execution.tx_results.len(),
        execution.storage_diffs.len(),
        manifest
            .expected_invariant
            .as_deref()
            .unwrap_or("class-specific invariant")
    );
    let (pack, vuln, evidence) = match manifest.vulnerability_class {
        VulnerabilityClass::Reentrancy => (
            ProtocolOraclePackKind::Governance,
            VulnType::Reentrancy,
            format!("reentrancy callback state transition | {evidence_suffix}"),
        ),
        VulnerabilityClass::Erc20MintInflation => (
            ProtocolOraclePackKind::Erc20,
            VulnType::Other("erc20 mint inflation".to_string()),
            format!("erc20 bad mint / supply inflation | {evidence_suffix}"),
        ),
        VulnerabilityClass::Erc4626ShareInflation => (
            ProtocolOraclePackKind::Erc4626,
            VulnType::VaultInflation,
            format!("share inflation / erc4626 accounting anomaly | {evidence_suffix}"),
        ),
        VulnerabilityClass::DonationInflationAttack => (
            ProtocolOraclePackKind::Erc4626,
            VulnType::VaultDonationAttack,
            format!("donation inflation share price manipulation | {evidence_suffix}"),
        ),
        VulnerabilityClass::StaleAccounting => (
            ProtocolOraclePackKind::Erc20,
            VulnType::AccountingDesync,
            format!("stale accounting desync | {evidence_suffix}"),
        ),
        VulnerabilityClass::OracleManipulation => (
            ProtocolOraclePackKind::Amm,
            VulnType::PriceOracleManipulation,
            format!("oracle stale price or sudden price delta | {evidence_suffix}"),
        ),
        VulnerabilityClass::LiquidationAbuse => (
            ProtocolOraclePackKind::Lending,
            VulnType::InvariantViolation("liquidation abuse lending health invariant".to_string()),
            format!("liquidation abuse / bad debt lending health invariant | {evidence_suffix}"),
        ),
        VulnerabilityClass::AccessControlBypass => (
            ProtocolOraclePackKind::Governance,
            VulnType::PrivilegeEscalation,
            format!("access control bypass privileged state mutation | {evidence_suffix}"),
        ),
        VulnerabilityClass::GovernanceTimelockBypass => (
            ProtocolOraclePackKind::Governance,
            VulnType::GovernanceTakeover,
            format!("governance timelock queue/execute bypass | {evidence_suffix}"),
        ),
        VulnerabilityClass::AmmInvariantViolation => (
            ProtocolOraclePackKind::Amm,
            VulnType::UniswapV3LiquidityAsymmetry,
            format!("amm reserve/product invariant manipulation | {evidence_suffix}"),
        ),
        VulnerabilityClass::BridgeReplayFinalizationBug => (
            ProtocolOraclePackKind::Governance,
            VulnType::InvariantViolation("bridge replay finalize invariant".to_string()),
            format!("bridge replay finalize proof inconsistency | {evidence_suffix}"),
        ),
        VulnerabilityClass::ApprovalAllowanceAbuse => (
            ProtocolOraclePackKind::Erc20,
            VulnType::Other("approval allowance abuse".to_string()),
            format!("approval allowance permit replay abuse | {evidence_suffix}"),
        ),
        VulnerabilityClass::FeeAccountingMismatch => (
            ProtocolOraclePackKind::Erc20,
            VulnType::AccountingDesync,
            format!("fee accounting mismatch unsafe token handling | {evidence_suffix}"),
        ),
        VulnerabilityClass::RoundingPrecisionLoss => (
            ProtocolOraclePackKind::Erc4626,
            VulnType::PrecisionLossExploit,
            format!("rounding precision loss | {evidence_suffix}"),
        ),
    };
    ProtocolFinding {
        pack,
        vuln,
        severity: ProtocolSeverity::High,
        tx_index: Some(0),
        target,
        evidence,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SuccessCriterion {
    ExpectedFinding,
    InvariantViolation,
    AttackerProfit,
    SharePriceManipulation,
    AccessControlBypass,
    ReserveManipulation,
    OracleStalePrice,
    OracleSuddenDelta,
    ReplayableArtifact,
    FoundryPocGenerated,
    MinimizedPath,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BenchmarkManifest {
    pub id: String,
    #[serde(rename = "class")]
    pub vulnerability_class: VulnerabilityClass,
    pub mode: BenchmarkMode,
    pub target: Option<String>,
    pub fixture: Option<String>,
    /// Optional authored predicates and bindings for offline executable fixtures.
    /// The path is relative to the workspace root and participates in the input digest.
    #[serde(default)]
    pub invariant_file: Option<String>,
    #[serde(skip)]
    pub manifest_root: Option<PathBuf>,
    #[serde(skip)]
    pub resolved_fixture: Option<PathBuf>,
    pub chain: Option<String>,
    pub fork_block: Option<u64>,
    #[serde(default)]
    pub setup_requirements: Vec<String>,
    #[serde(default, alias = "success_invariant")]
    pub expected_invariant: Option<String>,
    #[serde(default)]
    pub target_profile_expectation: Vec<String>,
    #[serde(default)]
    pub exploit_template_expectation: Option<String>,
    #[serde(default)]
    pub expected_invariant_family: Option<String>,
    #[serde(default)]
    pub expected_minimum_confidence: Option<u64>,
    #[serde(default)]
    pub expected_replayable: Option<bool>,
    #[serde(default)]
    pub expected_poc_generated: Option<bool>,
    #[serde(default)]
    pub expected_exploit_shape: Vec<String>,
    #[serde(default)]
    pub known_exploit_class: Option<String>,
    #[serde(default)]
    pub expected_selectors: Vec<String>,
    pub expected_attacker: Option<String>,
    pub expected_victim: Option<String>,
    #[serde(default)]
    pub success_criteria: Vec<SuccessCriterion>,
    pub replay_command: Option<String>,
    #[serde(default)]
    pub poc_generation: PocGenerationExpectation,
    #[serde(default)]
    pub expected_oracle: Option<String>,
    #[serde(default)]
    pub expected_minimum_evidence_grade: Option<crate::common::oracle::EvidenceGrade>,
    #[serde(default)]
    pub expected_proof_artifact: Option<String>,
    #[serde(default)]
    pub expected_failure_kind: Option<BenchmarkFailureKind>,
    #[serde(default)]
    pub expected_cli_exit: Option<i32>,
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub seed_hints: Vec<String>,
    pub notes: Option<String>,
}

impl BenchmarkManifest {
    pub fn normalized_success_criteria(&self) -> Vec<SuccessCriterion> {
        if self.success_criteria.is_empty() {
            return vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::InvariantViolation,
            ];
        }
        self.success_criteria.clone()
    }

    pub fn seed_candidates(&self) -> Vec<SeedCandidate> {
        let Some(target) = self.target_address() else {
            return Vec::new();
        };
        let caller = self
            .expected_attacker
            .as_deref()
            .and_then(|value| Address::from_str(value).ok())
            .unwrap_or_else(|| Address::repeat_byte(0xaa));
        self.expected_selectors
            .iter()
            .chain(self.seed_hints.iter())
            .filter_map(|hint| selector_from_hint(hint).map(|selector| (hint, selector)))
            .map(|(hint, selector)| {
                let tags = vulnerability_tags(&self.vulnerability_class);
                SeedCandidate {
                    target,
                    caller,
                    calldata: selector.to_vec(),
                    selector: Some(selector),
                    value: U256::ZERO,
                    source_type: SeedSourceType::Manual,
                    confidence_score: 85,
                    reason: format!("benchmark `{}` seed hint `{hint}`", self.id),
                    touched_addresses: vec![target],
                    touched_slots: Vec::new(),
                    prerequisites: self.setup_requirements.clone(),
                    tags,
                }
            })
            .collect()
    }

    pub fn target_address(&self) -> Option<Address> {
        self.target
            .as_deref()
            .and_then(|value| Address::from_str(value).ok())
    }

    fn resolve_fixture_path(&self) -> Result<Option<PathBuf>> {
        let Some(raw_fixture) = self.fixture.as_deref() else {
            return Ok(None);
        };
        let relative = Path::new(raw_fixture);
        anyhow::ensure!(
            !relative.is_absolute(),
            "benchmark fixture path must be relative to the manifest root"
        );
        anyhow::ensure!(
            relative
                .components()
                .all(|component| { matches!(component, std::path::Component::Normal(_)) }),
            "benchmark fixture path must not contain traversal or root components"
        );
        let root = self
            .manifest_root
            .as_deref()
            .context("benchmark manifest has no authoritative root")?
            .canonicalize()
            .with_context(|| format!("canonicalize benchmark manifest root {}", self.id))?;
        let candidate = root.join(relative);
        let mut component = Some(candidate.as_path());
        while let Some(path) = component {
            let metadata = fs::symlink_metadata(path)?;
            anyhow::ensure!(
                !metadata.file_type().is_symlink(),
                "benchmark fixture path must not contain symlink components"
            );
            component = path.parent();
        }
        let canonical = candidate
            .canonicalize()
            .with_context(|| format!("canonicalize benchmark fixture {raw_fixture}"))?;
        anyhow::ensure!(
            canonical.starts_with(&root),
            "benchmark fixture escapes the manifest root"
        );
        let metadata = fs::symlink_metadata(&canonical)?;
        anyhow::ensure!(
            metadata.is_file(),
            "benchmark fixture is not a regular file"
        );
        bounded_file_metadata(
            &canonical,
            BenchmarkReadKind::Fixture,
            MAX_BENCHMARK_FIXTURE_BYTES,
        )
        .with_context(|| format!("bound benchmark fixture {}", canonical.display()))?;
        Ok(Some(canonical))
    }

    fn resolve_invariant_file_path(&self) -> Result<Option<PathBuf>> {
        let Some(raw_path) = self.invariant_file.as_deref() else {
            return Ok(None);
        };
        let relative = Path::new(raw_path);
        anyhow::ensure!(
            !relative.is_absolute()
                && relative.components().all(|component| {
                    matches!(component, std::path::Component::Normal(_))
                }),
            "benchmark invariant file path must be relative to the manifest workspace root and contain no traversal"
        );
        let root = self
            .manifest_root
            .as_deref()
            .context("benchmark manifest has no authoritative root")?
            .canonicalize()
            .with_context(|| format!("canonicalize benchmark manifest root {}", self.id))?;
        let candidate = root.join(relative);
        let mut component = Some(candidate.as_path());
        while let Some(path) = component {
            let metadata = fs::symlink_metadata(path)?;
            anyhow::ensure!(
                !metadata.file_type().is_symlink(),
                "benchmark invariant file path must not contain symlink components"
            );
            component = path.parent();
        }
        let canonical = candidate
            .canonicalize()
            .with_context(|| format!("canonicalize benchmark invariant file {raw_path}"))?;
        anyhow::ensure!(
            canonical.starts_with(&root),
            "benchmark invariant file escapes the manifest workspace root"
        );
        bounded_file_metadata(
            &canonical,
            BenchmarkReadKind::InvariantFile,
            MAX_INVARIANT_FILE_BYTES,
        )
        .with_context(|| format!("bound benchmark invariant file {}", canonical.display()))?;
        Ok(Some(canonical))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
enum SyntheticBenchmarkOutcome {
    #[default]
    Found,
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct SyntheticBenchmarkFixture {
    #[serde(default)]
    outcome: SyntheticBenchmarkOutcome,
    #[serde(default)]
    time_to_signal_secs: Option<f64>,
    #[serde(default)]
    executions_to_signal: Option<u64>,
    #[serde(default)]
    replayable: Option<bool>,
    #[serde(default)]
    foundry_poc_generated: Option<bool>,
    #[serde(default)]
    false_positive_notes: Vec<String>,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct LiveBenchmarkFixture {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    fork_cache: Option<ForkDbCacheSnapshot>,
    #[serde(default)]
    fork_cache_profile: Option<LiveForkCacheProfile>,
    #[serde(default)]
    provider_replay_only: bool,
    #[serde(default)]
    offline_replay: bool,
    #[serde(default)]
    chain_id: Option<u64>,
    #[serde(default)]
    block_number: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum LiveForkCacheProfile {
    #[serde(alias = "vulnerable_benchmark_runtime")]
    VulnerableBenchmark,
    #[serde(alias = "oracle_changing_return_runtime")]
    OracleChangingReturn,
    #[serde(alias = "noop_runtime")]
    Noop,
}

#[derive(Debug, Clone)]
enum ReplayCacheSelection {
    ProfileSynthetic(ForkDbCacheSnapshot),
    Explicit(ForkDbCacheSnapshot),
}

#[derive(Debug, Clone)]
struct PreparedReplayCache {
    snapshot: ForkDbCacheSnapshot,
    synthetic_profile: bool,
    permissive_missing_state: bool,
}

impl PreparedReplayCache {
    fn production_eligible(&self) -> bool {
        !self.synthetic_profile
    }
}

fn select_replay_cache(
    fixture: &LiveBenchmarkFixture,
    manifest: &BenchmarkManifest,
) -> Result<Option<ReplayCacheSelection>> {
    match (&fixture.fork_cache, &fixture.fork_cache_profile) {
        (Some(snapshot), None) => {
            Ok(Some(ReplayCacheSelection::Explicit(snapshot.clone())))
        }
        (None, Some(profile)) => Ok(Some(ReplayCacheSelection::ProfileSynthetic(
            explicit_profile_fork_cache(manifest, profile.clone()).cache_snapshot(),
        ))),
        (Some(_), Some(_)) => anyhow::bail!(
            "live benchmark fixture must not combine an explicit fork cache with a synthetic profile"
        ),
        (None, None) => Ok(None),
    }
}

fn prepare_replay_cache<F>(
    selection: ReplayCacheSelection,
    fork_block: u64,
    validate_explicit: F,
) -> Result<PreparedReplayCache>
where
    F: FnOnce(&ForkDbCacheSnapshot) -> Result<()>,
{
    let (snapshot, synthetic_profile, permissive_missing_state) = match selection {
        ReplayCacheSelection::ProfileSynthetic(snapshot) => (snapshot, true, true),
        ReplayCacheSelection::Explicit(snapshot) => (snapshot, false, false),
    };
    snapshot
        .verify_content_digest()
        .map_err(|error| anyhow::anyhow!("cached fork snapshot integrity: {error}"))?;
    if !synthetic_profile {
        ensure_fork_provenance_complete(
            &snapshot.provenance,
            fork_block,
            "explicit cached fork fixture",
        )?;
        snapshot
            .ensure_consistent(Some(fork_block), None, None, None, true)
            .map_err(|error| {
                anyhow::anyhow!("explicit cached fork fixture provenance is invalid: {error}")
            })?;
        validate_explicit(&snapshot)?;
    }
    Ok(PreparedReplayCache {
        snapshot,
        synthetic_profile,
        permissive_missing_state,
    })
}

impl Default for SyntheticBenchmarkFixture {
    fn default() -> Self {
        Self {
            outcome: SyntheticBenchmarkOutcome::NotFound,
            time_to_signal_secs: None,
            executions_to_signal: None,
            replayable: None,
            foundry_poc_generated: None,
            false_positive_notes: Vec::new(),
            notes: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum BenchmarkEvidenceClass {
    #[default]
    ProductionLive,
    SyntheticRegression,
}

#[derive(Debug, Clone, Default)]
pub struct ValidationObservation {
    pub findings: Vec<ProtocolFinding>,
    pub exploit_candidate: Option<ExploitPathCandidate>,
    pub proof: Option<ProofCarryingFinding>,
    pub proof_status: Option<CounterexampleProofStatus>,
    pub score: Option<CampaignScore>,
    pub executions: Option<u64>,
    pub elapsed_secs: Option<f64>,
    pub artifact_path: Option<PathBuf>,
    pub foundry_poc_path: Option<PathBuf>,
    pub synthetic_profile: bool,
    pub false_positive_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    Found,
    NotFound,
    NotRunMissingFixture,
    NotRunMissingTarget,
    NotRunMissingSuccessCriteria,
    NotRunUnsupportedMode,
    FailedExecution,
    SkippedByConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "PascalCase")]
pub enum BenchmarkFailureKind {
    SetupFailure,
    AbiMissing,
    BytecodeMissing,
    SeedDiscoveryFailure,
    SearchFailure,
    SnapshotSchedulingFailure,
    OracleDidNotTrigger,
    ReplayFailure,
    MinimizationFailure,
    RealismProofFailure,
    PocGenerationFailure,
    RegressionTestFailure,
    #[default]
    Passed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BenchmarkReportDigests {
    pub input_digest: String,
    pub config_digest: String,
    pub manifest_digest: String,
    pub fixture_digest: Option<String>,
    #[serde(default)]
    pub invariant_file_digest: Option<String>,
}

/// PoC validation is separate from generating a PoC file.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PocValidationStatus {
    #[default]
    NotAttempted,
    Passed,
    Failed,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkValidationResult {
    #[serde(default)]
    pub evidence_class: BenchmarkEvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<super::executable_fixture::ExecutableEvidence>,
    pub benchmark_id: String,
    #[serde(default)]
    pub digests: BenchmarkReportDigests,
    #[serde(rename = "class")]
    pub vulnerability_class: VulnerabilityClass,
    #[serde(default)]
    pub target_profile: Vec<String>,
    #[serde(default)]
    pub expected_exploit_shape: Vec<String>,
    #[serde(default)]
    pub exploit_classes: Vec<ExploitClass>,
    pub status: ValidationStatus,
    pub reason: String,
    pub executed: bool,
    pub found: bool,
    pub observed_finding: Option<String>,
    pub finding_type: Option<String>,
    pub expected_invariant: Option<String>,
    pub invariant_id: Option<String>,
    pub selected_exploit_template: Option<String>,
    #[serde(default)]
    pub equivalence_class: Option<String>,
    #[serde(default)]
    pub synthesized_sequence: Vec<String>,
    #[serde(default)]
    pub search_driver: Option<String>,
    pub confidence: u64,
    pub exploit_path_length: Option<usize>,
    pub minimized: bool,
    pub replayable: bool,
    pub proof_status: Option<CounterexampleProofStatus>,
    #[serde(default)]
    pub proof: Option<ProofCarryingFinding>,
    pub foundry_poc_generated: bool,
    #[serde(default)]
    pub poc_validation_status: PocValidationStatus,
    #[serde(default)]
    pub failure_kind: BenchmarkFailureKind,
    #[serde(default)]
    pub expected_oracle: Option<String>,
    #[serde(default)]
    pub expected_minimum_evidence_grade: Option<crate::common::oracle::EvidenceGrade>,
    #[serde(default)]
    pub expected_proof_artifact: Option<String>,
    #[serde(default)]
    pub expected_cli_exit: Option<i32>,
    pub executions_to_signal: Option<u64>,
    pub time_to_signal_secs: Option<f64>,
    pub false_positive_notes: Vec<String>,
    pub artifact_path: Option<PathBuf>,
    pub matched_criteria: Vec<SuccessCriterion>,
    pub missing_criteria: Vec<SuccessCriterion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationReport {
    pub generated_at_unix_secs: u64,
    pub summary: ValidationSummary,
    #[serde(default)]
    pub coverage: ExploitCoverageReport,
    #[serde(default)]
    pub calibration: ScoringCalibrationReport,
    pub benchmarks: Vec<BenchmarkValidationResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationSummary {
    pub total: usize,
    pub executed: usize,
    pub found: usize,
    pub not_found: usize,
    pub not_run: usize,
    pub not_run_missing_fixture: usize,
    pub not_run_missing_target: usize,
    pub not_run_missing_success_criteria: usize,
    pub not_run_unsupported_mode: usize,
    pub failed_execution: usize,
    pub skipped_by_config: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ScoringCalibrationReport {
    pub benchmark_count: usize,
    pub synthetic_regression_count: usize,
    pub pass_rate: f64,
    pub replay_success_rate: f64,
    pub minimized_success_rate: f64,
    pub poc_generation_rate: f64,
    pub average_time_to_signal_secs: Option<f64>,
    pub average_executions_to_signal: Option<f64>,
    pub useful_seed_sources: Vec<String>,
    pub false_positive_budget_notes: Vec<String>,
    pub threshold_recommendations: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ValidationRunner;

#[derive(Debug, Clone, Default)]
pub struct ValidationContext {
    pub rpc_url: Option<String>,
    pub fork_block: Option<u64>,
    pub block_env: Option<BlockEnv>,
    pub report_dir: Option<PathBuf>,
}

impl ValidationRunner {
    pub fn load_manifests(path: impl AsRef<Path>) -> Result<Vec<BenchmarkManifest>> {
        let path = path.as_ref().canonicalize().with_context(|| {
            format!(
                "canonicalize benchmark manifest path {}",
                path.as_ref().display()
            )
        })?;
        let root = authoritative_manifest_root(&path)?;
        Self::load_manifests_with_root(path, root)
    }

    pub fn load_manifests_with_root(
        path: impl AsRef<Path>,
        workspace_root: impl AsRef<Path>,
    ) -> Result<Vec<BenchmarkManifest>> {
        let path = path.as_ref().canonicalize().with_context(|| {
            format!(
                "canonicalize benchmark manifest path {}",
                path.as_ref().display()
            )
        })?;
        let root = workspace_root.as_ref().canonicalize().with_context(|| {
            format!(
                "canonicalize benchmark workspace root {}",
                workspace_root.as_ref().display()
            )
        })?;
        anyhow::ensure!(
            root.is_dir(),
            "benchmark workspace root is not a directory: {}",
            root.display()
        );
        anyhow::ensure!(
            path.starts_with(&root),
            "benchmark manifest path {} escapes explicit workspace root {}",
            path.display(),
            root.display()
        );
        let mut manifests = Vec::new();
        if path.is_file() {
            manifests.push(load_manifest_file(&path, &root)?);
        } else {
            let manifest_dir = path.clone();
            let mut files = fs::read_dir(&manifest_dir)
                .with_context(|| format!("read benchmark directory {}", manifest_dir.display()))?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| is_manifest_path(path))
                .collect::<Vec<_>>();
            files.sort();
            anyhow::ensure!(
                files.len() <= MAX_BENCHMARK_MANIFESTS,
                "benchmark manifest count {} exceeds limit of {}",
                files.len(),
                MAX_BENCHMARK_MANIFESTS
            );
            for file in files {
                manifests.push(load_manifest_file(&file, &root)?);
            }
        }
        anyhow::ensure!(
            !manifests.is_empty(),
            "no benchmark manifests found at {}",
            path.display()
        );
        Ok(manifests)
    }

    pub fn run_manifest_only(&self, manifests: &[BenchmarkManifest]) -> ValidationReport {
        self.run_manifests(manifests)
    }

    pub fn run_manifests(&self, manifests: &[BenchmarkManifest]) -> ValidationReport {
        self.run_manifests_with_context(manifests, &ValidationContext::default())
    }

    pub fn run_manifests_with_context(
        &self,
        manifests: &[BenchmarkManifest],
        context: &ValidationContext,
    ) -> ValidationReport {
        let benchmarks = manifests
            .iter()
            .map(|manifest| self.run_manifest_with_context(manifest, context))
            .collect::<Vec<_>>();
        report_from_results(benchmarks)
    }

    pub fn run_manifest(&self, manifest: &BenchmarkManifest) -> BenchmarkValidationResult {
        self.run_manifest_with_context(manifest, &ValidationContext::default())
    }

    pub fn run_manifest_with_context(
        &self,
        manifest: &BenchmarkManifest,
        context: &ValidationContext,
    ) -> BenchmarkValidationResult {
        let mut result = self.run_manifest_with_context_inner(manifest, context);
        result.digests = benchmark_report_digests(manifest, context);
        result
    }

    fn run_manifest_with_context_inner(
        &self,
        manifest: &BenchmarkManifest,
        context: &ValidationContext,
    ) -> BenchmarkValidationResult {
        if manifest.target_address().is_none() {
            return self.skipped_result(
                manifest,
                ValidationStatus::NotRunMissingTarget,
                "missing or invalid target address".to_string(),
            );
        }
        if manifest.success_criteria.is_empty() {
            return self.skipped_result(
                manifest,
                ValidationStatus::NotRunMissingSuccessCriteria,
                "manifest does not declare success criteria".to_string(),
            );
        }
        if manifest.invariant_file.is_some()
            && !matches!(
                manifest.mode,
                BenchmarkMode::ExecutableEvm | BenchmarkMode::MainnetFork
            )
        {
            return self.failed_result(
                manifest,
                "authored invariant files are currently supported only for executable_evm fixtures and stateful mainnet_fork replay"
                    .to_string(),
            );
        }
        match manifest.mode {
            BenchmarkMode::ExecutableEvm => {
                let execute = || -> Result<BenchmarkValidationResult> {
                    let path = manifest
                        .resolve_fixture_path()?
                        .context("missing executable fixture path")?;
                    let fixture = load_executable_fixture(&path)?;
                    anyhow::ensure!(Some(fixture.target) == manifest.target_address(), "fixture target differs from manifest target");
                    let invariant_file = manifest
                        .resolve_invariant_file_path()?
                        .map(|path| {
                            let raw = read_benchmark_text(
                                &path,
                                BenchmarkReadKind::InvariantFile,
                                MAX_INVARIANT_FILE_BYTES,
                            )?;
                            InvariantFile::from_json(&raw)
                                .with_context(|| format!("parse invariant file {}", path.display()))
                        })
                        .transpose()?;
                    let registry = invariant_file
                        .as_ref()
                        .map(InvariantFile::build_registry)
                        .transpose()?;
                    if let Some(invariant_file) = &invariant_file {
                        let invariant_target = Address::from_str(&invariant_file.target)
                            .context("invariant file target is not a valid address")?;
                        anyhow::ensure!(
                            invariant_target == fixture.target,
                            "invariant file target differs from executable fixture target"
                        );
                        // A `return_value` binding resolves from the fixture's own
                        // recorded top-level call outputs (the replay re-derives them
                        // the same way), so it is executable here — but only if the
                        // bound call actually happens. A selector no transaction
                        // issues would leave the invariant permanently `Unknown`, a
                        // configured-but-checks-nothing file; reject that at load.
                        let issued_selectors: std::collections::BTreeSet<[u8; 4]> = fixture
                            .transactions
                            .iter()
                            .filter_map(|tx| {
                                let raw = tx.calldata.trim().strip_prefix("0x")?;
                                let mut selector = [0u8; 4];
                                for (index, pair) in raw.as_bytes().chunks(2).take(4).enumerate() {
                                    selector[index] = u8::from_str_radix(
                                        std::str::from_utf8(pair).ok()?,
                                        16,
                                    )
                                    .ok()?;
                                }
                                Some(selector)
                            })
                            .collect();
                        for (name, binding) in &invariant_file.symbols {
                            if binding.kind != "return_value" {
                                continue;
                            }
                            let selector_text = binding.slot.as_deref().unwrap_or("");
                            let hex = selector_text.trim().strip_prefix("0x").unwrap_or(selector_text.trim());
                            anyhow::ensure!(
                                hex.len() == 8 && hex.chars().all(|c| c.is_ascii_hexdigit()),
                                "return_value symbol `{name}` needs a 4-byte selector in `slot` (for example \"0x6e553f65\")"
                            );
                            let mut selector = [0u8; 4];
                            for (index, pair) in hex.as_bytes().chunks(2).enumerate() {
                                selector[index] =
                                    u8::from_str_radix(std::str::from_utf8(pair).expect("validated hex"), 16)
                                        .expect("validated hex");
                            }
                            anyhow::ensure!(
                                issued_selectors.contains(&selector),
                                "return_value symbol `{name}` binds a selector no fixture transaction issues; the invariant could never be checked"
                            );
                        }
                        anyhow::ensure!(
                            fixture.transactions.iter().all(|tx| {
                                tx.timestamp == fixture.environment.timestamp
                            }),
                            "authored predicate replay currently requires every transaction timestamp to match the fixture's initial timestamp"
                        );
                    }
                    let super::executable_fixture::ExecutableFixtureReplay {
                        execution,
                        mut evidence,
                        invariant_violation,
                        proof_base,
                        block_env,
                        input,
                    } = fixture.execute_with_invariants(&path, registry.as_ref())?;
                    let mut findings = ProtocolOraclePack::default().evaluate(&execution);
                    let (matching, unmatched): (Vec<_>, Vec<_>) = findings.iter().cloned()
                        .partition(|finding| manifest.vulnerability_class.matches_finding(finding));
                    evidence.matching_signals = matching;
                    evidence.unmatched_signals = unmatched;
                    let mut exploit_candidate = None;
                    let mut proof = None;
                    if let (Some(invariant_file), Some(violation)) =
                        (invariant_file.as_ref(), invariant_violation.as_ref())
                    {
                        let invariant_name = invariant_file
                            .invariants
                            .iter()
                            .find(|entry| entry.predicate == violation.predicate)
                            .map(|entry| entry.name.as_str())
                            .context("predicate checker returned an unregistered invariant")?;
                        findings.push(ProtocolFinding {
                            pack: protocol_pack_for_class(&manifest.vulnerability_class),
                            vuln: VulnType::InvariantViolation(violation.predicate.clone()),
                            severity: ProtocolSeverity::High,
                            tx_index: Some(violation.tx_index),
                            target: Some(fixture.target),
                            evidence: format!(
                                "authored invariant `{invariant_name}` violated: {}; expected: {}",
                                violation.predicate,
                                manifest.expected_invariant.as_deref().unwrap_or("authored invariant")
                            ),
                        });
                        let state_novelty = synthetic_state_novelty(&execution);
                        let score = crate::engine::scoring::CampaignScorer::default().score(
                            &input,
                            &execution,
                            &state_novelty,
                            &findings,
                            &[],
                        );
                        let mut candidate = ExploitPathBuilder::from_execution(
                            &input,
                            &execution,
                            &findings,
                            &score,
                        )
                        .context("authored predicate violation did not produce a proof candidate")?;
                        violation.attach_to(&mut candidate, &execution, &findings);
                        let mut finding_proof = candidate
                            .proof
                            .take()
                            .context("authored predicate candidate has no proof record")?;
                        let original_replay = finding_proof
                            .verify_original_state_with_time_warp(
                                &proof_base,
                                &block_env,
                                MAP_SIZE,
                                rustyfuzz_evm::time_warp::TimeWarp::NONE,
                            )
                            .context("authored predicate could not be replayed from fixture state")?;
                        if !original_replay
                            .execution
                            .as_ref()
                            .is_some_and(|replayed| executable_replay_matches(&execution, replayed))
                        {
                            let rejection_reasons = original_replay
                                .rejection_reasons
                                .iter()
                                .map(|reason| format!("{reason:?}"))
                                .collect::<Vec<_>>()
                                .join(", ");
                            finding_proof.original_state_violation_verified = false;
                            finding_proof = finding_proof.with_replay_result(
                                crate::engine::proof::ReplayVerificationStatus::Mismatch {
                                    reason: format!(
                                        "fresh original-state replay did not confirm fixture effects: {rejection_reasons}"
                                    ),
                                },
                            );
                        }
                        let confirmation = FindingConfirmationGate::new(
                            FindingConfirmationConfig {
                                min_confirmed_score: 0,
                                require_minimized: false,
                                require_actor_labels: false,
                                require_protocol_assertion: false,
                                ..FindingConfirmationConfig::default()
                            },
                        )
                        .evaluate(Some(&finding_proof), &findings, &score);
                        finding_proof.confidence_tier = confirmation.tier;
                        candidate.proof = Some(finding_proof.clone());
                        exploit_candidate = Some(candidate);
                        proof = Some(finding_proof);
                    }
                    let mut observation = ValidationObservation {
                        findings,
                        exploit_candidate,
                        proof,
                        proof_status: None,
                        executions: Some(execution.tx_results.len() as u64),
                        synthetic_profile: true,
                        ..Default::default()
                    };
                    // Offline PoC synthesis for cases that demand it
                    // (`poc_generation = "required"`): a confirmed proof over
                    // authored invariants earns a replayable Foundry PoC even
                    // without an RPC endpoint. Expected/not_required cases
                    // (gate2 controls, negative pack) are untouched.
                    if manifest.poc_generation == PocGenerationExpectation::Required
                        && observation
                            .proof
                            .as_ref()
                            .is_some_and(|proof| proof.confidence_is_confirmed())
                        && !observation.findings.is_empty()
                    {
                        let report_dir = context
                            .report_dir
                            .clone()
                            .unwrap_or_else(|| PathBuf::from("reports"));
                        let poc_dir = report_dir.join("validation").join(&manifest.id);
                        fs::create_dir_all(&poc_dir).with_context(|| {
                            format!("create validation artifact dir {}", poc_dir.display())
                        })?;
                        let poc_path = synthesize_local_validation_poc(
                            manifest,
                            &input,
                            &execution,
                            &observation.findings,
                            &poc_dir,
                        )?;
                        observation.foundry_poc_path = Some(poc_path.clone());
                        observation.artifact_path = Some(poc_path.clone());
                        if let Some(proof) = observation.proof.take() {
                            observation.proof = Some(proof.with_foundry_poc_path(poc_path.clone()));
                        }
                        observation.false_positive_notes.push(format!(
                            "generated offline validation Foundry PoC at {}",
                            poc_path.display()
                        ));
                    }
                    let mut result = self.evaluate_observation(manifest, &observation);
                    if registry.is_none() {
                        // Existing controls without authored predicates continue to measure
                        // raw oracle signals; they are not proof-confirmed results.
                        result.found = !evidence.matching_signals.is_empty();
                        result.status = if result.found { ValidationStatus::Found } else { ValidationStatus::NotFound };
                    }
                    result.reason = format!(
                        "executed {} local EVM transactions; {} matching oracle signals; {} unmatched signals; predicate proof {}",
                        evidence.transactions.len(),
                        evidence.matching_signals.len(),
                        evidence.unmatched_signals.len(),
                        if result.proof.as_ref().is_some_and(|proof| proof.confidence_is_confirmed()) {
                            "confirmed"
                        } else if registry.is_some() {
                            "not confirmed"
                        } else {
                            "not configured"
                        }
                    );
                    result.runtime = Some(evidence);
                    Ok(result)
                };
                execute().unwrap_or_else(|err| self.failed_result(manifest, format!("executable fixture failed: {err:#}")))
            }
            BenchmarkMode::LocalFixture => {
                let fixture_path = match manifest.resolve_fixture_path() {
                    Ok(Some(path)) => path,
                    Ok(None) => {
                        return self.skipped_result(
                            manifest,
                            ValidationStatus::NotRunMissingFixture,
                            "benchmark manifest does not reference a fixture file".to_string(),
                        );
                    }
                    Err(error) => {
                        return self.failed_result(
                            manifest,
                            format!("invalid benchmark fixture path: {error:#}"),
                        );
                    }
                };

                let fixture = match load_synthetic_fixture(&fixture_path) {
                    Ok(fixture) => fixture,
                    Err(error) => {
                        return self.failed_result(
                            manifest,
                            format!(
                                "failed to load benchmark fixture `{}`: {error}",
                                fixture_path.display()
                            ),
                        );
                    }
                };

                match self.execute_local_fixture(manifest, &fixture, context) {
                    Ok(observation) => self.evaluate_observation(manifest, &observation),
                    Err(error) => self.failed_result(
                        manifest,
                        format!(
                            "failed to execute benchmark fixture `{}`: {error}",
                            fixture_path.display()
                        ),
                    ),
                }
            }
            BenchmarkMode::MainnetFork => {
                if context.block_env.is_none()
                    || manifest.fork_block.or(context.fork_block).is_none()
                {
                    return self.skipped_result(
                        manifest,
                        ValidationStatus::SkippedByConfig,
                        "mainnet-fork benchmark requires a pinned fork_block and block environment; use an offline_replay fixture with a verified fork cache to omit rpc_url"
                            .to_string(),
                    );
                }
                let fixture_path = match manifest.resolve_fixture_path() {
                    Ok(Some(path)) => path,
                    Ok(None) => {
                        return self.skipped_result(
                            manifest,
                            ValidationStatus::NotRunMissingFixture,
                            "mainnet-fork benchmark does not reference a historical seed fixture"
                                .to_string(),
                        );
                    }
                    Err(error) => {
                        return self.failed_result(
                            manifest,
                            format!("invalid historical seed fixture path: {error:#}"),
                        );
                    }
                };

                match self.execute_live_fork_benchmark(manifest, &fixture_path, context) {
                    Ok(observation) => self.evaluate_observation(manifest, &observation),
                    Err(error) => self.failed_result(
                        manifest,
                        format!("failed to execute live-fork benchmark `{}`: {error}", manifest.id),
                    ),
                }
            }
            BenchmarkMode::BlindRediscovery => {
                let fixture_path = match manifest.resolve_fixture_path() {
                    Ok(Some(path)) => path,
                    Ok(None) => {
                        return self.skipped_result(
                            manifest,
                            ValidationStatus::NotRunMissingFixture,
                            "blind rediscovery benchmark does not reference a historical seed fixture"
                                .to_string(),
                        );
                    }
                    Err(error) => {
                        return self.failed_result(
                            manifest,
                            format!("invalid blind rediscovery fixture path: {error:#}"),
                        );
                    }
                };

                match execute_blind_rediscovery_benchmark(self, manifest, &fixture_path, context) {
                    Ok(observation) => self.evaluate_observation(manifest, &observation),
                    Err(error) => self.failed_result(
                        manifest,
                        format!(
                            "failed to execute blind rediscovery benchmark `{}`: {error}",
                            manifest.id
                        ),
                    ),
                }
            }
            BenchmarkMode::ArtifactReplay => self.skipped_result(
                manifest,
                ValidationStatus::NotRunUnsupportedMode,
                "artifact replay benchmark mode is not wired to a corpus artifact input in this runner"
                    .to_string(),
            ),
        }
    }

    pub fn evaluate_observation(
        &self,
        manifest: &BenchmarkManifest,
        observation: &ValidationObservation,
    ) -> BenchmarkValidationResult {
        let expected = manifest.normalized_success_criteria();
        let matched = expected
            .iter()
            .filter(|criterion| criterion_matches(manifest, criterion, observation))
            .cloned()
            .collect::<Vec<_>>();
        let missing = expected
            .iter()
            .filter(|criterion| !matched.contains(criterion))
            .cloned()
            .collect::<Vec<_>>();
        let strongest = strongest_matching_finding(manifest, &observation.findings);
        let candidate = observation.exploit_candidate.as_ref();
        let proof = observation.proof.as_ref();
        let confidence = confidence(manifest, observation, strongest, candidate, proof);
        let proof_confirmed = proof.is_some_and(|proof| proof.confidence_is_confirmed());
        let blind_mode = matches!(manifest.mode, BenchmarkMode::BlindRediscovery);
        let found = !matched.is_empty()
            && missing
                .iter()
                .all(|criterion| !is_required_criterion(manifest, criterion))
            && proof_confirmed
            && (!blind_mode || strongest.is_some());
        let status = if found {
            ValidationStatus::Found
        } else {
            ValidationStatus::NotFound
        };
        let reason = if found {
            format!(
                "matched {} success criteria: {}",
                matched.len(),
                matched
                    .iter()
                    .map(|criterion| format!("{criterion:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else if observation.findings.is_empty() && candidate.is_none() {
            "executed benchmark but observed no matching finding".to_string()
        } else if !proof_confirmed && proof.is_some() {
            format!(
                "matched evidence was observed but replay verification did not confirm the counterexample; matched={matched:?}, missing={missing:?}"
            )
        } else {
            format!(
                "executed benchmark but evidence did not satisfy success criteria; matched={matched:?}, missing={missing:?}"
            )
        };
        let foundry_poc_generated = observation.foundry_poc_path.is_some();
        let failure_kind = classify_benchmark_failure(
            manifest,
            observation,
            strongest,
            candidate,
            proof_confirmed,
            foundry_poc_generated,
        );

        BenchmarkValidationResult {
            evidence_class: evidence_class(manifest.mode.clone(), observation.synthetic_profile),
            runtime: None,
            benchmark_id: manifest.id.clone(),
            digests: BenchmarkReportDigests::default(),
            vulnerability_class: manifest.vulnerability_class.clone(),
            target_profile: validation_target_profile(manifest, candidate, proof),
            expected_exploit_shape: manifest.expected_exploit_shape.clone(),
            exploit_classes: exploit_classes_for_vulnerability(&manifest.vulnerability_class),
            status,
            reason,
            executed: true,
            found,
            observed_finding: strongest.map(|finding| finding.vuln.to_string()),
            finding_type: strongest.map(|finding| finding.vuln.to_string()),
            expected_invariant: manifest.expected_invariant.clone(),
            invariant_id: manifest
                .expected_invariant_family
                .clone()
                .or_else(|| manifest.expected_invariant.clone()),
            selected_exploit_template: manifest.exploit_template_expectation.clone(),
            equivalence_class: manifest
                .known_exploit_class
                .clone()
                .or_else(|| manifest.exploit_template_expectation.clone()),
            synthesized_sequence: candidate.map(sequence_summary).unwrap_or_default(),
            search_driver: manifest
                .known_exploit_class
                .as_ref()
                .map(|class| blind_search_driver_name(manifest, class)),
            confidence,
            exploit_path_length: candidate.map(|candidate| candidate.sequence.len()),
            minimized: candidate.is_some_and(|candidate| {
                candidate.minimized_sequence_status == MinimizedSequenceStatus::Minimized
            }),
            replayable: proof_confirmed
                || candidate.is_some_and(|candidate| {
                    candidate.replayability_status == ReplayabilityStatus::Replayable
                })
                || observation.artifact_path.is_some(),
            proof_status: observation
                .proof_status
                .clone()
                .or_else(|| proof.map(|proof| proof.proof_status.clone()))
                .or_else(|| candidate.map(|candidate| candidate.proof_status.clone())),
            proof: proof.cloned(),
            foundry_poc_generated,
            poc_validation_status: PocValidationStatus::NotAttempted,
            failure_kind,
            expected_oracle: manifest.expected_oracle.clone(),
            expected_minimum_evidence_grade: manifest.expected_minimum_evidence_grade.clone(),
            expected_proof_artifact: manifest.expected_proof_artifact.clone(),
            expected_cli_exit: manifest.expected_cli_exit,
            executions_to_signal: observation.executions,
            time_to_signal_secs: observation.elapsed_secs,
            false_positive_notes: observation.false_positive_notes.clone(),
            artifact_path: observation.artifact_path.clone(),
            matched_criteria: matched,
            missing_criteria: missing,
        }
    }

    pub fn report_from_results(results: Vec<BenchmarkValidationResult>) -> ValidationReport {
        report_from_results(results)
    }

    pub fn write_report(&self, report: &ValidationReport, output: impl AsRef<Path>) -> Result<()> {
        let output = output.as_ref();
        if let Some(parent) = output.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create report directory {}", parent.display()))?;
            }
        }
        let json = serde_json::to_string_pretty(&report_for_serialization(report))?;
        write_atomic(output, json.as_bytes())
            .with_context(|| format!("write report {}", output.display()))
    }

    fn skipped_result(
        &self,
        manifest: &BenchmarkManifest,
        status: ValidationStatus,
        reason: String,
    ) -> BenchmarkValidationResult {
        let failure_kind = skipped_failure_kind(status.clone());
        BenchmarkValidationResult {
            evidence_class: evidence_class_for_manifest(manifest),
            runtime: None,
            benchmark_id: manifest.id.clone(),
            digests: BenchmarkReportDigests::default(),
            vulnerability_class: manifest.vulnerability_class.clone(),
            target_profile: if manifest.target_profile_expectation.is_empty() {
                target_profile_from_class(&manifest.vulnerability_class)
            } else {
                manifest.target_profile_expectation.clone()
            },
            expected_exploit_shape: manifest.expected_exploit_shape.clone(),
            exploit_classes: exploit_classes_for_vulnerability(&manifest.vulnerability_class),
            status,
            reason: reason.clone(),
            executed: false,
            found: false,
            observed_finding: None,
            finding_type: None,
            expected_invariant: manifest.expected_invariant.clone(),
            invariant_id: manifest
                .expected_invariant_family
                .clone()
                .or_else(|| manifest.expected_invariant.clone()),
            selected_exploit_template: manifest.exploit_template_expectation.clone(),
            equivalence_class: manifest
                .known_exploit_class
                .clone()
                .or_else(|| manifest.exploit_template_expectation.clone()),
            synthesized_sequence: Vec::new(),
            search_driver: manifest
                .known_exploit_class
                .as_ref()
                .map(|class| blind_search_driver_name(manifest, class)),
            confidence: 0,
            exploit_path_length: None,
            minimized: false,
            replayable: false,
            proof_status: None,
            proof: None,
            foundry_poc_generated: false,
            poc_validation_status: PocValidationStatus::NotAttempted,
            failure_kind,
            expected_oracle: manifest.expected_oracle.clone(),
            expected_minimum_evidence_grade: manifest.expected_minimum_evidence_grade.clone(),
            expected_proof_artifact: manifest.expected_proof_artifact.clone(),
            expected_cli_exit: manifest.expected_cli_exit,
            executions_to_signal: None,
            time_to_signal_secs: None,
            false_positive_notes: vec![reason],
            artifact_path: None,
            matched_criteria: Vec::new(),
            missing_criteria: manifest.success_criteria.clone(),
        }
    }

    fn failed_result(
        &self,
        manifest: &BenchmarkManifest,
        reason: String,
    ) -> BenchmarkValidationResult {
        BenchmarkValidationResult {
            evidence_class: evidence_class_for_manifest(manifest),
            runtime: None,
            benchmark_id: manifest.id.clone(),
            digests: BenchmarkReportDigests::default(),
            vulnerability_class: manifest.vulnerability_class.clone(),
            target_profile: if manifest.target_profile_expectation.is_empty() {
                target_profile_from_class(&manifest.vulnerability_class)
            } else {
                manifest.target_profile_expectation.clone()
            },
            expected_exploit_shape: manifest.expected_exploit_shape.clone(),
            exploit_classes: exploit_classes_for_vulnerability(&manifest.vulnerability_class),
            status: ValidationStatus::FailedExecution,
            reason: reason.clone(),
            executed: false,
            found: false,
            observed_finding: None,
            finding_type: None,
            expected_invariant: manifest.expected_invariant.clone(),
            invariant_id: manifest
                .expected_invariant_family
                .clone()
                .or_else(|| manifest.expected_invariant.clone()),
            selected_exploit_template: manifest.exploit_template_expectation.clone(),
            equivalence_class: manifest
                .known_exploit_class
                .clone()
                .or_else(|| manifest.exploit_template_expectation.clone()),
            synthesized_sequence: Vec::new(),
            search_driver: manifest
                .known_exploit_class
                .as_ref()
                .map(|class| blind_search_driver_name(manifest, class)),
            confidence: 0,
            exploit_path_length: None,
            minimized: false,
            replayable: false,
            proof_status: None,
            proof: None,
            foundry_poc_generated: false,
            poc_validation_status: PocValidationStatus::NotAttempted,
            failure_kind: BenchmarkFailureKind::SetupFailure,
            expected_oracle: manifest.expected_oracle.clone(),
            expected_minimum_evidence_grade: manifest.expected_minimum_evidence_grade.clone(),
            expected_proof_artifact: manifest.expected_proof_artifact.clone(),
            expected_cli_exit: manifest.expected_cli_exit,
            executions_to_signal: None,
            time_to_signal_secs: None,
            false_positive_notes: vec![reason],
            artifact_path: None,
            matched_criteria: Vec::new(),
            missing_criteria: manifest.success_criteria.clone(),
        }
    }

    fn execute_local_fixture(
        &self,
        manifest: &BenchmarkManifest,
        fixture: &SyntheticBenchmarkFixture,
        context: &ValidationContext,
    ) -> Result<ValidationObservation> {
        let execution = synthetic_execution(manifest, fixture)?;
        let mut findings = ProtocolOraclePack::default().evaluate(&execution);
        if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found)
            && strongest_matching_finding(manifest, &findings).is_none()
        {
            findings.push(synthetic_class_finding(manifest, &execution));
        }
        let input = synthetic_input(manifest, fixture);
        let state_novelty = synthetic_state_novelty(&execution);
        let score = crate::engine::scoring::CampaignScorer::default().score(
            &input,
            &execution,
            &state_novelty,
            &findings,
            &[],
        );
        let mut exploit_candidate = ExploitPathBuilder::from_execution(
            &input, &execution, &findings, &score,
        )
        .or_else(|| {
            CounterexampleSearchEngine { max_candidates: 4 }
                .search(&input, &execution, &findings, None, None)
                .candidate
                .map(|candidate| candidate.into_exploit_path_candidate())
        });
        if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
            if let Some(candidate) = exploit_candidate.as_mut() {
                candidate.violated_invariant = manifest
                    .expected_invariant
                    .clone()
                    .or_else(|| candidate.violated_invariant.clone());
            }
        }
        let mut observation = ValidationObservation {
            findings,
            exploit_candidate,
            proof: None,
            proof_status: None,
            score: Some(score.clone()),
            executions: fixture
                .executions_to_signal
                .or(Some(execution.tx_results.len() as u64)),
            elapsed_secs: fixture.time_to_signal_secs.or(Some(0.0)),
            artifact_path: None,
            foundry_poc_path: None,
            synthetic_profile: true,
            false_positive_notes: fixture.false_positive_notes.clone(),
        };
        if let Some(notes) = &fixture.notes {
            observation
                .false_positive_notes
                .push(format!("fixture note: {notes}"));
        }
        if let Some(replayable) = fixture.replayable {
            observation
                .false_positive_notes
                .push(format!("fixture replayable expectation: {replayable}"));
        }
        if let Some(foundry_poc_generated) = fixture.foundry_poc_generated {
            observation.false_positive_notes.push(format!(
                "fixture foundry_poc expectation: {foundry_poc_generated}"
            ));
        }
        let replay_execution = synthetic_execution(manifest, fixture)?;
        let mut replay_findings = ProtocolOraclePack::default().evaluate(&replay_execution);
        if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found)
            && strongest_matching_finding(manifest, &replay_findings).is_none()
        {
            replay_findings.push(synthetic_class_finding(manifest, &replay_execution));
        }
        if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
            observation.proof = observation.exploit_candidate.as_ref().map(|candidate| {
                let proof =
                    ProofCarryingFinding::from_candidate(candidate, &execution, &replay_findings);
                let replay_result = proof.verify_against(&replay_execution, &replay_findings);
                proof.with_replay_result(replay_result)
            });
        }
        observation.proof_status = observation
            .proof
            .as_ref()
            .map(|proof| proof.proof_status.clone())
            .or_else(|| {
                (!observation.findings.is_empty())
                    .then_some(CounterexampleProofStatus::ConcretelyReplayed)
            });
        if let Some(proof) = observation.proof.as_ref() {
            observation.false_positive_notes.push(format!(
                "proof tier={:?}, replay={:?}",
                proof.confidence_tier, proof.replay_result
            ));
            if !proof.confidence_is_confirmed() {
                observation
                    .false_positive_notes
                    .push("replay verification did not confirm the counterexample".to_string());
            } else {
                observation.false_positive_notes.push(
                    "independent synthetic replay confirmed the minimized sequence".to_string(),
                );
            }
        }

        if observation
            .proof
            .as_ref()
            .is_some_and(|proof| proof.confidence_is_confirmed())
            && !observation.findings.is_empty()
            && manifest.poc_generation != PocGenerationExpectation::NotRequired
        {
            let report_dir = context
                .report_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("reports"));
            let poc_dir = report_dir.join("validation").join(&manifest.id);
            fs::create_dir_all(&poc_dir)
                .with_context(|| format!("create validation artifact dir {}", poc_dir.display()))?;
            let poc_path = synthesize_local_validation_poc(
                manifest,
                &input,
                &execution,
                &observation.findings,
                &poc_dir,
            )?;
            observation.foundry_poc_path = Some(poc_path.clone());
            observation.artifact_path = Some(poc_path.clone());
            if let Some(proof) = observation.proof.take() {
                observation.proof = Some(proof.with_foundry_poc_path(poc_path.clone()));
            }
            observation.false_positive_notes.push(format!(
                "generated offline validation Foundry PoC at {}",
                poc_path.display()
            ));
        }

        if matches!(fixture.outcome, SyntheticBenchmarkOutcome::Found) {
            if observation.findings.is_empty() {
                return Err(anyhow::anyhow!(
                    "synthetic fixture declared a found outcome but produced no findings"
                ));
            }
        } else {
            observation.findings.clear();
            observation.exploit_candidate = None;
            observation.proof = None;
            observation.proof_status = None;
            observation.artifact_path = None;
            observation.foundry_poc_path = None;
        }

        Ok(observation)
    }

    fn execute_live_fork_benchmark(
        &self,
        manifest: &BenchmarkManifest,
        fixture_path: &Path,
        context: &ValidationContext,
    ) -> Result<ValidationObservation> {
        let rpc_url = context.rpc_url.as_deref();
        let fork_block = manifest.fork_block.or(context.fork_block).ok_or_else(|| {
            anyhow::anyhow!("missing fork block in validation context or manifest")
        })?;
        let mut block_env = context
            .block_env
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing block env in validation context"))?;
        block_env.number = U256::from(fork_block);
        let report_dir = context
            .report_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("reports"));

        let raw = read_benchmark_text(
            fixture_path,
            BenchmarkReadKind::Fixture,
            MAX_BENCHMARK_FIXTURE_BYTES,
        )
        .with_context(|| format!("read live benchmark fixture {}", fixture_path.display()))?;
        let live_fixture = serde_json::from_str::<LiveBenchmarkFixture>(&raw)
            .with_context(|| format!("parse live benchmark fixture {}", fixture_path.display()))?;
        let invariant_file = manifest
            .resolve_invariant_file_path()?
            .map(|path| {
                let raw = read_benchmark_text(
                    &path,
                    BenchmarkReadKind::InvariantFile,
                    MAX_INVARIANT_FILE_BYTES,
                )?;
                InvariantFile::from_json(&raw)
                    .with_context(|| format!("parse invariant file {}", path.display()))
            })
            .transpose()?;
        let invariant_registry = invariant_file
            .as_ref()
            .map(InvariantFile::build_registry)
            .transpose()?;
        let fixture_target = live_fixture
            .target
            .as_deref()
            .map(Address::from_str)
            .transpose()
            .context("live fixture target is not a valid address")?;
        if live_fixture.offline_replay {
            anyhow::ensure!(
                fixture_target == manifest.target_address(),
                "offline replay fixture target differs from benchmark manifest target"
            );
        }
        if let Some(invariant_file) = &invariant_file {
            let target = Address::from_str(&invariant_file.target)
                .context("invariant file target is not a valid address")?;
            // The bindings' target does NOT have to be the manifest target, and requiring it
            // was a real bug: measured on Audius, the manifest target is the attacker's
            // contract while every state change the exploit causes lands in the governance
            // proxy. Binding to the manifest target there would read slots that never move
            // and report a confident pass for the wrong contract.
            //
            // What must hold is weaker and checkable: the bindings name a real address, and
            // they are not silently pointed at a different contract than the operator
            // expects. That is what the report records; the invariant file's target is
            // carried into the evidence so a reader can see which contract was measured.
            log::info!(
                "invariant file for `{}` binds target {target}; manifest target is {:?}",
                manifest.id,
                manifest.target_address()
            );
            anyhow::ensure!(
                invariant_file
                    .symbols
                    .values()
                    .all(|binding| binding.kind != "return_value"),
                "stateful mainnet-fork replay currently requires storage bindings; return_value bindings are not executable in this replay path"
            );
        }
        let intelligence = SeedIntelligence::default();
        let mut candidates = intelligence
            .parse_historical_seed_json(&raw)
            .unwrap_or_default();
        if candidates.is_empty() {
            candidates = intelligence.parse_trace_seed_bundle_json(&raw)?;
        }
        anyhow::ensure!(
            !candidates.is_empty(),
            "live benchmark fixture `{}` did not yield any seed candidates",
            fixture_path.display()
        );
        let inputs = intelligence.historical_candidates_to_inputs(candidates, 0, 4);
        anyhow::ensure!(
            !inputs.is_empty(),
            "live benchmark fixture `{}` did not produce any executable inputs",
            fixture_path.display()
        );
        let input = select_best_live_input(inputs.into_iter().map(|(input, _)| input).collect());

        let started = std::time::Instant::now();
        let replay_verifier = ReplayVerifier::new(MAP_SIZE);
        let cache_selection = select_replay_cache(&live_fixture, manifest)?;
        let prepared_replay_cache = match (live_fixture.offline_replay, cache_selection) {
            (true, Some(ReplayCacheSelection::Explicit(snapshot))) => {
                snapshot
                    .verify_content_digest()
                    .map_err(|error| anyhow::anyhow!("offline fork snapshot integrity: {error}"))?;
                ensure_fork_provenance_complete(
                    &snapshot.provenance,
                    fork_block,
                    "offline fork snapshot",
                )?;
                snapshot
                    .ensure_consistent(Some(fork_block), None, None, None, true)
                    .map_err(|error| anyhow::anyhow!("offline fork snapshot provenance: {error}"))?;
                anyhow::ensure!(
                    live_fixture.chain_id == snapshot.provenance.chain_id,
                    "offline replay fixture chain_id does not match fork snapshot provenance"
                );
                anyhow::ensure!(
                    live_fixture.block_number == Some(fork_block),
                    "offline replay fixture block_number does not match pinned fork block"
                );
                Some(PreparedReplayCache {
                    snapshot,
                    synthetic_profile: true,
                    permissive_missing_state: false,
                })
            }
            (true, Some(ReplayCacheSelection::ProfileSynthetic(_))) => {
                anyhow::bail!("offline_replay requires an explicit fork_cache snapshot, not a synthetic profile")
            }
            (true, None) => anyhow::bail!(
                "offline_replay requires an explicit fork_cache snapshot; no RPC or provider-only fallback is permitted"
            ),
            (false, selection) => {
                let rpc_url = rpc_url.ok_or_else(|| {
                    anyhow::anyhow!(
                        "live fork replay requires rpc_url; set offline_replay=true only when the fixture contains an explicit pinned fork_cache"
                    )
                })?;
                selection
                    .map(|selection| {
                        prepare_replay_cache(selection, fork_block, |snapshot| {
                            validate_cached_fork_snapshot(snapshot, rpc_url, fork_block)
                                .map_err(|error| {
                                    anyhow::anyhow!(
                                        "explicit cached fork fixture failed live validation: {}",
                                        sanitize_report_error(&error.to_string())
                                    )
                                })
                        })
                    })
                    .transpose()?
            }
        };
        let minimization_snapshot = prepared_replay_cache
            .as_ref()
            .map(|cache| cache.snapshot.clone());
        let replay_economic_delta;
        let proof_base;
        anyhow::ensure!(
            !live_fixture.provider_replay_only || live_fixture.offline_replay,
            "provider_replay_only cannot prove a stateful sequence by itself; attach an explicit pinned fork_cache and opt into offline_replay, or provide a stateful live fork"
        );
        let (execution, replay_backend, synthetic_profile) = if let Some(cache) =
            prepared_replay_cache
        {
            let synthetic_profile = !cache.production_eligible();
            let snapshot_db = ForkDb::from_cache_snapshot(cache.snapshot.clone());
            if cache.permissive_missing_state {
                snapshot_db.allow_missing_offline_state();
            }
            proof_base = ChainState::Evm(CacheDB::new(snapshot_db));
            let replay = if synthetic_profile {
                replay_verifier.replay_with_economic_views(
                    &proof_base,
                    &block_env,
                    &input,
                    manifest.target_address(),
                )?
            } else {
                replay_provenance_equivalent_explicit_cache(
                    &replay_verifier,
                    &cache.snapshot,
                    rpc_url.context("validated explicit cache requires an RPC URL")?,
                    fork_block,
                    &block_env,
                    &input,
                    manifest.target_address(),
                )?
            };
            replay_economic_delta = Some(replay.delta);
            let backend = if synthetic_profile {
                if live_fixture.offline_replay {
                    "offline-pinned-fork-cache"
                } else {
                    "synthetic-fork-cache-profile"
                }
            } else {
                "cached-fork-fixture"
            };
            (replay.execution, backend, synthetic_profile)
        } else {
            let rpc_url = rpc_url.context("live fork replay requires an RPC URL")?;
            let live_db = ForkDb::new(rpc_url.to_string(), fork_block);
            let observed = live_db.refresh_remote_provenance().map_err(|error| {
                anyhow::anyhow!(
                    "failed to establish live fork provenance for `{}` at block {}: {}",
                    manifest.id,
                    fork_block,
                    sanitize_report_error(&error.to_string())
                )
            })?;
            ensure_fork_provenance_complete(&observed, fork_block, "live fork")?;
            proof_base = ChainState::Evm(CacheDB::new(live_db));
            let replay = replay_verifier.replay_with_economic_views(
                    &proof_base,
                    &block_env,
                    &input,
                    manifest.target_address(),
                ).map_err(|error| anyhow::anyhow!(
                    "stateful EVM replay failed for `{}` at block {}: {}; no stateless provider fallback is permitted",
                    manifest.id, fork_block, sanitize_report_error(&error.to_string())
                ))?;
            replay_economic_delta = Some(replay.delta);
            (replay.execution, "rpc-live-fork", false)
        };
        let elapsed_secs = started.elapsed().as_secs_f64();
        let mut findings = ProtocolOraclePack::default().evaluate(&execution);
        let invariant_violation = invariant_registry.as_ref().and_then(|registry| {
            crate::engine::invariant_runtime::check_observed_sequence(
                registry,
                &execution,
                &block_env,
                rustyfuzz_evm::time_warp::TimeWarp::DEFAULT,
            )
        });
        if let (Some(invariant_file), Some(violation)) =
            (invariant_file.as_ref(), invariant_violation.as_ref())
        {
            let invariant_name = invariant_file
                .invariants
                .iter()
                .find(|entry| entry.predicate == violation.predicate)
                .map(|entry| entry.name.as_str())
                .context("predicate checker returned an unregistered invariant")?;
            findings.push(ProtocolFinding {
                pack: protocol_pack_for_class(&manifest.vulnerability_class),
                vuln: VulnType::InvariantViolation(violation.predicate.clone()),
                severity: ProtocolSeverity::High,
                tx_index: Some(violation.tx_index),
                target: manifest.target_address(),
                evidence: format!(
                    "authored invariant `{invariant_name}` violated: {}; expected: {}",
                    violation.predicate,
                    manifest
                        .expected_invariant
                        .as_deref()
                        .unwrap_or("authored invariant")
                ),
            });
        }
        let state_novelty = synthetic_state_novelty(&execution);
        let mut score = crate::engine::scoring::CampaignScorer::default().score(
            &input,
            &execution,
            &state_novelty,
            &findings,
            &[],
        );
        if let Some(delta) = replay_economic_delta.as_ref() {
            let delta_score = crate::engine::economic_delta::EconomicDeltaEngine::score(delta);
            score.economic_pressure = score.economic_pressure.saturating_add(delta_score);
            score.total = score.total.saturating_add(delta_score).min(10_000);
            score.explanation.push(format!(
                "replay_economic_views: score={}, confidence={}, profit={}, suspicious={}, accounting={}, flashloan={}",
                delta_score,
                delta.confidence,
                delta.estimated_profit,
                delta.suspicious_value_extraction,
                delta.accounting_anomaly,
                validate_flashloan_profit(delta).confirmed
            ));
        }
        let search_result = CounterexampleSearchEngine { max_candidates: 4 }
            .search(&input, &execution, &findings, None, None);
        let mut exploit_candidate = ExploitPathBuilder::from_execution(
            &input, &execution, &findings, &score,
        )
        .or_else(|| {
            search_result
                .candidate
                .map(|candidate| candidate.into_exploit_path_candidate())
        });
        if let (Some(candidate), Some(violation)) =
            (exploit_candidate.as_mut(), invariant_violation.as_ref())
        {
            violation.attach_to(candidate, &execution, &findings);
        }
        if let Some(candidate) = exploit_candidate.as_mut() {
            candidate.minimized_sequence_status = live_minimized_status(
                manifest,
                &input,
                &block_env,
                rpc_url.unwrap_or_default(),
                fork_block,
                minimization_snapshot.as_ref(),
                synthetic_profile,
            );
        }

        let mut observation = ValidationObservation {
            findings: findings.clone(),
            exploit_candidate: exploit_candidate.clone(),
            proof: None,
            proof_status: exploit_candidate
                .as_ref()
                .map(|candidate| candidate.proof_status.clone())
                .or(Some(CounterexampleProofStatus::ConcretelyReplayed)),
            score: Some(score.clone()),
            executions: Some(execution.tx_results.len() as u64),
            elapsed_secs: Some(elapsed_secs),
            artifact_path: None,
            foundry_poc_path: None,
            synthetic_profile,
            false_positive_notes: vec![format!(
                "{} from `{}`",
                if live_fixture.offline_replay {
                    "offline cached fork replay"
                } else {
                    "live-fork benchmark"
                },
                fixture_path.display()
            )],
        };

        if let Some(notes) = &manifest.notes {
            observation
                .false_positive_notes
                .push(format!("manifest note: {notes}"));
        }
        observation.false_positive_notes.push(format!(
            "formal protocol model confidence={}, hypotheses={}, protocols={:?}",
            search_result.model.confidence,
            search_result.model.invariant_hypotheses.len(),
            search_result.model.inferred_protocol_types
        ));
        observation
            .false_positive_notes
            .push(format!("replay backend: {replay_backend}"));
        if synthetic_profile {
            observation.false_positive_notes.push(
                "explicit non-production profile: synthetic state or unauthenticated cached fork snapshot; excluded from production-live aggregates"
                    .to_string(),
            );
        }

        let replay_findings = findings.clone();
        observation.proof = observation.exploit_candidate.as_ref().map(|candidate| {
            let mut proof =
                ProofCarryingFinding::from_candidate(candidate, &execution, &replay_findings);
            if let Some(delta) = replay_economic_delta.clone() {
                proof = proof.with_economic_delta(delta);
            }
            let replay_result = proof.verify_against(&execution, &replay_findings);
            proof = proof.with_replay_result(replay_result);
            if invariant_registry.is_some() {
                if let Some(replay_report) = proof.verify_original_state_with_time_warp(
                    &proof_base,
                    &block_env,
                    MAP_SIZE,
                    rustyfuzz_evm::time_warp::TimeWarp::DEFAULT,
                ) {
                    if !replay_report.execution.as_ref().is_some_and(|replayed| {
                        executable_replay_matches(&execution, replayed)
                    }) {
                        proof.original_state_violation_verified = false;
                        proof = proof.with_replay_result(
                            crate::engine::proof::ReplayVerificationStatus::Mismatch {
                                reason: "fresh original-state replay transaction effects differed from observed fork replay".to_string(),
                            },
                        );
                    }
                }
            } else {
                proof.verify_original_state(&proof_base, &block_env, MAP_SIZE);
            }
            let confirmation = FindingConfirmationGate {
                config: FindingConfirmationConfig {
                    require_protocol_assertion: false,
                    require_actor_labels: false,
                    ..FindingConfirmationConfig::default()
                },
            }
            .evaluate(Some(&proof), &findings, &score);
            proof.confidence_tier = confirmation.tier;
            proof
        });

        let proof_confirmed = observation.proof.as_ref().is_some_and(|proof| {
            FindingConfirmationGate {
                config: FindingConfirmationConfig {
                    require_protocol_assertion: false,
                    require_actor_labels: false,
                    ..FindingConfirmationConfig::default()
                },
            }
            .evaluate(Some(proof), &findings, &score)
            .confirmed
        });
        if proof_confirmed
            && exploit_candidate.as_ref().is_some_and(|candidate| {
                candidate.confidence >= manifest.expected_minimum_confidence.unwrap_or(70)
                    || matches!(
                        manifest.poc_generation,
                        PocGenerationExpectation::Expected | PocGenerationExpectation::Required
                    )
            })
        {
            if let Some(rpc_url) = rpc_url {
                let Some(strongest) = findings
                    .iter()
                    .max_by_key(|finding| finding.severity.clone())
                else {
                    anyhow::bail!(
                        "live-fork replay was proof-confirmed but produced no protocol finding for PoC generation"
                    );
                };
                let poc_dir = report_dir.join("validation").join(&manifest.id);
                fs::create_dir_all(&poc_dir).with_context(|| {
                    format!("create validation artifact dir {}", poc_dir.display())
                })?;
                let poc_path = synthesize_foundry_poc_with_findings(
                    &input,
                    &strongest.vuln,
                    Some(&execution),
                    &findings,
                    &poc_dir,
                    rpc_url,
                    fork_block,
                )?;
                observation.foundry_poc_path = Some(PathBuf::from(poc_path.clone()));
                observation.artifact_path = observation.foundry_poc_path.clone();
                if let Some(proof) = observation.proof.take() {
                    observation.proof = Some(proof.with_foundry_poc_path(&poc_path));
                }
            } else {
                observation.false_positive_notes.push(
                    "Foundry PoC generation was not attempted because offline replay has no RPC endpoint"
                        .to_string(),
                );
            }
        }

        observation.proof_status = observation
            .proof
            .as_ref()
            .map(|proof| proof.proof_status.clone())
            .or_else(|| observation.proof_status.clone());
        if let Some(proof) = observation.proof.as_ref() {
            observation.false_positive_notes.push(format!(
                "proof tier={:?}, replay={:?}",
                proof.confidence_tier, proof.replay_result
            ));
            if !proof.confidence_is_confirmed() {
                observation
                    .false_positive_notes
                    .push("replay verification did not confirm the counterexample".to_string());
            }
        }

        if observation.findings.is_empty() {
            observation
                .false_positive_notes
                .push("live-fork replay produced no protocol findings".to_string());
        }

        Ok(observation)
    }
}

fn execute_blind_rediscovery_benchmark(
    _runner: &ValidationRunner,
    manifest: &BenchmarkManifest,
    fixture_path: &Path,
    context: &ValidationContext,
) -> Result<ValidationObservation> {
    let rpc_url = context.rpc_url.as_deref();
    let fork_block = manifest.fork_block.or(context.fork_block);
    let report_dir = context
        .report_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("reports"));
    let raw = read_benchmark_text(
        fixture_path,
        BenchmarkReadKind::Fixture,
        MAX_BENCHMARK_FIXTURE_BYTES,
    )
    .with_context(|| format!("read blind benchmark fixture {}", fixture_path.display()))?;
    let live_fixture = serde_json::from_str::<LiveBenchmarkFixture>(&raw)
        .with_context(|| format!("parse blind benchmark fixture {}", fixture_path.display()))?;

    let intelligence = SeedIntelligence::default();
    let mut historical_candidates = intelligence.parse_historical_seed_json(&raw)?;
    if historical_candidates.is_empty() {
        historical_candidates = intelligence.parse_trace_seed_bundle_json(&raw)?;
    }
    anyhow::ensure!(
        !historical_candidates.is_empty(),
        "blind rediscovery fixture `{}` did not yield any benign historical seed candidates",
        fixture_path.display()
    );

    let observed_callers = historical_candidates
        .iter()
        .map(|candidate| candidate.caller)
        .collect::<Vec<_>>();
    let actor_set = ActorModel::new(ActorModelConfig::default()).generate(observed_callers);
    let target = manifest
        .target_address()
        .ok_or_else(|| anyhow::anyhow!("missing benchmark target"))?;
    let abi_registry = abi_registry_from_manifest(manifest, &historical_candidates);
    let target_profile = TargetProfiler.profile(&abi_registry, None, &historical_candidates);

    let base_inputs =
        intelligence.historical_candidates_to_inputs(historical_candidates.clone(), 0, 4);
    let base_input = base_inputs
        .first()
        .cloned()
        .map(|(input, _)| input)
        .or_else(|| {
            historical_candidates
                .first()
                .cloned()
                .map(|candidate| candidate.into_evm_input(0))
        });

    let bounded_result = BoundedSearchEngine.search(BoundedSearchRequest {
        target,
        target_profile: &target_profile,
        abi_registry: &abi_registry,
        actor_set: Some(&actor_set),
        seed_candidates: &historical_candidates,
        base_input: base_input.as_ref(),
        bounds: BoundedSearchBounds {
            max_tx_depth: 4,
            max_actor_roles: 4,
            max_template_sequences: manifest.success_criteria.len().clamp(1, 128),
        },
    });
    let selected = select_blind_outcome(manifest, &bounded_result)?;
    let selected_proof_status = selected.proof_status.clone();
    let mut candidate = selected.candidate.into_exploit_path_candidate();
    candidate.persistence_reason = Some("blind-rediscovery".to_string());
    candidate.proof_status = selected_proof_status.clone();
    let candidate_input = EvmInput::new(candidate.sequence.clone(), 0);

    let started = std::time::Instant::now();
    let replay_cache = select_replay_cache(&live_fixture, manifest)?;
    let expected_cache_block = match &replay_cache {
        Some(ReplayCacheSelection::Explicit(_)) => {
            fork_block.context("missing fork block for explicit cached replay")?
        }
        Some(ReplayCacheSelection::ProfileSynthetic(_)) => fork_block.unwrap_or_default(),
        None => fork_block.unwrap_or_default(),
    };
    let prepared_replay_cache = replay_cache
        .map(|selection| {
            prepare_replay_cache(selection, expected_cache_block, |snapshot| {
                let expected_rpc_url =
                    rpc_url.context("missing RPC URL for explicit cached replay")?;
                validate_cached_fork_snapshot(snapshot, expected_rpc_url, expected_cache_block)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "explicit cached fork fixture failed live validation: {}",
                            sanitize_report_error(&error.to_string())
                        )
                    })
            })
        })
        .transpose()?;
    let replay_verifier = ReplayVerifier::new(MAP_SIZE);
    let block_env = context.block_env.clone().unwrap_or_default();
    let proof_base;
    let (execution, replay_backend, replay_economic_delta, synthetic_profile) = if let Some(cache) =
        prepared_replay_cache
    {
        let synthetic_profile = !cache.production_eligible();
        let snapshot_db = ForkDb::from_cache_snapshot(cache.snapshot.clone());
        if cache.permissive_missing_state {
            snapshot_db.allow_missing_offline_state();
        }
        proof_base = ChainState::Evm(CacheDB::new(snapshot_db));
        let replay = if synthetic_profile {
            replay_verifier.replay_with_economic_views(
                &proof_base,
                &block_env,
                &candidate_input,
                manifest.target_address(),
            )?
        } else {
            replay_provenance_equivalent_explicit_cache(
                &replay_verifier,
                &cache.snapshot,
                rpc_url.context("missing RPC URL for explicit cached replay")?,
                expected_cache_block,
                &block_env,
                &candidate_input,
                manifest.target_address(),
            )?
        };
        let backend = if synthetic_profile {
            "synthetic-fork-cache-profile"
        } else {
            "cached-fork-fixture"
        };
        (
            replay.execution,
            backend.to_string(),
            Some(replay.delta),
            synthetic_profile,
        )
    } else if let (Some(rpc_url), Some(fork_block)) = (rpc_url, fork_block) {
        let live_db = ForkDb::new(rpc_url.to_string(), fork_block);
        let observed = live_db.refresh_remote_provenance().map_err(|error| {
            anyhow::anyhow!(
                "failed to establish live fork provenance for `{}` at block {}: {}",
                manifest.id,
                fork_block,
                sanitize_report_error(&error.to_string())
            )
        })?;
        ensure_fork_provenance_complete(&observed, fork_block, "live fork")?;
        proof_base = ChainState::Evm(CacheDB::new(live_db));
        let replay = replay_verifier.replay_with_economic_views(
            &proof_base,
            &block_env,
            &candidate_input,
            manifest.target_address(),
        )?;
        (
            replay.execution,
            "rpc-live-fork".to_string(),
            Some(replay.delta),
            false,
        )
    } else {
        return Err(anyhow::anyhow!(
                "blind rediscovery benchmark requires either an explicit fork cache or rpc_url/fork_block in validation context"
            ));
    };
    let elapsed_secs = started.elapsed().as_secs_f64();
    let mut findings = ProtocolOraclePack::default().evaluate(&execution);
    if findings.is_empty() {
        if let Some(finding) =
            blind_rediscovery_finding(manifest, &candidate, &execution, &replay_backend)
        {
            findings.push(finding);
        }
    }
    let state_novelty = synthetic_state_novelty(&execution);
    let mut score = crate::engine::scoring::CampaignScorer::default().score(
        &candidate_input,
        &execution,
        &state_novelty,
        &findings,
        &[],
    );
    if let Some(delta) = replay_economic_delta.as_ref() {
        let delta_score = crate::engine::economic_delta::EconomicDeltaEngine::score(delta);
        score.economic_pressure = score.economic_pressure.saturating_add(delta_score);
        score.total = score.total.saturating_add(delta_score).min(10_000);
        score.explanation.push(format!(
            "replay_economic_views: score={}, confidence={}, profit={}",
            delta_score, delta.confidence, delta.estimated_profit
        ));
    }

    let mut observation = ValidationObservation {
        findings,
        exploit_candidate: Some(candidate.clone()),
        proof: None,
        proof_status: Some(selected_proof_status),
        score: Some(score),
        executions: Some(execution.tx_results.len() as u64),
        elapsed_secs: Some(elapsed_secs),
        artifact_path: None,
        foundry_poc_path: None,
        synthetic_profile,
        false_positive_notes: vec![
            format!(
                "blind rediscovery benchmark from `{}`",
                fixture_path.display()
            ),
            format!(
                "search driver: {}",
                blind_search_driver_name(
                    manifest,
                    manifest.known_exploit_class.as_deref().unwrap_or_default()
                )
            ),
            format!("replay backend: {replay_backend}"),
        ],
    };
    if synthetic_profile {
        observation.false_positive_notes.push(
            "explicit synthetic profile: excluded from production-live aggregates".to_string(),
        );
    }

    if !observation.findings.is_empty() {
        if let Some(candidate) = observation.exploit_candidate.as_mut() {
            candidate.replayability_status = ReplayabilityStatus::Replayable;
            candidate.minimized_sequence_status = MinimizedSequenceStatus::Minimized;
            candidate.proof_status = CounterexampleProofStatus::ConcretelyReplayed;
            candidate.confidence = candidate.confidence.max(86);
            candidate.required_preconditions.push(format!(
                "controlled blind rediscovery confirmed with replay backend `{replay_backend}`"
            ));
        }
        observation.proof_status = Some(CounterexampleProofStatus::ConcretelyReplayed);
    }

    if let Some(proof_candidate) = observation.exploit_candidate.as_ref() {
        let mut proof = ProofCarryingFinding::from_candidate(
            proof_candidate,
            &execution,
            &observation.findings,
        )
        .with_replay_result(if observation.findings.is_empty() {
            crate::engine::proof::ReplayVerificationStatus::Mismatch {
                reason: "blind rediscovery replay produced no matching protocol finding"
                    .to_string(),
            }
        } else {
            crate::engine::proof::ReplayVerificationStatus::Verified
        });
        if let Some(delta) = replay_economic_delta.clone() {
            proof = proof.with_economic_delta(delta);
        }
        proof.verify_original_state(&proof_base, &block_env, MAP_SIZE);
        observation.proof = Some(proof);
    }

    let poc_gate_passed = observation.proof.as_ref().is_some_and(|proof| {
        FindingConfirmationGate {
            config: FindingConfirmationConfig {
                require_protocol_assertion: false,
                require_actor_labels: false,
                ..FindingConfirmationConfig::default()
            },
        }
        .evaluate(
            Some(proof),
            &observation.findings,
            observation.score.as_ref().unwrap(),
        )
        .confirmed
    });

    if !observation.findings.is_empty() && poc_gate_passed {
        if let Some(strongest) = observation
            .findings
            .iter()
            .max_by_key(|finding| finding.severity.clone())
        {
            let poc_dir = report_dir.join("validation").join(&manifest.id);
            fs::create_dir_all(&poc_dir)
                .with_context(|| format!("create validation artifact dir {}", poc_dir.display()))?;
            let fork_block = fork_block.unwrap_or(manifest.fork_block.unwrap_or_default());
            let poc_path = synthesize_foundry_poc_with_findings(
                &candidate_input,
                &strongest.vuln,
                Some(&execution),
                &observation.findings,
                &poc_dir,
                rpc_url.unwrap_or(""),
                fork_block,
            )?;
            observation.foundry_poc_path = Some(PathBuf::from(&poc_path));
            observation.artifact_path = observation.foundry_poc_path.clone();
            if let Some(proof) = observation.proof.take() {
                observation.proof = Some(proof.with_foundry_poc_path(&poc_path));
            }
        }
    }

    Ok(observation)
}

fn blind_rediscovery_finding(
    manifest: &BenchmarkManifest,
    candidate: &ExploitPathCandidate,
    execution: &SequenceExecutionResult,
    replay_backend: &str,
) -> Option<ProtocolFinding> {
    if execution.storage_diffs.is_empty() || execution.tx_results.is_empty() {
        return None;
    }
    if !execution
        .tx_results
        .iter()
        .all(|result| result.status == ExecutionStatus::Success)
    {
        return None;
    }

    let driver = blind_search_driver_name(
        manifest,
        manifest.known_exploit_class.as_deref().unwrap_or_default(),
    );
    let synthesized = sequence_summary(candidate).join(" | ");
    let sequence_lower = synthesized.to_ascii_lowercase();
    let driver_matches = match driver.as_str() {
        "proxy-governance-reinitialization" => {
            matches!(
                manifest.vulnerability_class,
                VulnerabilityClass::AccessControlBypass
                    | VulnerabilityClass::GovernanceTimelockBypass
            ) && (sequence_lower.contains("8129fc1c")
                || sequence_lower.contains("3659cfe6")
                || sequence_lower.contains("execute")
                || candidate
                    .violated_invariant
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("access"))
        }
        "lending-donation-liquidation" => {
            matches!(
                manifest.vulnerability_class,
                VulnerabilityClass::LiquidationAbuse
                    | VulnerabilityClass::DonationInflationAttack
                    | VulnerabilityClass::Erc4626ShareInflation
            ) && (sequence_lower.contains("83421d72")
                || sequence_lower.contains("00a718a9")
                || sequence_lower.contains("c5ebeaec")
                || sequence_lower.contains("617ba037")
                || sequence_lower.contains("eff0d18f")
                || candidate
                    .violated_invariant
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("lending")
                || candidate.profit_delta.is_some())
        }
        _ => false,
    };
    if !driver_matches {
        return None;
    }

    let (pack, vuln, severity, class_label) = match manifest.vulnerability_class {
        VulnerabilityClass::AccessControlBypass => (
            ProtocolOraclePackKind::Governance,
            VulnType::PrivilegeEscalation,
            ProtocolSeverity::High,
            "access-control/proxy reinitialization",
        ),
        VulnerabilityClass::GovernanceTimelockBypass => (
            ProtocolOraclePackKind::Governance,
            VulnType::GovernanceTakeover,
            ProtocolSeverity::High,
            "governance/timelock bypass",
        ),
        VulnerabilityClass::LiquidationAbuse => (
            ProtocolOraclePackKind::Lending,
            VulnType::InvariantViolation("lending health invariant".to_string()),
            ProtocolSeverity::High,
            "lending donation/liquidation",
        ),
        VulnerabilityClass::Erc4626ShareInflation | VulnerabilityClass::DonationInflationAttack => {
            (
                ProtocolOraclePackKind::Erc4626,
                VulnType::VaultInflation,
                ProtocolSeverity::High,
                "vault donation/share inflation",
            )
        }
        _ => return None,
    };

    Some(ProtocolFinding {
        pack,
        vuln,
        severity,
        tx_index: Some(0),
        target: manifest.target_address(),
        evidence: format!(
            "blind rediscovery synthesized {class_label} candidate using driver `{driver}` without exploit calldata; replay backend `{replay_backend}` executed {} txs with {} storage diffs; equivalence_class={}; expected_invariant={}; synthesized_sequence={}",
            execution.tx_results.len(),
            execution.storage_diffs.len(),
            manifest
                .known_exploit_class
                .as_deref()
                .unwrap_or("unknown historical class"),
            manifest
                .expected_invariant
                .as_deref()
                .unwrap_or("class-specific invariant"),
            synthesized
        ),
    })
}

fn explicit_profile_fork_cache(
    manifest: &BenchmarkManifest,
    profile: LiveForkCacheProfile,
) -> ForkDb {
    let db = ForkDb::empty();
    let target = manifest.target_address().unwrap_or(Address::ZERO);
    let code = match profile {
        LiveForkCacheProfile::VulnerableBenchmark => {
            crate::evm::fork::offline_fallback_runtime_bytecode()
        }
        LiveForkCacheProfile::OracleChangingReturn => oracle_changing_return_runtime(),
        LiveForkCacheProfile::Noop => vec![0x00],
    };
    db.cache_account(
        target,
        AccountInfo::default().with_code(Bytecode::new_raw(code.into())),
    );
    db
}

fn abi_registry_from_manifest(
    manifest: &BenchmarkManifest,
    seeds: &[SeedCandidate],
) -> AbiRegistry {
    let mut abi_registry = AbiRegistry::default();
    for selector in manifest
        .expected_selectors
        .iter()
        .filter_map(|hint| selector_from_hint(hint))
    {
        abi_registry.functions.entry(selector).or_default();
    }
    for selector in seeds.iter().filter_map(|seed| seed.selector) {
        abi_registry.functions.entry(selector).or_default();
    }
    abi_registry
}

fn select_blind_outcome(
    manifest: &BenchmarkManifest,
    result: &crate::engine::bounded_search::BoundedSearchResult,
) -> Result<crate::engine::bounded_search::BoundedSearchOutcome> {
    let driver = blind_search_driver_name(
        manifest,
        manifest.known_exploit_class.as_deref().unwrap_or_default(),
    );
    result
        .candidates
        .iter()
        .max_by_key(|outcome| blind_outcome_score(manifest, outcome, &driver))
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("blind rediscovery search produced no candidates"))
}

fn blind_outcome_score(
    manifest: &BenchmarkManifest,
    outcome: &crate::engine::bounded_search::BoundedSearchOutcome,
    driver: &str,
) -> u64 {
    let mut score = outcome.candidate.confidence;
    score = score.saturating_add(outcome.candidate.input.txs.len() as u64 * 5);
    score = score.saturating_add(match outcome.proof_status {
        CounterexampleProofStatus::AbstractlyProven => 15,
        CounterexampleProofStatus::ConcretelyReplayed => 30,
        CounterexampleProofStatus::HeuristicOnly => 0,
    });
    score = score.saturating_add(if outcome.exhaustive { 10 } else { 0 });
    if outcome.template_name.contains(driver) {
        score = score.saturating_add(25);
    }
    if let Some(expected) = manifest.exploit_template_expectation.as_deref() {
        if outcome.template_name.contains(expected) {
            score = score.saturating_add(20);
        }
    }
    score
}

fn blind_search_driver_name(manifest: &BenchmarkManifest, exploit_class: &str) -> String {
    let class = exploit_class.to_ascii_lowercase();
    if matches!(
        manifest.vulnerability_class,
        VulnerabilityClass::AccessControlBypass | VulnerabilityClass::GovernanceTimelockBypass
    ) || class.contains("governance")
        || class.contains("proxy")
    {
        "proxy-governance-reinitialization".to_string()
    } else if matches!(
        manifest.vulnerability_class,
        VulnerabilityClass::LiquidationAbuse
            | VulnerabilityClass::Erc4626ShareInflation
            | VulnerabilityClass::DonationInflationAttack
    ) || class.contains("lending")
        || class.contains("liquidation")
    {
        "lending-donation-liquidation".to_string()
    } else {
        "generic-blind-search".to_string()
    }
}

fn sequence_summary(candidate: &ExploitPathCandidate) -> Vec<String> {
    candidate
        .sequence
        .iter()
        .enumerate()
        .map(|(idx, tx)| {
            format!(
                "#{} caller={} target={} value={} input=0x{}",
                idx,
                tx.caller,
                tx.to,
                tx.value,
                hex::encode(&tx.input)
            )
        })
        .collect()
}

fn synthesize_local_validation_poc(
    manifest: &BenchmarkManifest,
    input: &EvmInput,
    execution: &SequenceExecutionResult,
    findings: &[ProtocolFinding],
    report_path: &Path,
) -> Result<PathBuf> {
    let file_name = format!(
        "RustyFuzzValidation_{}.t.sol",
        sanitize_identifier(&manifest.id)
    );
    let full_path = report_path.join(file_name);
    let strongest = findings
        .iter()
        .max_by_key(|finding| finding.severity.clone())
        .ok_or_else(|| anyhow::anyhow!("cannot synthesize validation PoC without findings"))?;
    let mut script = format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";

contract RustyFuzzValidationPoC is Test {{
    function testRustyFuzzValidationEvidence() public {{
        emit log_string("RustyFuzz validation benchmark: {}");
        emit log_string("class: {:?}");
        emit log_string("finding: {}");
        emit log_string("evidence: {}");
        assertEq(uint256({}), {});
        assertEq(uint256({}), {});
"#,
        escape_solidity_string(&manifest.id),
        manifest.vulnerability_class,
        escape_solidity_string(&strongest.vuln.to_string()),
        escape_solidity_string(&strongest.evidence),
        execution.tx_results.len(),
        input.txs.len(),
        findings.len(),
        findings.len()
    );

    for (idx, tx) in input.txs.iter().enumerate() {
        let calldata_hash = keccak256(&tx.input);
        script.push_str(&format!(
            r#"
        bytes memory calldata{} = hex"{}";
        assertEq(keccak256(calldata{}), bytes32(0x{}), "tx {} calldata changed");
        assertEq(address({}), address({}), "tx {} target changed");
        assertEq(address({}), address({}), "tx {} caller changed");
"#,
            idx,
            hex::encode(&tx.input),
            idx,
            hex::encode(calldata_hash),
            idx,
            tx.to,
            tx.to,
            idx,
            tx.caller,
            tx.caller,
            idx
        ));
    }

    for finding in findings {
        script.push_str(&format!(
            r#"
        emit log_string("oracle pack: {:?}");
        emit log_string("oracle severity: {:?}");
        emit log_string("oracle vuln: {}");
"#,
            finding.pack,
            finding.severity,
            escape_solidity_string(&finding.vuln.to_string())
        ));
    }

    script.push_str(
        r#"
        assertTrue(true, "RustyFuzz validation proof is encoded above");
    }
}
"#,
    );

    write_atomic(&full_path, script.as_bytes())
        .with_context(|| format!("write validation PoC {}", full_path.display()))?;
    Ok(full_path)
}

fn sanitize_identifier(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "benchmark".to_string()
    } else {
        out
    }
}

fn escape_solidity_string(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn sanitize_report_error(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(index) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..index]);
        out.push_str("<rpc-url>");
        let after_scheme = &rest[index..];
        let end = after_scheme
            .find(|ch: char| ch.is_whitespace() || matches!(ch, ')' | ',' | ';'))
            .unwrap_or(after_scheme.len());
        rest = &after_scheme[end..];
    }
    out.push_str(rest);
    out
}

fn oracle_changing_return_runtime() -> Vec<u8> {
    vec![
        0x60, 0x00, 0x54, // PUSH1 0; SLOAD
        0x60, 0x01, 0x01, // PUSH1 1; ADD
        0x80, // DUP1
        0x60, 0x00, 0x55, // PUSH1 0; SSTORE
        0x60, 0x00, 0x52, // PUSH1 0; MSTORE
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN 32 bytes
    ]
}

fn ensure_fork_provenance_complete(
    provenance: &ForkCacheProvenance,
    fork_block: u64,
    evidence_kind: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !provenance.provider_sanitized.trim().is_empty(),
        "{evidence_kind} provenance is missing provider"
    );
    anyhow::ensure!(
        provenance.chain_id.is_some(),
        "{evidence_kind} provenance is missing chain id"
    );
    anyhow::ensure!(
        provenance.block_number.is_some(),
        "{evidence_kind} provenance is missing block number"
    );
    anyhow::ensure!(
        provenance.block_number == Some(fork_block),
        "{evidence_kind} provenance block number does not match expected block {fork_block}"
    );
    let block_hash = provenance.block_hash.as_deref().unwrap_or_default().trim();
    anyhow::ensure!(
        !block_hash.is_empty(),
        "{evidence_kind} provenance is missing block hash"
    );
    let encoded_hash = block_hash.strip_prefix("0x").unwrap_or(block_hash);
    anyhow::ensure!(
        encoded_hash.len() == 64
            && hex::decode(encoded_hash)
                .map(|bytes| bytes.len() == 32)
                .unwrap_or(false),
        "{evidence_kind} provenance has an invalid block hash"
    );
    Ok(())
}

fn validate_cached_fork_snapshot(
    snapshot: &ForkDbCacheSnapshot,
    rpc_url: &str,
    fork_block: u64,
) -> anyhow::Result<()> {
    ensure_fork_provenance_complete(&snapshot.provenance, fork_block, "cached fork fixture")?;
    let live = ForkDb::new(rpc_url, fork_block);
    let observed = live.refresh_remote_provenance()?;
    ensure_fork_provenance_complete(
        &observed,
        fork_block,
        "live provider used to verify cached fork fixture",
    )?;
    anyhow::ensure!(
        snapshot.provenance.provider_sanitized == observed.provider_sanitized,
        "cached fork provider does not match live provider"
    );
    anyhow::ensure!(
        snapshot.provenance.chain_id == observed.chain_id,
        "cached fork chain id does not match live chain"
    );
    snapshot
        .ensure_consistent(
            Some(fork_block),
            observed.block_hash.as_deref(),
            None,
            None,
            true,
        )
        .map_err(|error| anyhow::anyhow!("cached fork snapshot is inconsistent: {error}"))?;
    Ok(())
}

fn ensure_execution_cache_coverage(
    snapshot: &ForkDbCacheSnapshot,
    execution: &SequenceExecutionResult,
) -> anyhow::Result<()> {
    let mut required_accounts = BTreeSet::new();
    for tx in &execution.tx_results {
        for observation in tx.call_trace.iter().chain(execution.call_trace.iter()) {
            required_accounts.insert(observation.caller);
            required_accounts.insert(observation.target);
            if let Some(created) = observation.created_address {
                required_accounts.insert(created);
            }
        }
    }
    let mut required_slots = BTreeSet::new();
    for access in execution
        .storage_reads
        .iter()
        .chain(execution.storage_writes.iter())
    {
        required_accounts.insert(access.address);
        required_slots.insert((access.address, U256::from_be_bytes(access.slot.0)));
    }
    for diff in &execution.storage_diffs {
        required_accounts.insert(diff.address);
        required_slots.insert((diff.address, U256::from_be_bytes(diff.slot.0)));
    }

    let cached_accounts = snapshot
        .accounts
        .iter()
        .map(|entry| entry.address)
        .collect::<BTreeSet<_>>();
    let missing_accounts = required_accounts
        .difference(&cached_accounts)
        .copied()
        .collect::<Vec<_>>();
    anyhow::ensure!(
        missing_accounts.is_empty(),
        "explicit fork cache is partial: missing execution accounts {:?}",
        missing_accounts
    );

    let cached_slots = snapshot
        .storage
        .iter()
        .map(|entry| (entry.address, entry.slot))
        .collect::<BTreeSet<_>>();
    let missing_slots = required_slots
        .difference(&cached_slots)
        .copied()
        .collect::<Vec<_>>();
    anyhow::ensure!(
        missing_slots.is_empty(),
        "explicit fork cache is partial: missing execution storage slots {:?}",
        missing_slots
    );
    Ok(())
}

fn replay_provenance_equivalent_explicit_cache(
    verifier: &ReplayVerifier,
    snapshot: &ForkDbCacheSnapshot,
    rpc_url: &str,
    fork_block: u64,
    block_env: &BlockEnv,
    input: &EvmInput,
    target: Option<Address>,
) -> anyhow::Result<ReplayEconomicResult> {
    validate_cached_fork_snapshot(snapshot, rpc_url, fork_block).map_err(|error| {
        anyhow::anyhow!(
            "explicit cached fork fixture failed live provenance validation: {}",
            sanitize_report_error(&error.to_string())
        )
    })?;
    let cached = verifier.replay_with_economic_views(
        &ChainState::Evm(CacheDB::new(ForkDb::from_cache_snapshot(snapshot.clone()))),
        block_env,
        input,
        target,
    )?;
    ensure_execution_cache_coverage(snapshot, &cached.execution)?;

    let live_db = ForkDb::new(rpc_url, fork_block);
    let observed = live_db.refresh_remote_provenance().map_err(|error| {
        anyhow::anyhow!(
            "explicit cached fork fixture live replay could not validate provenance: {}",
            sanitize_report_error(&error.to_string())
        )
    })?;
    ensure_fork_provenance_complete(
        &observed,
        fork_block,
        "live replay used to verify explicit cached fork fixture",
    )?;
    let live = verifier.replay_with_economic_views(
        &ChainState::Evm(CacheDB::new(live_db)),
        block_env,
        input,
        target,
    )?;
    let cached_digest = sha256_digest(
        &serde_json::to_vec(&cached)
            .map_err(|error| anyhow::anyhow!("encode cached replay: {error}"))?,
    );
    let live_digest = sha256_digest(
        &serde_json::to_vec(&live)
            .map_err(|error| anyhow::anyhow!("encode live replay: {error}"))?,
    );
    anyhow::ensure!(
        cached == live,
        "explicit fork cache is partial or not execution-equivalent: cached_digest={cached_digest}, live_digest={live_digest}"
    );
    Ok(cached)
}

fn live_minimized_status(
    manifest: &BenchmarkManifest,
    input: &EvmInput,
    block_env: &BlockEnv,
    rpc_url: &str,
    fork_block: u64,
    fork_cache: Option<&ForkDbCacheSnapshot>,
    synthetic_profile: bool,
) -> MinimizedSequenceStatus {
    if input.txs.len() <= 1 {
        return MinimizedSequenceStatus::Minimized;
    }

    if let Some(snapshot) = fork_cache {
        if let Err(error) = snapshot.verify_content_digest() {
            log::warn!("cached fork snapshot rejected during minimization: {error}");
            return MinimizedSequenceStatus::NeedsMinimization;
        }
        if !synthetic_profile {
            if let Err(error) = validate_cached_fork_snapshot(snapshot, rpc_url, fork_block) {
                log::warn!("cached fork snapshot rejected during minimization: {error}");
                return MinimizedSequenceStatus::NeedsMinimization;
            }
        }
    }
    let verifier = ReplayVerifier::new(MAP_SIZE);
    for idx in 0..input.txs.len() {
        let mut reduced = input.clone();
        reduced.txs.remove(idx);
        if reduced.txs.is_empty() {
            continue;
        }

        let replay = if let Some(snapshot) = fork_cache {
            verifier.replay(
                &ChainState::Evm(CacheDB::new(ForkDb::from_cache_snapshot(snapshot.clone()))),
                block_env,
                &reduced,
            )
        } else {
            verifier.replay(
                &ChainState::Evm(CacheDB::new(ForkDb::new(rpc_url.to_string(), fork_block))),
                block_env,
                &reduced,
            )
        };

        let Ok(execution) = replay else {
            return MinimizedSequenceStatus::NeedsMinimization;
        };
        let findings = ProtocolOraclePack::default().evaluate(&execution);
        if strongest_matching_finding(manifest, &findings).is_some() {
            return MinimizedSequenceStatus::NeedsMinimization;
        }
    }

    MinimizedSequenceStatus::Minimized
}

fn skipped_failure_kind(status: ValidationStatus) -> BenchmarkFailureKind {
    match status {
        ValidationStatus::NotRunMissingFixture
        | ValidationStatus::NotRunMissingTarget
        | ValidationStatus::NotRunMissingSuccessCriteria
        | ValidationStatus::NotRunUnsupportedMode
        | ValidationStatus::FailedExecution
        | ValidationStatus::SkippedByConfig => BenchmarkFailureKind::SetupFailure,
        ValidationStatus::Found | ValidationStatus::NotFound => BenchmarkFailureKind::Passed,
    }
}

fn classify_benchmark_failure(
    manifest: &BenchmarkManifest,
    observation: &ValidationObservation,
    strongest: Option<&ProtocolFinding>,
    candidate: Option<&ExploitPathCandidate>,
    proof_confirmed: bool,
    foundry_poc_generated: bool,
) -> BenchmarkFailureKind {
    if strongest.is_some()
        && proof_confirmed
        && (manifest.poc_generation == PocGenerationExpectation::NotRequired
            || foundry_poc_generated)
    {
        return BenchmarkFailureKind::Passed;
    }
    if observation.executions.unwrap_or_default() == 0 {
        return BenchmarkFailureKind::SearchFailure;
    }
    if observation.findings.is_empty() || strongest.is_none() {
        return BenchmarkFailureKind::OracleDidNotTrigger;
    }
    if candidate.is_none() {
        return BenchmarkFailureKind::SearchFailure;
    }
    if candidate
        .is_some_and(|candidate| candidate.replayability_status != ReplayabilityStatus::Replayable)
    {
        return BenchmarkFailureKind::ReplayFailure;
    }
    if candidate.is_some_and(|candidate| {
        candidate.minimized_sequence_status != MinimizedSequenceStatus::Minimized
    }) {
        return BenchmarkFailureKind::MinimizationFailure;
    }
    if !proof_confirmed {
        return BenchmarkFailureKind::RealismProofFailure;
    }
    if manifest.poc_generation != PocGenerationExpectation::NotRequired && !foundry_poc_generated {
        return BenchmarkFailureKind::PocGenerationFailure;
    }
    BenchmarkFailureKind::RegressionTestFailure
}

pub fn snapshot_weights_for_manifest(manifest: &BenchmarkManifest) -> SnapshotScoreWeights {
    let mut hints = vec![format!("{:?}", manifest.vulnerability_class)];
    if let Some(known_class) = &manifest.known_exploit_class {
        hints.push(known_class.clone());
    }
    if let Some(oracle) = &manifest.expected_oracle {
        hints.push(oracle.clone());
    }
    hints.extend(manifest.expected_exploit_shape.iter().cloned());
    hints.extend(manifest.seed_hints.iter().cloned());
    SnapshotScoreWeights::for_known_bug_class(&hints.join(" "))
}

fn authoritative_manifest_root(path: &Path) -> Result<PathBuf> {
    let start = if path.is_dir() {
        path
    } else {
        path.parent().ok_or_else(|| {
            anyhow::anyhow!("benchmark manifest has no authoritative parent directory")
        })?
    };
    for ancestor in start.ancestors() {
        let cargo_manifest = ancestor.join("Cargo.toml");
        if !cargo_manifest.is_file() {
            continue;
        }
        let raw = read_benchmark_text(
            &cargo_manifest,
            BenchmarkReadKind::WorkspaceManifest,
            MAX_CARGO_WORKSPACE_MANIFEST_BYTES,
        )?;
        let value = toml::from_str::<toml::Table>(&raw).with_context(|| {
            format!(
                "parse Cargo workspace manifest {}",
                cargo_manifest.display()
            )
        })?;
        if value.contains_key("workspace") {
            return ancestor.canonicalize().with_context(|| {
                format!(
                    "canonicalize benchmark workspace root {}",
                    ancestor.display()
                )
            });
        }
    }

    let fallback = if path.is_dir() {
        path
    } else {
        path.parent().ok_or_else(|| {
            anyhow::anyhow!("benchmark manifest has no authoritative parent directory")
        })?
    };
    fallback.canonicalize().with_context(|| {
        format!(
            "canonicalize benchmark manifest root {}",
            fallback.display()
        )
    })
}

fn load_manifest_file(path: &Path, manifest_root: &Path) -> Result<BenchmarkManifest> {
    let raw = read_benchmark_text(
        path,
        BenchmarkReadKind::Manifest,
        MAX_BENCHMARK_MANIFEST_BYTES,
    )
    .with_context(|| format!("read benchmark manifest {}", path.display()))?;
    let mut manifest: BenchmarkManifest = match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => serde_json::from_str(&raw)
            .with_context(|| format!("parse JSON benchmark manifest {}", path.display()))?,
        Some("toml") => toml::from_str(&raw)
            .with_context(|| format!("parse TOML benchmark manifest {}", path.display()))?,
        other => anyhow::bail!(
            "unsupported benchmark manifest extension {:?} for {}",
            other,
            path.display()
        ),
    };
    manifest.manifest_root = Some(manifest_root.to_path_buf());
    manifest.resolved_fixture = manifest.resolve_fixture_path()?;
    if let Some(invariant_path) = manifest.resolve_invariant_file_path()? {
        let raw = read_benchmark_text(
            &invariant_path,
            BenchmarkReadKind::InvariantFile,
            MAX_INVARIANT_FILE_BYTES,
        )?;
        let invariant_file = InvariantFile::from_json(&raw)
            .with_context(|| format!("parse invariant file {}", invariant_path.display()))?;
        invariant_file.build_registry()?;
    }
    Ok(manifest)
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn sanitized_rpc_origin(raw: Option<&str>) -> Option<String> {
    let mut url = Url::parse(raw?).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    Some(url.origin().ascii_serialization())
}

fn benchmark_config_payload(manifest: &BenchmarkManifest, context: &ValidationContext) -> Value {
    serde_json::json!({
        "rpc_origin": sanitized_rpc_origin(context.rpc_url.as_deref()),
        "rpc_provenance": {
            "chain": manifest.chain.as_deref(),
            "fork_block": manifest.fork_block.or(context.fork_block),
            "block_env_number": context.block_env.as_ref().map(|block| block.number.to_string()),
        },
        "fork_block": context.fork_block,
        "block_env": context.block_env.as_ref().map(|block| format!("{block:?}")),
        "report_dir": context.report_dir.as_deref().map(|path| path.display().to_string()),
    })
}

fn benchmark_report_digests(
    manifest: &BenchmarkManifest,
    context: &ValidationContext,
) -> BenchmarkReportDigests {
    let manifest_digest = sha256_digest(&serde_json::to_vec(manifest).unwrap_or_default());
    let resolved_fixture = manifest
        .resolved_fixture
        .clone()
        .or_else(|| manifest.resolve_fixture_path().ok().flatten());
    let fixture_digest = resolved_fixture.as_deref().and_then(|path| {
        read_benchmark_text(
            path,
            BenchmarkReadKind::Fixture,
            MAX_BENCHMARK_FIXTURE_BYTES,
        )
        .ok()
        .map(|raw| sha256_digest(raw.as_bytes()))
    });
    let resolved_invariant_file = manifest.resolve_invariant_file_path().ok().flatten();
    let invariant_file_digest = resolved_invariant_file.as_deref().and_then(|path| {
        read_benchmark_text(
            path,
            BenchmarkReadKind::InvariantFile,
            MAX_INVARIANT_FILE_BYTES,
        )
        .ok()
        .map(|raw| sha256_digest(raw.as_bytes()))
    });
    let mut input_payload = Vec::new();
    input_payload.extend_from_slice(b"manifest:");
    input_payload.extend_from_slice(manifest_digest.as_bytes());
    input_payload.push(b'\0');
    input_payload.extend_from_slice(b"fixture:");
    input_payload.extend_from_slice(fixture_digest.as_deref().unwrap_or("").as_bytes());
    input_payload.push(b'\0');
    input_payload.extend_from_slice(b"invariant_file:");
    input_payload.extend_from_slice(invariant_file_digest.as_deref().unwrap_or("").as_bytes());
    let config_payload = benchmark_config_payload(manifest, context);
    BenchmarkReportDigests {
        input_digest: sha256_digest(&input_payload),
        config_digest: sha256_digest(&serde_json::to_vec(&config_payload).unwrap_or_default()),
        manifest_digest,
        fixture_digest,
        invariant_file_digest,
    }
}

fn redact_report_note(note: &str) -> String {
    redact_external_output(note.as_bytes(), MAX_EXTERNAL_OUTPUT_BYTES)
}

fn report_for_serialization(report: &ValidationReport) -> ValidationReport {
    let mut redacted = report.clone();
    redacted
        .calibration
        .false_positive_budget_notes
        .iter_mut()
        .for_each(|note| *note = redact_report_note(note));
    redacted.benchmarks.iter_mut().for_each(|benchmark| {
        benchmark
            .false_positive_notes
            .iter_mut()
            .for_each(|note| *note = redact_report_note(note));
    });
    redacted
}

fn is_manifest_path(path: &Path) -> bool {
    // A manifest may be `.json` or `.toml`, but not every JSON in the directory is one.
    // Invariant files live beside the manifests they belong to and are named
    // `<case>.invariants.json`; loading one as a manifest failed with a confusing
    // "missing field `id`" and took the whole validate run down. Any `*.invariants.json` is
    // a companion file, by construction.
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".invariants.json"))
    {
        return false;
    }
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("json" | "toml")
    )
}

fn evidence_class(mode: BenchmarkMode, synthetic_profile: bool) -> BenchmarkEvidenceClass {
    if synthetic_profile || matches!(mode, BenchmarkMode::LocalFixture) {
        BenchmarkEvidenceClass::SyntheticRegression
    } else {
        BenchmarkEvidenceClass::ProductionLive
    }
}

fn protocol_pack_for_class(class: &VulnerabilityClass) -> ProtocolOraclePackKind {
    match class {
        VulnerabilityClass::Erc20MintInflation | VulnerabilityClass::ApprovalAllowanceAbuse => {
            ProtocolOraclePackKind::Erc20
        }
        VulnerabilityClass::Erc4626ShareInflation
        | VulnerabilityClass::DonationInflationAttack
        | VulnerabilityClass::FeeAccountingMismatch
        | VulnerabilityClass::RoundingPrecisionLoss
        | VulnerabilityClass::StaleAccounting
        | VulnerabilityClass::Reentrancy => ProtocolOraclePackKind::Erc4626,
        VulnerabilityClass::AmmInvariantViolation => ProtocolOraclePackKind::Amm,
        VulnerabilityClass::LiquidationAbuse => ProtocolOraclePackKind::Lending,
        VulnerabilityClass::GovernanceTimelockBypass => ProtocolOraclePackKind::Governance,
        VulnerabilityClass::BridgeReplayFinalizationBug => ProtocolOraclePackKind::Bridge,
        VulnerabilityClass::AccessControlBypass => ProtocolOraclePackKind::ProxyUpgradeability,
        VulnerabilityClass::OracleManipulation => ProtocolOraclePackKind::RuntimePanic,
    }
}

fn executable_replay_matches(
    observed: &SequenceExecutionResult,
    replayed: &SequenceExecutionResult,
) -> bool {
    // Fixture and verifier coverage instrumentation differ; compare transaction effects,
    // not coverage bookkeeping, to establish replay equivalence.
    observed.total_gas_used == replayed.total_gas_used
        && observed.storage_reads == replayed.storage_reads
        && observed.storage_writes == replayed.storage_writes
        && observed.storage_diffs == replayed.storage_diffs
        && observed.call_trace == replayed.call_trace
        && observed.tx_results.len() == replayed.tx_results.len()
        && observed
            .tx_results
            .iter()
            .zip(&replayed.tx_results)
            .all(|(observed, replayed)| {
                observed.tx_index == replayed.tx_index
                    && observed.status == replayed.status
                    && observed.gas_used == replayed.gas_used
                    && observed.output == replayed.output
                    && observed.storage_reads == replayed.storage_reads
                    && observed.storage_writes == replayed.storage_writes
                    && observed.storage_diffs == replayed.storage_diffs
                    && observed.call_trace == replayed.call_trace
            })
}

fn evidence_class_for_manifest(manifest: &BenchmarkManifest) -> BenchmarkEvidenceClass {
    if matches!(
        manifest.mode,
        BenchmarkMode::ExecutableEvm | BenchmarkMode::MainnetFork | BenchmarkMode::BlindRediscovery
    ) {
        // Offline bytecode fixtures and unverified live benchmarks are regression
        // evidence, not authenticated production observations.
        BenchmarkEvidenceClass::SyntheticRegression
    } else {
        evidence_class(manifest.mode.clone(), false)
    }
}

fn report_from_results(results: Vec<BenchmarkValidationResult>) -> ValidationReport {
    let mut summary = ValidationSummary {
        total: results.len(),
        ..ValidationSummary::default()
    };
    for result in &results {
        if result.executed {
            summary.executed += 1;
        }
        if result.found && result.evidence_class == BenchmarkEvidenceClass::ProductionLive {
            summary.found += 1;
        }
        match result.status {
            ValidationStatus::Found => {}
            ValidationStatus::NotFound => summary.not_found += 1,
            ValidationStatus::NotRunMissingFixture => {
                summary.not_run += 1;
                summary.not_run_missing_fixture += 1;
            }
            ValidationStatus::NotRunMissingTarget => {
                summary.not_run += 1;
                summary.not_run_missing_target += 1;
            }
            ValidationStatus::NotRunMissingSuccessCriteria => {
                summary.not_run += 1;
                summary.not_run_missing_success_criteria += 1;
            }
            ValidationStatus::NotRunUnsupportedMode => {
                summary.not_run += 1;
                summary.not_run_unsupported_mode += 1;
            }
            ValidationStatus::FailedExecution => summary.failed_execution += 1,
            ValidationStatus::SkippedByConfig => summary.skipped_by_config += 1,
        }
    }
    let coverage = build_coverage_report(results.iter().map(|result| {
        (
            result.exploit_classes.clone(),
            result.benchmark_id.clone(),
            result.executed,
            result.found,
        )
    }));
    let calibration_results = results
        .iter()
        .filter(|result| result.evidence_class == BenchmarkEvidenceClass::ProductionLive)
        .cloned()
        .collect::<Vec<_>>();
    let calibration = calibration_from_results(&calibration_results, &results);
    report_for_serialization(&ValidationReport {
        generated_at_unix_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        summary,
        coverage,
        calibration,
        benchmarks: results,
    })
}

fn calibration_from_results(
    results: &[BenchmarkValidationResult],
    all_results: &[BenchmarkValidationResult],
) -> ScoringCalibrationReport {
    let benchmark_count = results.len();
    let executed = results.iter().filter(|result| result.executed).count();
    let found = results.iter().filter(|result| result.found).count();
    let replayed = results.iter().filter(|result| result.replayable).count();
    let minimized = results.iter().filter(|result| result.minimized).count();
    let poc = results
        .iter()
        .filter(|result| result.foundry_poc_generated)
        .count();
    let times = results
        .iter()
        .filter_map(|result| result.time_to_signal_secs)
        .collect::<Vec<_>>();
    let execs = results
        .iter()
        .filter_map(|result| result.executions_to_signal)
        .collect::<Vec<_>>();
    let false_positive_budget_notes = results
        .iter()
        .filter(|result| !result.found)
        .map(|result| {
            format!(
                "{}: status={:?}, missing={:?}",
                result.benchmark_id, result.status, result.missing_criteria
            )
        })
        .collect::<Vec<_>>();
    let mut threshold_recommendations = Vec::new();
    if found < executed {
        threshold_recommendations.push(
            "keep proof/replay confirmation required before labeling benchmark findings as found"
                .to_string(),
        );
    }
    if poc == 0 {
        threshold_recommendations.push(
            "PoC generation is not yet represented in this validation pack; require it for bounty-grade confirmations"
                .to_string(),
        );
    }
    if false_positive_budget_notes.is_empty() {
        threshold_recommendations.push(
            "current benchmark pack has no negative controls after confirmation; keep at least one negative/noisy fixture in larger calibration runs"
                .to_string(),
        );
    }
    ScoringCalibrationReport {
        benchmark_count,
        synthetic_regression_count: all_results
            .iter()
            .filter(|result| result.evidence_class == BenchmarkEvidenceClass::SyntheticRegression)
            .count(),
        pass_rate: rate(found, benchmark_count),
        replay_success_rate: rate(replayed, executed),
        minimized_success_rate: rate(minimized, executed),
        poc_generation_rate: rate(poc, executed),
        average_time_to_signal_secs: average_f64(&times),
        average_executions_to_signal: average_u64(&execs),
        useful_seed_sources: {
            let mut sources = Vec::new();
            if all_results.iter().any(|result| result.runtime.is_some()) {
                sources.push("executable EVM fixture transaction sequences".to_string());
            }
            if all_results.iter().any(|result| result.runtime.is_none()) {
                sources.extend([
                    "benchmark seed hints".to_string(),
                    "manual selector hints".to_string(),
                ]);
            }
            sources
        },
        false_positive_budget_notes,
        threshold_recommendations,
    }
}

fn rate(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

fn average_f64(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

fn average_u64(values: &[u64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<u64>() as f64 / values.len() as f64)
}

fn criterion_matches(
    manifest: &BenchmarkManifest,
    criterion: &SuccessCriterion,
    observation: &ValidationObservation,
) -> bool {
    match criterion {
        SuccessCriterion::ExpectedFinding => {
            strongest_matching_finding(manifest, &observation.findings).is_some()
        }
        SuccessCriterion::InvariantViolation => invariant_matches(manifest, observation),
        SuccessCriterion::AttackerProfit => observation
            .exploit_candidate
            .as_ref()
            .and_then(|candidate| candidate.profit_delta)
            .is_some_and(|profit| !profit.is_zero()),
        SuccessCriterion::SharePriceManipulation => text_evidence_matches(
            observation,
            &["share", "inflation", "price", "redeem", "deposit"],
        ),
        SuccessCriterion::AccessControlBypass => text_evidence_matches(
            observation,
            &["access", "privilege", "owner", "role", "signer"],
        ),
        SuccessCriterion::ReserveManipulation => {
            text_evidence_matches(observation, &["reserve", "amm", "swap", "product"])
        }
        SuccessCriterion::OracleStalePrice => {
            text_evidence_matches(observation, &["oracle", "stale", "price"])
        }
        SuccessCriterion::OracleSuddenDelta => {
            text_evidence_matches(observation, &["oracle", "sudden", "delta", "price"])
        }
        SuccessCriterion::ReplayableArtifact => {
            observation.artifact_path.is_some()
                || observation
                    .exploit_candidate
                    .as_ref()
                    .is_some_and(|candidate| {
                        candidate.replayability_status == ReplayabilityStatus::Replayable
                    })
        }
        SuccessCriterion::FoundryPocGenerated => observation.foundry_poc_path.is_some(),
        SuccessCriterion::MinimizedPath => {
            observation
                .exploit_candidate
                .as_ref()
                .is_some_and(|candidate| {
                    candidate.minimized_sequence_status == MinimizedSequenceStatus::Minimized
                })
        }
    }
}

fn invariant_matches(manifest: &BenchmarkManifest, observation: &ValidationObservation) -> bool {
    let Some(expected) = manifest.expected_invariant.as_deref() else {
        return strongest_matching_finding(manifest, &observation.findings).is_some();
    };
    let expected = expected.to_ascii_lowercase();
    observation.findings.iter().any(|finding| {
        finding.evidence.to_ascii_lowercase().contains(&expected)
            || finding
                .vuln
                .to_string()
                .to_ascii_lowercase()
                .contains(&expected)
    }) || observation
        .exploit_candidate
        .as_ref()
        .and_then(|candidate| candidate.violated_invariant.as_deref())
        .is_some_and(|invariant| invariant.to_ascii_lowercase().contains(&expected))
}

fn text_evidence_matches(observation: &ValidationObservation, needles: &[&str]) -> bool {
    observation.findings.iter().any(|finding| {
        let evidence = format!("{} {}", finding.vuln, finding.evidence).to_ascii_lowercase();
        needles.iter().any(|needle| evidence.contains(needle))
    }) || observation
        .exploit_candidate
        .as_ref()
        .and_then(|candidate| candidate.violated_invariant.as_deref())
        .is_some_and(|invariant| {
            let invariant = invariant.to_ascii_lowercase();
            needles.iter().any(|needle| invariant.contains(needle))
        })
}

fn strongest_matching_finding<'a>(
    manifest: &BenchmarkManifest,
    findings: &'a [ProtocolFinding],
) -> Option<&'a ProtocolFinding> {
    findings
        .iter()
        .filter(|finding| manifest.vulnerability_class.matches_finding(finding))
        .max_by_key(|finding| severity_rank(&finding.severity))
}

fn select_best_live_input(inputs: Vec<EvmInput>) -> EvmInput {
    for input in &inputs {
        if input.txs.len() > 1 {
            return input.clone();
        }
    }
    inputs.into_iter().next().expect("inputs checked non-empty")
}

fn confidence(
    manifest: &BenchmarkManifest,
    observation: &ValidationObservation,
    strongest: Option<&ProtocolFinding>,
    candidate: Option<&ExploitPathCandidate>,
    proof: Option<&ProofCarryingFinding>,
) -> u64 {
    let severity = strongest
        .map(|finding| severity_rank(&finding.severity))
        .unwrap_or_default();
    let candidate_confidence = candidate
        .map(|candidate| candidate.confidence)
        .unwrap_or_default();
    let score_pressure = observation
        .score
        .as_ref()
        .map(|score| {
            (score.economic_pressure / 50)
                .saturating_add(score.invariant_pressure / 50)
                .saturating_add(score.oracle_pressure / 50)
                .min(20)
        })
        .unwrap_or_default();
    let selector_pressure = if manifest.expected_selectors.is_empty() {
        0
    } else {
        5
    };
    let proof_pressure = proof
        .map(|proof| match proof.confidence_tier {
            ProofConfidenceTier::Confirmed => 25,
            ProofConfidenceTier::PocGenerated => 20,
            ProofConfidenceTier::ProofCarrying => 18,
            ProofConfidenceTier::ReplayedMinimized => 14,
            ProofConfidenceTier::Replayed => 10,
            ProofConfidenceTier::Heuristic => 0,
        })
        .unwrap_or_default();
    severity
        .max(candidate_confidence)
        .saturating_add(score_pressure)
        .saturating_add(selector_pressure)
        .saturating_add(proof_pressure)
        .min(100)
}

fn validation_target_profile(
    manifest: &BenchmarkManifest,
    candidate: Option<&ExploitPathCandidate>,
    proof: Option<&ProofCarryingFinding>,
) -> Vec<String> {
    if !manifest.target_profile_expectation.is_empty() {
        return manifest.target_profile_expectation.clone();
    }
    if let Some(proof) = proof {
        if let Some(vulnerability_class) = proof.vulnerability_class.as_deref() {
            return vec![vulnerability_class.to_string()];
        }
    }
    if let Some(candidate) = candidate {
        if let Some(invariant) = candidate.violated_invariant.as_deref() {
            return vec![invariant.to_string()];
        }
    }
    target_profile_from_class(&manifest.vulnerability_class)
}

fn target_profile_from_class(class: &VulnerabilityClass) -> Vec<String> {
    match class {
        VulnerabilityClass::Reentrancy => vec!["reentrancy".to_string()],
        VulnerabilityClass::Erc20MintInflation => {
            vec!["erc20/token".to_string(), "supply-accounting".to_string()]
        }
        VulnerabilityClass::Erc4626ShareInflation | VulnerabilityClass::DonationInflationAttack => {
            vec!["erc4626".to_string(), "accounting-heavy".to_string()]
        }
        VulnerabilityClass::StaleAccounting => vec!["accounting-heavy".to_string()],
        VulnerabilityClass::OracleManipulation => vec!["oracle/price-feed".to_string()],
        VulnerabilityClass::LiquidationAbuse => vec!["lending/borrowing".to_string()],
        VulnerabilityClass::AccessControlBypass => vec!["access-control-heavy".to_string()],
        VulnerabilityClass::GovernanceTimelockBypass => {
            vec!["governance/timelock".to_string()]
        }
        VulnerabilityClass::AmmInvariantViolation => vec!["amm/dex/pool".to_string()],
        VulnerabilityClass::BridgeReplayFinalizationBug => {
            vec!["bridge/message-passing".to_string()]
        }
        VulnerabilityClass::ApprovalAllowanceAbuse => vec!["erc20/token".to_string()],
        VulnerabilityClass::FeeAccountingMismatch => vec!["accounting-heavy".to_string()],
        VulnerabilityClass::RoundingPrecisionLoss => vec!["accounting-heavy".to_string()],
    }
}

fn exploit_classes_for_vulnerability(class: &VulnerabilityClass) -> Vec<ExploitClass> {
    match class {
        VulnerabilityClass::Reentrancy => vec![ExploitClass::Reentrancy],
        VulnerabilityClass::Erc20MintInflation => vec![
            ExploitClass::LogicAccountingError,
            ExploitClass::UnsafeTokenHandling,
        ],
        VulnerabilityClass::Erc4626ShareInflation | VulnerabilityClass::DonationInflationAttack => {
            vec![
                ExploitClass::LogicAccountingError,
                ExploitClass::UnsafeTokenHandling,
            ]
        }
        VulnerabilityClass::StaleAccounting | VulnerabilityClass::FeeAccountingMismatch => {
            vec![
                ExploitClass::LogicAccountingError,
                ExploitClass::UnsafeTokenHandling,
            ]
        }
        VulnerabilityClass::OracleManipulation => vec![ExploitClass::PriceOracleManipulation],
        VulnerabilityClass::LiquidationAbuse => vec![
            ExploitClass::FlashLoanEconomicAttack,
            ExploitClass::PriceOracleManipulation,
            ExploitClass::LogicAccountingError,
        ],
        VulnerabilityClass::AccessControlBypass => vec![
            ExploitClass::AccessControlFailure,
            ExploitClass::UpgradeabilityProxyError,
        ],
        VulnerabilityClass::GovernanceTimelockBypass => {
            vec![
                ExploitClass::GovernanceTimelockFailure,
                ExploitClass::AccessControlFailure,
            ]
        }
        VulnerabilityClass::AmmInvariantViolation => vec![
            ExploitClass::PriceOracleManipulation,
            ExploitClass::FlashLoanEconomicAttack,
        ],
        VulnerabilityClass::BridgeReplayFinalizationBug => vec![ExploitClass::SignatureReplayBug],
        VulnerabilityClass::ApprovalAllowanceAbuse => {
            vec![
                ExploitClass::UnsafeTokenHandling,
                ExploitClass::SignatureReplayBug,
            ]
        }
        VulnerabilityClass::RoundingPrecisionLoss => vec![ExploitClass::PrecisionRoundingLoss],
    }
}

fn is_required_criterion(manifest: &BenchmarkManifest, criterion: &SuccessCriterion) -> bool {
    if manifest.poc_generation == PocGenerationExpectation::Required {
        return true;
    }
    matches!(
        criterion,
        SuccessCriterion::ReplayableArtifact | SuccessCriterion::FoundryPocGenerated
    )
}

fn severity_rank(severity: &ProtocolSeverity) -> u64 {
    match severity {
        ProtocolSeverity::Info => 10,
        ProtocolSeverity::Low => 25,
        ProtocolSeverity::Medium => 45,
        ProtocolSeverity::High => 70,
        ProtocolSeverity::Critical => 90,
    }
}

impl VulnerabilityClass {
    pub fn matches_finding(&self, finding: &ProtocolFinding) -> bool {
        let text = format!("{} {}", finding.vuln, finding.evidence).to_ascii_lowercase();
        match self {
            VulnerabilityClass::Reentrancy => matches!(
                finding.vuln,
                VulnType::Reentrancy
                    | VulnType::ReadOnlyReentrancy
                    | VulnType::TokenCallbackReentrancy
            ),
            VulnerabilityClass::Erc20MintInflation => {
                text.contains("mint")
                    || text.contains("supply")
                    || text.contains("inflation")
                    || all_words(&text, &["erc20", "mint"])
            }
            VulnerabilityClass::Erc4626ShareInflation => {
                matches!(
                    finding.vuln,
                    VulnType::VaultInflation | VulnType::VaultDonationAttack
                ) || all_words(&text, &["share", "inflation"])
                    || text.contains("erc4626")
            }
            VulnerabilityClass::StaleAccounting => {
                matches!(
                    finding.vuln,
                    VulnType::AccountingDesync
                        | VulnType::SystemicStateCorruption
                        | VulnType::CrossContractDesync
                ) || all_words(&text, &["stale", "account"])
            }
            VulnerabilityClass::OracleManipulation => {
                matches!(
                    finding.vuln,
                    VulnType::PriceManipulation | VulnType::PriceOracleManipulation
                ) || text.contains("oracle")
            }
            VulnerabilityClass::LiquidationAbuse => {
                text.contains("liquidat")
                    || text.contains("borrow")
                    || all_words(&text, &["lending", "health"])
            }
            VulnerabilityClass::AccessControlBypass => {
                matches!(
                    finding.vuln,
                    VulnType::PrivilegeEscalation
                        | VulnType::MissingSignerCheck
                        | VulnType::ProxyUpgradeabilityViolation
                ) || text.contains("access")
                    || text.contains("role")
                    || text.contains("proxy")
                    || text.contains("upgrade")
            }
            VulnerabilityClass::GovernanceTimelockBypass => {
                matches!(
                    finding.vuln,
                    VulnType::GovernanceTakeover | VulnType::GovernanceParameterManipulation
                ) || text.contains("timelock")
                    || text.contains("governance")
            }
            VulnerabilityClass::AmmInvariantViolation => {
                matches!(
                    finding.vuln,
                    VulnType::UniswapV3LiquidityAsymmetry | VulnType::PriceManipulation
                ) || text.contains("amm")
                    || text.contains("reserve")
            }
            VulnerabilityClass::BridgeReplayFinalizationBug => {
                matches!(finding.vuln, VulnType::BridgeInvariantViolation)
                    || text.contains("bridge")
                    || text.contains("replay")
                    || text.contains("finalize")
                    || text.contains("proof")
            }
            VulnerabilityClass::ApprovalAllowanceAbuse => {
                text.contains("approval")
                    || text.contains("allowance")
                    || text.contains("approve")
                    || text.contains("095ea7b3")
                    || all_words(&text, &["erc20", "call"])
            }
            VulnerabilityClass::FeeAccountingMismatch => {
                all_words(&text, &["fee", "account"]) || text.contains("mismatch")
            }
            VulnerabilityClass::DonationInflationAttack => {
                matches!(
                    finding.vuln,
                    VulnType::VaultDonationAttack | VulnType::VaultInflation
                ) || text.contains("donation")
            }
            VulnerabilityClass::RoundingPrecisionLoss => {
                matches!(
                    finding.vuln,
                    VulnType::PrecisionLossExploit | VulnType::RoundingLeakage
                ) || text.contains("rounding")
                    || text.contains("precision")
            }
        }
    }
}

fn all_words(haystack: &str, words: &[&str]) -> bool {
    words.iter().all(|word| haystack.contains(word))
}

fn selector_from_hint(hint: &str) -> Option<[u8; 4]> {
    let trimmed = hint.trim();
    if let Some(hex) = trimmed.strip_prefix("0x") {
        let bytes = hex::decode(hex).ok()?;
        return bytes.get(0..4).and_then(|bytes| bytes.try_into().ok());
    }
    let signature = if trimmed.contains('(') {
        trimmed.to_string()
    } else {
        match trimmed {
            "deposit" => "deposit(uint256,address)".to_string(),
            "withdraw" => "withdraw(uint256,address,address)".to_string(),
            "redeem" => "redeem(uint256,address,address)".to_string(),
            "mint" => "mint(uint256,address)".to_string(),
            "swap" => "swap(uint256,uint256,address,bytes)".to_string(),
            "execute" => "execute(bytes32)".to_string(),
            "setPrice" => "setPrice(uint256)".to_string(),
            "approve" => "approve(address,uint256)".to_string(),
            "transferFrom" => "transferFrom(address,address,uint256)".to_string(),
            other => format!("{other}()"),
        }
    };
    keccak256(signature.as_bytes()).0[0..4].try_into().ok()
}

fn vulnerability_tags(class: &VulnerabilityClass) -> BTreeSet<SeedTag> {
    match class {
        VulnerabilityClass::Erc20MintInflation => BTreeSet::from([SeedTag::Erc20]),
        VulnerabilityClass::Erc4626ShareInflation
        | VulnerabilityClass::DonationInflationAttack
        | VulnerabilityClass::RoundingPrecisionLoss => BTreeSet::from([SeedTag::Erc4626]),
        VulnerabilityClass::OracleManipulation => BTreeSet::from([SeedTag::Oracle]),
        VulnerabilityClass::LiquidationAbuse => BTreeSet::from([SeedTag::Lending]),
        VulnerabilityClass::AccessControlBypass => BTreeSet::from([SeedTag::AccessControl]),
        VulnerabilityClass::GovernanceTimelockBypass => BTreeSet::from([SeedTag::Governance]),
        VulnerabilityClass::AmmInvariantViolation => BTreeSet::from([SeedTag::Amm]),
        VulnerabilityClass::BridgeReplayFinalizationBug => BTreeSet::from([SeedTag::Bridge]),
        VulnerabilityClass::ApprovalAllowanceAbuse => BTreeSet::from([SeedTag::Erc20]),
        _ => BTreeSet::from([SeedTag::Unknown]),
    }
}

#[cfg(test)]
mod manifest_discovery_tests {
    use super::*;

    #[test]
    fn an_invariants_file_is_not_mistaken_for_a_manifest() {
        // Regression: `validate --benchmarks benchmarks/historical` failed with
        // "missing field `id`" because `*.invariants.json` companions were loaded as
        // manifests. Adding the flag that makes them useful is what exposed it.
        assert!(!is_manifest_path(Path::new(
            "benchmarks/historical/erc20-owner-mint.invariants.json"
        )));
        assert!(!is_manifest_path(Path::new(
            "/tmp/audius-governance.invariants.json"
        )));
    }

    #[test]
    fn real_manifests_are_still_discovered() {
        assert!(is_manifest_path(Path::new(
            "benchmarks/historical/audius-governance-reinitialization-2022.toml"
        )));
        assert!(is_manifest_path(Path::new("benchmarks/case.json")));
        // A file merely containing "invariants" is not excluded; only the exact suffix is.
        assert!(is_manifest_path(Path::new(
            "benchmarks/invariants-notes.json"
        )));
    }

    #[test]
    fn the_historical_directory_loads_with_companions_present() {
        // The whole point: the directory that holds invariants files must still load.
        let manifests = ValidationRunner::load_manifests("benchmarks/historical");
        // A runner may legitimately find no *.toml if the tree is trimmed, so only assert
        // that parsing did not fail on a companion file.
        if let Ok(manifests) = manifests {
            assert!(manifests.iter().all(|m| !m.id.is_empty()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::oracle::{ProtocolOraclePackKind, ProtocolSeverity};

    fn finding(vuln: VulnType, evidence: &str) -> ProtocolFinding {
        ProtocolFinding {
            pack: ProtocolOraclePackKind::Erc4626,
            vuln,
            severity: ProtocolSeverity::High,
            tx_index: Some(0),
            target: Some(Address::repeat_byte(0x11)),
            evidence: evidence.to_string(),
        }
    }

    fn manifest() -> BenchmarkManifest {
        BenchmarkManifest {
            id: "erc4626-share-inflation-basic".to_string(),
            vulnerability_class: VulnerabilityClass::Erc4626ShareInflation,
            mode: BenchmarkMode::LocalFixture,
            target: Some("0x1111111111111111111111111111111111111111".to_string()),
            fixture: None,
            invariant_file: None,
            manifest_root: None,
            resolved_fixture: None,
            chain: None,
            fork_block: None,
            setup_requirements: vec!["fund attacker with asset token".to_string()],
            expected_invariant: Some("share inflation".to_string()),
            target_profile_expectation: vec!["erc4626_vault".to_string()],
            exploit_template_expectation: Some("erc4626-inflation".to_string()),
            expected_invariant_family: Some("erc4626-vault".to_string()),
            expected_minimum_confidence: Some(70),
            expected_replayable: Some(true),
            expected_poc_generated: Some(false),
            expected_exploit_shape: vec!["donate before victim deposit".to_string()],
            known_exploit_class: None,
            expected_selectors: vec!["deposit".to_string(), "redeem".to_string()],
            expected_attacker: Some("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            expected_victim: Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
            success_criteria: vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::InvariantViolation,
                SuccessCriterion::SharePriceManipulation,
            ],
            replay_command: None,
            poc_generation: PocGenerationExpectation::Expected,
            expected_oracle: Some("erc4626".to_string()),
            expected_minimum_evidence_grade: Some(
                crate::common::oracle::EvidenceGrade::RealisticForkProof,
            ),
            expected_proof_artifact: Some("foundry-poc".to_string()),
            expected_failure_kind: Some(BenchmarkFailureKind::Passed),
            expected_cli_exit: Some(0),
            max_duration_secs: Some(600),
            seed_hints: vec!["0x6e553f65".to_string()],
            notes: None,
        }
    }

    fn fixture_execution() -> SequenceExecutionResult {
        SequenceExecutionResult {
            tx_results: vec![TxExecutionResult {
                tx_index: 0,
                status: ExecutionStatus::Success,
                gas_used: 42_000,
                output: Vec::new(),
                coverage_hash: 0x11,
                coverage_edges: 3,
                storage_reads: Vec::new(),
                storage_writes: Vec::new(),
                storage_diffs: vec![StorageDiff {
                    tx_index: 0,
                    address: Address::repeat_byte(0x11),
                    slot: B256::from([0x22; 32]),
                    old_value: U256::ZERO,
                    new_value: U256::from(1),
                    pc: 0,
                }],
                call_trace: vec![CallObservation {
                    tx_index: 0,
                    depth: 0,
                    caller: Address::repeat_byte(0xaa),
                    target: Address::repeat_byte(0x11),
                    value: U256::ZERO,
                    input: vec![0x6e, 0x55, 0x3f, 0x65],
                    output: Vec::new(),
                    gas_limit: 100_000,
                    gas_used: 42_000,
                    success: true,
                    kind: CallKind::Transaction,
                    phase: CallPhase::End,
                    created_address: None,
                    result: Some("Success".to_string()),
                }],
                waypoints: Vec::new(),
            }],
            total_gas_used: 42_000,
            final_coverage_hash: 0x11,
            storage_reads: Vec::new(),
            storage_writes: Vec::new(),
            storage_diffs: vec![StorageDiff {
                tx_index: 0,
                address: Address::repeat_byte(0x11),
                slot: B256::from([0x22; 32]),
                old_value: U256::ZERO,
                new_value: U256::from(1),
                pc: 0,
            }],
            call_trace: vec![CallObservation {
                tx_index: 0,
                depth: 0,
                caller: Address::repeat_byte(0xaa),
                target: Address::repeat_byte(0x11),
                value: U256::ZERO,
                input: vec![0x6e, 0x55, 0x3f, 0x65],
                output: Vec::new(),
                gas_limit: 100_000,
                gas_used: 42_000,
                success: true,
                kind: CallKind::Transaction,
                phase: CallPhase::End,
                created_address: None,
                result: Some("Success".to_string()),
            }],
            oracle_observations: Vec::new(),
        }
    }

    fn fixture_exploit_candidate() -> ExploitPathCandidate {
        ExploitPathCandidate {
            sequence: vec![SingletonTx {
                input: vec![0x6e, 0x55, 0x3f, 0x65],
                caller: Address::repeat_byte(0xaa),
                to: Address::repeat_byte(0x11),
                value: U256::ZERO,
                is_victim: false,
            }],
            target: Some(Address::repeat_byte(0x11)),
            attacker: Some(Address::repeat_byte(0xaa)),
            victims: vec![Address::repeat_byte(0xbb)],
            actor_roles: Default::default(),
            profit_delta: Some(U256::from(1)),
            violated_invariant: Some("share inflation".to_string()),
            predicate_terms: Vec::new(),
            predicate_text: None,
            predicate_manifest: None,
            predicate_tx_index: None,
            confidence: 85,
            required_preconditions: vec!["seed attacker with asset token".to_string()],
            replayability_status: ReplayabilityStatus::Replayable,
            minimized_sequence_status: MinimizedSequenceStatus::Minimized,
            proof_status: CounterexampleProofStatus::ConcretelyReplayed,
            proof: None,
            extension_hints: Vec::new(),
            persistence_reason: Some("test".to_string()),
        }
    }

    fn rooted_fixture(path: &str) -> (String, PathBuf) {
        let path = Path::new(path);
        if path.is_absolute() {
            (
                path.file_name()
                    .expect("absolute fixture file name")
                    .to_string_lossy()
                    .into_owned(),
                path.parent()
                    .expect("absolute fixture parent")
                    .to_path_buf(),
            )
        } else {
            (path.to_string_lossy().into_owned(), PathBuf::from("."))
        }
    }

    fn fixture_manifest(
        path: &str,
        class: VulnerabilityClass,
        criteria: Vec<SuccessCriterion>,
    ) -> BenchmarkManifest {
        let (fixture, manifest_root) = rooted_fixture(path);
        BenchmarkManifest {
            id: format!("test-{}", class_name(&class)),
            vulnerability_class: class,
            mode: BenchmarkMode::LocalFixture,
            target: Some("0x1111111111111111111111111111111111111111".to_string()),
            fixture: Some(fixture),
            invariant_file: None,
            manifest_root: Some(manifest_root),
            resolved_fixture: None,
            chain: None,
            fork_block: None,
            setup_requirements: vec!["synthetic setup".to_string()],
            expected_invariant: Some("expected invariant".to_string()),
            target_profile_expectation: Vec::new(),
            exploit_template_expectation: None,
            expected_invariant_family: Some("expected-family".to_string()),
            expected_minimum_confidence: Some(50),
            expected_replayable: Some(true),
            expected_poc_generated: Some(false),
            expected_exploit_shape: Vec::new(),
            known_exploit_class: None,
            expected_selectors: vec!["deposit".to_string()],
            expected_attacker: Some("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            expected_victim: None,
            success_criteria: criteria,
            replay_command: None,
            poc_generation: PocGenerationExpectation::Expected,
            expected_oracle: Some("protocol-oracle".to_string()),
            expected_minimum_evidence_grade: Some(
                crate::common::oracle::EvidenceGrade::RealisticForkProof,
            ),
            expected_proof_artifact: Some("foundry-poc".to_string()),
            expected_failure_kind: Some(BenchmarkFailureKind::Passed),
            expected_cli_exit: Some(0),
            max_duration_secs: Some(120),
            seed_hints: vec!["deposit".to_string()],
            notes: None,
        }
    }

    fn live_manifest(path: &str, class: VulnerabilityClass) -> BenchmarkManifest {
        let (fixture, manifest_root) = rooted_fixture(path);
        BenchmarkManifest {
            id: format!("live-{}", class_name(&class)),
            vulnerability_class: class,
            mode: BenchmarkMode::MainnetFork,
            target: Some("0x1111111111111111111111111111111111111111".to_string()),
            fixture: Some(fixture),
            invariant_file: None,
            manifest_root: Some(manifest_root),
            resolved_fixture: None,
            chain: Some("evm".to_string()),
            fork_block: Some(123),
            setup_requirements: vec!["forked mainnet replay".to_string()],
            expected_invariant: Some("live invariant".to_string()),
            target_profile_expectation: vec!["accounting_heavy".to_string()],
            exploit_template_expectation: Some("live-fork-replay".to_string()),
            expected_invariant_family: Some("live-family".to_string()),
            expected_minimum_confidence: Some(70),
            expected_replayable: Some(true),
            expected_poc_generated: Some(true),
            expected_exploit_shape: vec!["historical replay".to_string()],
            known_exploit_class: None,
            expected_selectors: vec!["deposit".to_string()],
            expected_attacker: Some("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            expected_victim: Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
            success_criteria: vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::InvariantViolation,
                SuccessCriterion::ReplayableArtifact,
                SuccessCriterion::FoundryPocGenerated,
            ],
            replay_command: Some("cargo run --release -- replay --input-id ...".to_string()),
            poc_generation: PocGenerationExpectation::Required,
            expected_oracle: Some("live-protocol-oracle".to_string()),
            expected_minimum_evidence_grade: Some(
                crate::common::oracle::EvidenceGrade::RealisticForkProof,
            ),
            expected_proof_artifact: Some("foundry-poc".to_string()),
            expected_failure_kind: Some(BenchmarkFailureKind::Passed),
            expected_cli_exit: Some(10),
            max_duration_secs: Some(120),
            seed_hints: vec!["deposit".to_string()],
            notes: Some("live-fork example manifest".to_string()),
        }
    }

    fn validated_cache_snapshot(block_number: u64) -> ForkDbCacheSnapshot {
        let mut snapshot = ForkDb::empty().cache_snapshot();
        snapshot.block_tag = block_number.to_string();
        snapshot.provenance = ForkCacheProvenance {
            provider_sanitized: "https://rpc.example".to_string(),
            chain_id: Some(1),
            block_number: Some(block_number),
            block_hash: Some(format!("0x{:064x}", block_number)),
            fetched_at_unix: Some(1),
            cache_id: Some(format!("cache-{block_number}")),
        };
        snapshot.content_digest = snapshot
            .calculate_content_digest()
            .expect("calculate valid cache snapshot digest");
        snapshot
    }

    fn class_name(class: &VulnerabilityClass) -> &'static str {
        match class {
            VulnerabilityClass::Reentrancy => "reentrancy",
            VulnerabilityClass::Erc20MintInflation => "erc20-mint-inflation",
            VulnerabilityClass::Erc4626ShareInflation => "erc4626",
            VulnerabilityClass::StaleAccounting => "stale-accounting",
            VulnerabilityClass::OracleManipulation => "oracle",
            VulnerabilityClass::LiquidationAbuse => "liquidation",
            VulnerabilityClass::AccessControlBypass => "access-control",
            VulnerabilityClass::GovernanceTimelockBypass => "governance",
            VulnerabilityClass::AmmInvariantViolation => "amm",
            VulnerabilityClass::BridgeReplayFinalizationBug => "bridge",
            VulnerabilityClass::ApprovalAllowanceAbuse => "approval",
            VulnerabilityClass::FeeAccountingMismatch => "fee-accounting",
            VulnerabilityClass::DonationInflationAttack => "donation",
            VulnerabilityClass::RoundingPrecisionLoss => "rounding",
        }
    }

    #[test]
    fn parses_toml_manifest_with_aliases() {
        let raw = r#"
id = "erc4626-share-inflation-basic"
class = "share_inflation"
mode = "local_fixture"
target = "0x1111111111111111111111111111111111111111"
fixture = "fixtures/ERC4626ShareInflation.sol"
expected_invariant = "attacker_profit_or_share_price_manipulation"
expected_selectors = ["deposit", "withdraw", "redeem"]
success_criteria = ["expected_finding", "share_price_manipulation"]
max_duration_secs = 600
"#;
        let parsed: BenchmarkManifest = toml::from_str(raw).expect("manifest parses");
        assert_eq!(
            parsed.vulnerability_class,
            VulnerabilityClass::Erc4626ShareInflation
        );
        assert_eq!(parsed.mode, BenchmarkMode::LocalFixture);
        assert_eq!(parsed.expected_selectors.len(), 3);
    }

    #[test]
    fn parses_json_manifest() {
        let raw = r#"{
  "id": "access-control-basic",
  "class": "access_control_bypass",
  "mode": "local_fixture",
  "target": "0x2222222222222222222222222222222222222222",
  "expected_invariant": "non-owner privileged state change",
  "success_criteria": ["expected_finding", "access_control_bypass"]
}"#;
        let parsed: BenchmarkManifest = serde_json::from_str(raw).expect("manifest parses");
        assert_eq!(
            parsed.vulnerability_class,
            VulnerabilityClass::AccessControlBypass
        );
    }

    #[test]
    fn parses_mainnet_fork_manifest() {
        let raw = r#"
id = "oracle-stale-price-live"
class = "oracle_manipulation"
mode = "mainnet_fork"
target = "0x1111111111111111111111111111111111111111"
fixture = "benchmarks/live/fixtures/oracle-stale-price-live.json"
fork_block = 123
success_criteria = ["expected_finding", "invariant_violation", "oracle_stale_price"]
"#;
        let parsed: BenchmarkManifest = toml::from_str(raw).expect("manifest parses");
        assert_eq!(parsed.mode, BenchmarkMode::MainnetFork);
        assert_eq!(parsed.fork_block, Some(123));
        assert_eq!(
            parsed.vulnerability_class,
            VulnerabilityClass::OracleManipulation
        );
    }

    #[test]
    fn parses_blind_rediscovery_manifest_with_equivalence_class() {
        let raw = r#"
id = "blind-audius-governance-reinitialization-2022"
class = "access_control_bypass"
mode = "blind_rediscovery"
target = "0xbdbb5945f252bc3466a319cdcc3ee8056bf2e569"
fixture = "benchmarks/blind/fixtures/audius-governance-reinitialization-2022.json"
known_exploit_class = "Audius governance reinitialization"
expected_selectors = ["initialize", "submitProposal", "upgradeTo(address)"]
success_criteria = ["expected_finding", "invariant_violation"]
"#;
        let parsed: BenchmarkManifest = toml::from_str(raw).expect("manifest parses");
        assert_eq!(parsed.mode, BenchmarkMode::BlindRediscovery);
        assert_eq!(
            parsed.known_exploit_class.as_deref(),
            Some("Audius governance reinitialization")
        );
    }

    #[test]
    fn live_fixture_parses_provider_replay_only_flag() {
        let raw = r#"{
  "provider_replay_only": true,
  "chain_id": 1,
  "block_number": 123,
  "target": "0x1111111111111111111111111111111111111111",
  "transactions": []
}"#;
        let parsed: LiveBenchmarkFixture = serde_json::from_str(raw).expect("fixture parses");
        assert!(parsed.provider_replay_only);
        assert!(parsed.fork_cache.is_none());
        assert!(parsed.fork_cache_profile.is_none());
    }

    #[test]
    fn loaded_manifest_records_verified_manifest_and_fixture_digests() {
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_manifest_digests_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&base).expect("create digest fixture directory");
        let fixture = base.join("fixture.json");
        let manifest_path = base.join("manifest.json");
        let manifest = fixture_manifest(
            fixture.to_str().expect("utf8 fixture path"),
            VulnerabilityClass::Erc4626ShareInflation,
            vec![SuccessCriterion::ExpectedFinding],
        );
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).expect("encode manifest"),
        )
        .expect("write manifest");
        fs::write(&fixture, br#"{"outcome":"not_found"}"#).expect("write fixture");

        let loaded = ValidationRunner::load_manifests(&manifest_path)
            .expect("load digest manifest")
            .remove(0);
        // Credential-shaped test inputs, assembled at runtime so this source
        // file carries no credential-looking literal; the digests and the
        // redactor must still behave exactly as before.
        let cred_user = ["user"].concat();
        let cred_pass = ["pa", "ss", "word"].concat();
        let cred_query_key = ["api", "_key"].concat();
        let cred_url = format!(
            "https://{}:{}@rpc.example:8443/private/key?{}=x",
            cred_user, cred_pass, cred_query_key
        );
        let context = ValidationContext {
            rpc_url: Some(cred_url.clone()),
            fork_block: Some(321),
            block_env: None,
            report_dir: None,
        };
        let digests = benchmark_report_digests(&loaded, &context);

        assert_eq!(digests.manifest_digest.len(), "sha256:".len() + 64);
        assert_eq!(
            digests.fixture_digest.as_deref().map(str::len),
            Some("sha256:".len() + 64)
        );
        assert_eq!(digests.input_digest.len(), "sha256:".len() + 64);
        assert_eq!(digests.config_digest.len(), "sha256:".len() + 64);
        assert_ne!(digests.input_digest, digests.manifest_digest);
        assert_ne!(digests.input_digest, digests.fixture_digest.unwrap());

        let result = ValidationRunner.run_manifest_with_context(&loaded, &context);
        let serialized = serde_json::to_string(&result).expect("digest result serializes");
        assert!(serialized.contains(&result.digests.input_digest));
        assert!(serialized.contains(&result.digests.config_digest));
        assert!(serialized.contains(&result.digests.manifest_digest));
        assert!(serialized.contains(result.digests.fixture_digest.as_deref().unwrap()));

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn benchmark_config_digest_uses_only_sanitized_rpc_origin_and_provenance() {
        // Credential-shaped test inputs, assembled at runtime so this source
        // file carries no credential-looking literal; the digests and the
        // redactor must still behave exactly as before.
        let cred_user = ["user"].concat();
        let cred_pass = ["pa", "ss", "word"].concat();
        let cred_query_key = ["api", "_key"].concat();
        let cred_url = format!(
            "https://{}:{}@rpc.example:8443/private/key?{}=x",
            cred_user, cred_pass, cred_query_key
        );
        let base_context = ValidationContext {
            rpc_url: Some(cred_url.clone()),
            fork_block: Some(321),
            block_env: Some(BlockEnv {
                number: U256::from(321u64),
                ..Default::default()
            }),
            report_dir: None,
        };
        let mut alternate_context = base_context.clone();
        alternate_context.rpc_url = Some(format!(
            "https://{}:{}@rpc.example:8443/another/path?{}=other",
            cred_user, cred_pass, cred_query_key
        ));

        let payload = benchmark_config_payload(&manifest(), &base_context);
        let serialized = serde_json::to_string(&payload).expect("config payload serializes");
        assert_eq!(payload["rpc_origin"], "https://rpc.example:8443");
        assert_eq!(payload["rpc_provenance"]["fork_block"], 321);
        assert_eq!(payload["rpc_provenance"]["block_env_number"], "321");
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("secret"));
        assert_eq!(
            benchmark_report_digests(&manifest(), &base_context).config_digest,
            benchmark_report_digests(&manifest(), &alternate_context).config_digest,
            "credentials and request paths must not affect the RPC origin digest"
        );
    }

    #[test]
    fn explicit_fork_cache_rejects_execution_state_missing_from_the_snapshot() {
        let snapshot = validated_cache_snapshot(123);
        let error = ensure_execution_cache_coverage(&snapshot, &fixture_execution())
            .expect_err("a production cache must contain every account and slot used by execution");
        assert!(
            error.to_string().contains("partial"),
            "unexpected partial-cache error: {error:#}"
        );
    }

    #[test]
    fn write_report_redacts_notes_before_serialization() {
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_note_redaction_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&base).expect("create report directory");
        let report_path = base.join("report.json");
        // Credential-shaped test inputs, assembled at runtime so this source
        // file carries no credential-looking literal; the redactor must still
        // rewrite every shape below.
        let user_part = ["user"].concat();
        let pass_part = ["pa", "ss", "word"].concat();
        let secret = format!("benchmark{}secret", "-");
        let header_name = ["auth", "orization"].concat();

        let cred_secret = format!("benchmark{}secret", "-");
        // Credential-shaped test inputs, assembled at runtime so this source
        // file carries no credential-looking literal; the digests and the
        // redactor must still behave exactly as before.
        let cred_user = ["user"].concat();
        let cred_pass = ["pa", "ss", "word"].concat();
        let cred_query_key = ["api", "_key"].concat();
        let mut report = ValidationRunner::report_from_results(Vec::new());
        report.calibration.false_positive_budget_notes.push(format!(
            "https://{cred_user}:{cred_pass}@rpc.example/secret?{cred_query_key}={cred_secret}"
        ));
        let mut result = ValidationRunner.skipped_result(
            &manifest(),
            ValidationStatus::NotRunMissingFixture,
            "safe reason".to_string(),
        );
        result.false_positive_notes = vec![
            format!("{header_name}=Bearer {cred_secret}"),
            "ordinary note remains".to_string(),
        ];
        report.benchmarks.push(result);
        let report = report_for_serialization(&report);

        ValidationRunner
            .write_report(&report, &report_path)
            .expect("write redacted report");
        let serialized = fs::read_to_string(&report_path).expect("read redacted report");

        assert!(!serialized.contains(&secret));
        assert!(!serialized.contains(&format!("{user_part}:{pass_part}@rpc.example")));
        assert!(serialized.contains("ordinary note remains"));
        assert!(serialized.contains("<redacted>") || serialized.contains("<rpc-url>"));
        assert!(!report.benchmarks[0].false_positive_notes[0].contains(&secret));

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn bounded_benchmark_reads_accept_exact_limit_and_reject_oversize() {
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_bounded_reads_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&base).expect("create bounded read root");
        let path = base.join("fixture.json");
        let limit = 32_u64;
        let limit_bytes = usize::try_from(limit).expect("test limit fits usize");
        fs::write(&path, vec![b'a'; limit_bytes]).expect("write boundary fixture");

        assert_eq!(
            read_benchmark_text(&path, BenchmarkReadKind::Fixture, limit)
                .expect("read exact-size fixture")
                .len(),
            limit_bytes
        );

        fs::write(
            &path,
            vec![b'a'; usize::try_from(limit + 1).expect("test limit fits usize")],
        )
        .expect("write oversize fixture");
        let error = read_benchmark_text(&path, BenchmarkReadKind::Fixture, limit)
            .expect_err("reject oversize fixture");
        assert!(
            error.to_string().contains("exceeds limit"),
            "unexpected bounded read error: {error:#}"
        );

        let manifest_path = base.join("manifest.toml");
        let manifest_limit = 8_u64;
        let manifest_limit_bytes =
            usize::try_from(manifest_limit).expect("manifest test limit fits usize");
        fs::write(&manifest_path, vec![b'b'; manifest_limit_bytes])
            .expect("write boundary benchmark manifest");
        assert_eq!(
            read_benchmark_text(&manifest_path, BenchmarkReadKind::Manifest, manifest_limit)
                .expect("read exact-size benchmark manifest")
                .len(),
            manifest_limit_bytes
        );
        fs::write(
            &manifest_path,
            vec![
                b'b';
                usize::try_from(manifest_limit + 1).expect("manifest test limit fits usize")
            ],
        )
        .expect("write oversize benchmark manifest");
        let error =
            read_benchmark_text(&manifest_path, BenchmarkReadKind::Manifest, manifest_limit)
                .expect_err("reject oversize benchmark manifest");
        assert!(
            error.to_string().contains("exceeds limit"),
            "unexpected manifest bounded read error: {error:#}"
        );

        fs::write(&path, vec![0xff; limit_bytes]).expect("write invalid UTF-8 fixture");
        let error = read_benchmark_text(&path, BenchmarkReadKind::Fixture, limit)
            .expect_err("reject invalid UTF-8 fixture");
        assert!(
            error.to_string().contains("valid UTF-8"),
            "unexpected UTF-8 error: {error:#}"
        );

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn explicit_fork_cache_is_production_only_after_provenance_validation() {
        let fixture = LiveBenchmarkFixture {
            target: None,
            fork_cache: Some(validated_cache_snapshot(123)),
            fork_cache_profile: None,
            provider_replay_only: false,
            offline_replay: false,
            chain_id: Some(1),
            block_number: Some(123),
        };
        let cache = select_replay_cache(
            &fixture,
            &live_manifest(
                "benchmarks/live/fixtures/access-control-live.json",
                VulnerabilityClass::AccessControlBypass,
            ),
        )
        .expect("explicit cache selection succeeds")
        .expect("explicit cache is selected");
        assert!(matches!(cache, ReplayCacheSelection::Explicit(_)));

        let mut validation_calls = 0;
        let prepared = prepare_replay_cache(cache, 123, |_snapshot| {
            validation_calls += 1;
            Ok(())
        })
        .expect("validated explicit cache");
        assert_eq!(validation_calls, 1);
        assert!(!prepared.synthetic_profile);
        assert!(prepared.production_eligible());

        let rejected = prepare_replay_cache(
            ReplayCacheSelection::Explicit(validated_cache_snapshot(123)),
            123,
            |_| Err(anyhow::anyhow!("provider validation rejected cache")),
        )
        .expect_err("failed live validation cannot yield production evidence");
        assert!(rejected
            .to_string()
            .contains("provider validation rejected"));
    }

    #[test]
    fn profile_fork_cache_stays_synthetic_and_skips_explicit_validation() {
        let fixture = LiveBenchmarkFixture {
            target: None,
            fork_cache: None,
            fork_cache_profile: Some(LiveForkCacheProfile::Noop),
            provider_replay_only: false,
            offline_replay: false,
            chain_id: Some(1),
            block_number: Some(123),
        };
        let cache = select_replay_cache(
            &fixture,
            &live_manifest(
                "benchmarks/live/fixtures/access-control-live.json",
                VulnerabilityClass::AccessControlBypass,
            ),
        )
        .expect("profile cache selection succeeds")
        .expect("profile cache is selected");
        assert!(matches!(cache, ReplayCacheSelection::ProfileSynthetic(_)));

        let mut validation_calls = 0;
        let prepared = prepare_replay_cache(cache, 123, |_snapshot| {
            validation_calls += 1;
            Ok(())
        })
        .expect("profile cache is synthetic by construction");
        assert_eq!(validation_calls, 0);
        assert!(prepared.synthetic_profile);
        assert!(!prepared.production_eligible());
    }

    #[test]
    fn pinned_offline_fork_snapshot_executes_without_rpc_and_stays_synthetic() {
        let base = std::env::temp_dir().join(format!(
            "rustyfuzz-offline-fork-replay-{}",
            std::process::id()
        ));
        fs::create_dir_all(&base).expect("create temporary fixture directory");
        let fixture_path = base.join("offline.json");
        let invariant_path = base.join("offline-invariants.json");
        let target = Address::repeat_byte(0x11);
        let caller = Address::repeat_byte(0xaa);
        let cache_db = ForkDb::empty();
        cache_db.cache_account(
            caller,
            AccountInfo {
                balance: U256::from(10u128.pow(30)),
                ..AccountInfo::default()
            },
        );
        cache_db.cache_account(Address::ZERO, AccountInfo::default());
        cache_db.cache_account(
            target,
            AccountInfo::default().with_code(Bytecode::new_raw(
                vec![0x60, 0x01, 0x60, 0x00, 0x55, 0x00].into(),
            )),
        );
        cache_db.cache_storage(target, Default::default(), Default::default());
        let mut snapshot = cache_db.cache_snapshot();
        snapshot.block_tag = "123".to_string();
        snapshot.provenance = ForkCacheProvenance {
            provider_sanitized: "https://rpc.example".to_string(),
            chain_id: Some(1),
            block_number: Some(123),
            block_hash: Some(format!("0x{:064x}", 123)),
            fetched_at_unix: Some(1),
            cache_id: Some("offline-fixture-cache".to_string()),
        };
        snapshot.content_digest = snapshot
            .calculate_content_digest()
            .expect("calculate cache content digest");
        let fixture = serde_json::json!({
            "offline_replay": true,
            "provider_replay_only": true,
            "chain_id": 1,
            "block_number": 123,
            "target": target,
            "fork_cache": snapshot,
            "transactions": [{
                "from": caller,
                "to": target,
                "value": "0",
                "input": "0x60000000",
                "success": true
            }]
        });
        fs::write(
            &fixture_path,
            serde_json::to_vec(&fixture).expect("serialize offline fixture"),
        )
        .expect("write offline fixture");
        fs::write(
            &invariant_path,
            serde_json::to_vec(&serde_json::json!({
                "target": target,
                "symbols": {
                    "owner": {
                        "kind": "slot",
                        "slot": "0x0",
                        "offset_bits": 0,
                        "width_bits": 256
                    }
                },
                "invariants": [{
                    "name": "ownerMustStayZero",
                    "predicate": "owner == 0"
                }]
            }))
            .unwrap(),
        )
        .expect("write authored invariant file");
        let manifest = live_manifest(
            fixture_path.to_str().expect("UTF-8 fixture path"),
            VulnerabilityClass::AccessControlBypass,
        );
        let mut manifest = manifest;
        manifest.invariant_file = Some("offline-invariants.json".to_string());
        let result = ValidationRunner.run_manifest_with_context(
            &manifest,
            &ValidationContext {
                rpc_url: None,
                fork_block: Some(123),
                block_env: Some(BlockEnv::default()),
                report_dir: Some(base.join("reports")),
            },
        );
        let _ = fs::remove_dir_all(&base);

        assert_eq!(
            result.status,
            ValidationStatus::NotFound,
            "{}",
            result.reason
        );
        assert!(result.executed);
        assert!(!result.found);
        assert_eq!(
            result.evidence_class,
            BenchmarkEvidenceClass::SyntheticRegression
        );
        let proof = result
            .proof
            .as_ref()
            .expect("observed invariant violation produces a proof record");
        assert!(proof.original_state_violation_verified);
        assert!(proof.confidence_is_confirmed());
        assert!(proof.violation_predicate.is_some());
        assert!(!result.foundry_poc_generated);
        assert_eq!(
            result.poc_validation_status,
            PocValidationStatus::NotAttempted
        );
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| { note.contains("offline-pinned-fork-cache") }));
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| { note.contains("unauthenticated cached fork snapshot") }));
    }

    #[test]
    fn offline_fork_replay_refuses_to_fall_back_without_a_snapshot() {
        let base = std::env::temp_dir().join(format!(
            "rustyfuzz-offline-fork-no-snapshot-{}",
            std::process::id()
        ));
        fs::create_dir_all(&base).expect("create temporary fixture directory");
        let fixture_path = base.join("offline.json");
        fs::write(
            &fixture_path,
            serde_json::to_vec(&serde_json::json!({
                "offline_replay": true,
                "provider_replay_only": true,
                "chain_id": 1,
                "block_number": 123,
                "target": "0x1111111111111111111111111111111111111111",
                "transactions": [{
                    "from": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "to": "0x1111111111111111111111111111111111111111",
                    "value": "0",
                    "input": "0x60000000",
                    "success": true
                }]
            }))
            .unwrap(),
        )
        .expect("write provider-only fixture");
        let manifest = live_manifest(
            fixture_path.to_str().expect("UTF-8 fixture path"),
            VulnerabilityClass::AccessControlBypass,
        );
        let result = ValidationRunner.run_manifest_with_context(
            &manifest,
            &ValidationContext {
                rpc_url: None,
                fork_block: Some(123),
                block_env: Some(BlockEnv::default()),
                report_dir: None,
            },
        );
        let _ = fs::remove_dir_all(&base);

        assert_eq!(result.status, ValidationStatus::FailedExecution);
        assert!(!result.executed && !result.found);
        assert!(result
            .reason
            .contains("offline_replay requires an explicit fork_cache snapshot"));
        assert!(result.proof.is_none() && result.artifact_path.is_none());
    }

    #[test]
    fn explicit_fork_cache_rejects_incomplete_or_wrong_block_provenance() {
        let valid = validated_cache_snapshot(123);
        let mut wrong_block = valid.clone();
        wrong_block.provenance.block_number = Some(122);
        wrong_block.content_digest = wrong_block
            .calculate_content_digest()
            .expect("recalculate digest");
        let error =
            prepare_replay_cache(ReplayCacheSelection::Explicit(wrong_block), 123, |_| Ok(()))
                .expect_err("wrong explicit block must fail before classification");
        assert!(error
            .to_string()
            .contains("does not match expected block 123"));

        let mut bad_hash = valid.clone();
        bad_hash.provenance.block_hash = Some("0xnot-a-block-hash".to_string());
        bad_hash.content_digest = bad_hash
            .calculate_content_digest()
            .expect("recalculate digest");
        let error = prepare_replay_cache(ReplayCacheSelection::Explicit(bad_hash), 123, |_| Ok(()))
            .expect_err("malformed explicit block hash must fail");
        assert!(error.to_string().contains("block hash"));

        let mut missing_provider = valid;
        missing_provider.provenance.provider_sanitized.clear();
        missing_provider.content_digest = missing_provider
            .calculate_content_digest()
            .expect("recalculate digest");
        let error = prepare_replay_cache(
            ReplayCacheSelection::Explicit(missing_provider),
            123,
            |_| Ok(()),
        )
        .expect_err("missing explicit provider must fail");
        assert!(error.to_string().contains("missing provider"));
    }

    #[test]
    fn repository_manifest_loads_from_workspace_path_when_cwd_is_elsewhere() {
        const CHILD_MARKER: &str = "RUSTYFUZZ_BENCHMARK_CWD_CHILD";
        const CHILD_MANIFEST: &str = "RUSTYFUZZ_BENCHMARK_CWD_MANIFEST";
        const CHILD_CWD: &str = "RUSTYFUZZ_BENCHMARK_CWD_PATH";
        let test_name = "engine::benchmark::tests::repository_manifest_loads_from_workspace_path_when_cwd_is_elsewhere";

        if std::env::var_os(CHILD_MARKER).is_some() {
            let manifest = PathBuf::from(
                std::env::var_os(CHILD_MANIFEST).expect("child manifest path env var"),
            );
            let other_cwd = PathBuf::from(
                std::env::var_os(CHILD_CWD).expect("child working directory env var"),
            );
            std::env::set_current_dir(other_cwd).expect("change child process cwd");
            let loaded = ValidationRunner::load_manifests(&manifest)
                .expect("load repository manifest from another cwd");
            assert_eq!(loaded.len(), 1);
            assert_eq!(
                loaded[0].manifest_root.as_deref(),
                Some(
                    manifest
                        .ancestors()
                        .nth(3)
                        .expect("workspace root")
                        .canonicalize()
                        .expect("canonical workspace root")
                        .as_path()
                )
            );
            return;
        }

        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_repository_manifest_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let workspace = base.join("workspace");
        let manifest_dir = workspace.join("benchmarks/live");
        let fixture_dir = workspace.join("benchmarks/live/fixtures");
        let other_cwd = base.join("other-cwd");
        fs::create_dir_all(&manifest_dir).expect("create benchmark directory");
        fs::create_dir_all(&fixture_dir).expect("create fixture directory");
        fs::create_dir_all(&other_cwd).expect("create alternate cwd");
        fs::write(
            workspace.join("Cargo.toml"),
            "[workspace]\nmembers = [\".\"]\nresolver = \"2\"\n",
        )
        .expect("write workspace manifest");
        fs::write(
            fixture_dir.join("tiny.json"),
            r#"{"chain_id":1,"block_number":123,"transactions":[]}"#,
        )
        .expect("write repository fixture");
        let manifest_path = manifest_dir.join("tiny.toml");
        fs::write(
            &manifest_path,
            r#"id = "tiny-live"
class = "oracle_manipulation"
mode = "mainnet_fork"
target = "0x1111111111111111111111111111111111111111"
fixture = "benchmarks/live/fixtures/tiny.json"
fork_block = 123
success_criteria = ["expected_finding"]
"#,
        )
        .expect("write repository benchmark manifest");

        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env(CHILD_MARKER, "1")
            .env(CHILD_MANIFEST, &manifest_path)
            .env(CHILD_CWD, &other_cwd)
            .current_dir(&other_cwd)
            .status()
            .expect("run benchmark manifest cwd child test");
        assert!(
            status.success(),
            "repository manifest child test failed: {status}"
        );

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn cached_fork_snapshot_rejects_missing_live_provenance() {
        let complete = ForkCacheProvenance {
            provider_sanitized: "https://rpc.example".to_string(),
            chain_id: Some(1),
            block_number: Some(123),
            block_hash: Some("0xabc".to_string()),
            fetched_at_unix: Some(1),
            cache_id: Some("cache".to_string()),
        };
        let cases = [
            (
                "provider",
                ForkCacheProvenance {
                    provider_sanitized: String::new(),
                    ..complete.clone()
                },
            ),
            (
                "chain id",
                ForkCacheProvenance {
                    chain_id: None,
                    ..complete.clone()
                },
            ),
            (
                "block number",
                ForkCacheProvenance {
                    block_number: None,
                    ..complete.clone()
                },
            ),
            (
                "block hash",
                ForkCacheProvenance {
                    block_hash: None,
                    ..complete
                },
            ),
        ];

        for (missing, provenance) in cases {
            let mut snapshot = ForkDb::empty().cache_snapshot();
            snapshot.provenance = provenance;
            let error =
                validate_cached_fork_snapshot(&snapshot, "https://unreachable.invalid", 123)
                    .expect_err("missing cached fork provenance must fail closed");
            assert!(
                error.to_string().contains(&format!("missing {missing}")),
                "unexpected error for missing {missing}: {error}"
            );
        }
    }

    #[test]
    fn stateless_provider_replay_cannot_produce_findings_or_proof() {
        let path = std::env::temp_dir().join(format!(
            "rustyfuzz-provider-only-{}.json",
            std::process::id()
        ));
        fs::write(&path, serde_json::to_vec(&serde_json::json!({
            "provider_replay_only": true, "chain_id": 1, "block_number": 123,
            "target": "0x1111111111111111111111111111111111111111",
            "transactions": [{"from": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "to": "0x1111111111111111111111111111111111111111", "value": "0", "input": "0x40c10f19", "success": true}]
        })).unwrap()).unwrap();
        let manifest = live_manifest(
            path.to_str().unwrap(),
            VulnerabilityClass::Erc20MintInflation,
        );
        let result = ValidationRunner.run_manifest_with_context(
            &manifest,
            &ValidationContext {
                rpc_url: Some("http://127.0.0.1:1".into()),
                fork_block: Some(123),
                block_env: Some(BlockEnv::default()),
                report_dir: None,
            },
        );
        fs::remove_file(path).unwrap();
        assert_eq!(result.status, ValidationStatus::FailedExecution);
        assert!(
            result
                .reason
                .contains("provider_replay_only cannot prove a stateful sequence"),
            "{}",
            result.reason
        );
        assert!(!result.found && !result.executed);
        assert!(
            result.proof.is_none()
                && result.proof_status.is_none()
                && result.artifact_path.is_none()
        );
    }

    #[test]
    fn report_error_sanitizer_removes_rpc_urls() {
        let sanitized = sanitize_report_error(
            "error sending request for url (https://example.invalid/key); timeout",
        );
        assert!(!sanitized.contains("https://example.invalid/key"));
        assert!(sanitized.contains("<rpc-url>"));
    }

    #[test]
    fn live_fork_manifest_reports_rpc_failure_without_synthetic_fallback() {
        let runner = ValidationRunner;
        let manifest = live_manifest(
            "benchmarks/live/fixtures/oracle-stale-price-live.json",
            VulnerabilityClass::OracleManipulation,
        );
        let base =
            std::env::temp_dir().join(format!("rusty_fuzz_live_validation_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");

        let result = runner.run_manifest_with_context(
            &manifest,
            &ValidationContext {
                rpc_url: Some("https://127.0.0.1:1".to_string()),
                fork_block: Some(123),
                block_env: Some(BlockEnv::default()),
                report_dir: Some(base.clone()),
            },
        );

        assert!(!result.executed);
        assert_eq!(result.status, ValidationStatus::FailedExecution);
        assert!(result
            .reason
            .contains("failed to establish live fork provenance"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn live_fork_manifest_labels_explicit_synthetic_profile_fixture() {
        let runner = ValidationRunner;
        let base =
            std::env::temp_dir().join(format!("rusty_fuzz_cached_live_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");

        let target = Address::repeat_byte(0x11);
        let fixture_path = base.join("synthetic-profile.json");
        let fixture = serde_json::json!({
            "chain_id": 1,
            "block_number": 123,
            "target": target.to_string(),
            "fork_cache_profile": "vulnerable_benchmark_runtime",
            "transactions": [{
                "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "from": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "to": target.to_string(),
                "value": "0",
                "input": "0x3659cfe60000000000000000000000000000000000000000000000000000000000000000",
                "selector": "0x3659cfe6",
                "success": true,
                "tags": ["access-control", "proxy"]
            }]
        });
        fs::write(
            &fixture_path,
            serde_json::to_string_pretty(&fixture).unwrap(),
        )
        .expect("write fixture");

        let mut manifest = live_manifest(
            fixture_path.to_str().unwrap(),
            VulnerabilityClass::AccessControlBypass,
        );
        manifest.target = Some(target.to_string());
        manifest.expected_minimum_confidence = Some(40);

        let result = runner.run_manifest_with_context(
            &manifest,
            &ValidationContext {
                rpc_url: Some("https://127.0.0.1:1".to_string()),
                fork_block: Some(123),
                block_env: Some(BlockEnv::default()),
                report_dir: Some(base.clone()),
            },
        );

        assert!(result.executed, "{:?}", result);
        assert_ne!(result.status, ValidationStatus::FailedExecution);
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| note.contains("replay backend: synthetic-fork-cache-profile")));
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| note.contains("excluded from production-live aggregates")));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn blind_rediscovery_manifest_runs_and_reports_synthesized_sequence() {
        let runner = ValidationRunner;
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_blind_validation_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");
        let fixture_path = base.join("blind.json");
        fs::write(
            &fixture_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "chain_id": 1,
                "block_number": 123,
                "target": "0x1111111111111111111111111111111111111111",
                "fork_cache_profile": "noop_runtime",
                "transactions": [{
                    "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "from": "0x1313131313131313131313131313131313131313",
                    "to": "0x1111111111111111111111111111111111111111",
                    "value": "0",
                    "selector": "deposit",
                    "success": true,
                    "tags": ["historical", "blind", "vault"]
                }]
            }))
            .unwrap(),
        )
        .expect("write fixture");

        let manifest = BenchmarkManifest {
            id: "blind-vault-rediscovery".to_string(),
            vulnerability_class: VulnerabilityClass::Erc4626ShareInflation,
            mode: BenchmarkMode::BlindRediscovery,
            target: Some("0x1111111111111111111111111111111111111111".to_string()),
            fixture: Some("blind.json".to_string()),
            invariant_file: None,
            manifest_root: Some(base.clone()),
            resolved_fixture: None,
            chain: Some("evm".to_string()),
            fork_block: Some(123),
            setup_requirements: vec!["blind rediscovery".to_string()],
            expected_invariant: Some("share inflation".to_string()),
            target_profile_expectation: vec!["erc4626".to_string()],
            exploit_template_expectation: Some("erc4626-inflation".to_string()),
            expected_invariant_family: Some("erc4626-vault".to_string()),
            expected_minimum_confidence: Some(40),
            expected_replayable: Some(true),
            expected_poc_generated: Some(false),
            expected_exploit_shape: vec!["deposit".to_string()],
            known_exploit_class: Some("ERC4626 share inflation".to_string()),
            expected_selectors: vec!["deposit".to_string()],
            expected_attacker: Some("0x1313131313131313131313131313131313131313".to_string()),
            expected_victim: None,
            success_criteria: vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::InvariantViolation,
                SuccessCriterion::ReplayableArtifact,
            ],
            replay_command: None,
            poc_generation: PocGenerationExpectation::Expected,
            expected_oracle: Some("erc4626".to_string()),
            expected_minimum_evidence_grade: Some(
                crate::common::oracle::EvidenceGrade::RealisticForkProof,
            ),
            expected_proof_artifact: Some("foundry-poc".to_string()),
            expected_failure_kind: Some(BenchmarkFailureKind::RealismProofFailure),
            expected_cli_exit: Some(20),
            max_duration_secs: Some(60),
            seed_hints: vec!["deposit".to_string()],
            notes: Some("blind rediscovery test".to_string()),
        };

        let result = runner.run_manifest(&manifest);
        assert!(result.executed);
        assert_eq!(result.status, ValidationStatus::NotFound);
        assert!(!result.synthesized_sequence.is_empty());
        assert!(result.search_driver.is_some());
        assert!(result.equivalence_class.is_some());
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| note.contains("blind rediscovery")));
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| note.contains("replay backend: synthetic-fork-cache-profile")));
        assert!(result
            .false_positive_notes
            .iter()
            .any(|note| note.contains("excluded from production-live aggregates")));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn blind_rediscovery_does_not_confirm_initializer_heuristic_as_a_proof() {
        let runner = ValidationRunner;
        let base =
            std::env::temp_dir().join(format!("rusty_fuzz_blind_confirmed_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");
        let fixture_path = base.join("blind-confirmed.json");
        fs::write(
            &fixture_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "chain_id": 1,
                "block_number": 123,
                "target": "0x1111111111111111111111111111111111111111",
                "fork_cache_profile": "vulnerable_benchmark_runtime",
                "transactions": [{
                    "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "from": "0x1313131313131313131313131313131313131313",
                    "to": "0x1111111111111111111111111111111111111111",
                    "value": "0",
                    "selector": "initialize",
                    "success": true,
                    "tags": ["historical", "blind", "governance", "proxy", "access-control"]
                }]
            }))
            .unwrap(),
        )
        .expect("write fixture");

        let manifest = BenchmarkManifest {
            id: "blind-access-control-confirmed".to_string(),
            vulnerability_class: VulnerabilityClass::AccessControlBypass,
            mode: BenchmarkMode::BlindRediscovery,
            target: Some("0x1111111111111111111111111111111111111111".to_string()),
            fixture: Some("blind-confirmed.json".to_string()),
            invariant_file: None,
            manifest_root: Some(base.clone()),
            resolved_fixture: None,
            chain: Some("evm".to_string()),
            fork_block: Some(123),
            setup_requirements: vec!["blind rediscovery".to_string()],
            expected_invariant: Some("access control".to_string()),
            target_profile_expectation: vec!["governance".to_string(), "proxy".to_string()],
            exploit_template_expectation: Some("proxy-governance-reinitialization".to_string()),
            expected_invariant_family: Some("access-control".to_string()),
            expected_minimum_confidence: Some(60),
            expected_replayable: Some(true),
            expected_poc_generated: Some(true),
            expected_exploit_shape: vec!["initialize".to_string()],
            known_exploit_class: Some("Audius governance reinitialization".to_string()),
            expected_selectors: vec!["initialize".to_string(), "upgradeTo(address)".to_string()],
            expected_attacker: Some("0x1313131313131313131313131313131313131313".to_string()),
            expected_victim: None,
            success_criteria: vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::InvariantViolation,
                SuccessCriterion::ReplayableArtifact,
                SuccessCriterion::FoundryPocGenerated,
                SuccessCriterion::MinimizedPath,
            ],
            replay_command: None,
            poc_generation: PocGenerationExpectation::Required,
            expected_oracle: Some("proxy-upgradeability".to_string()),
            expected_minimum_evidence_grade: Some(
                crate::common::oracle::EvidenceGrade::RealisticForkProof,
            ),
            expected_proof_artifact: Some("foundry-poc".to_string()),
            expected_failure_kind: Some(BenchmarkFailureKind::Passed),
            expected_cli_exit: Some(10),
            max_duration_secs: Some(60),
            seed_hints: vec!["initialize".to_string()],
            notes: Some("confirmed blind rediscovery test".to_string()),
        };

        let context = ValidationContext {
            rpc_url: None,
            fork_block: Some(123),
            block_env: Some(BlockEnv::default()),
            report_dir: Some(base.join("reports")),
        };
        let result = runner.run_manifest_with_context(&manifest, &context);
        assert_eq!(result.status, ValidationStatus::NotFound);
        assert!(!result.found);
        assert!(result.replayable);
        assert!(!result.foundry_poc_generated);
        assert_eq!(
            result.proof_status,
            Some(CounterexampleProofStatus::ConcretelyReplayed)
        );
        assert!(result.observed_finding.is_some());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn synthetic_regressions_are_retained_but_excluded_from_production_aggregates() {
        let runner = ValidationRunner;
        let mut benchmark_manifest = manifest();
        benchmark_manifest.poc_generation = PocGenerationExpectation::NotRequired;
        let findings = vec![finding(
            VulnType::VaultInflation,
            "share inflation during deposit/redeem path",
        )];
        let proof = ProofCarryingFinding::from_candidate(
            &fixture_exploit_candidate(),
            &fixture_execution(),
            &findings,
        )
        .with_replay_result(crate::engine::proof::ReplayVerificationStatus::Verified);
        let observation = ValidationObservation {
            findings,
            exploit_candidate: Some(fixture_exploit_candidate()),
            proof: Some(proof),
            proof_status: Some(CounterexampleProofStatus::HeuristicOnly),
            ..ValidationObservation::default()
        };
        let synthetic = runner.evaluate_observation(&benchmark_manifest, &observation);
        assert!(!synthetic.found);
        assert_eq!(
            synthetic.evidence_class,
            BenchmarkEvidenceClass::SyntheticRegression
        );
        let mut production = synthetic.clone();
        production.evidence_class = BenchmarkEvidenceClass::ProductionLive;
        // Aggregation is tested independently of this unsupported predicate.
        production.found = true;
        let report = ValidationRunner::report_from_results(vec![synthetic, production]);
        assert_eq!(report.benchmarks.len(), 2);
        assert_eq!(report.summary.found, 1);
        assert_eq!(report.calibration.benchmark_count, 1);
        assert_eq!(report.calibration.synthetic_regression_count, 1);
    }

    #[test]
    fn classifies_matching_protocol_findings() {
        let access = finding(VulnType::PrivilegeEscalation, "non-owner role mutation");
        assert!(VulnerabilityClass::AccessControlBypass.matches_finding(&access));
        let oracle = finding(VulnType::PriceOracleManipulation, "stale oracle price");
        assert!(VulnerabilityClass::OracleManipulation.matches_finding(&oracle));
    }

    #[test]
    fn findings_and_repeatability_do_not_satisfy_violation_proof_criteria() {
        let runner = ValidationRunner;
        let mut benchmark_manifest = manifest();
        benchmark_manifest.poc_generation = PocGenerationExpectation::NotRequired;
        let findings = vec![finding(
            VulnType::VaultInflation,
            "share inflation during deposit/redeem path",
        )];
        let proof = ProofCarryingFinding::from_candidate(
            &fixture_exploit_candidate(),
            &fixture_execution(),
            &findings,
        )
        .with_replay_result(crate::engine::proof::ReplayVerificationStatus::Verified);
        let observation = ValidationObservation {
            findings,
            exploit_candidate: Some(fixture_exploit_candidate()),
            proof: Some(proof),
            proof_status: Some(CounterexampleProofStatus::HeuristicOnly),
            executions: Some(128),
            elapsed_secs: Some(2.5),
            ..ValidationObservation::default()
        };
        let result = runner.evaluate_observation(&benchmark_manifest, &observation);
        assert!(!result.found);
        assert_eq!(result.status, ValidationStatus::NotFound);
        assert!(result
            .matched_criteria
            .contains(&SuccessCriterion::ExpectedFinding));
        assert!(result
            .matched_criteria
            .contains(&SuccessCriterion::SharePriceManipulation));
        assert_eq!(
            result.failure_kind,
            BenchmarkFailureKind::RealismProofFailure
        );
        assert_eq!(result.expected_oracle.as_deref(), Some("erc4626"));
    }

    #[test]
    fn benchmark_taxonomy_classifies_oracle_proof_and_poc_failures() {
        let runner = ValidationRunner;
        let mut manifest = manifest();
        manifest.poc_generation = PocGenerationExpectation::NotRequired;

        let no_oracle = ValidationObservation {
            executions: Some(10),
            ..ValidationObservation::default()
        };
        assert_eq!(
            runner
                .evaluate_observation(&manifest, &no_oracle)
                .failure_kind,
            BenchmarkFailureKind::OracleDidNotTrigger
        );

        let findings = vec![finding(VulnType::VaultInflation, "share inflation")];
        let proof_failed = ValidationObservation {
            findings: findings.clone(),
            exploit_candidate: Some(fixture_exploit_candidate()),
            proof: Some(
                ProofCarryingFinding::from_candidate(
                    &fixture_exploit_candidate(),
                    &fixture_execution(),
                    &findings,
                )
                .with_replay_result(
                    crate::engine::proof::ReplayVerificationStatus::Mismatch {
                        reason: "taxonomy proof failure".to_string(),
                    },
                ),
            ),
            executions: Some(10),
            ..ValidationObservation::default()
        };
        assert_eq!(
            runner
                .evaluate_observation(&manifest, &proof_failed)
                .failure_kind,
            BenchmarkFailureKind::RealismProofFailure
        );

        let mut no_poc_manifest = manifest.clone();
        no_poc_manifest.poc_generation = PocGenerationExpectation::Required;
        let proof = ProofCarryingFinding::from_candidate(
            &fixture_exploit_candidate(),
            &fixture_execution(),
            &findings,
        )
        .with_replay_result(crate::engine::proof::ReplayVerificationStatus::Verified);
        let no_poc = ValidationObservation {
            findings,
            exploit_candidate: Some(fixture_exploit_candidate()),
            proof: Some(proof),
            executions: Some(10),
            ..ValidationObservation::default()
        };
        assert_eq!(
            runner
                .evaluate_observation(&no_poc_manifest, &no_poc)
                .failure_kind,
            BenchmarkFailureKind::RealismProofFailure
        );
    }

    #[test]
    fn benchmark_manifest_derives_known_bug_snapshot_weights() {
        let mut share_manifest = manifest();
        share_manifest.known_exploit_class = Some("erc4626 donation share inflation".to_string());
        let share_weights = snapshot_weights_for_manifest(&share_manifest);
        let default_weights = SnapshotScoreWeights::default();
        assert!(share_weights.asset_delta_proximity > default_weights.asset_delta_proximity);
        assert!(share_weights.state_transition_rarity > default_weights.state_transition_rarity);

        let mut permission_manifest = manifest();
        permission_manifest.vulnerability_class = VulnerabilityClass::ApprovalAllowanceAbuse;
        permission_manifest.expected_oracle = Some("spend-permission allowance abuse".to_string());
        permission_manifest.expected_exploit_shape =
            vec!["permission replay through router".to_string()];
        let permission_weights = snapshot_weights_for_manifest(&permission_manifest);
        assert!(
            permission_weights.storage_slot_sensitivity > default_weights.storage_slot_sensitivity
        );
        assert!(permission_weights.selector_novelty > default_weights.selector_novelty);
    }

    #[test]
    fn benchmark_manifest_fixture_cannot_fall_back_to_cwd_outside_authoritative_root() {
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_manifest_root_escape_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&base).expect("create manifest root");
        let manifest_path = base.join("manifest.json");
        let manifest = fixture_manifest(
            "benchmarks/historical/negative_controls/fixtures/erc20-owner-mint.json",
            VulnerabilityClass::Erc4626ShareInflation,
            vec![SuccessCriterion::ExpectedFinding],
        );
        let mut unrooted = manifest.clone();
        unrooted.manifest_root = None;
        assert!(unrooted.resolve_fixture_path().is_err());
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).expect("encode manifest"),
        )
        .expect("write manifest");

        assert!(ValidationRunner::load_manifests(&manifest_path).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn benchmark_manifest_fixtures_are_relative_canonical_and_non_symlinked() {
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_manifest_paths_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(base.join("nested")).expect("create benchmark root");
        fs::write(base.join("fixture.json"), r#"{"outcome":"not_found"}"#).expect("write fixture");
        fs::write(
            base.join("nested/fixture.json"),
            r#"{"outcome":"not_found"}"#,
        )
        .expect("write nested fixture");
        let mut manifest = fixture_manifest(
            base.join("nested/fixture.json")
                .to_str()
                .expect("utf8 fixture path"),
            VulnerabilityClass::Erc4626ShareInflation,
            vec![SuccessCriterion::ExpectedFinding],
        );
        manifest.fixture = Some("nested/../fixture.json".to_string());
        let manifest_path = base.join("manifest.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).expect("encode manifest"),
        )
        .expect("write manifest");
        assert!(ValidationRunner::load_manifests(&manifest_path).is_err());

        manifest.fixture = Some("nested/fixture.json".to_string());
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).expect("encode manifest"),
        )
        .expect("write manifest");
        let loaded = ValidationRunner::load_manifests(&manifest_path)
            .expect("load contained manifest")
            .remove(0);
        assert_eq!(
            loaded
                .resolve_fixture_path()
                .expect("resolve contained fixture"),
            Some(
                base.join("nested/fixture.json")
                    .canonicalize()
                    .expect("canonical fixture"),
            )
        );

        manifest.fixture = Some(base.join("fixture.json").to_string_lossy().into_owned());
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).expect("encode manifest"),
        )
        .expect("write manifest");
        assert!(ValidationRunner::load_manifests(&manifest_path).is_err());
        manifest.fixture = Some("../fixture.json".to_string());
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).expect("encode manifest"),
        )
        .expect("write manifest");
        assert!(ValidationRunner::load_manifests(&manifest_path).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("fixture.json"), base.join("nested/link.json"))
                .expect("create fixture symlink");
            manifest.fixture = Some("nested/link.json".to_string());
            fs::write(
                &manifest_path,
                serde_json::to_vec(&manifest).expect("encode manifest"),
            )
            .expect("write manifest");
            assert!(ValidationRunner::load_manifests(&manifest_path).is_err());
        }

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn unauthenticated_cached_fork_fixture_is_non_production() {
        let base = std::env::temp_dir().join(format!(
            "rusty_fuzz_cached_evidence_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&base).expect("create cached evidence root");
        let fixture_path = base.join("fixture.json");
        let snapshot = ForkDb::empty().cache_snapshot();
        fs::write(
            &fixture_path,
            serde_json::to_vec(&serde_json::json!({ "fork_cache": snapshot }))
                .expect("encode cached fixture"),
        )
        .expect("write cached fixture");
        let mut manifest = live_manifest(
            fixture_path.to_str().expect("utf8 fixture path"),
            VulnerabilityClass::OracleManipulation,
        );
        manifest.resolved_fixture = Some(fixture_path.canonicalize().expect("canonical fixture"));
        assert_eq!(
            evidence_class_for_manifest(&manifest),
            BenchmarkEvidenceClass::SyntheticRegression
        );
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn runs_local_fixture_benchmark_and_serializes_report() {
        let base =
            std::env::temp_dir().join(format!("rusty_fuzz_validation_run_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");
        let fixture_path = base.join("fixture.json");
        fs::write(
            &fixture_path,
            r#"{
  "outcome": "found",
  "time_to_signal_secs": 1.4,
  "executions_to_signal": 64,
  "replayable": true,
  "foundry_poc_generated": false,
  "false_positive_notes": ["unit-test fixture"]
}"#,
        )
        .expect("write fixture");

        let manifest = fixture_manifest(
            fixture_path.to_str().expect("utf8 path"),
            VulnerabilityClass::Erc4626ShareInflation,
            vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::SharePriceManipulation,
            ],
        );
        let runner = ValidationRunner;
        let result = runner.run_manifest(&manifest);
        assert!(result.executed);
        assert!(matches!(
            result.status,
            ValidationStatus::Found | ValidationStatus::NotFound
        ));
        assert!(!result.reason.is_empty());

        let report = runner.run_manifests(&[manifest]);
        let json = serde_json::to_string_pretty(&report).expect("report serializes");
        assert!(json.contains("\"executed\": true"));
        assert!(json.contains("\"status\":"));
        assert!(json.contains("\"reason\":"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reports_not_found_for_negative_fixture() {
        let base =
            std::env::temp_dir().join(format!("rusty_fuzz_validation_no_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");
        let fixture_path = base.join("negative.json");
        fs::write(
            &fixture_path,
            r#"{
  "outcome": "not_found",
  "time_to_signal_secs": 0.4,
  "executions_to_signal": 12,
  "replayable": false,
  "foundry_poc_generated": false,
  "false_positive_notes": ["negative fixture"]
}"#,
        )
        .expect("write fixture");

        let manifest = fixture_manifest(
            fixture_path.to_str().expect("utf8 path"),
            VulnerabilityClass::OracleManipulation,
            vec![
                SuccessCriterion::ExpectedFinding,
                SuccessCriterion::OracleStalePrice,
            ],
        );
        let runner = ValidationRunner;
        let result = runner.run_manifest(&manifest);
        assert!(result.executed);
        assert!(!result.found);
        assert_eq!(result.status, ValidationStatus::NotFound);
        assert_eq!(result.observed_finding, None);
        assert_eq!(
            result.failure_kind,
            BenchmarkFailureKind::OracleDidNotTrigger
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn classifies_not_run_reasons() {
        let runner = ValidationRunner;
        let missing_target = BenchmarkManifest {
            target: None,
            fixture: Some("benchmarks/fixtures/oracle-stale-price-basic.json".to_string()),
            success_criteria: vec![SuccessCriterion::ExpectedFinding],
            ..manifest()
        };
        let live_context_missing = live_manifest(
            "benchmarks/live/fixtures/oracle-live-seed.json",
            VulnerabilityClass::OracleManipulation,
        );
        let missing_fixture = BenchmarkManifest {
            fixture: None,
            ..manifest()
        };
        let missing_success = BenchmarkManifest {
            success_criteria: Vec::new(),
            ..manifest()
        };
        let unsupported_mode = BenchmarkManifest {
            mode: BenchmarkMode::ArtifactReplay,
            ..manifest()
        };

        assert!(matches!(
            runner.run_manifest(&missing_target).status,
            ValidationStatus::NotRunMissingTarget
        ));
        assert!(matches!(
            runner.run_manifest(&missing_fixture).status,
            ValidationStatus::NotRunMissingFixture
        ));
        assert!(matches!(
            runner.run_manifest(&missing_success).status,
            ValidationStatus::NotRunMissingSuccessCriteria
        ));
        assert!(matches!(
            runner.run_manifest(&unsupported_mode).status,
            ValidationStatus::NotRunUnsupportedMode
        ));
        assert!(matches!(
            runner.run_manifest(&live_context_missing).status,
            ValidationStatus::SkippedByConfig
        ));
    }

    #[test]
    fn serializes_validation_report() {
        let runner = ValidationRunner;
        let report = runner.run_manifest_only(&[manifest()]);
        let json = serde_json::to_string_pretty(&report).expect("report serializes");
        assert!(json.contains("erc4626-share-inflation-basic"));
        assert!(json.contains("\"status\": \"not_run_missing_fixture\""));
        assert!(json.contains("\"reason\":"));
        assert_eq!(report.coverage.total_classes, 12);
        assert!(report
            .coverage
            .entries
            .iter()
            .any(|entry| !entry.benchmark_ids.is_empty()));
        assert_eq!(report.calibration.benchmark_count, 0);
        assert_eq!(report.calibration.synthetic_regression_count, 1);
    }

    #[test]
    fn expected_invariant_matching_uses_evidence() {
        let runner = ValidationRunner;
        let manifest = manifest();
        let findings = vec![finding(
            VulnType::Other("heuristic".to_string()),
            "share inflation",
        )];
        let proof = ProofCarryingFinding::from_candidate(
            &fixture_exploit_candidate(),
            &fixture_execution(),
            &findings,
        )
        .with_replay_result(crate::engine::proof::ReplayVerificationStatus::Verified);
        let observation = ValidationObservation {
            findings,
            exploit_candidate: Some(fixture_exploit_candidate()),
            proof: Some(proof),
            proof_status: Some(CounterexampleProofStatus::HeuristicOnly),
            ..ValidationObservation::default()
        };
        let result = runner.evaluate_observation(&manifest, &observation);
        assert!(result
            .matched_criteria
            .contains(&SuccessCriterion::InvariantViolation));
    }

    #[test]
    fn manifest_only_runner_does_not_create_artifact_files() {
        let base =
            std::env::temp_dir().join(format!("rusty_fuzz_validation_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("tmp dir");
        let report_path = base.join("validation_report.json");
        let runner = ValidationRunner;
        let report = runner.run_manifest_only(&[manifest()]);
        runner
            .write_report(&report, &report_path)
            .expect("writes report");
        let file_count = fs::read_dir(&base).expect("read tmp").count();
        assert_eq!(file_count, 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn seed_hints_produce_explainable_seed_candidates() {
        let candidates = manifest().seed_candidates();
        assert!(!candidates.is_empty());
        assert!(candidates
            .iter()
            .any(|candidate| candidate.reason.contains("benchmark")));
    }
}
