use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SatoriRun {
    pub run_id: String,
    pub root: PathBuf,
    pub run_dir: PathBuf,
    pub started_at: DateTime<Utc>,
    pub config: SatoriConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SatoriConfig {
    pub model: String,
    #[serde(default)]
    pub fallback_models: Vec<String>,
    pub max_critical_functions: usize,
    pub max_hypotheses_per_function: usize,
    #[serde(default = "default_max_hypotheses_total")]
    pub max_hypotheses_total: usize,
    #[serde(default = "default_max_jobs")]
    pub max_jobs: usize,
    /// Maximum provider model calls in flight at the same time.
    #[serde(default = "default_max_parallel_llm_calls")]
    pub max_parallel_llm_calls: usize,
    /// Hard cap on provider model calls, including fallback attempts.
    #[serde(default = "default_max_llm_calls")]
    pub max_llm_calls: usize,
    /// Hard cap on reserved provider tokens (input + worst-case output).
    #[serde(default = "default_max_llm_total_tokens")]
    pub max_llm_total_tokens: usize,
    pub min_confidence: f64,
    pub validate: bool,
    pub generate_jobs: bool,
    pub run_forge_tests: bool,
    pub run_slither: bool,
    /// Deployed contract the generated jobs must target.
    ///
    /// When set, it overrides the model-supplied `affected_contracts` entry so
    /// validation runs against the address the operator declared.
    #[serde(default)]
    pub target_contract: Option<String>,
    /// Live fork RPC endpoint applied to generated jobs.
    ///
    /// Redacted on disk (`<rpc-url>`); the live value is only held in memory.
    #[serde(default)]
    pub fork_rpc_url: Option<String>,
    /// Fork block applied to generated jobs.
    #[serde(default)]
    pub fork_block: Option<u64>,
    pub cache_dir: PathBuf,
    pub memory_path: PathBuf,
}

impl Default for SatoriConfig {
    fn default() -> Self {
        Self {
            model: crate::satori::reasoning::zen_client::DEFAULT_MODEL.to_string(),
            fallback_models: vec![
                "big-pickle".to_string(),
                "beam-free".to_string(),
                "flint-40b-free".to_string(),
                "mimo-v2.6-flash-free".to_string(),
                "nemotron-3.5-super-vl-free".to_string(),
                "nemotron-3.5-lightning-free".to_string(),
                "jev-1.13-free".to_string(),
                "deepseek-v4.1-flash-free".to_string(),
                "glm-5.3-flash-free".to_string(),
            ],
            max_critical_functions: 8,
            max_hypotheses_per_function: 2,
            max_hypotheses_total: 32,
            max_jobs: 32,
            max_parallel_llm_calls: default_max_parallel_llm_calls(),
            max_llm_calls: default_max_llm_calls(),
            max_llm_total_tokens: default_max_llm_total_tokens(),
            min_confidence: 0.4,
            validate: false,
            generate_jobs: true,
            run_forge_tests: false,
            run_slither: false,
            target_contract: None,
            fork_rpc_url: None,
            fork_block: None,
            cache_dir: PathBuf::from("satori/cache"),
            memory_path: PathBuf::from("satori/memory/events.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectModel {
    pub root: PathBuf,
    pub project_type: ProjectType,
    pub source_files: Vec<SourceFile>,
    pub test_files: Vec<PathBuf>,
    pub docs: Vec<SourceFile>,
    pub foundry_toml: Option<PathBuf>,
    pub hardhat_config: Option<PathBuf>,
    pub package_json: Option<PathBuf>,
    pub remappings: Option<PathBuf>,
    pub detected_protocols: Vec<ProtocolType>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProjectType {
    Foundry,
    Hardhat,
    Mixed,
    Solidity,
    Vyper,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFile {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub language: String,
    pub content_hash: String,
    pub bytes: usize,
    #[serde(skip_serializing, default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StaticAnalysisBundle {
    pub tool_runs: Vec<ToolRun>,
    pub contracts: Vec<ContractSummary>,
    pub functions: Vec<FunctionSummary>,
    pub detector_signals: Vec<DetectorSignal>,
    #[serde(default)]
    pub external_findings: Vec<ExternalFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRun {
    pub tool: String,
    pub command: String,
    pub available: bool,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout_snippet: String,
    pub stderr_snippet: String,
    pub artifact: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractSummary {
    pub name: String,
    pub file: PathBuf,
    pub protocol_hints: Vec<ProtocolType>,
    pub functions: Vec<String>,
    #[serde(default)]
    pub inheritance: Vec<String>,
    #[serde(default)]
    pub storage_layout: Vec<StorageLayoutEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageLayoutEntry {
    pub label: String,
    pub slot: String,
    pub offset: u64,
    pub type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalFinding {
    pub tool: String,
    pub rule: String,
    pub severity: String,
    pub confidence: String,
    pub description: String,
    #[serde(default)]
    pub contract: Option<String>,
    #[serde(default)]
    pub function: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub line: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSummary {
    pub id: String,
    pub contract: String,
    pub name: String,
    pub signature: String,
    pub selector: Option<String>,
    pub file: PathBuf,
    pub visibility: String,
    pub mutability: String,
    pub modifiers: Vec<String>,
    pub source_snippet: String,
    pub reads: Vec<StateAccess>,
    pub writes: Vec<StateAccess>,
    pub internal_calls: Vec<String>,
    pub external_calls: Vec<ExternalCallSummary>,
    pub detector_signals: Vec<DetectorSignal>,
    pub criticality_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateAccess {
    pub name: String,
    pub access_type: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCallSummary {
    pub target: String,
    pub call_type: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProtocolModel {
    pub protocol_types: Vec<ProtocolType>,
    pub actors: Vec<ActorModel>,
    pub assets: Vec<AssetModel>,
    pub trust_assumptions: Vec<TrustAssumption>,
    pub economic_assumptions: Vec<EconomicAssumption>,
    pub confidence: f64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolType {
    ERC20,
    ERC4626Vault,
    LendingMarket,
    AMM,
    Staking,
    Bridge,
    Governance,
    LiquidStaking,
    Perps,
    Options,
    Upgradeability,
    Oracle,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorModel {
    pub role: String,
    pub capabilities: Vec<String>,
    pub trust_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetModel {
    pub symbol_or_name: String,
    pub asset_type: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustAssumption {
    pub subject: String,
    pub assumption: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicAssumption {
    pub invariant: String,
    pub affected_assets: Vec<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SatoriGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPacket {
    pub project_type: ProjectType,
    pub docs_summary: String,
    pub contracts: Vec<ContractSummary>,
    pub critical_functions: Vec<FunctionSummary>,
    pub tool_runs: Vec<ToolRun>,
    pub graph_stats: BTreeMap<String, usize>,
    pub detected_protocol_hints: Vec<ProtocolType>,
    pub top_bug_class_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionPacket {
    pub target_function: FunctionSummary,
    pub related_functions: Vec<FunctionSummary>,
    pub protocol_context: ProtocolModel,
    pub relevant_memories: Vec<MemoryEvent>,
    pub known_bug_classes: Vec<String>,
    pub detector_evidence: Vec<DetectorSignal>,
    #[serde(default)]
    pub external_findings: Vec<ExternalFinding>,
    pub output_constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationPacket {
    pub hypothesis: VulnerabilityHypothesis,
    pub available_abi: Vec<String>,
    pub rustyfuzz_capabilities: Vec<String>,
    pub foundry_capabilities: Vec<String>,
    pub required_output_shape: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityHypothesis {
    pub id: String,
    pub title: String,
    pub bug_class: String,
    pub root_cause: String,
    pub affected_contracts: Vec<String>,
    pub affected_functions: Vec<String>,
    pub evidence_from_context: Vec<String>,
    pub required_conditions: Vec<String>,
    pub attack_sequence: Vec<AttackStep>,
    pub false_positive_checks: Vec<String>,
    pub validation_plan: Vec<ValidationStep>,
    pub suggested_invariants: Vec<CandidateInvariant>,
    pub rustyfuzz_objective: String,
    pub confidence_before_validation: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateInvariant {
    pub id: String,
    pub description: String,
    pub check: String,
    pub expected_signal: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackStep {
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub calldata_hint: Option<String>,
    pub value_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationStep {
    pub tool: String,
    pub action: String,
    pub success_condition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionAuditResult {
    pub function_id: String,
    pub hypotheses: Vec<VulnerabilityHypothesis>,
    pub candidate_invariants: Vec<CandidateInvariant>,
    pub rejected_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustyFuzzJobSpec {
    pub job_id: String,
    pub hypothesis_id: String,
    pub job_type: String,
    pub target_contract: Option<String>,
    pub bug_class: String,
    pub actors: Vec<String>,
    pub preconditions: Vec<String>,
    pub sequence_template: Vec<AttackStep>,
    pub mutation_focus: Vec<String>,
    pub invariants: Vec<CandidateInvariant>,
    pub objective: String,
    pub success_condition: String,
    pub max_depth: usize,
    #[serde(default = "default_job_max_execs")]
    pub max_execs: u64,
    #[serde(default = "default_job_duration_secs")]
    pub duration_secs: u64,
    #[serde(skip_serializing, default)]
    pub fork_rpc_url: Option<String>,
    pub fork_block: Option<u64>,
    pub abi_hints: Vec<String>,
}

fn default_max_hypotheses_total() -> usize {
    32
}

fn default_max_jobs() -> usize {
    32
}

fn default_max_parallel_llm_calls() -> usize {
    4
}

fn default_max_llm_calls() -> usize {
    128
}

fn default_max_llm_total_tokens() -> usize {
    2_000_000
}

fn default_job_max_execs() -> u64 {
    256
}

fn default_job_duration_secs() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoundryPocSpec {
    pub hypothesis_id: String,
    pub path: PathBuf,
    pub generated: bool,
    pub compile_attempted: bool,
    pub compile_success: bool,
    /// True only when the generated test contains an executable assertion that
    /// is meant to fail when the exploit succeeds.
    #[serde(default)]
    pub executable_assertion: bool,
    /// True only when the exploit assertion failed during execution. A compiled
    /// or passing test is not proof.
    #[serde(default)]
    pub assertion_failed: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationVerdict {
    pub hypothesis_id: String,
    pub job_id: Option<String>,
    pub status: ValidationStatus,
    pub proof_status: ProofStatus,
    pub reason: String,
    pub artifacts: Vec<PathBuf>,
    pub economic_impact: Option<EconomicImpact>,
    pub confidence_after_validation: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ValidationStatus {
    Rejected,
    NeedsMoreContext,
    LikelyFalsePositive,
    PlausibleUnvalidated,
    JobGenerated,
    FoundryPocGenerated,
    FoundryCompiled,
    FoundryFailedToCompile,
    FoundryTestSignal,
    RustyFuzzSignal,
    ValidationFailed,
    ValidatedLocal,
    ValidatedMinimized,
    ValidatedEconomicImpact,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProofStatus {
    HeuristicOnly,
    JobGeneratedOnly,
    FoundryCompiled,
    FoundryTestFailedAsExpected,
    RustyFuzzSignal,
    ConcretelyReplayed,
    Minimized,
    NotReproducible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicImpact {
    pub impact_type: String,
    pub attacker_delta: Option<String>,
    pub victim_delta: Option<String>,
    pub protocol_delta: Option<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SatoriReport {
    pub run_id: String,
    pub project_summary: String,
    pub tool_status: Vec<ToolRun>,
    pub protocol_model: ProtocolModel,
    pub critical_functions: Vec<FunctionSummary>,
    pub hypotheses: Vec<VulnerabilityHypothesis>,
    pub rejected_hypotheses: Vec<String>,
    pub jobs: Vec<RustyFuzzJobSpec>,
    pub foundry_pocs: Vec<FoundryPocSpec>,
    pub validation_verdicts: Vec<ValidationVerdict>,
    #[serde(default)]
    pub external_findings: Vec<ExternalFinding>,
    pub budget: BudgetReport,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BudgetReport {
    pub model_calls: usize,
    pub cached_model_hits: usize,
    pub approximate_input_tokens: usize,
    pub approximate_output_tokens: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryEvent {
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub protocol_type: Option<ProtocolType>,
    pub bug_class: Option<String>,
    pub contract: Option<String>,
    pub function: Option<String>,
    pub tags: Vec<String>,
    pub summary: String,
    pub artifact: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectorSignal {
    pub detector: String,
    pub tag: String,
    pub confidence: f64,
    pub evidence: String,
}
