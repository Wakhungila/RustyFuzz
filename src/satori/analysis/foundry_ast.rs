//! Compiler-derived Solidity facts for Foundry projects.
//!
//! Satori prefers this path over the line-based fallback scanner. It reads
//! `solc` ASTs and storage layouts from `out/build-info/*.json` and Foundry
//! artifact JSON files. It keeps full function bodies, real modifiers, internal
//! call references, state-variable reads/writes with storage slots, inheritance,
//! and ABI selectors when the compiler recorded them.

use crate::satori::analysis::ast::protocol_hints;
use crate::satori::analysis::criticality::score_function;
use crate::satori::analysis::detectors::detect_in_source;
use crate::satori::fsutil::{redact_source_text, MAX_EXTERNAL_ARTIFACT_BYTES};
use crate::satori::types::{
    ContractSummary, ExternalCallSummary, FunctionSummary, ProjectModel, ProjectType, SourceFile,
    StateAccess, StorageLayoutEntry,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

const MAX_ARTIFACT_FILES: usize = 20_000;
const MAX_AST_DEPTH: usize = 8;
const MAX_SOURCE_SNIPPET_BYTES: usize = 64 * 1024;

#[derive(Debug, Default)]
pub(crate) struct FoundryAstIngestion {
    pub contracts: Vec<ContractSummary>,
    pub functions: Vec<FunctionSummary>,
    pub covered_files: BTreeSet<PathBuf>,
    pub artifacts_parsed: usize,
}

#[derive(Debug, Clone)]
struct StateVar {
    label: String,
    type_name: String,
}

#[derive(Debug, Default)]
struct PendingFunction {
    contract: String,
    file: PathBuf,
    name: String,
    signature: String,
    selector: Option<String>,
    visibility: String,
    mutability: String,
    modifiers: Vec<String>,
    snippet: String,
    reads: Vec<StateAccess>,
    writes: Vec<StateAccess>,
    internal_calls: Vec<String>,
    external_calls: Vec<ExternalCallSummary>,
    detector_signals: Vec<crate::satori::types::DetectorSignal>,
}

pub(crate) fn ingest_foundry_ast(project: &ProjectModel) -> FoundryAstIngestion {
    if !matches!(
        project.project_type,
        ProjectType::Foundry | ProjectType::Mixed
    ) {
        return FoundryAstIngestion::default();
    }
    let out_dir = project.root.join("out");
    let Ok(metadata) = std::fs::symlink_metadata(&out_dir) else {
        return FoundryAstIngestion::default();
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return FoundryAstIngestion::default();
    }

    let project_files: HashMap<String, &SourceFile> = project
        .source_files
        .iter()
        .map(|file| {
            (
                normalize_rel_path(&file.relative_path.to_string_lossy()),
                file,
            )
        })
        .collect();
    let source_bytes = load_source_bytes(project, &project_files);

    let mut artifact_paths = Vec::new();
    if collect_artifact_paths(&out_dir, 0, &mut artifact_paths).is_err() {
        return FoundryAstIngestion::default();
    }
    artifact_paths.sort();
    if artifact_paths.len() > MAX_ARTIFACT_FILES {
        artifact_paths.truncate(MAX_ARTIFACT_FILES);
    }

    let mut asts: BTreeMap<String, Value> = BTreeMap::new();
    let mut storage_layouts: HashMap<(String, String), Vec<StorageLayoutEntry>> = HashMap::new();
    let mut artifacts_parsed = 0usize;

    for path in artifact_paths {
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_EXTERNAL_ARTIFACT_BYTES as u64
        {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let mut parsed = false;
        if value.pointer("/output/sources").is_some() {
            parsed |= ingest_build_info(
                &value,
                &project_files,
                &source_bytes,
                &mut asts,
                &mut storage_layouts,
            );
        } else if value.get("ast").is_some() || value.get("abi").is_some() {
            parsed |= ingest_artifact(
                &value,
                &project.root,
                &project_files,
                &mut asts,
                &mut storage_layouts,
            );
        }
        if parsed {
            artifacts_parsed += 1;
        }
    }

    let mut result = FoundryAstIngestion {
        artifacts_parsed,
        ..FoundryAstIngestion::default()
    };
    let mut seen_contracts: HashSet<(PathBuf, String)> = HashSet::new();
    let mut seen_functions: HashSet<String> = HashSet::new();

    for (file, ast) in &asts {
        let Some(source) = project_files.get(file) else {
            continue;
        };
        let Some(bytes) = source_bytes.get(file) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let ast_contracts = extract_file(
            &ast,
            &PathBuf::from(file),
            source,
            bytes,
            &text,
            &storage_layouts,
            &mut seen_functions,
        );
        result.covered_files.insert(source.relative_path.clone());
        for (contract, functions) in ast_contracts {
            let key = (contract.file.clone(), contract.name.clone());
            if seen_contracts.insert(key) {
                result.contracts.push(contract);
            }
            result.functions.extend(functions);
        }
    }

    // Attach function ids to each contract.
    for contract in &mut result.contracts {
        contract.functions = result
            .functions
            .iter()
            .filter(|function| function.contract == contract.name && function.file == contract.file)
            .map(|function| function.id.clone())
            .collect();
    }

    result
}

fn ingest_build_info(
    value: &Value,
    project_files: &HashMap<String, &SourceFile>,
    source_bytes: &HashMap<String, Vec<u8>>,
    asts: &mut BTreeMap<String, Value>,
    storage_layouts: &mut HashMap<(String, String), Vec<StorageLayoutEntry>>,
) -> bool {
    let mut parsed = false;
    let input_sources = value.pointer("/input/sources").and_then(Value::as_object);
    if let Some(sources) = value.pointer("/output/sources").and_then(Value::as_object) {
        for (raw_file, source) in sources {
            let file = normalize_rel_path(raw_file);
            if !project_files.contains_key(&file) {
                continue;
            }
            let Some(ast) = source.get("ast").filter(|ast| ast.is_object()) else {
                continue;
            };
            if !compiled_source_matches(&file, source_bytes, input_sources) {
                continue;
            }
            asts.entry(file).or_insert_with(|| ast.clone());
            parsed = true;
        }
    }
    if let Some(contracts) = value
        .pointer("/output/contracts")
        .and_then(Value::as_object)
    {
        for (raw_file, file_contracts) in contracts {
            let file = normalize_rel_path(raw_file);
            if !project_files.contains_key(&file) {
                continue;
            }
            let Some(file_contracts) = file_contracts.as_object() else {
                continue;
            };
            for (contract_name, contract) in file_contracts {
                if let Some(layout) = contract
                    .get("storageLayout")
                    .map(parse_storage_layout)
                    .filter(|layout| !layout.is_empty())
                {
                    storage_layouts
                        .entry((file.clone(), contract_name.clone()))
                        .or_insert(layout);
                    parsed = true;
                }
            }
        }
    }
    parsed
}

fn compiled_source_matches(
    file: &str,
    source_bytes: &HashMap<String, Vec<u8>>,
    input_sources: Option<&serde_json::Map<String, Value>>,
) -> bool {
    let Some(current) = source_bytes.get(file) else {
        return false;
    };
    let Some(compiled) = input_sources.and_then(|sources| sources.get(file)) else {
        return true;
    };
    if let Some(content) = compiled.get("content").and_then(Value::as_str) {
        if content.as_bytes() != current.as_slice() {
            return false;
        }
    }
    if let Some(expected_hash) = compiled.get("keccak256").and_then(Value::as_str) {
        let expected = expected_hash.trim_start_matches("0x").to_ascii_lowercase();
        let actual = hex::encode(rustyfuzz_evm::keccak256(current).0);
        if expected != actual {
            return false;
        }
    }
    true
}

fn ingest_artifact(
    value: &Value,
    project_root: &Path,
    project_files: &HashMap<String, &SourceFile>,
    asts: &mut BTreeMap<String, Value>,
    storage_layouts: &mut HashMap<(String, String), Vec<StorageLayoutEntry>>,
) -> bool {
    let mut parsed = false;
    let file = artifact_source_file(value, project_root).map(|file| normalize_rel_path(&file));
    let contract_name = artifact_contract_name(value, project_files);
    if let (Some(file), Some(contract_name)) = (&file, &contract_name) {
        if let Some(layout) = value
            .get("storageLayout")
            .map(parse_storage_layout)
            .filter(|layout| !layout.is_empty())
        {
            storage_layouts
                .entry((file.clone(), contract_name.clone()))
                .or_insert(layout);
            parsed = true;
        }
    }
    if let (Some(file), Some(ast)) = (
        file,
        value.get("ast").filter(|ast| ast.is_object()).cloned(),
    ) {
        if project_files.contains_key(&file) {
            asts.entry(file).or_insert(ast);
            parsed = true;
        }
    }
    parsed
}

fn artifact_source_file(value: &Value, project_root: &Path) -> Option<String> {
    let metadata = value.get("metadata").and_then(|metadata| {
        metadata.as_object().cloned().or_else(|| {
            metadata
                .as_str()
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
                .and_then(|v| v.as_object().cloned())
        })
    })?;
    let target = metadata
        .get("settings")?
        .get("compilationTarget")?
        .as_object()?;
    let raw = target.keys().next()?;
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return path
            .strip_prefix(project_root)
            .ok()
            .map(|path| path.to_string_lossy().to_string());
    }
    Some(raw.clone())
}

fn artifact_contract_name(
    value: &Value,
    project_files: &HashMap<String, &SourceFile>,
) -> Option<String> {
    if let Some(metadata) = value.get("metadata") {
        let parsed = metadata.as_object().cloned().or_else(|| {
            metadata
                .as_str()
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
                .and_then(|v| v.as_object().cloned())
        });
        if let Some(target) = parsed.and_then(|metadata| {
            metadata
                .get("settings")?
                .get("compilationTarget")?
                .as_object()
                .cloned()
        }) {
            if let Some(name) = target.values().next().and_then(Value::as_str) {
                return Some(name.to_string());
            }
        }
    }
    // Some tooling writes the source path and contract name in the AST only.
    if let Some(contracts) = value.pointer("/ast/nodes").and_then(Value::as_array) {
        let names: Vec<String> = contracts
            .iter()
            .filter(|node| {
                node.get("nodeType").and_then(Value::as_str) == Some("ContractDefinition")
            })
            .filter_map(|node| node.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        if names.len() == 1 {
            return names.first().cloned();
        }
    }
    let _ = project_files;
    None
}

fn parse_storage_layout(value: &Value) -> Vec<StorageLayoutEntry> {
    let mut entries = Vec::new();
    let Some(storage) = value.get("storage").and_then(Value::as_array) else {
        return entries;
    };
    for entry in storage {
        let Some(label) = entry.get("label").and_then(Value::as_str) else {
            continue;
        };
        let Some(type_name) = entry.get("type").and_then(Value::as_str) else {
            continue;
        };
        let slot = entry
            .get("slot")
            .and_then(|slot| {
                slot.as_str()
                    .map(str::to_string)
                    .or_else(|| slot.as_u64().map(|slot| slot.to_string()))
            })
            .unwrap_or_else(|| "0".to_string());
        let offset = entry
            .get("offset")
            .and_then(|offset| {
                offset
                    .as_u64()
                    .or_else(|| offset.as_str().and_then(|value| value.parse().ok()))
            })
            .unwrap_or(0);
        entries.push(StorageLayoutEntry {
            label: label.to_string(),
            slot,
            offset,
            type_name: type_name.to_string(),
        });
    }
    entries
}

fn extract_file(
    ast: &Value,
    file: &Path,
    source: &SourceFile,
    source_bytes: &[u8],
    source_text: &str,
    storage_layouts: &HashMap<(String, String), Vec<StorageLayoutEntry>>,
    seen_functions: &mut HashSet<String>,
) -> Vec<(ContractSummary, Vec<FunctionSummary>)> {
    let Some(nodes) = ast.get("nodes").and_then(Value::as_array) else {
        return Vec::new();
    };
    let file_key = normalize_rel_path(&file.to_string_lossy());
    let contracts: Vec<&Value> = nodes
        .iter()
        .filter(|node| node.get("nodeType").and_then(Value::as_str) == Some("ContractDefinition"))
        .collect();
    if contracts.is_empty() {
        return Vec::new();
    }

    // Pass 1: collect function declarations and state-variable declarations.
    let mut function_signatures: HashMap<i64, (String, String)> = HashMap::new();
    let mut state_vars: HashMap<i64, StateVar> = HashMap::new();
    for contract in &contracts {
        let contract_name = node_name(contract).unwrap_or_default().to_string();
        if let Some(contract_nodes) = contract.get("nodes").and_then(Value::as_array) {
            for node in contract_nodes {
                match node.get("nodeType").and_then(Value::as_str) {
                    Some("FunctionDefinition") => {
                        let (signature, _) = function_signature(node);
                        if let Some(id) = node_id(node) {
                            function_signatures.insert(id, (contract_name.clone(), signature));
                        }
                    }
                    Some("VariableDeclaration")
                        if node.get("stateVariable").and_then(Value::as_bool) == Some(true) =>
                    {
                        if let Some(id) = node_id(node) {
                            let label = node_name(node).unwrap_or_default().to_string();
                            let type_name = node
                                .get("typeDescriptions")
                                .and_then(|types| types.get("typeString"))
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_string();
                            state_vars.insert(id, StateVar { label, type_name });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut outputs = Vec::new();
    for contract in contracts {
        let contract_name = node_name(contract).unwrap_or("UnknownContract").to_string();
        let inheritance = inheritance(contract);
        let storage_layout = storage_layouts
            .get(&(file_key.clone(), contract_name.clone()))
            .cloned()
            .unwrap_or_default();
        let layout_by_label: HashMap<&str, &StorageLayoutEntry> = storage_layout
            .iter()
            .map(|entry| (entry.label.as_str(), entry))
            .collect();

        let mut contract_functions = Vec::new();
        if let Some(contract_nodes) = contract.get("nodes").and_then(Value::as_array) {
            for node in contract_nodes {
                if node.get("nodeType").and_then(Value::as_str) != Some("FunctionDefinition") {
                    continue;
                }
                let pending = extract_function(
                    node,
                    &contract_name,
                    file,
                    source,
                    source_bytes,
                    &function_signatures,
                    &state_vars,
                    &layout_by_label,
                );
                let mut id = format!("{}::{}", pending.contract, pending.signature);
                if !seen_functions.insert(id.clone()) {
                    let alt = format!(
                        "{}@{}::{}",
                        pending.contract,
                        source.relative_path.display(),
                        pending.signature
                    );
                    if !seen_functions.insert(alt.clone()) {
                        continue;
                    }
                    id = alt;
                }
                let mut summary = FunctionSummary {
                    id,
                    contract: pending.contract,
                    name: pending.name,
                    signature: pending.signature,
                    selector: pending.selector,
                    file: pending.file,
                    visibility: pending.visibility,
                    mutability: pending.mutability,
                    modifiers: pending.modifiers,
                    source_snippet: redact_source_text(&pending.snippet),
                    reads: pending.reads,
                    writes: pending.writes,
                    internal_calls: pending.internal_calls,
                    external_calls: pending.external_calls,
                    detector_signals: pending.detector_signals,
                    criticality_score: 0.0,
                };
                summary.criticality_score = score_function(&summary);
                contract_functions.push(summary);
            }
        }
        let contract_summary = ContractSummary {
            name: contract_name,
            file: source.relative_path.clone(),
            protocol_hints: protocol_hints(source_text),
            functions: Vec::new(),
            inheritance,
            storage_layout,
        };
        outputs.push((contract_summary, contract_functions));
    }
    outputs
}

#[allow(clippy::too_many_arguments)]
fn extract_function(
    node: &Value,
    contract: &str,
    file: &Path,
    source: &SourceFile,
    source_bytes: &[u8],
    function_signatures: &HashMap<i64, (String, String)>,
    state_vars: &HashMap<i64, StateVar>,
    layout_by_label: &HashMap<&str, &StorageLayoutEntry>,
) -> PendingFunction {
    let (signature, selector) = function_signature(node);
    let name = signature.split('(').next().unwrap_or("unknown").to_string();
    let visibility = node
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or("internal")
        .to_string();
    let mutability = node
        .get("stateMutability")
        .and_then(Value::as_str)
        .unwrap_or("nonpayable")
        .to_string();
    let modifiers = node
        .get("modifiers")
        .and_then(Value::as_array)
        .map(|modifiers| {
            modifiers
                .iter()
                .filter_map(|modifier| {
                    modifier
                        .pointer("/modifierName/name")
                        .or_else(|| {
                            modifier
                                .get("modifierName")
                                .and_then(|name| name.get("name"))
                        })
                        .and_then(Value::as_str)
                        .or_else(|| modifier.get("name").and_then(Value::as_str))
                        .map(str::to_string)
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let raw_snippet = source_snippet(node, source_bytes);
    let mut collector = AccessCollector {
        state_vars,
        layout_by_label,
        function_signatures,
        reads: BTreeMap::new(),
        writes: BTreeMap::new(),
        internal_calls: BTreeSet::new(),
        external_calls: BTreeMap::new(),
        call_context_contract: contract.to_string(),
    };
    if let Some(body) = node.get("body") {
        collector.visit(body, false, source_bytes);
    }
    let detectors = detect_in_snippet(
        &raw_snippet,
        &source.relative_path,
        &source.content_hash,
        source.bytes,
    );
    PendingFunction {
        contract: contract.to_string(),
        file: file.to_path_buf(),
        name,
        signature,
        selector,
        visibility,
        mutability,
        modifiers,
        snippet: raw_snippet,
        reads: collector.reads.into_values().collect(),
        writes: collector.writes.into_values().collect(),
        internal_calls: collector.internal_calls.into_iter().collect(),
        external_calls: collector.external_calls.into_values().collect(),
        detector_signals: detectors,
    }
}

fn detect_in_snippet(
    snippet: &str,
    relative_path: &Path,
    content_hash: &str,
    bytes: usize,
) -> Vec<crate::satori::types::DetectorSignal> {
    let file = SourceFile {
        path: relative_path.to_path_buf(),
        relative_path: relative_path.to_path_buf(),
        language: "solidity".to_string(),
        content_hash: content_hash.to_string(),
        bytes,
        text: Some(snippet.to_string()),
    };
    detect_in_source(&file)
}

fn function_signature(node: &Value) -> (String, Option<String>) {
    let kind = node
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("function");
    let name = match kind {
        "constructor" => "constructor".to_string(),
        "fallback" => "fallback".to_string(),
        "receive" => "receive".to_string(),
        _ => node_name(node).unwrap_or("unknown").to_string(),
    };
    let parameters = node
        .pointer("/parameters/parameters")
        .and_then(Value::as_array)
        .map(|parameters| {
            parameters
                .iter()
                .map(parameter_type)
                .filter(|parameter| !parameter.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let signature = format!("{name}({parameters})");
    let selector = node
        .get("functionSelector")
        .and_then(Value::as_str)
        .filter(|selector| selector.len() == 8)
        .map(|selector| format!("0x{}", selector.to_ascii_lowercase()))
        .or_else(|| {
            if matches!(kind, "constructor" | "fallback" | "receive")
                || parameters.contains("tuple")
            {
                None
            } else {
                let hash = rustyfuzz_evm::keccak256(signature.as_bytes());
                Some(format!("0x{}", hex::encode(&hash[..4])))
            }
        });
    (signature, selector)
}

fn parameter_type(parameter: &Value) -> String {
    let type_string = parameter
        .pointer("/typeDescriptions/typeString")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    canonical_abi_type(
        parameter.get("typeName").unwrap_or(&Value::Null),
        type_string,
    )
}

fn canonical_abi_type(type_name: &Value, type_string: &str) -> String {
    let node_type = type_name.get("nodeType").and_then(Value::as_str);
    match node_type {
        Some("ElementaryTypeName") => type_name
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(type_string)
            .to_string(),
        Some("ArrayTypeName") => {
            let base = canonical_abi_type(
                type_name.get("baseType").unwrap_or(&Value::Null),
                type_string,
            );
            let length = type_name
                .get("length")
                .and_then(|length| length.get("value").and_then(Value::as_str))
                .map(|length| length.to_string())
                .unwrap_or_default();
            format!("{base}[{length}]")
        }
        Some("UserDefinedTypeName") => {
            let lower = type_string.to_ascii_lowercase();
            if lower.contains("contract ")
                || lower.contains("interface ")
                || lower.contains("library ")
            {
                "address".to_string()
            } else if lower.contains("enum ") {
                "uint8".to_string()
            } else if lower.contains("struct ") {
                "tuple".to_string()
            } else {
                // A user-defined value type or unknown alias. Use the type
                // string's final identifier; selectors still come from the
                // compiler when it recorded one.
                type_string
                    .split_whitespace()
                    .last()
                    .unwrap_or(type_string)
                    .trim_end_matches(" memory")
                    .to_string()
            }
        }
        Some("Mapping") => type_string.replace(' ', ""),
        Some("FunctionTypeName") => "bytes24".to_string(),
        _ => {
            let cleaned = type_string
                .replace(" memory", "")
                .replace(" calldata", "")
                .replace(" storage", "")
                .replace(" payable", "");
            let lower = cleaned.to_ascii_lowercase();
            if lower.starts_with("contract ")
                || lower.starts_with("interface ")
                || lower.starts_with("library ")
            {
                "address".to_string()
            } else {
                cleaned
            }
        }
    }
}

fn source_snippet(node: &Value, source_bytes: &[u8]) -> String {
    let Some(src) = node.get("src").and_then(Value::as_str) else {
        return String::new();
    };
    let mut parts = src.split(':');
    let start = parts.next().and_then(|value| value.parse::<usize>().ok());
    let length = parts.next().and_then(|value| value.parse::<usize>().ok());
    let (Some(start), Some(length)) = (start, length) else {
        return String::new();
    };
    let end = start.saturating_add(length).min(source_bytes.len());
    if start >= end {
        return String::new();
    }
    let mut snippet = String::from_utf8_lossy(&source_bytes[start..end]).to_string();
    if snippet.len() > MAX_SOURCE_SNIPPET_BYTES {
        snippet.truncate(MAX_SOURCE_SNIPPET_BYTES);
        snippet.push_str("\n// [truncated]");
    }
    snippet
}

struct AccessCollector<'a> {
    state_vars: &'a HashMap<i64, StateVar>,
    layout_by_label: &'a HashMap<&'a str, &'a StorageLayoutEntry>,
    function_signatures: &'a HashMap<i64, (String, String)>,
    reads: BTreeMap<String, StateAccess>,
    writes: BTreeMap<String, StateAccess>,
    internal_calls: BTreeSet<String>,
    external_calls: BTreeMap<String, ExternalCallSummary>,
    call_context_contract: String,
}

impl AccessCollector<'_> {
    fn visit(&mut self, node: &Value, write_context: bool, source_bytes: &[u8]) {
        if let Some(node_type) = node.get("nodeType").and_then(Value::as_str) {
            match node_type {
                "Identifier" | "MemberAccess" => {
                    if let Some(id) = node_id(node) {
                        if let Some(state_var) = self.state_vars.get(&id).cloned() {
                            self.record_state(&state_var, write_context);
                        }
                    }
                }
                "Assignment" => {
                    if let Some(lhs) = node.get("leftHandSide") {
                        self.visit(lhs, true, source_bytes);
                    }
                    if let Some(rhs) = node.get("rightHandSide") {
                        self.visit(rhs, false, source_bytes);
                    }
                    return;
                }
                "UnaryOperation" => {
                    let operator = node.get("operator").and_then(Value::as_str).unwrap_or("");
                    if matches!(operator, "++" | "--" | "delete") {
                        if let Some(operand) = node.get("subExpression") {
                            self.visit(operand, true, source_bytes);
                        }
                        return;
                    }
                }
                "FunctionCall" => {
                    self.record_call(node, source_bytes);
                }
                _ => {}
            }
        }
        if let Some(object) = node.as_object() {
            for (key, value) in object {
                if matches!(
                    key.as_str(),
                    "typeDescriptions"
                        | "src"
                        | "id"
                        | "referencedDeclaration"
                        | "argumentTypes"
                        | "overloadedDeclarations"
                ) {
                    continue;
                }
                if let Some(array) = value.as_array() {
                    for child in array {
                        self.visit(child, write_context, source_bytes);
                    }
                } else if value.is_object() {
                    self.visit(value, write_context, source_bytes);
                }
            }
        }
    }

    fn record_state(&mut self, state_var: &StateVar, write: bool) {
        let evidence = match self.layout_by_label.get(state_var.label.as_str()) {
            Some(entry) => format!(
                "compiler AST: state variable `{}` at slot {} offset {} type {}",
                state_var.label, entry.slot, entry.offset, entry.type_name
            ),
            None => format!(
                "compiler AST: state variable `{}` (type {})",
                state_var.label, state_var.type_name
            ),
        };
        let access = StateAccess {
            name: state_var.label.clone(),
            access_type: if write { "write" } else { "read" }.to_string(),
            evidence,
        };
        if write {
            self.writes.insert(state_var.label.clone(), access);
        } else {
            self.reads.insert(state_var.label.clone(), access);
        }
    }

    fn record_call(&mut self, node: &Value, _source_bytes: &[u8]) {
        let expression = node.get("expression");
        let referenced = node_id(node);
        if let Some(referenced) = referenced {
            if let Some((contract, signature)) = self.function_signatures.get(&referenced).cloned()
            {
                if contract == self.call_context_contract {
                    self.internal_calls.insert(signature);
                    return;
                }
            }
        }
        if let Some(expression) = expression {
            match expression.get("nodeType").and_then(Value::as_str) {
                Some("Identifier") => {
                    if let Some(referenced) = node_id(expression) {
                        if let Some((_, signature)) = self.function_signatures.get(&referenced) {
                            self.internal_calls.insert(signature.clone());
                        }
                    }
                }
                Some("MemberAccess") => {
                    let member = expression
                        .get("memberName")
                        .and_then(Value::as_str)
                        .unwrap_or("call");
                    let target = expression
                        .get("expression")
                        .and_then(|target| {
                            target
                                .get("typeDescriptions")
                                .and_then(|types| types.get("typeString"))
                                .and_then(Value::as_str)
                                .or_else(|| target.get("name").and_then(Value::as_str))
                        })
                        .unwrap_or("external")
                        .to_string();
                    let evidence = format!("compiler AST: external call .{member} on `{target}`");
                    self.external_calls
                        .entry(format!("{target}.{member}"))
                        .or_insert(ExternalCallSummary {
                            target,
                            call_type: member.to_string(),
                            evidence,
                        });
                }
                _ => {}
            }
        }
    }
}

fn inheritance(contract: &Value) -> Vec<String> {
    contract
        .get("baseContracts")
        .and_then(Value::as_array)
        .map(|bases| {
            bases
                .iter()
                .filter_map(|base| {
                    base.pointer("/baseName/name")
                        .and_then(Value::as_str)
                        .map(|name| name.rsplit('.').next().unwrap_or(name).to_string())
                        .or_else(|| {
                            base.pointer("/baseName/pathNode/name")
                                .and_then(Value::as_str)
                                .map(|name| name.rsplit('.').next().unwrap_or(name).to_string())
                        })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn node_id(node: &Value) -> Option<i64> {
    node.get("referencedDeclaration")
        .and_then(Value::as_i64)
        .or_else(|| node.get("id").and_then(Value::as_i64))
}

fn node_name(node: &Value) -> Option<&str> {
    node.get("name").and_then(Value::as_str)
}

fn load_source_bytes(
    project: &ProjectModel,
    project_files: &HashMap<String, &SourceFile>,
) -> HashMap<String, Vec<u8>> {
    let mut bytes = HashMap::new();
    let root = match project.root.canonicalize() {
        Ok(root) => root,
        Err(_) => return bytes,
    };
    for (key, source) in project_files {
        let Ok(metadata) = std::fs::symlink_metadata(&source.path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        let Ok(canonical) = source.path.canonicalize() else {
            continue;
        };
        if !canonical.starts_with(&root) {
            continue;
        }
        if metadata.len() > crate::satori::fsutil::MAX_INGEST_FILE_BYTES {
            continue;
        }
        if let Ok(content) = std::fs::read(&canonical) {
            bytes.insert(key.clone(), content);
        }
    }
    bytes
}

fn collect_artifact_paths(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if depth > MAX_AST_DEPTH || out.len() >= MAX_ARTIFACT_FILES {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            if matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("cache") | Some("broadcast")
            ) {
                continue;
            }
            collect_artifact_paths(&path, depth + 1, out)?;
        } else if metadata.is_file()
            && metadata.len() <= MAX_EXTERNAL_ARTIFACT_BYTES as u64
            && path.extension().and_then(|extension| extension.to_str()) == Some("json")
        {
            out.push(path);
        }
    }
    Ok(())
}

fn normalize_rel_path(value: &str) -> String {
    value
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::satori::error::SatoriResult;
    use crate::satori::types::{ProjectType, ProtocolType};

    fn sample_project(temp_root: &Path) -> SatoriResult<ProjectModel> {
        let src_dir = temp_root.join("src");
        let out_dir = temp_root.join("out/build-info");
        std::fs::create_dir_all(&src_dir)?;
        std::fs::create_dir_all(&out_dir)?;
        let source = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Base {
    uint256 internal baseValue;
    function baseOnly() internal view returns (uint256) { return baseValue; }
}

contract Vault is Base {
    mapping(address => uint256) public balances;
    uint256 public totalAssets;

    modifier onlyOwner() { _; }

    function deposit(uint256 assets) external payable onlyOwner returns (uint256 shares) {
        balances[msg.sender] += assets;
        totalAssets = totalAssets + assets;
        shares = baseOnly();
        return shares;
    }
}
"#;
        let source_path = src_dir.join("Vault.sol");
        std::fs::write(&source_path, source)?;
        let source_file = SourceFile {
            path: source_path.canonicalize()?,
            relative_path: PathBuf::from("src/Vault.sol"),
            language: "solidity".to_string(),
            content_hash: "hash".to_string(),
            bytes: source.len(),
            text: Some(source.to_string()),
        };
        // Minimal solc-like AST for the fixture above. The deposit function's
        // src offset covers the whole declaration.
        let deposit_start = source.find("    function deposit").unwrap();
        let deposit_len = source[deposit_start..]
            .find("\n    }\n")
            .map(|end| end + "\n    }".len())
            .unwrap_or(source.len() - deposit_start);
        let ast = serde_json::json!({
            "nodeType": "SourceUnit",
            "nodes": [{
                "nodeType": "ContractDefinition",
                "id": 100,
                "name": "Base",
                "contractKind": "contract",
                "baseContracts": [],
                "nodes": [
                    {"nodeType": "VariableDeclaration", "id": 101, "name": "baseValue", "stateVariable": true,
                     "typeDescriptions": {"typeString": "uint256"}},
                    {"nodeType": "FunctionDefinition", "id": 102, "name": "baseOnly", "kind": "function",
                     "visibility": "internal", "stateMutability": "view", "functionSelector": "",
                     "parameters": {"parameters": []}, "modifiers": [],
                     "src": "0:1:0",
                     "body": {"nodeType": "Block", "statements": []}}
                ]
            }, {
                "nodeType": "ContractDefinition",
                "id": 200,
                "name": "Vault",
                "contractKind": "contract",
                "baseContracts": [{"baseName": {"name": "Base"}}],
                "nodes": [
                    {"nodeType": "VariableDeclaration", "id": 201, "name": "balances", "stateVariable": true,
                     "typeDescriptions": {"typeString": "mapping(address => uint256)"}},
                    {"nodeType": "VariableDeclaration", "id": 202, "name": "totalAssets", "stateVariable": true,
                     "typeDescriptions": {"typeString": "uint256"}},
                    {"nodeType": "FunctionDefinition", "id": 210, "name": "deposit", "kind": "function",
                     "visibility": "external", "stateMutability": "payable", "functionSelector": "b6b55f25",
                     "parameters": {"parameters": [{
                         "name": "assets", "typeDescriptions": {"typeString": "uint256"},
                         "typeName": {"nodeType": "ElementaryTypeName", "name": "uint256"}
                     }]},
                     "modifiers": [{"modifierName": {"name": "onlyOwner"}}],
                     "src": format!("{}:{}:0", deposit_start, deposit_len),
                     "body": {"nodeType": "Block", "statements": [
                         {"nodeType": "ExpressionStatement", "expression": {
                             "nodeType": "Assignment", "operator": "+=",
                             "leftHandSide": {"nodeType": "IndexAccess", "baseExpression":
                                 {"nodeType": "Identifier", "referencedDeclaration": 201, "name": "balances"}},
                             "rightHandSide": {"nodeType": "Identifier", "name": "assets"}
                         }},
                         {"nodeType": "ExpressionStatement", "expression": {
                             "nodeType": "Assignment", "operator": "=",
                             "leftHandSide": {"nodeType": "Identifier", "referencedDeclaration": 202, "name": "totalAssets"},
                             "rightHandSide": {"nodeType": "Identifier", "referencedDeclaration": 202, "name": "totalAssets"}
                         }},
                         {"nodeType": "ExpressionStatement", "expression": {
                             "nodeType": "Assignment", "operator": "=",
                             "leftHandSide": {"nodeType": "Identifier", "name": "shares"},
                             "rightHandSide": {"nodeType": "FunctionCall", "expression":
                                 {"nodeType": "Identifier", "referencedDeclaration": 102, "name": "baseOnly"},
                                 "arguments": []}
                         }}
                     ]}
                    }
                ]
            }]
        });
        let build_info = serde_json::json!({
            "input": {"sources": {"src/Vault.sol": {"content": source}}},
            "output": {
                "sources": {"src/Vault.sol": {"id": 0, "ast": ast}},
                "contracts": {"src/Vault.sol": {"Vault": {
                    "storageLayout": {"storage": [
                        {"label": "balances", "slot": "0", "offset": 0, "type": "t_mapping(t_address,t_uint256)"},
                        {"label": "totalAssets", "slot": "1", "offset": 0, "type": "t_uint256"}
                    ]}
                }}}
            }
        });
        std::fs::write(
            out_dir.join("build-info.json"),
            serde_json::to_vec_pretty(&build_info)?,
        )?;
        Ok(ProjectModel {
            root: temp_root.canonicalize()?,
            project_type: ProjectType::Foundry,
            source_files: vec![source_file],
            test_files: Vec::new(),
            docs: Vec::new(),
            foundry_toml: Some(temp_root.join("foundry.toml")),
            hardhat_config: None,
            package_json: None,
            remappings: None,
            detected_protocols: vec![ProtocolType::Unknown],
        })
    }

    #[test]
    fn compiler_ast_supplies_full_body_calls_storage_layout_and_inheritance() -> SatoriResult<()> {
        let root = std::env::temp_dir().join(format!(
            "satori-foundry-ast-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&root)?;
        let project = sample_project(&root)?;
        let ingested = ingest_foundry_ast(&project);
        assert_eq!(ingested.artifacts_parsed, 1);
        assert!(ingested
            .covered_files
            .contains(&PathBuf::from("src/Vault.sol")));
        let vault = ingested
            .contracts
            .iter()
            .find(|contract| contract.name == "Vault")
            .expect("Vault contract");
        assert_eq!(vault.inheritance, vec!["Base".to_string()]);
        assert_eq!(vault.storage_layout.len(), 2);
        assert_eq!(vault.storage_layout[1].label, "totalAssets");
        assert_eq!(vault.storage_layout[1].slot, "1");
        let deposit = ingested
            .functions
            .iter()
            .find(|function| function.name == "deposit")
            .expect("deposit function");
        assert_eq!(deposit.visibility, "external");
        assert_eq!(deposit.mutability, "payable");
        assert_eq!(deposit.modifiers, vec!["onlyOwner".to_string()]);
        assert_eq!(deposit.selector.as_deref(), Some("0xb6b55f25"));
        assert!(deposit
            .source_snippet
            .contains("totalAssets = totalAssets + assets;"));
        assert!(deposit
            .source_snippet
            .contains("balances[msg.sender] += assets;"));
        assert!(deposit
            .writes
            .iter()
            .any(|access| access.name == "balances" && access.evidence.contains("slot 0")));
        assert!(deposit
            .writes
            .iter()
            .any(|access| access.name == "totalAssets" && access.evidence.contains("slot 1")));
        assert!(deposit
            .internal_calls
            .iter()
            .any(|call| call == "baseOnly()"));
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }
}
