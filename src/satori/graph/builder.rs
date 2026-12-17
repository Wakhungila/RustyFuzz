use crate::satori::error::SatoriResult;
use crate::satori::fsutil::write_json_in_run;
use crate::satori::types::{GraphEdge, GraphNode, ProjectModel, SatoriGraph, StaticAnalysisBundle};
use std::collections::BTreeMap;
use std::path::Path;

pub fn build_graph(
    project: &ProjectModel,
    analysis: &StaticAnalysisBundle,
    run_dir: &Path,
) -> SatoriResult<SatoriGraph> {
    let mut graph = SatoriGraph::default();
    for file in &project.source_files {
        graph.nodes.push(GraphNode {
            id: format!("file:{}", file.relative_path.display()),
            kind: "SourceFile".to_string(),
            label: file.relative_path.display().to_string(),
            metadata: BTreeMap::from([("language".to_string(), file.language.clone())]),
        });
    }
    for contract in &analysis.contracts {
        let mut metadata = BTreeMap::new();
        if !contract.inheritance.is_empty() {
            metadata.insert("inheritance".to_string(), contract.inheritance.join(","));
        }
        if !contract.storage_layout.is_empty() {
            let layout = contract
                .storage_layout
                .iter()
                .map(|entry| {
                    format!(
                        "{}@{}+{}:{}",
                        entry.label, entry.slot, entry.offset, entry.type_name
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            metadata.insert("storage_layout".to_string(), layout);
        }
        graph.nodes.push(GraphNode {
            id: format!("contract:{}", contract.name),
            kind: "Contract".to_string(),
            label: contract.name.clone(),
            metadata,
        });
        graph.edges.push(GraphEdge {
            from: format!("file:{}", contract.file.display()),
            to: format!("contract:{}", contract.name),
            kind: "DEFINES".to_string(),
            evidence: "source extraction".to_string(),
        });
        for base in &contract.inheritance {
            graph.edges.push(GraphEdge {
                from: format!("contract:{}", contract.name),
                to: format!("contract:{}", base),
                kind: "INHERITS".to_string(),
                evidence: "compiler AST base contract".to_string(),
            });
        }
        for entry in &contract.storage_layout {
            graph.nodes.push(GraphNode {
                id: format!("storage:{}:{}", contract.name, entry.label),
                kind: "StorageSlot".to_string(),
                label: format!("{}@{}", entry.label, entry.slot),
                metadata: BTreeMap::from([
                    ("contract".to_string(), contract.name.clone()),
                    ("slot".to_string(), entry.slot.clone()),
                    ("offset".to_string(), entry.offset.to_string()),
                    ("type".to_string(), entry.type_name.clone()),
                ]),
            });
            graph.edges.push(GraphEdge {
                from: format!("contract:{}", contract.name),
                to: format!("storage:{}:{}", contract.name, entry.label),
                kind: "STORES".to_string(),
                evidence: "compiler storage layout".to_string(),
            });
        }
    }
    for function in &analysis.functions {
        let mut metadata = BTreeMap::from([(
            "criticality".to_string(),
            format!("{:.3}", function.criticality_score),
        )]);
        if !function.modifiers.is_empty() {
            metadata.insert("modifiers".to_string(), function.modifiers.join(","));
        }
        graph.nodes.push(GraphNode {
            id: format!("function:{}", function.id),
            kind: "Function".to_string(),
            label: function.signature.clone(),
            metadata,
        });
        graph.edges.push(GraphEdge {
            from: format!("contract:{}", function.contract),
            to: format!("function:{}", function.id),
            kind: "DEFINES".to_string(),
            evidence: "source extraction".to_string(),
        });
        for call in &function.internal_calls {
            graph.edges.push(GraphEdge {
                from: format!("function:{}", function.id),
                to: format!("function:{}::{}", function.contract, call),
                kind: "CALLS_INTERNAL".to_string(),
                evidence: "compiler AST call reference".to_string(),
            });
        }
        for access in &function.reads {
            graph.edges.push(GraphEdge {
                from: format!("function:{}", function.id),
                to: format!("storage:{}:{}", function.contract, access.name),
                kind: "READS".to_string(),
                evidence: access.evidence.clone(),
            });
        }
        for access in &function.writes {
            graph.edges.push(GraphEdge {
                from: format!("function:{}", function.id),
                to: format!("storage:{}:{}", function.contract, access.name),
                kind: "WRITES".to_string(),
                evidence: access.evidence.clone(),
            });
        }
        for signal in &function.detector_signals {
            let node_id = format!("signal:{}:{}", signal.detector, function.id);
            if !graph.nodes.iter().any(|node| node.id == node_id) {
                graph.nodes.push(GraphNode {
                    id: node_id.clone(),
                    kind: "DetectorSignal".to_string(),
                    label: signal.detector.clone(),
                    metadata: BTreeMap::from([
                        ("tag".to_string(), signal.tag.clone()),
                        (
                            "confidence".to_string(),
                            format!("{:.2}", signal.confidence),
                        ),
                    ]),
                });
            }
            let kind = match signal.tag.as_str() {
                "token-transfer" => "TRANSFERS_TOKEN",
                "oracle-read" => "USES_ORACLE",
                "access-control" => "CHECKS_ROLE",
                "low-level-call" => "CAN_REENTER",
                "reentrancy" => "REENTRANCY_RISK",
                "upgradeability-init" => "UPGRADE_SURFACE",
                _ => "DEPENDS_ON",
            };
            graph.edges.push(GraphEdge {
                from: format!("function:{}", function.id),
                to: node_id,
                kind: kind.to_string(),
                evidence: signal.evidence.clone(),
            });
        }
    }
    for (index, finding) in analysis.external_findings.iter().enumerate() {
        let node_id = format!("external-finding:{}:{}:{index}", finding.tool, finding.rule);
        let mut metadata = BTreeMap::from([
            ("tool".to_string(), finding.tool.clone()),
            ("rule".to_string(), finding.rule.clone()),
            ("severity".to_string(), finding.severity.clone()),
            ("confidence".to_string(), finding.confidence.clone()),
            ("description".to_string(), finding.description.clone()),
        ]);
        if let Some(contract) = &finding.contract {
            metadata.insert("contract".to_string(), contract.clone());
        }
        if let Some(function) = &finding.function {
            metadata.insert("function".to_string(), function.clone());
        }
        if let Some(file) = &finding.file {
            metadata.insert("file".to_string(), file.clone());
        }
        if let Some(line) = finding.line {
            metadata.insert("line".to_string(), line.to_string());
        }
        graph.nodes.push(GraphNode {
            id: node_id.clone(),
            kind: "ExternalFinding".to_string(),
            label: format!("{}: {}", finding.tool, finding.rule),
            metadata,
        });
        let from = matching_function_node(analysis, finding)
            .or_else(|| {
                finding
                    .contract
                    .as_ref()
                    .map(|contract| format!("contract:{contract}"))
            })
            .or_else(|| finding.file.as_ref().map(|file| format!("file:{file}")))
            .unwrap_or_else(|| "contract:UnknownContract".to_string());
        graph.edges.push(GraphEdge {
            from,
            to: node_id,
            kind: "FLAGGED_BY".to_string(),
            evidence: format!("{} [{}] {}", finding.tool, finding.severity, finding.rule),
        });
    }
    write_json_in_run(run_dir, Path::new("graph.json"), &graph)?;
    Ok(graph)
}

fn matching_function_node(
    analysis: &StaticAnalysisBundle,
    finding: &crate::satori::types::ExternalFinding,
) -> Option<String> {
    analysis
        .functions
        .iter()
        .find(|function| {
            let contract_matches = finding
                .contract
                .as_ref()
                .is_none_or(|contract| contract.eq_ignore_ascii_case(&function.contract));
            let function_matches = finding.function.as_ref().is_none_or(|name| {
                function.name.eq_ignore_ascii_case(
                    name.split('(')
                        .next()
                        .unwrap_or(name)
                        .trim_end_matches("()"),
                )
            });
            let file_matches = finding.file.as_ref().is_none_or(|file| {
                let file = file.replace('\\', "/");
                let function_file = function.file.to_string_lossy().replace('\\', "/");
                file.ends_with(&function_file) || function_file.ends_with(&file)
            });
            contract_matches && function_matches && file_matches
        })
        .map(|function| format!("function:{}", function.id))
}
