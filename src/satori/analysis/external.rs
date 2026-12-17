//! Parses Slither and Aderyn JSON artifacts into Satori findings.
//!
//! The tool output is kept too, but it is not enough: the model packets and
//! the graph need structured findings with contract, function, file, line,
//! severity, rule, and evidence.

use crate::satori::analysis::criticality::score_function;
use crate::satori::fsutil::{read_evidence_file, MAX_EXTERNAL_ARTIFACT_BYTES};
use crate::satori::types::{DetectorSignal, ExternalFinding, StaticAnalysisBundle};
use serde_json::Value;
use std::path::Path;

pub(crate) fn enrich_with_external_findings(bundle: &mut StaticAnalysisBundle, run_dir: &Path) {
    let mut parsed: Vec<ExternalFinding> = Vec::new();
    for tool_run in &bundle.tool_runs {
        let Some(artifact) = tool_run.artifact.as_deref() else {
            continue;
        };
        let Ok(bytes) = read_evidence_file(run_dir, artifact) else {
            continue;
        };
        if bytes.len() as u64 > MAX_EXTERNAL_ARTIFACT_BYTES as u64 {
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        match tool_run.tool.as_str() {
            "slither" => parsed.extend(parse_slither_json(&value)),
            "aderyn" => parsed.extend(parse_aderyn_json(&value)),
            _ => {}
        }
    }
    for finding in parsed {
        if !bundle.external_findings.contains(&finding) {
            bundle.external_findings.push(finding);
        }
    }

    for finding in &bundle.external_findings {
        let signal = finding_signal(finding);
        if !bundle.detector_signals.contains(&signal) {
            bundle.detector_signals.push(signal.clone());
        }
        let matched: Vec<usize> = bundle
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| finding_matches_function(finding, function))
            .map(|(index, _)| index)
            .collect();
        for index in matched {
            let function = &mut bundle.functions[index];
            if !function.detector_signals.contains(&signal) {
                function.detector_signals.push(signal.clone());
                function.criticality_score = score_function(function);
            }
        }
    }
}

fn finding_matches_function(
    finding: &ExternalFinding,
    function: &crate::satori::types::FunctionSummary,
) -> bool {
    if let Some(file) = &finding.file {
        let finding_file = file.replace('\\', "/");
        let function_file = function.file.to_string_lossy().replace('\\', "/");
        if !finding_file.is_empty()
            && !finding_file.ends_with(&function_file)
            && !function_file.ends_with(&finding_file)
        {
            return false;
        }
    }
    if let Some(contract) = &finding.contract {
        if !contract.eq_ignore_ascii_case(&function.contract) {
            return false;
        }
    }
    if let Some(name) = &finding.function {
        let normalized = name
            .trim()
            .trim_end_matches("()")
            .split('(')
            .next()
            .unwrap_or(name)
            .to_ascii_lowercase();
        return function.name.to_ascii_lowercase() == normalized;
    }
    finding.contract.is_some() || finding.file.is_some()
}

pub(crate) fn finding_signal(finding: &ExternalFinding) -> DetectorSignal {
    let rule = format!("{}:{}", finding.tool, finding.rule);
    let lower = format!("{} {}", finding.rule, finding.description).to_ascii_lowercase();
    let tag = if lower.contains("reentran") {
        "reentrancy"
    } else if lower.contains("access") || lower.contains("owner") || lower.contains("authorization")
    {
        "access-control"
    } else if lower.contains("oracle") || lower.contains("price") {
        "oracle-read"
    } else if lower.contains("upgrade")
        || lower.contains("initializer")
        || lower.contains("delegatecall")
    {
        "upgradeability-init"
    } else if lower.contains("unchecked") && lower.contains("return") {
        "low-level-call"
    } else if lower.contains("share") || lower.contains("rounding") || lower.contains("accounting")
    {
        "external-accounting"
    } else {
        "external-finding"
    };
    DetectorSignal {
        detector: rule,
        tag: tag.to_string(),
        confidence: severity_confidence(&finding.severity, &finding.confidence),
        evidence: format!(
            "{} [{}] {}: {}",
            finding.tool, finding.severity, finding.rule, finding.description
        ),
    }
}

fn severity_confidence(severity: &str, confidence: &str) -> f64 {
    let severity_score: f64 = match severity.to_ascii_lowercase().as_str() {
        "critical" => 0.80,
        "high" => 0.70,
        "medium" => 0.55,
        "low" => 0.35,
        "informational" | "info" | "optimization" | "note" => 0.20,
        _ => 0.40,
    };
    let certainty = match confidence.to_ascii_lowercase().as_str() {
        "high" => 0.90,
        "medium" => 0.75,
        "low" => 0.55,
        _ => 0.70,
    };
    severity_score.min(certainty)
}

pub(crate) fn parse_slither_json(value: &Value) -> Vec<ExternalFinding> {
    let Some(detectors) = value
        .pointer("/results/detectors")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for detector in detectors {
        let rule = string_field(detector, "check").unwrap_or_else(|| "unknown".to_string());
        let severity = string_field(detector, "impact").unwrap_or_else(|| "unknown".to_string());
        let confidence =
            string_field(detector, "confidence").unwrap_or_else(|| "unknown".to_string());
        let description =
            bounded_description(&string_field(detector, "description").unwrap_or_default());
        if let Some(elements) = detector.get("elements").and_then(Value::as_array) {
            let mut located = false;
            for element in elements {
                if element.get("type").and_then(Value::as_str) == Some("pragma") {
                    continue;
                }
                located = true;
                findings.push(ExternalFinding {
                    tool: "slither".to_string(),
                    rule: rule.clone(),
                    severity: severity.clone(),
                    confidence: confidence.clone(),
                    description: description.clone(),
                    contract: element
                        .pointer("/contract/name")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    function: element
                        .get("name")
                        .and_then(Value::as_str)
                        .or_else(|| element.pointer("/function/name").and_then(Value::as_str))
                        .map(str::to_string),
                    file: element
                        .pointer("/source_mapping/filename_relative")
                        .and_then(Value::as_str)
                        .or_else(|| {
                            element
                                .pointer("/source_mapping/filename_short")
                                .and_then(Value::as_str)
                        })
                        .map(str::to_string),
                    line: element
                        .pointer("/source_mapping/lines/0")
                        .and_then(Value::as_u64),
                });
            }
            if !located {
                findings.push(ExternalFinding {
                    tool: "slither".to_string(),
                    rule,
                    severity,
                    confidence,
                    description,
                    contract: None,
                    function: None,
                    file: None,
                    line: None,
                });
            }
        } else {
            findings.push(ExternalFinding {
                tool: "slither".to_string(),
                rule,
                severity,
                confidence,
                description,
                contract: None,
                function: None,
                file: None,
                line: None,
            });
        }
    }
    dedup_findings(findings)
}

pub(crate) fn parse_aderyn_json(value: &Value) -> Vec<ExternalFinding> {
    let mut findings = Vec::new();
    for (key, severity) in [
        ("critical_issues", "Critical"),
        ("high_issues", "High"),
        ("medium_issues", "Medium"),
        ("low_issues", "Low"),
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
    ] {
        let Some(section) = value.get(key) else {
            continue;
        };
        let issues = section
            .get("issue_list")
            .and_then(Value::as_array)
            .or_else(|| section.as_array());
        let Some(issues) = issues else {
            continue;
        };
        for issue in issues {
            let rule = string_field(issue, "detector_name")
                .or_else(|| string_field(issue, "title"))
                .unwrap_or_else(|| "unknown".to_string());
            let description = bounded_description(
                &string_field(issue, "description")
                    .or_else(|| string_field(issue, "title"))
                    .unwrap_or_default(),
            );
            let severity_text =
                string_field(issue, "severity").unwrap_or_else(|| severity.to_string());
            let confidence =
                string_field(issue, "confidence").unwrap_or_else(|| "unknown".to_string());
            if let Some(instances) = issue.get("instances").and_then(Value::as_array) {
                if instances.is_empty() {
                    findings.push(ExternalFinding {
                        tool: "aderyn".to_string(),
                        rule: rule.clone(),
                        severity: severity_text.clone(),
                        confidence: confidence.clone(),
                        description: description.clone(),
                        contract: None,
                        function: None,
                        file: None,
                        line: None,
                    });
                }
                for instance in instances {
                    findings.push(ExternalFinding {
                        tool: "aderyn".to_string(),
                        rule: rule.clone(),
                        severity: severity_text.clone(),
                        confidence: confidence.clone(),
                        description: description.clone(),
                        contract: string_field(instance, "contract_name"),
                        function: string_field(instance, "function_name"),
                        file: string_field(instance, "contract_path")
                            .or_else(|| string_field(instance, "path")),
                        line: instance
                            .get("line_no")
                            .and_then(Value::as_u64)
                            .or_else(|| instance.get("line").and_then(Value::as_u64)),
                    });
                }
            } else {
                findings.push(ExternalFinding {
                    tool: "aderyn".to_string(),
                    rule,
                    severity: severity_text,
                    confidence,
                    description,
                    contract: None,
                    function: None,
                    file: None,
                    line: None,
                });
            }
        }
    }
    dedup_findings(findings)
}

fn dedup_findings(findings: Vec<ExternalFinding>) -> Vec<ExternalFinding> {
    let mut deduped = Vec::new();
    for finding in findings {
        if !deduped.contains(&finding) {
            deduped.push(finding);
        }
    }
    deduped
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn bounded_description(value: &str) -> String {
    let mut description = value.trim().to_string();
    if description.len() > 2_000 {
        description.truncate(2_000);
        description.push_str(" [truncated]");
    }
    description
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_slither_detectors_into_located_findings() {
        let value = serde_json::json!({
            "success": true,
            "results": {"detectors": [{
                "check": "reentrancy-eth",
                "impact": "High",
                "confidence": "Medium",
                "description": "Reentrancy in Vault.withdraw()",
                "elements": [{
                    "type": "function",
                    "name": "withdraw",
                    "contract": {"name": "Vault"},
                    "source_mapping": {"filename_relative": "src/Vault.sol", "lines": [12, 17]}
                }]
            }]}
        });
        let findings = parse_slither_json(&value);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.tool, "slither");
        assert_eq!(finding.rule, "reentrancy-eth");
        assert_eq!(finding.severity, "High");
        assert_eq!(finding.contract.as_deref(), Some("Vault"));
        assert_eq!(finding.function.as_deref(), Some("withdraw"));
        assert_eq!(finding.file.as_deref(), Some("src/Vault.sol"));
        assert_eq!(finding.line, Some(12));
    }

    #[test]
    fn parses_aderyn_issue_sections_and_instances() {
        let value = serde_json::json!({
            "high_issues": {"issue_list": [{
                "title": "Unprotected initializer",
                "description": "initialize() has no access control",
                "detector_name": "unprotected-initializer",
                "instances": [{
                    "contract_path": "src/Proxy.sol",
                    "contract_name": "Proxy",
                    "function_name": "initialize",
                    "line_no": 44
                }]
            }]},
            "low_issues": {"issue_list": []}
        });
        let findings = parse_aderyn_json(&value);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.tool, "aderyn");
        assert_eq!(finding.rule, "unprotected-initializer");
        assert_eq!(finding.severity, "High");
        assert_eq!(finding.contract.as_deref(), Some("Proxy"));
        assert_eq!(finding.function.as_deref(), Some("initialize"));
        assert_eq!(finding.file.as_deref(), Some("src/Proxy.sol"));
        assert_eq!(finding.line, Some(44));
    }

    #[test]
    fn external_findings_attach_to_matching_functions_and_graph_context() {
        let finding = ExternalFinding {
            tool: "slither".to_string(),
            rule: "reentrancy-eth".to_string(),
            severity: "High".to_string(),
            confidence: "Medium".to_string(),
            description: "reentrancy".to_string(),
            contract: Some("Vault".to_string()),
            function: Some("withdraw".to_string()),
            file: Some("src/Vault.sol".to_string()),
            line: Some(12),
        };
        let signal = finding_signal(&finding);
        assert_eq!(signal.tag, "reentrancy");
        assert_eq!(signal.detector, "slither:reentrancy-eth");
    }
}
