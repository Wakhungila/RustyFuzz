use crate::satori::types::{EconomicImpact, SatoriReport, ValidationStatus, ValidationVerdict};
use revm::primitives::U256;

pub fn render_markdown(report: &SatoriReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Satori Report {}\n\n", md_code(&report.run_id)));
    out.push_str("## Repository Summary\n\n");
    out.push_str(&md_block(&report.project_summary));
    out.push_str("\n\n## Tool Status\n\n");
    for tool in &report.tool_status {
        out.push_str(&format!(
            "- command={} available={}, success={} stderr={}\n",
            md_code(&tool.command),
            tool.available,
            tool.success,
            md_code(&tool.stderr_snippet)
        ));
    }
    out.push_str("\n## Protocol Model\n\n");
    out.push_str(&format!(
        "- Types: {:?}\n- Confidence: {:.2}\n",
        report.protocol_model.protocol_types, report.protocol_model.confidence
    ));
    out.push_str(&md_block(&report.protocol_model.explanation));
    out.push_str("\n## Critical Functions Analyzed\n\n");
    for function in &report.critical_functions {
        out.push_str(&format!(
            "- id={} score={:.2} file={}\n",
            md_code(&function.id),
            function.criticality_score,
            md_code(&function.file.display().to_string())
        ));
    }
    out.push_str("\n## External Analyzer Findings\n\n");
    if report.external_findings.is_empty() {
        out.push_str("No Slither or Aderyn findings were parsed.\n");
    }
    for finding in &report.external_findings {
        out.push_str(&format!(
            "- tool={} rule={} severity={} contract={} function={} file={} line={}\n",
            md_code(&finding.tool),
            md_code(&finding.rule),
            md_code(&finding.severity),
            md_code(finding.contract.as_deref().unwrap_or("unknown")),
            md_code(finding.function.as_deref().unwrap_or("unknown")),
            md_code(finding.file.as_deref().unwrap_or("unknown")),
            finding
                .line
                .map(|line| line.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
        ));
    }
    out.push_str("\n## Hypotheses Generated\n\n");
    for hypothesis in &report.hypotheses {
        out.push_str(&format!(
            "- id={} bug_class={} confidence_before_validation={:.2}\n",
            md_code(&hypothesis.id),
            md_code(&hypothesis.bug_class),
            hypothesis.confidence_before_validation
        ));
        out.push_str(&format!("{}\n", md_block(&hypothesis.title)));
    }
    out.push_str("\n## Rejected Hypotheses\n\n");
    for rejected in &report.rejected_hypotheses {
        out.push_str(&format!("{}\n", md_block(rejected)));
    }
    out.push_str("\n## RustyFuzz Jobs Generated\n\n");
    for job in &report.jobs {
        out.push_str(&format!(
            "- id={} objective={}\n",
            md_code(&job.job_id),
            md_code(&job.objective)
        ));
    }
    out.push_str("\n## Foundry PoCs Generated\n\n");
    for poc in &report.foundry_pocs {
        out.push_str(&format!(
            "- path={} generated={}\n",
            md_code(&poc.path.display().to_string()),
            poc.generated
        ));
    }
    out.push_str("\n## Validation Verdicts\n\n");
    for verdict in &report.validation_verdicts {
        out.push_str(&format!(
            "- id={} status={:?} proof={:?} reason={}\n",
            md_code(&verdict.hypothesis_id),
            verdict.status,
            verdict.proof_status,
            md_code(&verdict.reason)
        ));
    }
    out.push_str("\n## Validated Findings (Ranked by Economic Impact)\n\n");
    let validated = ranked_by_economic_impact(
        report
            .validation_verdicts
            .iter()
            .filter(|verdict| is_validated(&verdict.status)),
    );
    if validated.is_empty() {
        out.push_str("No validated findings. Hypotheses remain unconfirmed until local replay/test evidence exists.\n");
    } else {
        for verdict in &validated {
            out.push_str(&format!(
                "- id={} status={:?} confidence_after_validation={:.2} economic_impact=[{}]\n",
                md_code(&verdict.hypothesis_id),
                verdict.status,
                verdict.confidence_after_validation,
                format_economic_impact(&verdict.economic_impact)
            ));
        }
    }
    out.push_str("\n## Plausible But Unvalidated Items (Ranked by Economic Impact)\n\n");
    let unvalidated = ranked_by_economic_impact(
        report
            .validation_verdicts
            .iter()
            .filter(|verdict| !is_validated(&verdict.status)),
    );
    if unvalidated.is_empty() {
        out.push_str("None.\n");
    } else {
        for verdict in &unvalidated {
            out.push_str(&format!(
                "- id={} status={:?} economic_impact=[{}]\n",
                md_code(&verdict.hypothesis_id),
                verdict.status,
                format_economic_impact(&verdict.economic_impact)
            ));
        }
    }
    out.push_str("\n## Budget / Call Summary\n\n");
    out.push_str(&format!(
        "- model_calls={}\n- cached_model_hits={}\n- approximate_input_tokens={}\n- approximate_output_tokens={}\n",
        report.budget.model_calls,
        report.budget.cached_model_hits,
        report.budget.approximate_input_tokens,
        report.budget.approximate_output_tokens
    ));
    out.push_str("\n## Next Recommended Manual Steps\n\n");
    for step in &report.next_steps {
        out.push_str(&format!("{}\n", md_block(step)));
    }
    out
}

fn is_validated(status: &ValidationStatus) -> bool {
    matches!(
        status,
        ValidationStatus::ValidatedLocal
            | ValidationStatus::ValidatedMinimized
            | ValidationStatus::ValidatedEconomicImpact
    )
}

/// Ranks verdicts by economic magnitude, highest first, stable on ties (so
/// callers that already group validated-before-unvalidated keep that tier
/// ordering and only reorder within each tier). This is the item-6 "rank by
/// economic impact, not just validated/unvalidated status" fix: previously
/// every section here either rendered in raw insertion order or, for
/// validated findings, rendered nothing but a count.
fn ranked_by_economic_impact<'a>(
    verdicts: impl Iterator<Item = &'a ValidationVerdict>,
) -> Vec<&'a ValidationVerdict> {
    let mut ranked: Vec<&ValidationVerdict> = verdicts.collect();
    ranked.sort_by(|left, right| {
        estimated_profit_wei(&right.economic_impact)
            .cmp(&estimated_profit_wei(&left.economic_impact))
    });
    ranked
}

/// Parses the decimal `U256` that `economic_impact_from_delta`
/// (`src/satori/validation/rustyfuzz_runner.rs`) embeds in
/// `EconomicImpact::protocol_delta` as `"estimated_profit=<wei>"`. `U256`
/// rather than a signed/float type because `estimated_profit` is always
/// non-negative and can be far larger than fits in `i128`/`f64` without
/// losing precision -- this is the one magnitude on `EconomicImpact` that
/// can't cancel itself out the way attacker/victim deltas can when a value
/// is moved internally between accounts the fuzzer doesn't attribute to
/// either side. Missing or unparseable impact data ranks as zero, which
/// sorts an un-evidenced finding below any finding with a real number
/// attached rather than crashing or silently reordering by insertion order.
fn estimated_profit_wei(impact: &Option<EconomicImpact>) -> U256 {
    impact
        .as_ref()
        .and_then(|impact| impact.protocol_delta.as_deref())
        .and_then(|value| value.strip_prefix("estimated_profit="))
        .and_then(|digits| U256::from_str_radix(digits, 10).ok())
        .unwrap_or_default()
}

fn format_economic_impact(impact: &Option<EconomicImpact>) -> String {
    match impact {
        None => "none".to_string(),
        Some(impact) => format!(
            "type={} attacker_delta={} victim_delta={} {}",
            impact.impact_type,
            impact.attacker_delta.as_deref().unwrap_or("unknown"),
            impact.victim_delta.as_deref().unwrap_or("unknown"),
            impact
                .protocol_delta
                .as_deref()
                .unwrap_or("estimated_profit=unknown")
        ),
    }
}

fn md_code(value: &str) -> String {
    let delimiter = markdown_delimiter(value);
    let value = value.replace('\r', "&#13;").replace('\n', "&#10;");
    format!("{delimiter} {value} {delimiter}")
}

fn md_block(value: &str) -> String {
    let delimiter = markdown_delimiter(value);
    format!("{delimiter}\n{value}\n{delimiter}")
}

fn markdown_delimiter(value: &str) -> String {
    let mut longest = 0usize;
    let mut current = 0usize;
    for character in value.chars() {
        if character == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    "`".repeat(longest.max(2) + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::satori::types::{BudgetReport, ProtocolModel, SatoriReport};

    #[test]
    fn report_generation_writes_expected_sections() {
        let report = SatoriReport {
            run_id: "r".to_string(),
            project_summary: "summary".to_string(),
            tool_status: Vec::new(),
            protocol_model: ProtocolModel::default(),
            critical_functions: Vec::new(),
            hypotheses: Vec::new(),
            rejected_hypotheses: Vec::new(),
            jobs: Vec::new(),
            foundry_pocs: Vec::new(),
            validation_verdicts: Vec::new(),
            external_findings: Vec::new(),
            budget: BudgetReport::default(),
            next_steps: vec!["bind targets".to_string()],
        };
        let md = render_markdown(&report);
        assert!(md.contains("Validated Findings (Ranked by Economic Impact)"));
        assert!(md.contains("Budget / Call Summary"));
    }

    fn verdict(
        id: &str,
        status: ValidationStatus,
        estimated_profit: Option<&str>,
    ) -> ValidationVerdict {
        ValidationVerdict {
            hypothesis_id: id.to_string(),
            job_id: None,
            status,
            proof_status: crate::satori::types::ProofStatus::HeuristicOnly,
            reason: "test".to_string(),
            artifacts: Vec::new(),
            economic_impact: estimated_profit.map(|profit| EconomicImpact {
                impact_type: "economic_delta".to_string(),
                attacker_delta: Some("100".to_string()),
                victim_delta: Some("-100".to_string()),
                protocol_delta: Some(format!("estimated_profit={profit}")),
                evidence: Vec::new(),
            }),
            confidence_after_validation: 0.5,
        }
    }

    #[test]
    fn validated_findings_are_ranked_by_descending_economic_impact() {
        let report = SatoriReport {
            run_id: "r".to_string(),
            project_summary: "summary".to_string(),
            tool_status: Vec::new(),
            protocol_model: ProtocolModel::default(),
            critical_functions: Vec::new(),
            hypotheses: Vec::new(),
            rejected_hypotheses: Vec::new(),
            jobs: Vec::new(),
            foundry_pocs: Vec::new(),
            validation_verdicts: vec![
                verdict("small", ValidationStatus::ValidatedLocal, Some("100")),
                verdict(
                    "huge",
                    ValidationStatus::ValidatedMinimized,
                    Some("999999999999999999999999"),
                ),
                verdict("no-impact-data", ValidationStatus::ValidatedLocal, None),
                verdict(
                    "medium",
                    ValidationStatus::ValidatedEconomicImpact,
                    Some("500"),
                ),
            ],
            external_findings: Vec::new(),
            budget: BudgetReport::default(),
            next_steps: Vec::new(),
        };
        let md = render_markdown(&report);
        let section_start = md
            .find("## Validated Findings (Ranked by Economic Impact)")
            .unwrap();
        let section_end = md.find("## Plausible But Unvalidated Items").unwrap();
        let section = &md[section_start..section_end];
        let huge_pos = section.find("id=``` huge ```").unwrap();
        let medium_pos = section.find("id=``` medium ```").unwrap();
        let small_pos = section.find("id=``` small ```").unwrap();
        let no_impact_pos = section.find("id=``` no-impact-data ```").unwrap();
        assert!(huge_pos < medium_pos, "{section}");
        assert!(medium_pos < small_pos, "{section}");
        assert!(small_pos < no_impact_pos, "{section}");
    }

    #[test]
    fn unvalidated_items_are_ranked_by_descending_economic_impact_too() {
        let report = SatoriReport {
            run_id: "r".to_string(),
            project_summary: "summary".to_string(),
            tool_status: Vec::new(),
            protocol_model: ProtocolModel::default(),
            critical_functions: Vec::new(),
            hypotheses: Vec::new(),
            rejected_hypotheses: Vec::new(),
            jobs: Vec::new(),
            foundry_pocs: Vec::new(),
            validation_verdicts: vec![
                verdict("quiet", ValidationStatus::PlausibleUnvalidated, Some("10")),
                verdict("loud", ValidationStatus::RustyFuzzSignal, Some("5000")),
            ],
            external_findings: Vec::new(),
            budget: BudgetReport::default(),
            next_steps: Vec::new(),
        };
        let md = render_markdown(&report);
        let section_start = md.find("## Plausible But Unvalidated Items").unwrap();
        let section_end = md.find("## Budget / Call Summary").unwrap();
        let section = &md[section_start..section_end];
        let loud_pos = section.find("id=``` loud ```").unwrap();
        let quiet_pos = section.find("id=``` quiet ```").unwrap();
        assert!(loud_pos < quiet_pos, "{section}");
    }

    #[test]
    fn empty_validated_and_unvalidated_sections_render_clearly() {
        let report = SatoriReport {
            run_id: "r".to_string(),
            project_summary: "summary".to_string(),
            tool_status: Vec::new(),
            protocol_model: ProtocolModel::default(),
            critical_functions: Vec::new(),
            hypotheses: Vec::new(),
            rejected_hypotheses: Vec::new(),
            jobs: Vec::new(),
            foundry_pocs: Vec::new(),
            validation_verdicts: Vec::new(),
            external_findings: Vec::new(),
            budget: BudgetReport::default(),
            next_steps: Vec::new(),
        };
        let md = render_markdown(&report);
        assert!(md.contains("No validated findings."));
        assert!(md.contains("None.\n"));
    }

    #[test]
    fn estimated_profit_wei_defaults_to_zero_on_missing_or_malformed_data() {
        assert_eq!(estimated_profit_wei(&None), U256::ZERO);
        let malformed = Some(EconomicImpact {
            impact_type: "economic_delta".to_string(),
            attacker_delta: None,
            victim_delta: None,
            protocol_delta: Some("not_a_number".to_string()),
            evidence: Vec::new(),
        });
        assert_eq!(estimated_profit_wei(&malformed), U256::ZERO);
    }

    #[test]
    fn untrusted_markdown_values_are_fenced_or_encoded() {
        let value = "value\n## injected\n```";
        let inline = md_code(value);
        assert!(!inline.contains('\n'));
        assert!(inline.contains("&#10;"));
        let block = md_block(value);
        assert!(block.starts_with("````\n"));
        assert!(block.ends_with("\n````"));
    }
}
