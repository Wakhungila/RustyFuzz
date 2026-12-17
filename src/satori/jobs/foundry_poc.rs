use crate::satori::error::SatoriResult;
use crate::satori::fsutil::{
    canonical_run_dir_path, ensure_dir, reject_symlink_components, sha256_hex, write_text_in_run,
};
use crate::satori::types::{AttackStep, FoundryPocSpec, RustyFuzzJobSpec, VulnerabilityHypothesis};
use crate::satori::validation::sequence_resolver::default_attacker;
use revm::primitives::{Address, U256};
use serde::Serialize;
use std::path::Path;
use std::str::FromStr;
use uuid::Uuid;

const MAX_HYPOTHESIS_DATA_BYTES: usize = 16_384;
pub const EXPLOIT_ASSERTION_MARKER: &str = "SATORI_EXPLOIT_ASSERTION_FAILED";

#[derive(Serialize)]
struct PocSummary {
    hypothesis_ref: String,
    bug_class: String,
    confidence_before_validation: f64,
    evidence_count: usize,
    attack_step_count: usize,
    validation_step_count: usize,
}

#[derive(Debug, Clone)]
struct ResolvedStep {
    actor: Address,
    target: Address,
    value: U256,
    calldata: String,
}

struct RenderedPoc {
    content: String,
    executable_assertion: bool,
    resolved_steps: usize,
}

pub fn generate_foundry_poc(
    project_root: &Path,
    run_dir: &Path,
    hypothesis: &VulnerabilityHypothesis,
    job: Option<&RustyFuzzJobSpec>,
) -> SatoriResult<FoundryPocSpec> {
    reject_symlink_components(project_root)?;
    let _project_root = project_root.canonicalize()?;
    let run_dir = canonical_run_dir_path(run_dir)?;
    let hypothesis_ref = format!("hypothesis-{}", &sha256_hex(hypothesis.id.as_bytes())[..16]);
    let file_name = format!(
        "{}-{}-{}",
        sanitize(&hypothesis_ref),
        &sha256_hex(hypothesis_ref.as_bytes())[..16],
        Uuid::new_v4().simple()
    );
    let path = run_dir
        .join("foundry_poc")
        .join(format!("{file_name}.t.sol"));
    ensure_dir(path.parent().expect("PoC path has a parent"))?;
    let rendered = render_poc(hypothesis, job)?;
    write_text_in_run(
        &run_dir,
        Path::new("foundry_poc")
            .join(format!("{file_name}.t.sol"))
            .as_path(),
        &rendered.content,
    )?;
    let canonical_path = path.canonicalize()?;
    let report_path = canonical_path
        .strip_prefix(&run_dir)
        .map_err(|_| anyhow::anyhow!("generated Foundry PoC escaped the Satori run directory"))?
        .to_path_buf();
    let mut notes = vec![
        format!("Bug class: {}", safe_bug_class(&hypothesis.bug_class)),
        format!(
            "Resolved attack steps embedded in the test: {} of {}.",
            rendered.resolved_steps,
            job.map(|job| job.sequence_template.len())
                .filter(|len| *len > 0)
                .unwrap_or(hypothesis.attack_sequence.len())
        ),
    ];
    if rendered.executable_assertion {
        notes.push(format!(
            "Executable assertion present: the test fails with {EXPLOIT_ASSERTION_MARKER} only if the attack sequence succeeds and attacker ETH increases."
        ));
        notes.push(
            "A compiled test is not proof. Proof requires the exploit assertion to fail during execution."
                .to_string(),
        );
    } else {
        notes.push(
            "Not executable: the attack sequence is missing a resolved 0x target, actor, or calldata. This file is a template, not proof."
                .to_string(),
        );
    }
    Ok(FoundryPocSpec {
        hypothesis_id: hypothesis.id.clone(),
        path: report_path,
        generated: true,
        compile_attempted: false,
        compile_success: false,
        executable_assertion: rendered.executable_assertion,
        assertion_failed: false,
        notes,
    })
}

fn render_poc(
    hypothesis: &VulnerabilityHypothesis,
    job: Option<&RustyFuzzJobSpec>,
) -> SatoriResult<RenderedPoc> {
    let summary = PocSummary {
        hypothesis_ref: format!("hypothesis-{}", &sha256_hex(hypothesis.id.as_bytes())[..16]),
        bug_class: safe_bug_class(&hypothesis.bug_class),
        confidence_before_validation: hypothesis.confidence_before_validation,
        evidence_count: hypothesis.evidence_from_context.len(),
        attack_step_count: hypothesis.attack_sequence.len(),
        validation_step_count: hypothesis.validation_plan.len(),
    };
    let hypothesis_data = serde_json::to_string(&summary)?;
    if hypothesis_data.len() > MAX_HYPOTHESIS_DATA_BYTES {
        anyhow::bail!("hypothesis summary exceeds the fixed PoC data limit");
    }
    let escaped_data = escape_sol_string(&hypothesis_data)?;
    let total_steps = job
        .map(|job| job.sequence_template.len())
        .filter(|len| *len > 0)
        .unwrap_or(hypothesis.attack_sequence.len());

    let Some(steps) = resolve_steps(hypothesis, job) else {
        return Ok(RenderedPoc {
            content: unbound_template(&escaped_data),
            executable_assertion: false,
            resolved_steps: 0,
        });
    };

    let actors = unique_actors(&steps);
    let mut content = String::new();
    content.push_str("// SPDX-License-Identifier: UNLICENSED\n");
    content.push_str("pragma solidity ^0.8.20;\n\n");
    content.push_str("import \"forge-std/Test.sol\";\n\n");
    content.push_str("contract SatoriPoC is Test {\n");
    content.push_str(&format!(
        "    string internal constant HYPOTHESIS_DATA = \"{escaped_data}\";\n"
    ));
    for (index, actor) in actors.iter().enumerate() {
        content.push_str(&format!(
            "    address internal constant SATORI_ACTOR_{index} = {};\n",
            addr_literal(*actor)
        ));
    }
    content.push_str("    uint256 internal satoriAttackerEthBefore;\n\n");
    content.push_str("    function setUp() public {\n");
    if let Some(job) = job {
        if let Some(block) = job.fork_block {
            if job.fork_rpc_url.is_some() {
                content.push_str(&format!(
                    "        vm.createSelectFork(vm.envString(\"RUSTYFUZZ_RPC_URL\"), {block});\n"
                ));
            }
        } else if job.fork_rpc_url.is_some() {
            content.push_str("        vm.createSelectFork(vm.envString(\"RUSTYFUZZ_RPC_URL\"));\n");
        }
    }
    for (index, actor) in actors.iter().enumerate() {
        let needed: U256 = steps
            .iter()
            .filter(|step| step.actor == *actor)
            .fold(U256::ZERO, |total, step| total.saturating_add(step.value));
        if !needed.is_zero() {
            content.push_str(&format!(
                "        vm.deal(SATORI_ACTOR_{index}, SATORI_ACTOR_{index}.balance + 0x{:x});\n",
                needed
            ));
        }
    }
    content.push_str("        satoriAttackerEthBefore = _satoriAttackerEth();\n");
    content.push_str("    }\n\n");
    content.push_str("    function _satoriAttackerEth() internal view returns (uint256 total) {\n");
    for (index, _) in actors.iter().enumerate() {
        content.push_str(&format!("        total += SATORI_ACTOR_{index}.balance;\n"));
    }
    content.push_str("    }\n\n");
    content.push_str("    function test_satori_hypothesis() public {\n");
    for (index, step) in steps.iter().enumerate() {
        content.push_str(&format!(
            "        // Attack step {index}.\n        vm.prank(address({}));\n",
            addr_literal(step.actor)
        ));
        content.push_str(&format!(
            "        (bool satoriOk{index}, ) = address({}).call{{value: 0x{:x}}}(hex\"{}\");\n",
            addr_literal(step.target),
            step.value,
            step.calldata
        ));
        content.push_str(&format!(
            "        require(satoriOk{index}, \"Satori attack step {index} reverted\");\n"
        ));
    }
    content.push_str("        uint256 satoriAttackerEthAfter = _satoriAttackerEth();\n");
    content.push_str(&format!(
        "        assertLe(satoriAttackerEthAfter, satoriAttackerEthBefore, \"{EXPLOIT_ASSERTION_MARKER}: attacker ETH balance increased\");\n"
    ));
    content.push_str("    }\n");
    content.push_str("}\n");
    Ok(RenderedPoc {
        content,
        executable_assertion: true,
        resolved_steps: total_steps.min(steps.len()),
    })
}

fn resolve_steps(
    hypothesis: &VulnerabilityHypothesis,
    job: Option<&RustyFuzzJobSpec>,
) -> Option<Vec<ResolvedStep>> {
    let steps: &[AttackStep] = job
        .map(|job| job.sequence_template.as_slice())
        .filter(|steps| !steps.is_empty())
        .unwrap_or(&hypothesis.attack_sequence);
    if steps.is_empty() {
        return None;
    }
    let job_target = job
        .and_then(|job| job.target_contract.as_deref())
        .and_then(parse_address);
    let hypothesis_target = hypothesis
        .affected_contracts
        .iter()
        .find_map(|value| parse_address(value));
    let mut resolved = Vec::with_capacity(steps.len());
    for step in steps {
        let actor = parse_address(&step.actor)
            .or_else(|| is_generic_attacker(&step.actor).then(default_attacker))?;
        let target = step
            .target
            .as_deref()
            .and_then(parse_address)
            .or(job_target)
            .or(hypothesis_target)?;
        if target == Address::ZERO {
            return None;
        }
        let calldata = step.calldata_hint.as_deref().and_then(normalize_calldata)?;
        let value = match step.value_hint.as_deref() {
            Some(raw) => parse_value(raw)?,
            None => U256::ZERO,
        };
        resolved.push(ResolvedStep {
            actor,
            target,
            value,
            calldata,
        });
    }
    Some(resolved)
}

fn unbound_template(escaped_data: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

contract SatoriPoC is Test {{
    string internal constant HYPOTHESIS_DATA = "{escaped_data}";

    function test_satori_hypothesis_unbound() public pure {{
        revert("Satori PoC needs a resolved target, actor, and calldata; this template is not proof");
    }}
}}
"#
    )
}

fn unique_actors(steps: &[ResolvedStep]) -> Vec<Address> {
    let mut actors = Vec::new();
    for step in steps {
        if !actors.contains(&step.actor) {
            actors.push(step.actor);
        }
    }
    actors
}

fn is_generic_attacker(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "attacker" | "malicious_user" | "malicious user" | "exploiter" | "hacker"
    )
}

fn parse_address(value: &str) -> Option<Address> {
    let trimmed = value.trim();
    Address::from_str(trimmed)
        .ok()
        .filter(|address| *address != Address::ZERO)
        .or_else(|| {
            // Accept a role plus an embedded address, matching the sequence resolver.
            let start = trimmed.find("0x")?;
            let candidate = trimmed[start..].chars().take(42).collect::<String>();
            Address::from_str(&candidate)
                .ok()
                .filter(|address| *address != Address::ZERO)
        })
}

fn normalize_calldata(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if hex_part.len() < 8 || hex_part.len() % 2 != 0 {
        return None;
    }
    if !hex_part
        .chars()
        .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    Some(hex_part.to_ascii_lowercase())
}

fn parse_value(value: &str) -> Option<U256> {
    let trimmed = value.trim();
    if let Some(hex_value) = trimmed.strip_prefix("0x") {
        U256::from_str_radix(hex_value, 16).ok()
    } else {
        U256::from_str_radix(trimmed, 10).ok()
    }
}

/// Solidity checksums address literals (EIP-55), so every generated literal
/// must use the checksummed spelling or `forge` rejects the file at compile time.
fn addr_literal(address: Address) -> String {
    let lower = hex::encode(address.as_slice());
    let hash = hex::encode(rustyfuzz_evm::keccak256(lower.as_bytes()).0);
    let mut checksummed = String::with_capacity(42);
    checksummed.push_str("0x");
    for (index, character) in lower.chars().enumerate() {
        if character.is_ascii_alphabetic()
            && matches!(hash.as_bytes()[index], b'8'..=b'9' | b'a'..=b'f')
        {
            checksummed.push(character.to_ascii_uppercase());
        } else {
            checksummed.push(character);
        }
    }
    checksummed
}

fn safe_bug_class(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    let normalized = lower
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>();
    if [
        "privatekey",
        "secret",
        "password",
        "apikey",
        "bearer",
        "mnemonic",
        "seedphrase",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
    {
        return "redacted".to_string();
    }
    let sanitized = lower
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '_')
        .take(64)
        .collect::<String>();
    if sanitized.is_empty() {
        "unknown".to_string()
    } else {
        sanitized
    }
}

fn escape_sol_string(value: &str) -> SatoriResult<String> {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_ascii_graphic() || character == ' ' => {
                escaped.push(character);
            }
            _ => anyhow::bail!("hypothesis data contains unsupported control or non-ASCII text"),
        }
    }
    Ok(escaped)
}

fn sanitize(value: &str) -> String {
    let sanitized = value
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    if sanitized.is_empty() {
        "hypothesis".to_string()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::satori::types::{CandidateInvariant, ValidationStep};

    fn malicious_hypothesis() -> VulnerabilityHypothesis {
        VulnerabilityHypothesis {
            id: "malicious".to_string(),
            title: "\"; } contract Injected { function".to_string(),
            bug_class: "access_control\"; import".to_string(),
            root_cause: "line\ncomment".to_string(),
            affected_contracts: vec!["0x0000000000000000000000000000000000000001".to_string()],
            affected_functions: vec!["withdraw()".to_string()],
            evidence_from_context: vec!["public withdraw".to_string()],
            required_conditions: Vec::new(),
            attack_sequence: Vec::new(),
            false_positive_checks: Vec::new(),
            validation_plan: vec![ValidationStep {
                tool: "foundry".to_string(),
                action: "compile".to_string(),
                success_condition: "x".to_string(),
            }],
            suggested_invariants: vec![CandidateInvariant {
                id: "i1".to_string(),
                description: "no unauthorized withdraw".to_string(),
                check: "attacker balance does not increase".to_string(),
                expected_signal: "revert".to_string(),
            }],
            rustyfuzz_objective: "maximize profit".to_string(),
            confidence_before_validation: 0.4,
        }
    }

    fn bound_job() -> RustyFuzzJobSpec {
        RustyFuzzJobSpec {
            job_id: "job-malicious".to_string(),
            hypothesis_id: "malicious".to_string(),
            job_type: "sequence_fuzz".to_string(),
            target_contract: Some("0x00000000000000000000000000000000000000aa".to_string()),
            bug_class: "access_control".to_string(),
            actors: vec!["0x00000000000000000000000000000000000000bb".to_string()],
            preconditions: Vec::new(),
            sequence_template: vec![AttackStep {
                actor: "0x00000000000000000000000000000000000000bb".to_string(),
                action: "withdraw".to_string(),
                target: Some("0x00000000000000000000000000000000000000aa".to_string()),
                calldata_hint: Some(
                    "0x2e1a7d4d0000000000000000000000000000000000000000000000000000000000000001"
                        .to_string(),
                ),
                value_hint: Some("0".to_string()),
            }],
            mutation_focus: Vec::new(),
            invariants: Vec::new(),
            objective: "maximize profit".to_string(),
            success_condition: "balance decreases".to_string(),
            max_depth: 1,
            max_execs: 256,
            duration_secs: 60,
            fork_rpc_url: None,
            fork_block: None,
            abi_hints: Vec::new(),
        }
    }

    #[test]
    fn malicious_model_text_remains_data_only() -> SatoriResult<()> {
        let rendered = render_poc(&malicious_hypothesis(), None)?;
        assert!(rendered.content.contains("contract SatoriPoC is Test"));
        assert!(rendered.content.contains("HYPOTHESIS_DATA = \""));
        assert!(!rendered
            .content
            .lines()
            .any(|line| line.trim_start().starts_with("contract Injected")));
        assert!(!rendered.content.contains("import \";"));
        assert!(!rendered.executable_assertion);
        Ok(())
    }

    #[test]
    fn unbound_template_does_not_claim_or_contain_an_exploit_assertion() -> SatoriResult<()> {
        let rendered = render_poc(&malicious_hypothesis(), None)?;
        assert!(rendered.content.contains("test_satori_hypothesis_unbound"));
        assert!(!rendered.content.contains(EXPLOIT_ASSERTION_MARKER));
        assert!(!rendered.executable_assertion);
        Ok(())
    }

    #[test]
    fn bound_sequence_generates_calls_and_an_executable_assertion() -> SatoriResult<()> {
        let job = bound_job();
        let rendered = render_poc(&malicious_hypothesis(), Some(&job))?;
        assert!(rendered.executable_assertion);
        assert_eq!(rendered.resolved_steps, 1);
        assert!(rendered
            .content
            .contains("vm.prank(address(0x00000000000000000000000000000000000000bb))"));
        assert!(rendered
            .content
            .contains("address(0x00000000000000000000000000000000000000AA).call"));
        assert!(rendered.content.contains(
            "hex\"2e1a7d4d0000000000000000000000000000000000000000000000000000000000000001\""
        ));
        assert!(rendered.content.contains(EXPLOIT_ASSERTION_MARKER));
        assert!(rendered.content.contains("assertLe("));
        Ok(())
    }

    #[test]
    fn generated_poc_contains_only_bounded_summary_fields() -> SatoriResult<()> {
        let mut hypothesis = malicious_hypothesis();
        hypothesis.bug_class = "api_key=secret-value".to_string();
        hypothesis.rustyfuzz_objective = "private key exfiltration".to_string();
        let rendered = render_poc(&hypothesis, None)?;
        let content = rendered.content;
        assert!(content.contains("hypothesis-"));
        assert!(content.contains("bug_class"));
        assert!(content.contains("redacted"));
        assert!(!content.contains("api_key=secret-value"));
        assert!(!content.contains("private key exfiltration"));
        assert!(!content.contains("line\\ncomment"));
        assert!(!content.contains("withdraw()"));
        let encoded = content
            .lines()
            .find_map(|line| line.strip_prefix("    string internal constant HYPOTHESIS_DATA = \""))
            .and_then(|line| line.strip_suffix("\";"))
            .expect("PoC summary assignment");
        let encoded: String = serde_json::from_str(&format!("\"{encoded}\""))?;
        let summary: serde_json::Value = serde_json::from_str(&encoded)?;
        let keys = summary
            .as_object()
            .expect("PoC summary object")
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys,
            [
                "attack_step_count",
                "bug_class",
                "confidence_before_validation",
                "evidence_count",
                "hypothesis_ref",
                "validation_step_count",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<std::collections::BTreeSet<_>>()
        );
        Ok(())
    }

    #[test]
    fn generated_poc_names_are_non_empty_and_collision_resistant() -> SatoriResult<()> {
        let root = std::env::temp_dir().join(format!(
            "satori-poc-name-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let run_dir = crate::satori::fsutil::canonical_run_root()
            .unwrap()
            .join("satori-poc-name-test");
        let _ = std::fs::remove_dir_all(&run_dir);
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir_all(&run_dir)?;
        let first = generate_foundry_poc(&root, &run_dir, &malicious_hypothesis(), None)?;
        let second = generate_foundry_poc(&root, &run_dir, &malicious_hypothesis(), None)?;
        assert_ne!(first.path, second.path);
        assert!(first.path.extension().is_some());
        assert!(first.path.starts_with("foundry_poc"));
        assert!(run_dir.join(&first.path).is_file());
        assert!(!first.executable_assertion);
        assert!(first
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| !name.is_empty()));
        let _ = std::fs::remove_dir_all(&run_dir);
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
