use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "0x6200000000000000000000000000000000000001";

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "rustyfuzz-seed-startup-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("config.toml"),
            format!(
                r#"
chain = "evm"
rpc_url = "not-a-url"
timeout_secs = 1
target_contract = "{TARGET}"
corpus_dir = "corpus"
report_dir = "reports"
llm_enabled = false
mainnet_seed_bundle = "missing-bundle"
require_rpc_fork = false
allow_synthetic_fallback = true
"#
            ),
        )
        .unwrap();
        fs::write(
            root.join("fixture.json"),
            format!(
                r#"{{
  "schema_version": 1,
  "bytecode_kind": "runtime",
  "target": "{TARGET}",
  "attacker": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "victim": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "environment": {{
    "chain_id": 1,
    "block_number": 1,
    "timestamp": 1000,
    "gas_limit": 30000000,
    "base_fee": 0
  }},
  "accounts": [
    {{
      "address": "{TARGET}",
      "balance": "0x0",
      "nonce": 0,
      "runtime_bytecode": "0x00",
      "storage": []
    }},
    {{
      "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "balance": "0xd3c21bcecceda1000000",
      "nonce": 0,
      "runtime_bytecode": "0x",
      "storage": []
    }},
    {{
      "address": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "balance": "0xd3c21bcecceda1000000",
      "nonce": 0,
      "runtime_bytecode": "0x",
      "storage": []
    }}
  ],
  "transactions": [],
  "expected_safe_behavior": ""
}}"#
            ),
        )
        .unwrap();
        Self(root)
    }

    fn run(&self, campaign_id: &str, extra_args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rusty-fuzz"));
        command
            .current_dir(&self.0)
            .env("RUST_LOG", "info")
            .args([
                "fuzz",
                "--contract",
                TARGET,
                "--fixture",
                "fixture.json",
                "--campaign-id",
                campaign_id,
                "--max-execs",
                "1",
                "--wall-timeout-secs",
                "30",
                "--single-process",
                "--no-promote-findings",
            ])
            .args(extra_args);
        command.output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn missing_configured_seed_bundle_continues_as_synthetic_seed_start() {
    let fixture = Fixture::new("continue");
    let output = fixture.run("missing-bundle-smoke", &[]);
    let text = combined(&output);
    assert!(
        output.status.success(),
        "startup should continue when the bundle is optional: {text}"
    );
    assert!(
        text.contains("mainnet seed bundle `missing-bundle` missing"),
        "missing bundle warning was not logged: {text}"
    );
    assert!(
        text.contains("synthetic-seed-start"),
        "startup did not report synthetic-seed-start: {text}"
    );
    let summary = Path::new(&fixture.0)
        .join(".rustyfuzz/runs/missing-bundle-smoke/reports/campaign_summary.json");
    assert!(summary.exists(), "campaign summary was not written");
}

#[test]
fn require_seed_bundle_flag_fails_clear_error_for_missing_bundle() {
    let fixture = Fixture::new("required");
    let output = fixture.run("required-bundle-smoke", &["--require-seed-bundle"]);
    let text = combined(&output);
    assert!(
        !output.status.success(),
        "required missing bundle must stop startup: {text}"
    );
    assert!(
        text.contains("mainnet seed bundle `missing-bundle` missing"),
        "missing bundle error was not clear: {text}"
    );
    assert!(
        text.contains("require_seed_bundle=true"),
        "error did not name require_seed_bundle: {text}"
    );
    let run_root = Path::new(&fixture.0).join(".rustyfuzz/runs/required-bundle-smoke");
    assert!(
        !run_root.exists(),
        "campaign run artifacts should not exist after startup failure"
    );
}
