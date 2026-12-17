use crate::satori::error::SatoriResult;
use crate::satori::fsutil::{
    ensure_dir, redact_external_output, run_bounded_external_command, write_atomic_under,
    MAX_EXTERNAL_ARTIFACT_BYTES, MAX_EXTERNAL_COMMAND_TIMEOUT, MAX_EXTERNAL_OUTPUT_BYTES,
};
use crate::satori::types::{ProjectModel, ToolRun};
use std::io::Read;
use std::path::Path;
use std::process::Command;
use uuid::Uuid;

pub fn run_aderyn_tool(
    project: &ProjectModel,
    run_dir: &Path,
    external_opt_in: bool,
) -> SatoriResult<ToolRun> {
    if !external_opt_in {
        return Ok(ToolRun {
            tool: "aderyn".to_string(),
            command: "aderyn . -o <run>/analysis/aderyn.json".to_string(),
            available: false,
            success: false,
            exit_code: None,
            stdout_snippet: String::new(),
            stderr_snippet: "skipped: Aderyn external analysis requires explicit operator opt-in"
                .to_string(),
            artifact: None,
        });
    }
    let mut version_command = Command::new("aderyn");
    version_command.arg("--version");
    let version =
        match run_bounded_external_command(&mut version_command, MAX_EXTERNAL_COMMAND_TIMEOUT) {
            Ok(output) if output.status.success() && !output.timed_out => Ok(()),
            Ok(output) if output.timed_out => Err("aderyn --version timed out".to_string()),
            Ok(output) => Err(format!(
                "aderyn --version exited {:?}: {}",
                output.status.code(),
                redact_external_output(&output.stderr, MAX_EXTERNAL_OUTPUT_BYTES)
            )),
            Err(error) => Err(format!(
                "aderyn is not installed, not on PATH, or the sandbox could not run it: {error}"
            )),
        };
    if let Err(reason) = version {
        return Ok(ToolRun {
            tool: "aderyn".to_string(),
            command: "aderyn . -o <run>/analysis/aderyn.json".to_string(),
            available: false,
            success: false,
            exit_code: None,
            stdout_snippet: String::new(),
            stderr_snippet: reason,
            artifact: None,
        });
    }

    let analysis_dir = run_dir.join("analysis");
    ensure_dir(&analysis_dir)?;
    let artifact = analysis_dir.join("aderyn.json");
    let temp_dir = project
        .root
        .join(format!(".satori-aderyn.{}", Uuid::new_v4().simple()));
    std::fs::create_dir(&temp_dir)?;
    let mut command = Command::new("aderyn");
    command
        .arg(".")
        .arg("-o")
        .arg(&temp_dir)
        .current_dir(&project.root)
        .env("RUSTYFUZZ_SATORI_WRITABLE_ROOT", &project.root);
    let output = match run_bounded_external_command(&mut command, MAX_EXTERNAL_COMMAND_TIMEOUT) {
        Ok(output) => output,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&temp_dir);
            return Err(anyhow::Error::msg(error));
        }
    };
    let report = temp_dir.join("report.json");
    let persisted = (|| -> SatoriResult<bool> {
        let Ok(metadata) = std::fs::symlink_metadata(&report) else {
            return Ok(false);
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        let Ok(mut file) = std::fs::File::open(&report) else {
            return Ok(false);
        };
        if file
            .by_ref()
            .take((MAX_EXTERNAL_ARTIFACT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > MAX_EXTERNAL_ARTIFACT_BYTES
        {
            return Ok(false);
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return Ok(false);
        };
        let sanitized = sanitize_json_value(value);
        let Ok(encoded) = serde_json::to_vec(&sanitized) else {
            return Ok(false);
        };
        if encoded.len() > MAX_EXTERNAL_ARTIFACT_BYTES {
            return Ok(false);
        }
        write_atomic_under(run_dir, &artifact, &encoded)?;
        Ok(true)
    })();
    let _ = std::fs::remove_dir_all(&temp_dir);
    let persisted = persisted?;
    let mut stderr_snippet = redact_external_output(&output.stderr, MAX_EXTERNAL_OUTPUT_BYTES);
    if !persisted {
        stderr_snippet
            .push_str("\n[aderyn artifact omitted: missing, invalid, or oversized output]");
    }
    if output.timed_out {
        stderr_snippet.push_str("\n[aderyn timed out]");
    }
    Ok(ToolRun {
        tool: "aderyn".to_string(),
        command: format!("aderyn . -o {}", artifact.display()),
        available: true,
        success: !output.timed_out && persisted,
        exit_code: output.status.code(),
        stdout_snippet: redact_external_output(&output.stdout, MAX_EXTERNAL_OUTPUT_BYTES),
        stderr_snippet,
        artifact: persisted.then_some(artifact),
    })
}

fn sanitize_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(value) => serde_json::Value::String(redact_external_output(
            value.as_bytes(),
            MAX_EXTERNAL_OUTPUT_BYTES,
        )),
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(sanitize_json_value).collect())
        }
        serde_json::Value::Object(values) => serde_json::Value::Object(
            values
                .into_iter()
                .map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    let sensitive = [
                        "private_key",
                        "privatekey",
                        "api_key",
                        "apikey",
                        "secret",
                        "password",
                    ]
                    .iter()
                    .any(|marker| lower.contains(marker));
                    let value = if sensitive {
                        serde_json::Value::String("<redacted>".to_string())
                    } else {
                        sanitize_json_value(value)
                    };
                    (key, value)
                })
                .collect(),
        ),
        value => value,
    }
}
