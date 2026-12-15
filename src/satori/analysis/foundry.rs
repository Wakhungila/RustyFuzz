use crate::satori::error::SatoriResult;
use crate::satori::fsutil::{
    redact_external_output, run_bounded_external_command, BoundedCommandOutput,
    MAX_EXTERNAL_COMMAND_TIMEOUT, MAX_EXTERNAL_OUTPUT_BYTES,
};
use crate::satori::types::{ProjectModel, ProjectType, ToolRun};
use std::path::Path;
use std::process::Command;

pub fn run_foundry_tools(
    project: &ProjectModel,
    _run_dir: &Path,
    external_opt_in: bool,
) -> SatoriResult<Vec<ToolRun>> {
    if !external_opt_in {
        return Ok(vec![skipped_tool_run(
            "forge",
            "forge build",
            "skipped: Foundry external analysis requires explicit operator opt-in",
        )]);
    }
    if !matches!(
        project.project_type,
        ProjectType::Foundry | ProjectType::Mixed
    ) {
        return Ok(vec![ToolRun {
            tool: "forge".to_string(),
            command: "forge build".to_string(),
            available: false,
            success: false,
            exit_code: None,
            stdout_snippet: String::new(),
            stderr_snippet: "project is not Foundry-compatible".to_string(),
            artifact: None,
        }]);
    }
    if let Err(reason) = tool_available("forge") {
        return Ok(vec![ToolRun {
            tool: "forge".to_string(),
            command: "forge build".to_string(),
            available: false,
            success: false,
            exit_code: None,
            stdout_snippet: String::new(),
            stderr_snippet: reason,
            artifact: None,
        }]);
    }
    Ok(vec![run_tool("forge", &["build"], &project.root)?])
}

fn skipped_tool_run(tool: &str, command: &str, reason: &str) -> ToolRun {
    ToolRun {
        tool: tool.to_string(),
        command: command.to_string(),
        available: false,
        success: false,
        exit_code: None,
        stdout_snippet: String::new(),
        stderr_snippet: reason.to_string(),
        artifact: None,
    }
}

/// `Ok(())` if `<tool> --version` ran and exited successfully; `Err(reason)`
/// otherwise, where `reason` is a short, redacted diagnostic of *why* --
/// genuinely missing from `PATH`, present but the sandbox itself couldn't be
/// constructed (e.g. bubblewrap missing, or present but unable to create a
/// user namespace -- see `src/satori/containment.rs`), or present but the
/// version check itself exited non-zero or timed out. These look identical
/// from the caller's side as a plain bool, which previously made "tool isn't
/// installed" indistinguishable from "the sandbox can't run on this host at
/// all" -- a real diagnosability gap found provisioning this path in CI for
/// the first time (see `docs/SATORI.md`'s "Next Steps" item 6).
fn tool_available(tool: &str) -> Result<(), String> {
    let mut command = Command::new(tool);
    command.arg("--version");
    match run_bounded_external_command(&mut command, MAX_EXTERNAL_COMMAND_TIMEOUT) {
        Ok(output) if output.status.success() && !output.timed_out => Ok(()),
        Ok(output) if output.timed_out => Err(format!("{tool} --version timed out")),
        Ok(output) => Err(format!(
            "{tool} --version exited {:?}: {}",
            output.status.code(),
            snippet(&output.stderr)
        )),
        Err(error) => Err(format!(
            "{tool} is not installed, not on PATH, or the sandbox could not run it: {error}"
        )),
    }
}

fn run_tool(tool: &str, args: &[&str], cwd: &Path) -> SatoriResult<ToolRun> {
    let mut command = Command::new(tool);
    command
        .args(args)
        .current_dir(cwd)
        .env("RUSTYFUZZ_SATORI_WRITABLE_ROOT", cwd);
    let output = run_bounded_external_command(&mut command, MAX_EXTERNAL_COMMAND_TIMEOUT)?;
    Ok(ToolRun {
        tool: tool.to_string(),
        command: format!("{} {}", tool, args.join(" ")),
        available: true,
        success: output.status.success() && !output.timed_out,
        exit_code: output.status.code(),
        stdout_snippet: snippet(&output.stdout),
        stderr_snippet: timeout_snippet(output),
        artifact: None,
    })
}

fn timeout_snippet(output: BoundedCommandOutput) -> String {
    let mut snippet = snippet(&output.stderr);
    if output.timed_out {
        if !snippet.is_empty() {
            snippet.push('\n');
        }
        snippet.push_str("[external command timed out]");
    }
    snippet
}

fn snippet(bytes: &[u8]) -> String {
    redact_external_output(bytes, MAX_EXTERNAL_OUTPUT_BYTES)
}
