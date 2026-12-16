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

pub fn run_slither_tool(
    project: &ProjectModel,
    run_dir: &Path,
    external_opt_in: bool,
) -> SatoriResult<ToolRun> {
    if !external_opt_in {
        return Ok(ToolRun {
            tool: "slither".to_string(),
            command: "slither . --json <run>/analysis/slither.json".to_string(),
            available: false,
            success: false,
            exit_code: None,
            stdout_snippet: String::new(),
            stderr_snippet: "skipped: Slither external analysis requires explicit operator opt-in"
                .to_string(),
            artifact: None,
        });
    }
    let mut version_command = Command::new("slither");
    version_command.arg("--version");
    // See `foundry.rs`'s equivalent check for why this surfaces the real
    // underlying reason rather than one fixed string: "genuinely missing
    // from PATH" and "present, but the sandbox itself couldn't run it" (e.g.
    // bubblewrap missing, or present but unable to construct a user
    // namespace) previously looked identical from here, which made
    // provisioning this path in CI for the first time (docs/SATORI.md's
    // "Next Steps" item 6) harder to diagnose than it needed to be.
    let version_result =
        match run_bounded_external_command(&mut version_command, MAX_EXTERNAL_COMMAND_TIMEOUT) {
            Ok(output) if output.status.success() && !output.timed_out => Ok(()),
            Ok(output) if output.timed_out => Err("slither --version timed out".to_string()),
            Ok(output) => Err(format!(
                "slither --version exited {:?}: {}",
                output.status.code(),
                redact_external_output(&output.stderr, MAX_EXTERNAL_OUTPUT_BYTES)
            )),
            Err(error) => Err(format!(
                "slither is not installed, not on PATH, or the sandbox could not run it: {error}"
            )),
        };
    if let Err(reason) = version_result {
        return Ok(ToolRun {
            tool: "slither".to_string(),
            command: "slither . --json <run>/analysis/slither.json".to_string(),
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
    let artifact = analysis_dir.join("slither.json");
    // The temporary artifact -- and crytic-compile's own `crytic-export/` cache
    // directory, which Slither creates relative to its cwd as an ordinary side
    // effect of compiling -- both land under the *project* root, not
    // `analysis_dir`. A sandboxed run only gets one writable bind
    // (`RUSTYFUZZ_SATORI_WRITABLE_ROOT`), and it has to be wherever Slither's
    // own cwd is: with it pointed at `analysis_dir` instead, Slither's write of
    // `crytic-export/` into its read-only-bound cwd failed with "Read-only
    // file system" before producing any output at all, so Slither could never
    // succeed in the sandbox regardless of whether it was installed and
    // available. This mirrors the host-unsandboxed behavior real Slither users
    // already see (crytic-export appearing in their own repo when they run
    // `slither .` directly) rather than introducing a new capability.
    // Deliberately *not* pre-created: Slither's own `--json <path>` writer
    // refuses to write to a path that already exists ("... exists already,
    // the overwrite is prevented"), which is a genuine Slither safety
    // feature against a human accidentally clobbering an existing file --
    // confirmed in a real CI run, where Slither otherwise ran and found
    // the expected finding correctly, but exited non-zero at the very
    // last step because this path had already been reserved with an
    // eagerly created empty placeholder file. A `Uuid::new_v4()` name is
    // collision-proof enough on its own that reserving it ahead of time
    // buys nothing worth losing Slither's own output for.
    let temporary = project
        .root
        .join(format!(".satori-slither.{}.tmp", Uuid::new_v4().simple()));
    let mut command = Command::new("slither");
    command
        .arg(".")
        .arg("--json")
        .arg(&temporary)
        .current_dir(&project.root)
        .env("RUSTYFUZZ_SATORI_WRITABLE_ROOT", &project.root);
    // Only clean up here if the command itself never ran (a spawn failure,
    // not a nonzero exit) -- the temporary artifact must still exist for the
    // read-back below. `with_temporary_cleanup` isn't used here because its
    // `Ok` branch deletes the artifact unconditionally on success, which
    // previously destroyed Slither's own output before this function ever
    // got to read it back: Slither genuinely ran, wrote its `--json` file,
    // and exited 0, and the next statement's `std::fs::symlink_metadata`
    // then failed with ENOENT because the file it was about to inspect had
    // just been deleted one line above. That bug was never exercised before
    // Slither could actually succeed inside the sandbox (see the
    // `temporary`/`RUSTYFUZZ_SATORI_WRITABLE_ROOT` fix above), which is also
    // why it went unnoticed.
    let output = run_bounded_external_command(&mut command, MAX_EXTERNAL_COMMAND_TIMEOUT).map_err(
        |error| {
            let _ = cleanup_slither_temporary(&temporary);
            anyhow::Error::msg(error)
        },
    )?;
    // Slither's own exit code encodes whether it *found issues*, not
    // whether it ran successfully: by default (without `--fail-none`) it
    // exits nonzero whenever any detector fires, which is the routine,
    // interesting case for exactly the inputs Satori feeds it -- a real
    // vulnerable contract, as confirmed directly in CI: Slither compiled
    // the fixture, ran all 93 detectors, correctly found the intended
    // `reentrancy-eth` finding on `VulnerableVault.withdraw`, and still
    // exited 255 purely because that finding existed. Gating success on
    // `output.status.success()` here used to mean Satori's own
    // cross-validation against Slither could never report success
    // against a genuinely vulnerable contract -- precisely the one case
    // that matters most. What actually indicates a successful run is
    // simply whether Slither left behind a parseable, appropriately
    // sized JSON artifact at the path given to `--json`, which this
    // checks independent of the exit code. Each fallible step below
    // degrades to "no usable artifact" (`Ok(false)`) rather than a hard
    // error, since a genuine Slither crash that wrote nothing is as
    // unexceptional, from this function's perspective, as one that wrote
    // something unparseable.
    let persisted = with_temporary_cleanup(
        (|| -> SatoriResult<bool> {
            let Ok(metadata) = std::fs::symlink_metadata(&temporary) else {
                return Ok(false);
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Ok(false);
            }
            let mut bytes = Vec::new();
            let Ok(mut file) = std::fs::File::open(&temporary) else {
                return Ok(false);
            };
            if file
                .by_ref()
                .take((MAX_EXTERNAL_ARTIFACT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return Ok(false);
            }
            if bytes.len() > MAX_EXTERNAL_ARTIFACT_BYTES {
                return Ok(false);
            }
            let value = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .map(sanitize_json_value);
            let Some(sanitized) = value
                .and_then(|value| serde_json::to_vec(&value).ok())
                .filter(|bytes| bytes.len() <= MAX_EXTERNAL_ARTIFACT_BYTES)
            else {
                return Ok(false);
            };
            write_atomic_under(run_dir, &artifact, &sanitized)?;
            Ok(true)
        })(),
        || cleanup_slither_temporary(&temporary),
    )?;
    let mut stderr_snippet = redact_external_output(&output.stderr, MAX_EXTERNAL_OUTPUT_BYTES);
    if !persisted {
        stderr_snippet.push_str("\n[slither artifact omitted: invalid or oversized output]");
    }
    if output.timed_out {
        stderr_snippet.push_str("\n[slither timed out]");
    }
    Ok(ToolRun {
        tool: "slither".to_string(),
        command: format!("slither . --json {}", artifact.display()),
        available: true,
        success: !output.timed_out && persisted,
        exit_code: output.status.code(),
        stdout_snippet: redact_external_output(&output.stdout, MAX_EXTERNAL_OUTPUT_BYTES),
        stderr_snippet,
        artifact: persisted.then_some(artifact),
    })
}

fn with_temporary_cleanup<T>(
    result: SatoriResult<T>,
    cleanup: impl FnOnce() -> SatoriResult<()>,
) -> SatoriResult<T> {
    match result {
        Ok(value) => {
            cleanup()?;
            Ok(value)
        }
        Err(operation_error) => match cleanup() {
            Ok(()) => Err(operation_error),
            Err(_) => Err(anyhow::anyhow!(
                "Satori operation failed and temporary artifact cleanup failed"
            )),
        },
    }
}

fn cleanup_slither_temporary(path: &Path) -> SatoriResult<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(anyhow::anyhow!("Slither temporary artifact cleanup failed")),
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "authorization",
        "bearer",
        "access_key",
        "access-key",
        "api_key",
        "api-key",
        "apikey",
        "key",
        "pass",
        "password",
        "private_key",
        "private-key",
        "privatekey",
        "secret",
        "token",
    ]
    .into_iter()
    .any(|marker| key.contains(marker))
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
                    let value = if is_sensitive_key(&key) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_sensitive_keys_recursively() {
        let value = serde_json::json!({
            "key": "key-value",
            "nested": {
                "pass": "password-value",
                "access_key": "access-value",
                "private_key": "private-value",
                "secret": "secret-value",
                "safe": "visible"
            },
            "items": [{"secret": "nested-secret"}]
        });
        let sanitized = sanitize_json_value(value);
        assert_eq!(sanitized["key"], "<redacted>");
        assert_eq!(sanitized["nested"]["pass"], "<redacted>");
        assert_eq!(sanitized["nested"]["access_key"], "<redacted>");
        assert_eq!(sanitized["nested"]["private_key"], "<redacted>");
        assert_eq!(sanitized["nested"]["secret"], "<redacted>");
        assert_eq!(sanitized["nested"]["safe"], "visible");
        assert_eq!(sanitized["items"][0]["secret"], "<redacted>");
    }

    #[test]
    fn sanitizes_oversized_sensitive_and_regular_values() {
        let oversized = "x".repeat(MAX_EXTERNAL_OUTPUT_BYTES + 1);
        let sanitized = sanitize_json_value(serde_json::json!({
            "secret": oversized,
            "description": oversized,
        }));
        assert_eq!(sanitized["secret"], "<redacted>");
        assert!(sanitized["description"].as_str().unwrap().len() <= MAX_EXTERNAL_OUTPUT_BYTES);
    }

    #[test]
    fn temporary_cleanup_treats_already_removed_files_as_clean() {
        let path =
            std::env::temp_dir().join(format!("satori-slither-test-{}", Uuid::new_v4().simple()));
        std::fs::write(&path, b"temporary").unwrap();
        std::fs::remove_file(&path).unwrap();

        cleanup_slither_temporary(&path).unwrap();
    }

    #[test]
    fn temporary_cleanup_failure_is_sanitized_and_preserves_cleanup_requirement() {
        let path =
            std::env::temp_dir().join(format!("satori-slither-test-{}", Uuid::new_v4().simple()));
        std::fs::create_dir(&path).unwrap();

        let error = with_temporary_cleanup(
            Err::<(), _>(anyhow::anyhow!("external command failed")),
            || cleanup_slither_temporary(&path),
        )
        .unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.contains("temporary artifact cleanup failed"));
        assert!(!rendered.contains(&path.to_string_lossy().to_string()));
        assert!(path.exists());
        std::fs::remove_dir(&path).unwrap();
    }

    // Regression coverage for two bugs found while wiring real Slither/Foundry
    // cross-validation into CI (roadmap item 4): (1) this function's one
    // writable bind has to be `project.root`, because crytic-compile creates
    // its `crytic-export/` cache relative to Slither's own cwd as an ordinary
    // side effect of compiling, not `analysis_dir`; and (2) the temporary
    // `--json` artifact must still exist after a successful run so it can be
    // read back -- an earlier version deleted it immediately on success,
    // before ever reading it, via `with_temporary_cleanup`'s unconditional
    // `Ok` branch. Both bugs were masked for as long as Slither could never
    // actually succeed inside the sandbox at all. This fake-`slither` harness
    // (mirroring `foundry_runner`'s `FakeForge`) exercises the full
    // `run_slither_tool` path -- including the real `crytic-export/` write --
    // through the test-only sandbox launcher so both stay caught without
    // needing real bubblewrap in this environment.
    #[cfg(unix)]
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::sync::{Mutex, MutexGuard, OnceLock};

    #[cfg(unix)]
    static FAKE_SLITHER_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    #[cfg(unix)]
    struct FakeSlither {
        bin_dir: std::path::PathBuf,
        old_path: Option<OsString>,
        old_sandbox_launcher: Option<OsString>,
        _lock: MutexGuard<'static, ()>,
    }

    #[cfg(unix)]
    impl FakeSlither {
        fn install() -> SatoriResult<Self> {
            Self::install_with_exit_code(0)
        }

        /// `exit_code` lets a test reproduce Slither's own real convention:
        /// it exits nonzero whenever any detector finds something, by
        /// design, independent of whether the run itself succeeded --
        /// confirmed directly in CI, where Slither correctly found a real
        /// `reentrancy-eth` finding and still exited 255 purely because
        /// that finding existed. A fake `slither` that writes a valid
        /// artifact but exits nonzero reproduces exactly that shape.
        fn install_with_exit_code(exit_code: u8) -> SatoriResult<Self> {
            let lock = FAKE_SLITHER_ENV_LOCK
                .get_or_init(|| Mutex::new(()))
                .lock()
                .map_err(|_| anyhow::anyhow!("fake slither environment lock poisoned"))?;
            let bin_dir = std::env::temp_dir().join(format!(
                "rustyfuzz-satori-fake-slither-{}",
                Uuid::new_v4().simple()
            ));
            let executable = bin_dir.join("slither");
            let sandbox_launcher = bin_dir.join("sandbox-launcher");
            std::fs::create_dir_all(&bin_dir)?;
            // Writes a real crytic-export/ cache into its cwd, exactly as real
            // Slither does, then writes its --json output to the last arg,
            // then exits with the code this test asked for.
            std::fs::write(
                &executable,
                format!(
                    r#"#!/bin/sh
set -eu
if [ "${{1:-}}" = "--version" ]; then
    echo "0.0.0-fake"
    exit 0
fi
mkdir -p crytic-export
echo '{{}}' > crytic-export/cache.json
out="$3"
echo '{{"success": true, "error": null, "results": {{"detectors": []}}}}' > "$out"
exit {exit_code}
"#
                ),
            )?;
            let mut permissions = std::fs::metadata(&executable)?.permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&executable, permissions)?;
            std::fs::write(
                &sandbox_launcher,
                "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = \"--\" ]; then shift; fi\nexec \"$@\"\n",
            )?;
            let mut permissions = std::fs::metadata(&sandbox_launcher)?.permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&sandbox_launcher, permissions)?;

            let old_path = std::env::var_os("PATH");
            let old_sandbox_launcher = std::env::var_os("RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER");
            let mut path_entries = vec![bin_dir.clone()];
            if let Some(old_path) = old_path.as_ref() {
                path_entries.extend(std::env::split_paths(old_path));
            }
            std::env::set_var("PATH", std::env::join_paths(path_entries)?);
            std::env::set_var("RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER", &sandbox_launcher);
            Ok(Self {
                bin_dir,
                old_path,
                old_sandbox_launcher,
                _lock: lock,
            })
        }
    }

    #[cfg(unix)]
    impl Drop for FakeSlither {
        fn drop(&mut self) {
            let restore = |name: &str, old_value: Option<OsString>| match old_value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            };
            restore("PATH", self.old_path.take());
            restore(
                "RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER",
                self.old_sandbox_launcher.take(),
            );
            let _ = std::fs::remove_dir_all(&self.bin_dir);
        }
    }

    #[cfg(unix)]
    fn test_project(root: &Path) -> ProjectModel {
        ProjectModel {
            root: root.to_path_buf(),
            project_type: crate::satori::types::ProjectType::Foundry,
            source_files: Vec::new(),
            test_files: Vec::new(),
            docs: Vec::new(),
            foundry_toml: Some(root.join("foundry.toml")),
            hardhat_config: None,
            package_json: None,
            remappings: None,
            detected_protocols: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn fake_slither_succeeds_end_to_end_through_the_sandboxed_run_and_is_persisted() {
        let _fake_slither = FakeSlither::install().unwrap();
        let project_root = std::env::temp_dir().join(format!(
            "rustyfuzz-satori-slither-project-{}",
            Uuid::new_v4().simple()
        ));
        let run_dir = std::env::temp_dir().join(format!(
            "rustyfuzz-satori-slither-run-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&project_root).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        let project = test_project(&project_root);
        let result = run_slither_tool(&project, &run_dir, true).unwrap();

        assert!(result.available, "slither should be reported as available");
        assert!(
            result.success,
            "slither should have run to completion and been persisted"
        );
        let artifact_path = run_dir.join("analysis").join("slither.json");
        assert_eq!(result.artifact.as_deref(), Some(artifact_path.as_path()));
        let persisted = std::fs::read_to_string(&artifact_path).unwrap();
        assert!(persisted.contains("\"success\":true"));
        // crytic-compile's real side effect: a cache directory in the
        // project's own cwd, not analysis_dir -- proves the writable bind
        // was actually project.root, not somewhere Slither couldn't write to.
        assert!(project_root.join("crytic-export/cache.json").exists());
        // The temporary --json artifact must have been cleaned up afterward,
        // not deleted before the read-back that populated `artifact_path`.
        let leftover_temporaries: Vec<_> = std::fs::read_dir(&project_root)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".satori-slither.")
            })
            .collect();
        assert!(
            leftover_temporaries.is_empty(),
            "temporary artifact(s) left behind: {leftover_temporaries:?}"
        );

        std::fs::remove_dir_all(&project_root).unwrap();
        std::fs::remove_dir_all(&run_dir).unwrap();
    }

    /// Regression test for a bug this CI branch actually hit: against a
    /// real, genuinely vulnerable fixture, real Slither correctly
    /// compiled, analyzed, and found a real `reentrancy-eth` finding --
    /// and exited 255 purely because that finding existed, which is
    /// Slither's own documented, intentional convention (exit nonzero
    /// when any detector fires, absent `--fail-none`). `run_slither_tool`
    /// used to gate `success` (and even whether it attempted to read the
    /// artifact at all) on `output.status.success()`, which meant Satori's
    /// cross-validation against Slither could never report success
    /// against exactly the inputs that matter most: contracts with real
    /// findings. This reproduces that shape with a fake `slither` that
    /// writes a valid artifact but exits 255, and asserts the tool run is
    /// still reported as successful with the artifact persisted.
    #[cfg(unix)]
    #[test]
    fn fake_slither_exiting_nonzero_for_findings_is_still_reported_as_a_successful_run() {
        let _fake_slither = FakeSlither::install_with_exit_code(255).unwrap();
        let project_root = std::env::temp_dir().join(format!(
            "rustyfuzz-satori-slither-nonzero-project-{}",
            Uuid::new_v4().simple()
        ));
        let run_dir = std::env::temp_dir().join(format!(
            "rustyfuzz-satori-slither-nonzero-run-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&project_root).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        let project = test_project(&project_root);
        let result = run_slither_tool(&project, &run_dir, true).unwrap();

        assert!(result.available, "slither should be reported as available");
        assert_eq!(result.exit_code, Some(255));
        assert!(
            result.success,
            "a nonzero exit caused only by real findings must not be \
             reported as a failed run, or Satori could never cross-validate \
             against a genuinely vulnerable contract"
        );
        let artifact_path = run_dir.join("analysis").join("slither.json");
        assert_eq!(result.artifact.as_deref(), Some(artifact_path.as_path()));
        assert!(std::fs::read_to_string(&artifact_path)
            .unwrap()
            .contains("\"success\":true"));

        std::fs::remove_dir_all(&project_root).unwrap();
        std::fs::remove_dir_all(&run_dir).unwrap();
    }
}
