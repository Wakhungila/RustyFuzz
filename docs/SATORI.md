# Satori

Satori is RustyFuzz's AI-guided semantic audit harness. It ingests a smart-contract repository, builds deterministic protocol context, selects critical functions, asks the configured OpenCode Zen free model for bounded hypotheses, converts useful hypotheses into RustyFuzz job JSON and Foundry PoC scaffolds, and emits reports that clearly separate hypotheses from validated findings.

## What Satori Is

- A repo modeling, packetization, and audit-control layer for RustyFuzz.
- A compact-context OpenCode Zen client behind the `llm` feature.
- A deterministic artifact generator for jobs, PoC scaffolds, memory, and reports.
- A safety gate: model output is treated as hypothesis until local evidence exists.

## What Satori Is Not

- It is not live exploit automation.
- It does not broadcast transactions.
- It does not use private keys.
- It does not mark hypotheses as findings without local replay, Foundry, or RustyFuzz evidence.

## Safety Model

The configured Zen model proposes hypotheses. RustyFuzz, Foundry, local fixtures, and fork-safe replay decide truth. If a path requires live execution or missing target data, Satori marks it `NeedsMoreContext` or `PlausibleUnvalidated`, not confirmed.

## Commands

No LLM:

```bash
cargo run -- satori ingest ./protocol
cargo run -- satori graph ./protocol
cargo run -- satori packets ./protocol --max-critical-functions 8
```

With OpenCode Zen:

```bash
export OPENCODE_API_KEY="..."

cargo run --features llm -- satori audit ./protocol \
  --model big-pickle \
  --max-critical-functions 8 \
  --max-hypotheses-per-function 2 \
  --min-confidence 0.40 \
  --validate true \
  --generate-jobs true
```

## RPC API Key Origin Allowlist

When an RPC API key is configured, its request origin must be explicitly allowlisted. Set the comma-separated origins without paths, queries, fragments, or credentials:

```bash
export RUSTYFUZZ_RPC_API_KEY_ALLOWED_ORIGINS="https://rpc.example.com,https://rpc.example.org"
```

Origins must use `http` or `https` and match the normalized RPC URL origin exactly. If the variable is unset or does not contain the RPC origin, authenticated RPC requests fail closed.

Report:

```bash
cargo run -- satori report <run_id>
```

## Artifact Layout

```text
satori/runs/<run_id>/
  run.json
  project.json
  static_analysis.json
  critical_functions.json
  graph.json
  packets/
  hypotheses.json
  jobs/
  jobs.json
  foundry_poc/
  foundry_pocs.json
  validation_verdicts.json
  report.json
  report.md

satori/cache/
satori/memory/events.jsonl
satori/reports/latest.md
```

## Verdict Statuses

- `NeedsMoreContext`: Missing ABI, address, fork, concrete target bindings, or local fixture state.
- `PlausibleUnvalidated`: Hypothesis exists but no deterministic evidence exists.
- `JobGenerated`: RustyFuzz job JSON was produced.
- `FoundryPocGenerated`: Foundry scaffold was produced; this is not proof.
- `FoundryCompiled`: Generated test compiled locally.
- `FoundryTestSignal`: Foundry produced a relevant local test signal.
- `RustyFuzzSignal`: RustyFuzz produced a relevant local signal.
- `ValidatedLocal`: Deterministic local evidence supports the hypothesis.
- `ValidatedMinimized`: A minimized local sequence still supports the hypothesis.
- `ValidatedEconomicImpact`: Replay/minimization plus economic evidence supports the issue.

## Current Validation Path

Satori v1 generates RustyFuzz job specs and Foundry scaffolds. It inspects whether concrete replay context exists and reports missing context explicitly. Direct jobs with complete target, RPC, block, and executable sequence context can run bounded RustyFuzz validation.

CI runs the no-LLM static pipeline against
`benchmarks/historical/known_vulnerable/contracts/VulnerableKnownFixtures.sol`
through `scripts/validate_satori_benchmark.py`. The 2026-12-06 run completed
and scored 27 critical functions. This is a pipeline smoke/regression check,
not evidence that Satori found or validated a vulnerability; protocol
classification remains heuristic.

## How To Wire Jobs Into RustyFuzz

Use the generated `satori/runs/<run_id>/jobs/*.rustyfuzz.json` as a machine-readable plan. Each job includes actor roles, sequence template, mutation focus, invariants, objective, success condition, and fork hints when available.

## Limitations

- Static extraction is layered but still heuristic when Slither/Foundry artifacts are unavailable.
- The OpenCode Zen path requires `--features llm` and `OPENCODE_API_KEY`.
- Foundry scaffolds may need manual contract bindings before they compile.
- Direct RustyFuzz campaign execution is limited to jobs with complete executable context; semantic-only jobs remain unvalidated.

## Next Steps

1. Add a direct RustyFuzz campaign adapter for `RustyFuzzJobSpec`.
2. Replace more source heuristics with Slither or compiler AST data.
3. Add SQLite memory after JSONL proves useful.
4. ~~Expand deterministic DeFi detectors for ERC4626, lending, AMM, governance,
   bridge, and upgradeability.~~ Done: `protocol_hints()` in
   `src/satori/analysis/ast.rs` now also recognizes ERC20, Bridge, Staking,
   LiquidStaking, Governance, Perps, and Options, and the two bugs that made
   `detected_protocol_hints` show `["Unknown"]` on well-known patterns are
   fixed: (a) hints used to be computed over the *whole file's* text, so
   every contract in a multi-contract file shared one undifferentiated hint
   set; they're now computed per contract, from that contract's own sliced
   body (brace-matched, with comments and string-literal contents blanked
   out first so a stray `{`/`}` inside one can't corrupt the span); (b) the
   repo-level `detected_protocol_hints` field was set once to `[Unknown]`
   during ingest, before any contract had been parsed, and nothing ever
   updated it afterward -- it's now the real deduplicated union of every
   contract's own hints (`aggregate_protocol_hints`), recomputed and
   persisted back into `project.json` once static analysis runs. Remaining
   gap: detection is still regex/keyword heuristics over source text, not
   compiler AST or Slither data -- see item 2 above.
5. Benchmark Satori on historical fixtures and track time-to-signal, cost-to-signal, false positives, and validated findings.
6. ~~Make Slither/Foundry cross-validation actually run in CI (bubblewrap
   provisioning).~~ Done: a new `satori-external-analyzers` CI job installs
   bubblewrap, Foundry, and Slither, opts in via
   `RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS=1`, and runs
   `scripts/validate_satori_external_analyzers.py` against a dedicated
   Foundry-compatible fixture
   (`benchmarks/satori_external_analyzers/fixtures/vulnerable_vault`,
   `benchmarks/historical/known_vulnerable` has no `foundry.toml`), asserting
   `available: true` and `success: true` for both tools as a hard gate
   failure, not the informational note the static-pipeline gate still
   correctly uses for an environment that has neither tool. Getting this to
   pass for the first time found Slither could never actually succeed inside
   the sandbox at all, from two independent bugs in
   `src/satori/analysis/slither.rs`, both only observable with a real
   bubblewrap sandbox (a passthrough test-only launcher doesn't exercise
   real `--ro-bind`/`--bind` semantics, which is why neither bug had unit
   test coverage before): (a) the sandbox's one writable bind was pointed at
   `analysis_dir`, but `crytic-compile` creates a `crytic-export/` cache
   relative to Slither's own cwd (the project root) as an ordinary side
   effect of compiling, so that write failed with "Read-only file system"
   before Slither ever produced output -- the bind now points at
   `project.root`, matching `run_foundry_tools`' existing pattern and real
   Slither's real unsandboxed behavior; (b) the temporary `--json` artifact
   was deleted immediately after a successful run, before the next step
   ever read it back, via `with_temporary_cleanup`'s unconditional `Ok`
   branch -- cleanup on the command-run step now only fires if the command
   never ran at all, leaving the artifact for the read-back that follows.
   `forge build`'s own on-demand solc download (`~/.svm`, or
   `~/.local/share/svm` on a runner where `~/.svm` doesn't pre-exist) lives
   outside the directories the sandbox binds by default, so the CI job
   pre-warms it with one unsandboxed `forge build` and exposes it read-only
   via `RUSTYFUZZ_SATORI_TOOLCHAIN_ROOTS`. Getting the real CI job (as
   opposed to local reproduction) to pass then found two more bugs, neither
   catchable locally because both are specific to the real GitHub Actions
   `ubuntu-latest` runner image and to real ELF/Python binaries rather than
   the shell-script test doubles used elsewhere: (c) GitHub's
   `ubuntu-latest` image is Ubuntu 26.04, which (like every Debian/Ubuntu
   release, unlike Fedora/RHEL) restricts unprivileged user namespaces via
   AppArmor by default (`kernel.apparmor_restrict_unprivileged_userns=1`)
   -- exactly the mechanism `bwrap` itself relies on without being
   setuid-root, so `bwrap` was installed but still couldn't construct a
   sandbox at all; the CI job now lifts this with
   `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` and
   verifies sandbox construction directly as its own step. (d)
   `wrap_with_bwrap()` in `src/satori/containment.rs` made `/lib64` --
   where every dynamically linked ELF's `PT_INTERP` names
   `ld-linux-x86-64.so.2` -- reachable with `--symlink usr/lib64 /lib64`,
   which assumes a Fedora/RHEL-style usr-merge where `/usr/lib64` is real;
   Debian/Ubuntu (including this runner) has no `/usr/lib64` at all, so
   that symlink was dangling inside the sandbox and *every* dynamically
   linked binary's `execve()` failed with ENOENT -- indistinguishable from
   the binary itself being missing, which is exactly what `forge`'s
   `available: false` looked like until the diagnostic improvement below
   surfaced the real `prlimit: failed to execute forge: No such file or
   directory`. Fixed by `--ro-bind-try /lib64 /lib64` (binds the host's
   real `/lib64` when one exists; a silent no-op otherwise), with a new
   regression test
   (`bwrap_sandbox_can_execute_a_real_dynamically_linked_binary` in
   `containment.rs`) that runs plain `/usr/bin/true` through the real,
   non-test sandbox construction -- the `FakeForge`/`FakeSlither` shell
   scripts used elsewhere never exercised ELF interpreter resolution, so
   this bug had no coverage before. (e) Slither's own `available: false`
   had a different cause: `pip install` with no active virtualenv installs
   into the PEP 668 "user scheme", so `slither-analyzer`'s actual package
   lives at `$HOME/.local/lib/pythonX.Y/site-packages/slither` -- a
   directory separate from the `slither` entry script's own directory
   (which the sandbox already binds automatically), so the sandboxed
   `slither --version` failed with `ModuleNotFoundError: No module named
   'slither'`. Fixed by adding `$HOME/.local` to the CI job's
   `RUSTYFUZZ_SATORI_TOOLCHAIN_ROOTS`. Diagnosing (d) and (e) at all
   required first changing `tool_available()` (`foundry.rs`, and its
   inline equivalent in `slither.rs`) from a bare bool/fixed string into a
   `Result<(), String>` that surfaces the real reason -- a missing binary,
   a non-zero exit, a timeout, or (as here) the sandbox failing to run the
   tool at all -- as `ToolRun.stderr_snippet`, since the fixed string
   "forge/slither is not installed or not on PATH" made every one of these
   very different failures look identical. (f) Even with (c), (d) and (e)
   fixed, `forge --version` still failed identically in CI
   (`prlimit: failed to execute forge: No such file or directory`), and
   slither -- whose own module import now worked -- failed the same way
   trying to shell out to `forge` itself. Reconstructing
   `wrap_with_bwrap()`'s exact invocation by hand in CI with
   `strace -f -e trace=execve` found the real cause: `foundryup` installs
   `forge` as a *symlink* at `~/.foundry/bin/forge` pointing into a
   separate, versioned directory
   (`~/.foundry/versions/foundry-rs/foundry/<version>/forge`).
   `resolve_program_on_host` canonicalizes (follows the symlink) to find
   the right directory to bind, which is correct -- but `wrap_with_bwrap`
   then executed the *bare, unresolved* `"forge"` name, which the
   sandboxed process has to find by searching `PATH`, and `PATH` points
   at `~/.foundry/bin` -- a directory that was never bound (only the
   *canonicalized target's* parent, the versions directory, was). The
   strace showed `execve()` failing with ENOENT on every single `PATH`
   entry in turn, including the real `~/.foundry/bin/forge`, since none
   of those directories exist in the sandbox's view at all --
   indistinguishable from the tool being missing. Fixed by executing the
   already-resolved absolute path directly instead of the bare name,
   sidestepping `PATH` search inside the sandbox entirely so a symlink
   crossing into an unbound directory can no longer matter. A second
   regression test
   (`bwrap_sandbox_can_execute_a_tool_installed_as_a_symlink_into_another_directory`
   in `containment.rs`) reproduces the exact layout (a fake tool
   symlinked from one directory into a binary that actually lives in
   another) and would have caught this; like (d)'s test, it had no
   coverage before because the `FakeForge`/`FakeSlither` test doubles
   install their fake tool as a plain file directly on `PATH`, never as a
   symlink elsewhere. With (c) through (f) all fixed, the CI job's two
   real bugs found while building on real infrastructure (d and f) are
   both specific to things no amount of local reproduction with test
   doubles could have surfaced -- a real GitHub-hosted runner's exact
   distro layout, and a real Foundry install's exact on-disk layout --
   which is exactly why this item's work kept finding a *new* failure
   each time the previous one was fixed, rather than going green in one
   pass. (g) One more, after (f): with forge's own `--version` check
   passing, slither's gate run still failed, now with
   "Cannot execute `forge`, is it installed and in PATH?" from inside
   slither's own Foundry-platform support (`crytic-compile`), which
   shells out to `forge config --json` as a plain Python `subprocess`
   call *from inside the already-sandboxed slither process* -- not
   through `wrap_with_bwrap()` at all, so `forge`'s directory was never
   bound as a side effect of resolving `forge` the way it is for forge's
   *own*, separate sandboxed invocation. Fixed by adding `$HOME/.foundry`
   (not just `$HOME/.foundry/bin`, for the same symlink reason as (f)) to
   the CI job's `RUSTYFUZZ_SATORI_TOOLCHAIN_ROOTS`, which every sandboxed
   invocation binds unconditionally. (h) With (g) fixed, Slither then ran
   completely successfully for the first time -- it compiled the fixture
   via `forge`, analyzed it with all 93 detectors, and found exactly the
   intended `reentrancy-eth` finding on `VulnerableVault.withdraw` -- but
   the gate run still failed, now with a nonzero exit *after* that output:
   "`.satori-slither.<uuid>.tmp` exists already, the overwrite is
   prevented". This was a genuine bug in `run_slither_tool` itself, not
   anything CI- or environment-specific: it pre-created the `--json`
   output path as an empty placeholder file (via `create_new(true)`) to
   reserve a unique name before invoking Slither, but Slither's own
   `--json` writer refuses to overwrite a path that already exists --
   correct behavior on Slither's part, guarding against a human
   accidentally clobbering an existing file, but fatal here since this
   tool created the very file Slither then refused to touch. Fixed by not
   pre-creating the path at all: a `Uuid::new_v4()` name is already
   collision-proof enough that reserving it atomically ahead of time
   bought nothing worth losing Slither's own output over. This bug had
   been latent since the very first version of this function and was
   only ever reachable once (c) through (g) let Slither get far enough to
   succeed and actually try to write its result. (i) One more, surfaced
   by that same real run: even with (h) fixed, the gate still failed,
   because `run_slither_tool` gated both `success` and whether it even
   attempted to read the artifact back on `output.status.success()`.
   Slither's own documented convention is to exit nonzero whenever any
   detector finds something (absent `--fail-none`) -- independent of
   whether the run itself succeeded -- and the fixture's whole purpose is
   a real, intentional reentrancy bug, so Slither correctly found it and
   exited 255 purely because of that finding. Gating success on the exit
   code meant Satori's own cross-validation against Slither could never
   report success against exactly the inputs that matter most: contracts
   with real findings. Fixed by basing `persisted`/`success` solely on
   whether a parseable, appropriately sized JSON artifact was actually
   written, independent of the exit code, with each fallible read/parse
   step degrading to "no usable artifact" rather than a hard pipeline
   error. A new regression test
   (`fake_slither_exiting_nonzero_for_findings_is_still_reported_as_a_successful_run`)
   reproduces the shape directly: a fake `slither` that writes a valid
   artifact but exits 255, asserting the tool run is still reported
   successful. Like (f) and (h), this had no coverage before, since the
   `FakeSlither` test double always exited 0 until this test gave it a
   way not to. (j) A third analyzer, Aderyn (`src/satori/analysis/aderyn.rs`),
   was wired into `src/satori/analysis/mod.rs` under the same
   `RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS` opt-in as forge/slither, which broke
   this gate again: `scripts/validate_satori_external_analyzers.py` treated
   every entry in `tool_runs` as hard-gated, so Aderyn's `available: false`
   in CI (nothing provisions it there) failed the job. Installing it was not
   an available fix: Cyfrin has retired Aderyn with no supported install
   path at all, confirmed directly rather than assumed -- every version ever
   published to crates.io is yanked, the `@cyfrin/aderyn` npm package returns
   404 (unpublished, not merely deprecated), and GitHub release binaries have
   been withdrawn (the repo's own README states "Aderyn is retired and no
   longer maintained. There are no supported installation or upgrade
   paths."). Building it from source in CI was rejected too: vendoring an
   abandoned security analyzer indefinitely, with no upstream fixes or
   detector updates ever again, is a supply-chain liability this project
   shouldn't take on just to keep one CI job green. Fixed in the gate script
   instead: only `forge` and `slither` (`HARD_GATED_TOOLS`) are hard-gated;
   any other tool_run is logged informationally (available/success/stderr)
   but never fails the gate. Aderyn's own integration in `mod.rs` is
   untouched -- it still runs and reports results for any operator who has a
   working local install, same as before -- only the CI gate's requirement
   changed.
7. **Rank report findings by economic impact, not insertion order.** The
   engine already computed a real, replay-time `EconomicDeltaReport` per
   finding (`promote_finding_artifact` in `src/engine/promotion.rs`, via
   `verifier.replay_with_economic_views`), and `ValidationVerdict`
   (`src/satori/validation/rustyfuzz_runner.rs`) already carried it as
   `economic_impact` -- but `src/satori/report/markdown.rs`, the
   human-facing report, still rendered both the "Validated Findings" and
   "Plausible But Unvalidated" sections in raw insertion order, with the
   validated section showing only a bare count. Fixed by adding
   `ranked_by_economic_impact`, `estimated_profit_wei` (parses the decimal
   `U256` embedded in `EconomicImpact.protocol_delta` as
   `"estimated_profit=<wei>"`, defaulting to zero on missing/malformed data),
   and `format_economic_impact`, and rewriting both sections into actual
   sorted, formatted lists: "Validated Findings (Ranked by Economic Impact)"
   and "Plausible But Unvalidated Items (Ranked by Economic Impact)".
   Validated/unvalidated stays the primary tier; economic magnitude ranks
   within each tier. (Not a Satori-pipeline fix, but it's the report this
   pipeline produces, so it's noted here too; see
   [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) item 1.10 for the full
   writeup and proof.)

Related but outside this file's own scope: a concolic hint soundness audit
(`src/engine/soundness_audit.rs`) now verifies that `ConcolicSolver`'s
predictions actually hold on concrete re-execution, closing a real gap where
nothing checked that beyond a coverage-feedback proxy. This lives in the
general fuzzing engine, not the Satori semantic-audit pipeline, so it isn't
listed as a numbered item here; see
[PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) item 5.5.
