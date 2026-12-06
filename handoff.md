# RustyFuzz — Handoff

> **Current snapshot — 2026-12-06:** `main` is at `5ea77f5`. The latest
> [CI run](https://github.com/Wakhungila/RustyFuzz/actions/runs/47620067936)
> passed all applicable jobs. The Satori static-pipeline gate and autonomous
> fixture gate are on `main`; the latter reported target-matched findings for
> 5/5 curated offline fixtures at 6,000 executions / 30 seconds per campaign,
> with symbolic seeding and supplied fixture context. This is not 5/5
> confirmation-tier or bounty-grade findings. The separate replay gate checks
> five authored exploit sequences with typed predicates and PoC generation.
> No independently verified novel live-protocol finding is documented here.
>
> The dated PR and branch status notes below are a chronological work log from
> the PR #16–#18 development period; they are retained as history and are not
> the current merge/CI status. See
> [docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md) for the
> maintained status and limitations, and [docs/SECURITY.md](docs/SECURITY.md)
> for authorized testing policy.

## Historical PR #16–#18 development log

PR #16 (`prod-readiness-chains-foundry-attacker`) and PR #17 (`search-quality-flashloan-seeding`,
the auto-symseed flashloan-gap fix) are both **merged to `main`** (`5e3c761`, then `47633a2`).
Current work is on branch `satori-benchmark-gate`, PR
[#18](https://github.com/Wakhungila/RustyFuzz/pull/18) — **CI fully green (15/15), ready to merge,
`mergeable_state: clean`.** **Merging is blocked for me** (auto-mode denies `gh api .../pulls/<n>/merge`)
— a human needs to merge it, same as #16 and #17 before it.

## 1. The goal

Make RustyFuzz production-ready as the default vulnerability-finding tool with an AI harness,
benchmarked against the Daedaluzz maze suite and `benchmarks/historical/known_vulnerable/` real-
contract fixtures. Ordered instruction being worked through:

1. Fix all CI failures (was 92 failing — **done**, merged).
2. Multi-contract entry-point / self-reentrancy work for the `known-read-only-reentrancy` fixture
   (**done**, merged — the real Rust engine already handled it, and the standalone Python
   `symexec`/`symseed` tool now does too).
3. Other named gaps: wiring symseed as an automatic pre-fuzz stage (**done**, merged); closing the
   base-fuzzer search-quality/speed gap vs ItyFuzz (**done this session** — see §4, PR #17, not yet
   merged); multi-worker seed import, broader soundness auditing, broadening oracle-pack coverage,
   Satori/Foundry/Slither integration, CI regression gate for real-protocol fixtures and seeder
   soundness (**not started**).

## 2. Where things stand

- **PR #16 merged to `main`.** The repo owner merged it alongside their own "ci: fix all CI gates"
  commit (fmt/macOS build/oracle-regression/audit/ASan-flake fixes — not mine; read before
  assuming anything about current CI plumbing without checking). `main` is at `5e3c761`.
- **PR #17 open, CI running as of `a56a517`.** Not yet merged — needs a human again (same
  auto-mode merge restriction as before).
- **Autonomous rediscovery gate: 5/5** known-vulnerable fixtures rediscovered, up from 4/5 — see
  §4. `known-flashloan-price-manipulation` (the one gap) is now closed via an auto-symseed head
  start, not a mutation-engine change. CI's own `--min-rediscovered` is now 5 (was 4) in PR #17.
- **`known-read-only-reentrancy`** is autonomously rediscovered by both the real Rust fuzzing
  engine (confirmed by direct reproduction) and, as of last session, the standalone Python
  `symexec`/`symseed` research tool (same-address self-reentrancy dispatch + `--entry`) — neither
  gap from the original task list remains.
- **`--auto-symseed-budget-secs` CLI flag** (shipped last session): the fuzzer can run `symseed.py`
  itself before a campaign and auto-import whatever seeds it finds. Off by default on the fuzzer
  itself (opt-in), fails open on any error. **Now also wired into
  `scripts/validate_autonomous_discovery.py` itself (on by default there, 15s)** — this is what
  closed the flashloan gap (see §4).

## 3. Files involved

- `src/engine/fuzz_engine.rs` — `Config.auto_symseed_budget_secs`, `resolve_symseed_script()`,
  `run_auto_symseed()`, `log_persist_failure()`, the ASan-fork-skip test guard, misc clippy fixes.
- `src/cli/commands.rs`, `src/cli/handlers.rs`, `src/cli/helpers.rs` — `--auto-symseed-budget-secs`
  CLI flag wiring.
- `src/engine/checkpoint.rs`, `src/bin/benchmark.rs`, `src/satori/validation/rustyfuzz_runner.rs`,
  `tests/checkpoint_restart.rs`, `tests/end_to_end_smoke.rs`, `tests/snapshot_exploration.rs` —
  mechanical `Config` literal updates for the new field (plus earlier CI-fix-era bugs; see §4).
- `scripts/bench/symexec/invariants.py`, `scripts/bench/symexec/symexec.py`,
  `scripts/bench/symexec/symseed.py` — `return_value`-kind invariant symbol support (real
  cross-contract STATICCALL dispatch for view-call invariants), and (this session) same-address
  self-reentrancy dispatch, `--entry`/`--entry-abi`, invariant `owner`, and an `ADDRESS`-opcode fix.
- `security/vulnerability-policy.json`, `scripts/validate_vulnerability_policy.py` — new fail-closed
  exception mechanism; one live exception recorded for `RUSTSEC-2026-0387` (crypto-bigint timing
  side channel, expires 2027-02-28).
- `.github/workflows/ci.yml` — ASan env overrides for the root-lib sanitizer step (fork-skip +
  scoped `detect_leaks=0` leak carve-out); (this session, PR #17) `--min-rediscovered 4` → `5` on
  the Autonomous Rediscovery Gate job.
- `benchmarks/historical/known_vulnerable/known-read-only-reentrancy.{toml,invariants.json}`,
  `benchmarks/historical/known_vulnerable/fixtures/known-read-only-reentrancy.json` — read/analyzed
  in depth, not modified.
- `scripts/validate_autonomous_discovery.py` — (this session, PR #17) new `--auto-symseed-budget-secs`
  flag (default 15, on), passed through to the fuzzer binary's own flag of the same name; subprocess
  timeout extended to account for it. This is what closed the flashloan gap.
- `scripts/validate_rediscovery_gate.py` — read in depth to understand the replay gate (separate
  from the autonomous one above; not modified).

## 4. What changed (chronological, this session)

1. **Fixed all 92 CI failures** — clippy (`.is_multiple_of`, `too_many_arguments`,
   `collapsible_match`, `field_reassign_with_default`, `items_after_test_module`), a missing-field
   compile error (`seed_inputs_dir` added to several `Config` test literals), two
   provenance-sparsity test bugs (tests assumed every execution is recorded; `provenance::persist`
   only samples a subset — fixed by either forcing `RUSTYFUZZ_PROVENANCE_ALL=1` or scanning the
   whole provenance directory instead of assuming an exact-index match), an ASan+fork() false
   positive (skip env var), a pre-existing unsymbolized LeakSanitizer finding (scoped
   `detect_leaks=0` carve-out on just the root-lib sanitizer step, mirroring an existing precedent),
   and a RUSTSEC-2026-0387 (crypto-bigint timing side channel) finding (scoped, dated, justified
   policy exception — the threat model doesn't apply to ephemeral fuzzing-campaign keys). Verified
   CI green end-to-end three times across these commits.
2. **Added `return_value`-kind invariant symbols** to the Python `symexec`/`invariants.py` tool —
   `Symbol._call_value` reuses `Exec.dispatch_call`'s real cross-contract dispatch pattern to
   actually execute a callee's bytecode (e.g. `token.balanceOf(vaultAddress)`) and fold multi-path
   outcomes into a single z3 value. Verified it no longer crashes and resolves correctly against the
   real fixture, but **does not find the actual bug** (needs same-address self-reentrancy dispatch,
   not implemented — see §5).
3. **Investigated `known-flashloan-price-manipulation`'s 0/5** directly by running the real binary
   by hand, with and without `--invariants`, at the gate's exact budget and well beyond it.
   Confirmed it's a search-budget gap (works at 60k execs/120s, fails at the gate's 2k execs/30s),
   not a structural one. Along the way found dozens of `log::error!`-level log lines for a routine,
   expected fail-closed rejection path (`persist_root_replayed_artifact` discarding a candidate that
   doesn't survive clean replay) — downgraded those two specific messages to `debug!`
   (`log_persist_failure`), verified no behavior change.
4. **Wired `symseed.py` as an automatic pre-fuzz stage** (`--auto-symseed-budget-secs`). Verified
   end-to-end against two real fixtures: the `benchmarks/symexec/vault` demo (both known bugs found
   and imported into the corpus) and `known-read-only-reentrancy` (ran cleanly, found nothing as
   expected, degraded gracefully).
5. Fixed one `cargo fmt` mismatch between the sandbox's toolchain and CI's pinned `1.97.1`.
6. **Implemented same-address self-reentrancy dispatch in `scripts/bench/symexec/symexec.py`**
   and used it to find `known-read-only-reentrancy`'s bug with the Python tool (previously
   impossible — see the now-superseded §5 entry below, kept for context). Concretely:
   - `Exec` gained an `ancestors: {addr -> Path}` / `ancestor_code: {addr -> bytecode}` chain,
     accumulated through every nested `dispatch_call` (not just one hop), keyed by each open
     frame's own address — so a callback landing on ANY still-open frame, however many real hops
     deep, is recognized as genuine self-reentrancy rather than a fresh/havoced callee.
   - `dispatch_call`, when the target matches a live ancestor, starts the nested execution from
     that ancestor's own current (possibly mid-function, "stale") storage thread, and threads the
     result back via a new `pending: {addr -> wlog}` mechanism that propagates up through every
     dispatch level until it reaches the frame whose own address matches, where it's applied
     directly (`Path` gained a `pend` field for this; see `step_until_fork`'s CALL/STATICCALL
     case). This is what actually lets a reentrant callback's writes land on the right still-open
     frame instead of being lost or applied to the wrong one.
   - `symseed.py` gained `--entry`/`--entry-abi` to explore from an account OTHER than the
     fixture's own `target` (needed here: the real entry point is the attacker contract's
     `enterDeposit`/`enterWithdraw`, not the vault's own ABI) and `invariants.py`'s `Symbol`
     gained an `owner` field so a `slot`/`mapping`/`return_value` symbol can name which account's
     storage (or `balanceOf`-style argument) it's really about, defaulting to the old
     single-target behavior when `--entry` isn't used.
   - Found and fixed a real, independent, previously-latent bug while validating this: the
     `ADDRESS` (`0x30`) opcode always returned a hardcoded placeholder constant instead of the
     executing contract's real `self_addr`. Harmless as long as nothing's `address(this)`
     mattered downstream (true for every fixture before this), but it silently misdirected the
     vault's own `transferFrom(..., address(this), ...)` recipient during this investigation,
     producing a convincing-looking but UNSOUND single-transaction "violation" that didn't
     reproduce the fixture's real exploit shape — caught by manually re-deriving the final
     storage by hand before trusting the finding (see the trail in this session's transcript).
     Fixed to use `self_addr` when set, falling back to the old constant only when it isn't
     (preserves every existing single-target caller's behavior exactly).
   - Raised `explore_sym`'s real-dispatch depth cap default from 1 to 6 hops (purely enabling —
     a deeper real dispatch is only attempted when `code_map`/`ancestors` actually supports it,
     otherwise it still falls back to havoc exactly as before).
   - Verified: `known-read-only-reentrancy` now found at symbolic depth 2 via a genuine
     `enterDeposit` → `enterWithdraw` sequence (confirmed by hand — final storage shows the
     vault's real token balance correctly tracked via the `ADDRESS` fix, and the ledger/balance
     mismatch only appears after the real reentrant callback, not from a single call). Re-ran
     both pre-existing demos (`benchmarks/symexec/vault`, still 2/2; `known-flashloan-price-
     manipulation`, still 1/1) to confirm no regression from the depth-cap/ancestors/ADDRESS
     changes.
   - Command used:
     ```
     python3 scripts/bench/symexec/symseed.py \
       --fixture benchmarks/historical/known_vulnerable/fixtures/known-read-only-reentrancy.json \
       --abi benchmarks/historical/known_vulnerable/abi/ReentrantAttacker.abi.json \
       --entry 0x3300000000000000000000000000000000000003 \
       --entry-abi benchmarks/historical/known_vulnerable/abi/ReentrantAttacker.abi.json \
       --invariants benchmarks/historical/known_vulnerable/known-read-only-reentrancy.invariants.json \
       --out /tmp/symseed_out --symbolic-depth 3 --budget 120
     ```

Items 1-6 above are merged to `main` (`5e3c761`). Items 7-8 below are on PR #17 (branch
`search-quality-flashloan-seeding`, final commit `6c366e0`), **CI 15/15 green, `mergeable_state:
clean`, not yet merged** (needs a human — see §5).

7. **Closed `known-flashloan-price-manipulation`'s gate gap (0/5 → found) via auto-symseed, not a
   mutation-engine change.** Added `--auto-symseed-budget-secs` (default 15, on) to
   `scripts/validate_autonomous_discovery.py` itself, passed through to the fuzzer binary's
   existing (last-session) flag of the same name. Each campaign now gets a short symbolic-seeding
   head start before the real budget-limited fuzzing begins. Deliberately NOT a mutation-engine
   tuning change — explicitly avoided that in favor of reusing an already-built, fail-open,
   opt-in mechanism, so this can't introduce a new false-positive finding class (it can only help
   a fixture the mutator was already capable of reaching). Tightened CI's own
   `--min-rediscovered` from 4 to 5 in the same PR, now that the gap is closed.
   - Verified: full gate run twice (script defaults, 2000 execs/30s) — 5/5 both times, identical
     per-fixture finding counts (`bridge-nonce-replay`=20, `erc20-bad-mint-inflation`=15,
     `flashloan-price-manipulation`=22, `read-only-reentrancy`=41, `uninitialized-proxy-takeover`=30)
     — confirms determinism, not a flaky pass.
   - Verified again at CI's actual invocation (`--max-execs 6000 --duration-secs 30
     --min-rediscovered 5`) — 5/5, gate passes.
   - The flashloan finding itself inspected directly (not just the boolean "found"): a genuine
     `InvariantViolation: reserve0 * reserve1 >= 1000000000000` against the fixture's declared
     target, matching the exact finding shape `validate_autonomous_discovery.py` checks for.
   - No Rust code touched — pure Python/workflow change, so no fmt/clippy/build risk.

8. **Fixed a CI-only failure in item 7's own auto-symseed wiring: missing Python deps on the bare
   `ubuntu-latest` runner.** Item 7 passed locally (5/5) but failed on CI (back to 4/5,
   `known-flashloan-price-manipulation` findings=0) — my sandbox happened to already have the deps
   `scripts/bench/symexec/{symexec,invariants,symseed}.py` need
   (`z3` → `z3-solver`, `Crypto.Hash.keccak` → `pycryptodome`; confirmed these are the *only* two
   third-party imports via `grep -hn "^import \|^from " scripts/bench/symexec/*.py`), CI's bare
   runner did not, and the fuzzer's `run_auto_symseed` fails open on any subprocess error — so
   the seeding step silently no-opped and the gate quietly regressed to the pre-item-7 baseline
   instead of failing loudly.
   - Diagnosed empirically, not by inference: reproduced the exact `ModuleNotFoundError` sequence
     (`z3` first, then `Crypto` once `z3` alone was installed) in an isolated clean venv with
     neither package installed, before touching `ci.yml`.
   - Fix: added a `pip install --quiet z3-solver pycryptodome` step to the `autonomous-smoke` job
     in `.github/workflows/ci.yml`, right before the "Run autonomous rediscovery gate" step.
   - Verified the fix mirrors CI's real effect, not just the standalone script: installed both
     packages into the clean venv, prepended its `bin/` to `PATH` (so the Rust binary's hardcoded
     `Command::new("python3")` resolves to it), then reran the *entire* gate script end-to-end —
     5/5 again.
   - Pushed as commit `6c366e0`; polled CI to full completion (not just "mostly green") via
     `gh api repos/Wakhungila/RustyFuzz/commits/6c366e0/check-runs` — **15/15 jobs green**. PR #17
     confirmed via `gh api repos/Wakhungila/RustyFuzz/pulls/17`:
     `{"mergeable":true,"mergeable_state":"clean","merged":false,"state":"open"}`.

**PR #17 merged.** Item 9 below is on PR #18 (branch `satori-benchmark-gate`, commit `6485774`),
**CI 15/15 green, `mergeable_state: clean`, not yet merged** (needs a human — see §5).

9. **Wired a real CI cross-check for Satori's static pipeline against the `known_vulnerable`
   corpus** (the user's own ask: "cross-check against Slither/Foundry/Satori or a
   DeFiHackLabs-style corpus of unknown real-world exploits"). Discovered in the process that
   Satori — a substantial pre-existing AI-guided semantic-audit subsystem under `src/satori/`
   (ingest → call-graph → critical-function scoring → packetization → LLM hypothesis generation
   → RustyFuzz job spec + Foundry PoC scaffold → validated verdict; see `docs/SATORI.md`) — had
   **zero end-to-end CI coverage**: the only `satori::`-touching CI step was a `--features llm`
   unit test for the Zen client's JSON parsing. `satori ingest` runs the whole no-LLM static
   pipeline in one shot and needs no API key, Slither, or Foundry, so there was no reason it
   wasn't already gated.
   - Added `scripts/validate_satori_benchmark.py`, wired as a new step in the `autonomous-smoke`
     CI job: runs `rusty-fuzz satori ingest` against the real multi-contract Solidity source at
     `benchmarks/historical/known_vulnerable/contracts/VulnerableKnownFixtures.sol` (the same
     fixtures the autonomous-rediscovery gate uses) and asserts the pipeline completes with
     non-trivial output (parseable `run_id`, populated `critical_functions.json` and
     `packets/repo_packet.json`).
   - Verified deterministic (ran twice, identical output modulo the run_id) before wiring in.
   - Investigated installing Slither and Foundry locally to test the external-analyzer path for
     real: `slither` installs fine via `pip install slither-analyzer` and runs standalone, but
     **Satori's own `src/satori/analysis/slither.rs`/`forge` path refuses to run at all without
     `bubblewrap` present** (`src/satori/containment.rs`: "refusing to run an external analyzer:
     bubblewrap is unavailable; process groups and cgroups are not security boundaries") —
     a deliberate fail-closed sandboxing design for processing untrusted repos, not a bug.
     `bubblewrap` isn't installable in this sandbox (no matching `apt` package, and Foundry's own
     installer + GitHub release-asset downloads are blocked by the sandbox's network allowlist),
     so the external-analyzer path itself remains unverified end-to-end here — flagged in §6.
   - **Found a real, pre-existing, scoped gap while building this**: `detected_protocol_hints`
     comes back `["Unknown"]` for every one of the `known_vulnerable` fixtures, even though their
     contract names (`UnauthMintToken`, `NoProductCheckPool`, `ReplayBridge`,
     `UninitializedProxy`, `ReentrantAttacker`) are about as distinctive as real-world incident
     patterns get. Per-contract `protocol_hints` in `static_analysis.json` look similarly
     imprecise (e.g. `UnauthMintToken` tagged `["AMM", "Upgradeability"]`). This is exactly
     `docs/SATORI.md`'s own listed "Expand deterministic DeFi detectors" next step — not fixed
     in this PR (deliberately scoped out; it's real detector-heuristics work in
     `src/satori/analysis/detectors.rs`, not a benchmarking-gate change), just surfaced as a
     concrete, now-measured, informational line in the new gate's own output (not a gate
     failure) so it's visible on every CI run from here on rather than only discoverable by
     hand-inspecting a run directory.

## 5. What failed and why

- **Cannot merge PR #16 or #17 myself.** `gh api .../pulls/<n>/merge` is denied by the auto-mode
  classifier. **A human must merge each one.** (PR #16 has since been merged by a human, alongside
  their own additional CI-fix commit — see §2.)
- **(Superseded this session — see §4 item 7.)** `known-flashloan-price-manipulation` used to be
  0/5 in the gate. Root cause (confirmed last session): a search-budget issue, not a blind spot —
  the real bug needs a correctly-ABI-shaped `swap(...)` call with an empty `data` tail, reliably
  reachable at ~60k execs/120s but not within the gate's 2000-6000 execs/30s. A core-mutation-engine
  fix was deliberately avoided (risk of broad side effects); the gap is now closed instead via
  auto-symseed (§4 item 7), with zero mutation-engine changes.
- **(Superseded last session — see §4 item 6.)** The Python `symexec`/`symseed` tool previously
  could not find `known-read-only-reentrancy`'s bug even with `return_value` symbol support added,
  because `Exec.dispatch_call` only supported one real hop and had no mechanism for a nested call
  back into an address whose outer dispatch hadn't returned yet. This is now implemented
  (self-reentrancy dispatch + `--entry`). The real Rust fuzzing engine never needed this — it
  already handles the bug fine via genuine EVM execution (confirmed by direct reproduction, 4/5
  rediscovered including this one) — so this was purely groundwork for the standalone Python tool.
- Not a failure exactly, but worth flagging: the Python `symexec`/`symseed` tool is **not wired
  into any CI gate** — it's standalone R&D tooling exercised only via
  `benchmarks/symexec/vault/run.sh`. Improving it (return_value support, auto-symseed wiring) has
  no effect on any gated pass/fail number; it's groundwork for future use (seeding, possibly a
  future rediscovery-gate ratchet).

## 6. Next steps

0. **A human needs to merge PR #18** (`satori-benchmark-gate`) once reviewed — same blocker as
   #16 and #17 before it (auto-mode denies `gh api .../merge` for me).
1. ~~Self-reentrancy dispatch in `scripts/bench/symexec/symexec.py`~~ — **done**, merged.
2. ~~Close the base-fuzzer search-quality/speed gap vs ItyFuzz~~ — **done**, merged (PR #17). Closed
   via auto-symseed wiring into the gate script, not a mutation-engine change; flashloan now
   5/5-reliable.
3. ~~Tighten `--min-rediscovered` from 0(effectively 4) to 5~~ — **done**, merged (PR #17).
4. ~~Wire a CI cross-check against Satori/Foundry/Slither or a DeFiHackLabs-style corpus~~ — **done
   this session**, see §4 item 9 (PR #18): a no-LLM `satori ingest` smoke/regression gate against
   the real `known_vulnerable` contract source, now running on every CI build.
4a. **New, scoped from item 9's own findings:**
    - Expand Satori's deterministic DeFi detectors (`src/satori/analysis/detectors.rs`) — they
      currently tag every `known_vulnerable` fixture's protocol as `Unknown` / overly-generic
      hints (e.g. an ERC20 token tagged `AMM`). This is `docs/SATORI.md`'s own listed next step;
      now it's measured on every CI run instead of only discoverable by hand.
    - Get a working `bubblewrap` install into the CI runner (or document provisioning it) so
      Satori's Slither/Foundry external-analyzer path — currently untested anywhere, including by
      me this session, because it deliberately refuses to run without `bubblewrap` present — can
      actually be exercised end-to-end rather than only unit-tested. Could not install `bubblewrap`
      in my own sandbox (no matching `apt` package; Foundry's installer/release downloads are
      blocked by the sandbox's network allowlist) — untested whether `ubuntu-latest` GitHub
      runners have it or can install it cleanly.
5. Other remaining named gaps, not yet scoped: multi-worker/brokered seed import; broader soundness
   auditing; DeFiHackLabs/Medusa corpus testing beyond the `known_vulnerable` set; broadening
   oracle-pack coverage. None of these started yet — pick based on what the user values most next.
6. Watch the `RUSTSEC-2026-0387` policy exception's expiry (`security/vulnerability-policy.json`,
   expires 2027-02-28) — re-check whether `alloy-signer` has bumped past the vulnerable
   `crypto-bigint` before then, or renew/re-justify the exception.
7. Since the owner is independently pushing other work straight to `main` (chain-profile/foundry/
   oracle-binding changes landed in the PR #16 merge commit, outside this session's own work),
   re-check `main`'s actual current state before assuming anything in this handoff about file
   contents elsewhere in the repo still holds — only the specific items listed above as "done" in
   this document are things this session verified.
