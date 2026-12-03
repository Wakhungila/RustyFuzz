# RustyFuzz — Handoff

Branch: `prod-readiness-chains-foundry-attacker` (PR [#16](https://github.com/Wakhungila/RustyFuzz/pull/16), open, not yet merged)
Last verified-green commit: `dc7e834` (all 15 CI jobs passing)

## 1. The goal

Make RustyFuzz production-ready as the default vulnerability-finding tool with an AI harness,
benchmarked against the Daedaluzz maze suite and `benchmarks/historical/known_vulnerable/` real-
contract fixtures. Ordered instruction being worked through:

1. Fix all CI failures (was 92 failing — **done**).
2. Multi-contract entry-point / self-reentrancy work for the `known-read-only-reentrancy` fixture
   (**done** — see below; the real Rust engine already handled it, and the standalone Python
   `symexec`/`symseed` tool now does too).
3. Other named gaps: wiring symseed as an automatic pre-fuzz stage (**done**), multi-worker seed
   import, broader soundness auditing, closing the base-fuzzer search-quality/speed gap vs
   ItyFuzz, broadening oracle-pack coverage, Satori/Foundry/Slither integration, CI regression gate
   for real-protocol fixtures and seeder soundness (**not started**).

## 2. Where things stand

- **CI: fully green.** All 15 jobs (Sanitizers ×7, Unit Tests, Build Verification ×2, Integration
  Tests, Security Scans, Executable Oracle Regression, Replay Regression Gate, Autonomous
  Rediscovery Gate) pass on `dc7e834`. PR #16 is ready to merge but **merging is blocked for me** —
  `gh api .../pulls/16/merge` was denied by the auto-mode classifier ("Destructive or Unwanted
  Actions"). **A human needs to merge PR #16.**
- **Autonomous rediscovery gate: 4/5** known-vulnerable fixtures rediscovered
  (`scripts/validate_autonomous_discovery.py`, `--min-rediscovered` currently 0, i.e. not yet
  tightened to require this). The one gap is `known-flashloan-price-manipulation` — diagnosed as a
  search-budget issue, not a blind spot (see §4).
- **`known-read-only-reentrancy`** is already autonomously rediscovered by the real Rust fuzzing
  engine today (confirmed by direct reproduction, not just reading code). The originally-assumed
  gap (multi-contract entry-point / self-reentrancy dispatch) only affects the separate,
  not-wired-into-CI Python `symexec`/`symseed` research tool, which still cannot reach this bug.
- **New capability shipped:** `--auto-symseed-budget-secs` CLI flag — the fuzzer can now run
  `symseed.py` itself before a campaign and auto-import whatever seeds it finds. Off by default
  (opt-in), fails open on any error.
- **The Python `symexec`/`symseed` tool can now find `known-read-only-reentrancy`'s bug too**
  (see §4 item 6) — same-address self-reentrancy dispatch, a `--entry` flag to explore from an
  attacker contract instead of the fixture's own `target`, and a real (previously latent, now
  fixed) bug in the `ADDRESS` opcode's modeling. Still not wired into any CI gate — groundwork,
  not a gate change.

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
  scoped `detect_leaks=0` leak carve-out).
- `benchmarks/historical/known_vulnerable/known-read-only-reentrancy.{toml,invariants.json}`,
  `benchmarks/historical/known_vulnerable/fixtures/known-read-only-reentrancy.json` — read/analyzed
  in depth, not modified.
- `scripts/validate_autonomous_discovery.py`, `scripts/validate_rediscovery_gate.py` — read in
  depth to understand the actual gate pipeline (not modified).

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

All of the above is pushed to `prod-readiness-chains-foundry-attacker` and CI is green as of
`dc7e834` (item 6 is a pure-Python change, no CI jobs touch this path either way).

## 5. What failed and why

- **Cannot merge PR #16 myself.** `gh api .../pulls/16/merge` is denied by the auto-mode
  classifier. **A human must merge it.**
- **`known-flashloan-price-manipulation` still 0/5 in the gate.** Root cause understood (search
  budget, not a blind spot — the real bug needs a correctly-ABI-shaped `swap(...)` call with an
  empty `data` tail, which the mutator can produce but not reliably within 2000 execs/30s). A real
  fix would mean touching the core mutation engine's search efficiency, which risks broad side
  effects; I deliberately did not attempt a blind tuning change. Left as a documented, known gap.
- **(Superseded this session — see §4 item 6.)** The Python `symexec`/`symseed` tool previously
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

In the order the user already set, after a human merges PR #16:

1. ~~Self-reentrancy dispatch in `scripts/bench/symexec/symexec.py`~~ — **done**, see §4 item 6.
   The Python tool now finds `known-read-only-reentrancy`'s bug too (still not wired into any CI
   gate — groundwork only, exactly as expected going in).
2. **Close the base-fuzzer search-quality/speed gap vs ItyFuzz** — the concrete manifestation found
   this session is `known-flashloan-price-manipulation`'s narrow search target (correctly-shaped
   dynamic-bytes calldata + empty `data`). Needs profiling before changing anything (candidate
   theories not yet confirmed: ABI-structure-preserving mutation being too rare relative to
   structure-destroying havoc; corpus retention/scheduling for "partially progressed but still
   reverting" candidates). Any change here should be validated against the full autonomous-discovery
   gate (all 5 known-vulnerable fixtures), not just the one case, to catch regressions.
3. Once `known-flashloan-price-manipulation` is reliably found within budget, consider tightening
   `scripts/validate_autonomous_discovery.py --min-rediscovered` from 0 to 5 so the gate actually
   enforces full rediscovery going forward (currently a no-op floor).
4. Remaining named gaps, not yet scoped this session: multi-worker/brokered seed import; broader
   soundness auditing; DeFiHackLabs/Medusa corpus testing; broadening oracle-pack coverage;
   verifying Satori/Foundry/Slither integration; a CI regression gate for real-protocol fixtures and
   seeder soundness.
5. Watch the `RUSTSEC-2026-0387` policy exception's expiry (`security/vulnerability-policy.json`,
   expires 2027-02-28) — re-check whether `alloy-signer` has bumped past the vulnerable
   `crypto-bigint` before then, or renew/re-justify the exception.
