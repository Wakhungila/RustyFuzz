# PRODUCTION_READINESS.md — current status

Status as of **2026-12-22**. The last CI run recorded in this file is the
2026-12-06 run on `main` at `5ea77f5`; the later work below (symbolic seeding
stage, five-seed Daedaluzz run, template invariants, DeFiHackLabs pilot) is on
branch `freebuff/d10f1c8122cd81290b73029f` and has not yet been through that CI
workflow. This is a snapshot of the capabilities and evidence currently in the
repository; benchmark gates are not claims of production-target coverage or
bounty-grade findings.

## Verification snapshot

The [2026-12-06 CI run](https://github.com/Wakhungila/RustyFuzz/actions/runs/47620067936)
completed successfully on this commit. All applicable push jobs passed; the
PR-only Integration Tests job was skipped as configured. The latest PR run
before the push also passed.

The separate documentation-deployment workflow was not triggered by that
source-only push; its latest recorded run is a failure from 2026-09-25. This
snapshot therefore does not claim that the current documentation site deployed
successfully. Changes under `docs-site/` should trigger that workflow when
pushed and need a fresh successful run.

The run covered formatting, Clippy, workspace checks and tests, security scans,
per-crate sanitizers, Linux/macOS builds, executable-oracle controls, replay
regression, autonomous fixture campaigns, Satori's static pipeline,
throughput/determinism checks, and a Daedaluzz subset.

---

## 1. Verification discipline (the core product)

| # | Item | Status | Proof |
|---|------|--------|-------|
| 1.1 | Promotion routes `Confirmed` through `FindingConfirmationGate` — one confirmation authority for corpus triage and report artifacts | DONE (`1b29ed8`) | `cargo test -p rusty-fuzz --lib promotion` — 5 gate-routing tests; gate verdict persisted in `finding.json` (`confirmation` field) |
| 1.2 | Campaign↔promotion replay environment parity: promotion replays with the campaign's `TimeWarp`, not a silent default | DONE (`db7f1db`) | `PromotionRequest.time_warp` plumbed at both construction sites (`fuzz_engine.rs`, `cli/handlers.rs`) |
| 1.3 | Fail-closed evidence: economic-view failure is recorded as a caveat, never silently-empty `replay.json` | DONE (`db7f1db`) | promotion.rs `replay_with_economic_views` match + caveat |
| 1.4 | Offline fork cache fails loudly on missing code (`code_by_hash_ref`) instead of executing empty bytecode | DONE (`db7f1db`) | fork_db.rs Decode error; `cargo test -p rustyfuzz-evm --lib` 58/58 |
| 1.5 | Realism preflight distinguishes absent account from unreadable state (RPC outage ≠ `MissingBalance`) | DONE (`db7f1db`) | verifier.rs preflight match |
| 1.6 | Satori bounded-command temp files are `0600` (pre-redaction output exposure) | DONE (`db7f1db`) | fsutil.rs OpenOptionsExt |
| 1.7 | Gate-confirmed tier can never be downgraded by evidence attachment (`with_foundry_poc_path` / `with_economic_delta`) | DONE (`6fe97c2`) | proof.rs upgrade-only recomputation |
| 1.8 | Tri-state predicate discipline (Unknown never promotes) | PRE-EXISTING, verified | audit pass: `eval.rs`/`resolve.rs`/`signal.rs` airtight; every consumer gates on `Outcome::False` only |
| 1.9 | Digest-bound artifact verification (SHA-256, tamper-detection) | PRE-EXISTING, verified | `verify_record_evidence` tests in `rustyfuzz_runner.rs` |

## 2. Rediscovery baseline (the honest headline)

| # | Item | Status | Proof |
|---|------|--------|-------|
| 2.1 | Five `known_vulnerable` cases converted to `executable_evm` fixtures with authored invariant files (`7699d19`…`6b1fe31`) | DONE — **5/5 replay-verified** | `python3 scripts/validate_rediscovery_gate.py` → `rediscovered: 5`, each `found` + `confirmed` + typed predicate + offline Foundry PoC. **Note**: this is replay verification of human-authored exploit calldata, NOT autonomous discovery by the fuzzer. |
| 2.2 | Reentrancy-shaped bugs reachable: replay-mode **Security pack** derives a reentrancy witness from the call trace (re-entry into an open frame from a different account) | DONE (`6fe97c2`) | `known-read-only-reentrancy` produces `VulnType::Reentrancy`; negative controls stay silent |
| 2.3 | Offline Foundry PoC generation for `poc_generation = "required"` cases (no RPC needed) | DONE (`6fe97c2`) | `synthesize_local_validation_poc` wired into the executable path |
| 2.4 | CI replay regression gate pins 5/5 replay-verified + 0 false positives + gate2 parity; ratchet can only tighten | DONE (`cd685b9`) | `.github/workflows/ci.yml` (Replay Regression Gate job); script exits non-zero on any regression |
| 2.5 | Historical `mainnet_fork` cases (Audius 2022, Euler 2023) | **BLOCKED — needs one-time RPC capture** | Audius capture lacks token/WETH balance-mapping slots; Euler has no capture at block 16817995. Re-capture with extended slot manifest, then add typed predicates; the gate already fails any discovery claim without one. ROADMAP until captures exist |
| 2.6 | Baseline report updated honestly | DONE | `docs/backtest/BASELINE_REPORT.md` header |
| 2.7 | **Autonomous fixture detection without replaying authored exploit transactions** | **5/5 judge-confirmed on campaign inputs (2026-12-22); limited fixture evidence** | `scripts/validate_autonomous_discovery.py` runs the fuzzer against five offline fixtures with a 6,000-execution / 30-second campaign budget and a 15-second symbolic-seeding allowance. It supplies curated fixture bytecode, ABI, invariants, and an attacker harness. It requires `replay-judge` to confirm a predicate from the fixture's own invariant file on the campaign inputs before counting a fixture as rediscovered. Result: 5/5. `known-read-only-reentrancy` is confirmed (`sum(vaultBalances) <= poolHolding`) because the judge records nested successful call outputs and re-reads an unrecorded view symbol (`token.balanceOf(vault)`) on post-transaction state; auto-symseed starts at the attacker `--entry` when `--contract` differs from the fixture target. The earlier 5/5 count used target-matched finding records only and was corrected to 4/5 until this judge fix. This is an autonomous-search regression result on curated offline fixtures, not proof of 5 confirmed vulnerabilities or cold-start performance on unknown contracts. |

| 2.8 | In-fuzzer symbolic seeding stage (`--auto-symseed-budget-secs`): background bytecode symbolic execution runs alongside the fuzz campaign on one shared wall-clock budget | DONE (`8348588`, `f98ee9e`) | `scripts/bench/symexec/symseed.py`; judge-confirmed seeds imported by single-process and brokered paths. Five-seed same-core Daedaluzz: RustyFuzz mean 90.4/210 vs ItyFuzz mean 78.2/210 (gap +12.2, 95% CI +5.3 to +19.1); RustyFuzz wins total in 5/5 paired runs, loses maze 0 in 5/5. Single synthetic benchmark, not real-target evidence. See [BENCHMARK_VS_ITYFUZZ.md](BENCHMARK_VS_ITYFUZZ.md) |
| 2.9 | Template invariant generation for common patterns (ERC-20 accounting, access control, proxy upgradeability, reserve product) from ABI + solc storage layout + fixture state | DONE (scripts only; no hand-written invariant file needed for matched patterns) | `scripts/bench/symexec/invariant_templates.py` + `extract_layout.js` + `validate_templates.py`: 3/3 matched positive fixtures judge-confirmed with generated predicates; 2 negative controls emit 0 candidate seeds and judge-confirm 0. The safe ERC-20 control's earlier 2 false seeds were caused by a symbolic keccak collision; `symexec.py` now asserts pairwise injectivity between symbolic SHA3 preimages, and the control emits 0 seeds at depth 3. Bridge replay and read-only reentrancy still need hand-written files; Daedaluzz uses instrumented flag invariants. Daedaluzz subset gate re-run after the fix: union 6, 0 oracle false positives |
| 2.10 | Multi-contract entry (`--entry`) and same-address self-reentrancy in the symbolic executor | DONE in symexec and judge | `symseed.py --entry` on `known-read-only-reentrancy` finds the witness; real replay shows vault credit 4 vs token holding 2. `replay-judge` confirms `sum(vaultBalances) <= poolHolding` after `call_outputs_from` records nested successful calls and `return_value` falls back to a post-state view re-read with an optional single address argument. Also fixed `symexec.cdbyte` for symbolic calldata bytes of dispatched callees |
| 2.11 | DeFiHackLabs real-incident sweep | PARTIAL: 50-incident sweep done (archive RPC available for Ethereum mainnet + BSC) | `scripts/validate_defihacklabs_rediscovery.py` fixed to write `config.toml`. Earlier pilot: 5 mainnet + 5 BSC, 30 s / 2,500 execs, 0 findings. Wider sweep on 2026-12-22: 25 resolved incidents per chain, 45 s / 5,000 execs, no ABI/invariants/symseed. BSC: 25/25 exit 0, 0 findings. Mainnet: 21 exit 0, 3 duration-limit exits (55), 1 runner timeout; 6 incidents had target-matched oracle finding records (not replay-verified, not compared with the historical exploit). The remaining ~350 resolved incidents and other chains were not run. See [DEFIHACKLABS_CORPUS.md](DEFIHACKLABS_CORPUS.md) |

## 3. Dead code and provenance hygiene

| # | Item | Status | Proof |
|---|------|--------|-------|
| 3.1 | Dead-code purge: ~8,100 LOC across 4 verified groups (orphan files, islands, dead subsystems, crate leaf fns) | DONE (`adfdbab`, `0b5c36f`, `352c1d4`, `842c224`) | `git diff --stat a9e2589..HEAD` ≈ −8.4k; clippy 0 warnings; every group committed after `check`+`clippy`+`fmt` |
| 3.2 | Dormant `z3` feature removed (d364bf5) then re-added as real `smt` feature with working solver (GAP-3) | DONE | `rg z3 Cargo.toml` shows `smt = ["dep:z3"]` (real solver) + legacy `z3 = ["dep:z3"]` (dormant alias). `cargo check --features smt` gates in CI. The old dormant stub is gone; the solver is real. |
| 3.3 | Live items deliberately kept were re-verified before keeping | DONE | purge agent skip-list (telemetry `first_finding`, `DataflowScoreReport`, `EvidenceGrade`, `compare_cached_vs_live`, manifest load/generate/evaluate) |

## 4. Attacker-contract harness

| # | Item | Status | Proof |
|---|------|--------|-------|
| 4.1 | Compiled attacker contract with receive/callback executed mid-sequence inside REVM (validation/benchmark path) | DONE (`6417d3d` + `6fe97c2`) | `ReentrantAttacker`/`HookToken`/`ReentrantVault` fixtures: withdraw → token transfer → attacker `onReceive` → vault re-entry; oracle sees the nested write |
| 4.2 | Campaign-time attacker-contract deployment + `ReentrancyProbe` mutator (flag-guarded `--attacker-harness`, default OFF) | DONE (GAP-2) | `src/engine/attacker_harness.rs`; deploys a reentrancy-attacker template at `ATTACKER_ADDRESS` into the campaign CacheDB at setup; `ReentrancyProbe` mutator inserts probe sequences. 486 lib tests pass with flag OFF (zero regressions). |
| 4.3 | Parameterized attacker with `setTarget(address)` + `setReentrySelector(bytes4)` (re-enter ANY fuzz target, not just pre-baked fixtures) | DONE (GAP-2) | `param_attacker_runtime.bin` (solc-js 0.8.38 compiled); revm unit test `test_param_attacker_reentrancy_callback` proves the deployed attacker re-enters a configured target with the configured selector. |
| 4.4 | Campaign-time attacker-bytecode mutation (evolve attacker behavior alongside calldata) | **ROADMAP** | `ReentrancyProbe` inserts fixed probe sequences; evolving attacker bytecode in parallel with calldata is future work |

## 5. Tooling, crates, throughput

| # | Item | Status | Proof |
|---|------|-------|-------|
| 5.1 | `rustyfuzz-testkit` has real consumers (deterministic fixture builders in integration tests) | DONE (`d364bf5`) | `tests/violation_predicate.rs`, `tests/snapshot_exploration.rs` |
| 5.2 | Release throughput profile (LTO, codegen-units, panic strategy) | PRE-EXISTING | `Cargo.toml` build profiles; `RUSTFLAGS="-C target-cpu=native"` documented for local campaigns |
| 5.3 | Targeted exec/s measurement (350 dev vs 30k tuned claim) | **DONE (278x win via `--compact-fork-state`)** | The per-input `CacheDB::clone` (the remaining bottleneck after the per-tx clone was eliminated) is now fixed: `--compact-fork-state` moves the warm fork state into the Arc-shared `ForkDb` backend once per snapshot, then per-input clones are cheap (empty cache + Arc refcount). Benchmark (`exec_throughput.rs`, warm-50k): 685 → 190,363 execs/sec (277.83x). Default OFF; enable with `--compact-fork-state`. The executor per-tx clone was already eliminated (86x win); both wins are now in place. |
| 5.4 | SMT-backed concolic | DONE (GAP-3) behind `smt` feature | `z3` crate links system `libz3.so.4`; `solve_path_constraint_smt` in `src/engine/concolic.rs` discharges linear-arithmetic + bitwise + comparison path constraints over 256-bit symbolic calldata/caller/callvalue/storage. Keccak is an uninterpreted function over 512-bit `key || base_slot` preimages with a floor axiom, same-length pairwise injectivity, and concrete known-preimage axioms from mapping waypoints; storage reads use an uninterpreted `storage_value(slot)` function. This is a sound abstraction, not a bit-level keccak theory. `cargo check --features smt` gates compilation in CI; 6 SMT unit tests pass. Legacy `z3` feature retained as dormant alias for backward compat. |

## 6. Launch gates (run these before announcing)

```bash
# 1. Clean gates
cargo fmt --all --check
cargo clippy --workspace --all-targets          # 0 warnings
cargo test --workspace --lib
cargo test --test benchmarks
cargo test --test end_to_end_smoke               # 2 tests (1 live-gated, ignored)

# 2. Detection gates (after cargo build --release --bin rusty-fuzz)
python3 scripts/validate-oracle-controls.py      # negatives silent, gate2 matches
python3 scripts/validate_rediscovery_gate.py     # 5/5 rediscovered, gate exits 0

# 3. Release build
cargo build --release --locked --bin rusty-fuzz --bin benchmark
scripts/verify-release-artifacts.sh              # if cutting a tagged release
```

## 7. Remaining readiness work

1. **Real-target validation:** no independently confirmed novel finding on a
   live protocol is documented in this repository as of this snapshot. Run
   only against targets and methods explicitly authorized by the active
   program; see [SECURITY.md](SECURITY.md).
2. **Historical captures:** Audius and Euler remain inconclusive until the
   missing fork-state captures and required state slots are available and
   predicates are bound.
3. ~~**External analyzer path:** Satori's no-LLM static ingest has a CI smoke
   gate, but its bubblewrap-contained Slither/Foundry execution path has not
   been demonstrated end-to-end in CI.~~ Fixed: a dedicated
   `satori-external-analyzers` CI job now installs bubblewrap, Foundry, and
   Slither, opts in via `RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS=1`, and gates
   (`scripts/validate_satori_external_analyzers.py`) on both tools reporting
   `available: true` and `success: true` through the real sandbox against a
   dedicated Foundry fixture. Getting there for the first time surfaced two
   real, independent bugs that had made Slither unable to succeed inside the
   sandbox at all -- not just "needs bubblewrap" -- fixed in
   `src/satori/analysis/slither.rs`: a writable-bind mismatch (the one
   writable sandbox path must be `project.root`, where `crytic-compile`
   creates its cache as an ordinary side effect of compiling, not
   `analysis_dir`) and a temporary artifact deleted immediately on success,
   before the next step ever read it back. See `docs/SATORI.md`'s "Next
   Steps" item 6 for the full writeup.
4. **Broader comparison:** the five-seed same-core Daedaluzz run now puts
   RustyFuzz above ItyFuzz (mean 90.4 vs 78.2 out of 210, gap +12.2). This is
   one synthetic benchmark with a small state space, hand-supplied invariants,
   and a symbolic stage that relies on that small state. RustyFuzz is below
   ItyFuzz on maze 0 in 5/5 runs and confirms fewer than half the bugs per run.
   No parity or superiority claim on real targets is supported. See
   [BENCHMARK_VS_ITYFUZZ.md](BENCHMARK_VS_ITYFUZZ.md).
5. ~~**Protocol-detector precision.**~~ Fixed: `detected_protocol_hints` was
   hardcoded to `["Unknown"]` at ingest time regardless of what the static
   analysis actually found (a real-but-latent bug, not a detection-heuristic
   gap), and per-contract hints in a multi-contract file were computed over
   the whole file's text, so every contract shared one undifferentiated hint
   set. Both are fixed in `src/satori/analysis/ast.rs`/`pipeline.rs`: hints
   are computed per contract from a comment/string-safe, brace-matched body
   slice, aggregated into a real deduplicated union at the project level, and
   the detector vocabulary itself was widened (ERC20, Bridge, Staking,
   LiquidStaking, Governance, Perps, Options alongside the existing
   ERC4626/AMM/LendingMarket/Oracle/Upgradeability). See
   [SATORI.md](SATORI.md)'s next-steps item 4.
6. **Real-incident corpus (partial sweep):** the 5-fixture autonomous-rediscovery
   gate reports judge-confirmed rediscovery on 5/5 fixtures this repo authored
   itself, including read-only reentrancy.
   [docs/DEFIHACKLABS_CORPUS.md](DEFIHACKLABS_CORPUS.md) covers the real-world
   successor, [SunWeb3Sec/DeFiHackLabs](https://github.com/SunWeb3Sec/DeFiHackLabs):
   the manifest resolves 401 of 910 incidents offline. A wide sweep ran 25
   resolved incidents per chain on Ethereum mainnet and BSC (45 s / 5,000 execs
   each, no ABI, no invariants, no symbolic seeding): BSC 25/25 exit 0 with 0
   findings; mainnet 21 exit 0, 3 duration-limit exits, 1 runner timeout, and 6
   incidents with target-matched oracle finding records (not replay-verified).
   The remaining resolved incidents and the other chains were not run (most
   non-mainnet/BSC chains still have no archive RPC).
   `scripts/validate_defihacklabs_rediscovery.py` was fixed to write the
   `config.toml` the fuzzer needs in its working directory.
7. **Release:** complete release-specific checks and provenance verification
   before publishing a versioned binary.
8. **Authorized-target test list:** [docs/TARGETS.md](TARGETS.md) lists 10
   public EVM DeFi programs with source and bounty scope (Nado is active on
   HackenProof; Relay's self-hosted program is paused). A local Nado Foundry
   harness (`targets/nado/`) was bootstrapped and fuzzed: a 2,000-execution
   campaign on `NadoInvariantTest` completed with 1,998 executions, 2,489
   coverage edges and 0 campaign artifacts/judge-confirmed findings. The harness runs on synthetic
   local state (`fork_setup_status=synthetic`) even when the Ink archive RPC
   and block 64217668 are configured: the `--foundry-project` path always
   builds a `CacheDB` over `ForkDb::empty()` from the local `setUp()` state and
   ignores `--rpc-url`/`--fork-block`. `ChainProfile::ALL` now includes an
   Ink profile (chain id 57073), so `create_fork_db` no longer refuses Ink;
   fork-backed state and cheatcode support remain missing. The
   `NadoInvariantTest` harness deploys its own local system, so it does not
   read archive state. The Forge `invariant_spotBaseConserved` failure
   (2.01e18 vs 2e18 ghost) was a harness bug: Foundry fuzzed the handler's
   public `setUp()` a second time. A one-time guard fixes it and the Forge
   invariant suite passes. This is not an archive-state or live-deployment
   campaign. The Nado harness plan is in `docs/targets/nado/`.
9. **Whitepaper:** [docs/WHITEPAPER.md](WHITEPAPER.md) describes the design,
   the evidence, and the limits.

## 8. Honest capability statement (for the launch post)

- **Strong**: replay, verification, minimization, PoC generation of a
  suspected bug on forked mainnet state; typed three-state invariant
  language where `Unknown` can never promote; digest-bound, gate-confirmed
  evidence artifacts; reentrancy detectable in replay AND reachable in
  campaign mode via the `--attacker-harness` flag (parameterized attacker);
  SMT-backed concolic path solving behind the `smt` feature (linear-arith +
  bitwise + comparison over 256-bit symbolic calldata); 5/5 replay-verified
  regression gate in CI; judge-confirmed autonomous fixture rediscovery on
  5/5 curated offline fixtures; an in-fuzzer bytecode symbolic seeding stage that
  leads ItyFuzz on the five-seed one-core Daedaluzz benchmark (90.4 vs 78.2
  out of 210 mean; 5/5 paired totals; maze 0 lost in 5/5); template invariant
  generation for ERC-20 accounting, access control, proxy upgradeability and
  reserve products (3 positive fixtures judge-confirmed with generated
  predicates, 2 negative controls silent at the judge); cross-contract
  dispatch and same-address self-reentrancy in the symbolic executor.
- **Not claimed**: autonomous cold-start rediscovery on unknown real-world
  targets, broad-suite superiority over ItyFuzz, production readiness for
  HackenProof/Cantina live applications, or a confirmed novel live-protocol
  finding. The 5/5 judge-confirmed autonomous result is for curated offline
  fixtures; an earlier 5/5 count used target-matched records only, and the
  read-only reentrancy fixture is now confirmed by the judge's nested-call
  output handling and live view re-read. The separate replay gate verifies the
  authored fixture sequences with typed predicates and generated PoCs. The
  Daedaluzz lead is one synthetic benchmark (49-cell state space, no loops or
  external calls, ABI + invariant file supplied to RustyFuzz; RustyFuzz is
  lower on maze 0 in 5/5 runs, mean 7.8 vs 14.8). Template invariants cover 3 of 5 fixtures; the bridge
  replay and read-only reentrancy fixtures still use hand-written files. The 50-incident DeFiHackLabs
  sweep produced 6 mainnet target-matched oracle finding records (none verified
  as the historical exploit) and 0 BSC findings; it is an informational baseline
  with a 45 s / 5,000-exec budget and no ABI or invariants. The Rust SMT solver
  models keccak as an uninterpreted function with floor, injectivity and
  known-preimage axioms; the symbolic executor also dispatches DELEGATECALL /
  CALLCODE against caller storage and returns a fresh constrained address for
  CREATE/CREATE2 (constructor effects and deployed code are not modeled).
