# Head-to-head vs ItyFuzz on Daedaluzz (item 4)

Measured 2026-11-20 in the sandbox. Harness: `scripts/bench/daedaluzz.py`.

## Status update — 2026-12-21

Current head-to-head: five paired runs, both tools on one core (`taskset -c 0`),
120 s per maze per run, mazes 0-4 (210 bugs). RustyFuzz mean **90.4/210**,
ItyFuzz mean **78.2/210**, gap **+12.2** (95% CI about +5.3 to +19.1).
RustyFuzz is higher in total in 5/5 paired runs, but lower in maze 0 in 5/5 runs,
and both tools find fewer than half of the 210 bugs in any single run. The lead
comes from the in-fuzzer symbolic seeding stage; fuzzing alone was far behind
(judge-confirmed mean 12.7 at 2-core 120 s, union 21).

This is one synthetic benchmark. The mazes have a small state space (49 cells),
no loops and no external calls. RustyFuzz gets the ABI and an invariant file;
ItyFuzz gets only bytecode and ABI. The result is not evidence about real
protocols. No independently verified novel live-protocol finding is documented in
this repository as of this update. Older rows in this file (the 12.7/21 result,
oracle-only counts, a ~6x gap) are history, not the current result.

The 2026-12-06 CI run (`5ea77f5`) passed and its autonomous campaign gate reported
target-matched finding records for 5/5 curated offline fixtures. That count was
oracle-only. On 2026-12-22 the gate was changed to require `replay-judge` to
confirm a predicate from the fixture's own invariant file on the campaign inputs.
The judge-confirmed result is now **5/5**: `known-read-only-reentrancy` is
confirmed after the judge gained nested-call output resolution and live view
re-read (`token.balanceOf(vault)`), and auto-symseed starts at the attacker
`--entry` when it differs from the fixture target. The CI ratchet is 5. The gate
uses fixture bytecode, supplied ABIs and applicable
invariants, an attacker harness, and symbolic seeding; it does not require
confirmation-tier proofs, minimization, or Foundry PoCs. It is not a substitute
for a real-target result.

**Setup.** Daedaluzz mazes 0-4 (210 assertion bugs total), each rewritten by
`scripts/bench/instrument_maze.py` so `emit AssertionFailed("N"); assert(false);` becomes a
non-reverting `bug(N)` that sets a state flag (read by RustyFuzz `--invariants`) and emits ItyFuzz's
typed-bug event. Same contract bytes for both tools, one core, tools run one at a time,
120 s wall clock per tool per maze, one seed (RustyFuzz `--rng-seed 1`).
A bug counts as found when the tool itself reports that bug id.

| Maze | Bugs | ItyFuzz | RustyFuzz | RustyFuzz execs |
|---|---|---|---|---|
| 0 | 43 | 18 | 0 | 2,121 |
| 1 | 40 | 16 | 0 | 2,265 |
| 2 | 45 | 16 | 1 | 8,314 |
| 3 | 41 | 13 | 2 | 11,672 |
| 4 | 41 | 16 | 2 | 8,971 |
| **Total** | **210** | **79 (38%)** | **5 (2%)** | |

Every bug RustyFuzz found was also found by ItyFuzz. ItyFuzz executes roughly 13k execs/s on these
mazes; RustyFuzz 20-100/s (the invariant check per transaction adds cost).

## Reading the result
- RustyFuzz is far behind on deep-state exploration. The autonomous gate's fixtures are shallow,
  single-property cases (5/5 judge-confirmed); mazes need long, precise argument sequences at 10^5+
  executions.
- Throughput is the dominant factor (see the profiling notes in the commit history); a second factor
  is that RustyFuzz replays full sequences while ItyFuzz keeps a state-snapshot corpus.

## Limits of this measurement
- One seed, 120 s, one machine; ItyFuzz was built on stable with patched dependencies
  (see below) and may differ from a release build.
- RustyFuzz was given the ABI and an invariant file, ItyFuzz only bytecode + ABI.
- **Medusa not run:** needs Go 1.26 and `golang.org/x/*`, unreachable from the sandbox.
- **DeFiHackLabs not run:** fork replays need an archive RPC, blocked in the sandbox.

## Reproduce
```
npm i solc@0.8.28 --prefix <dir>
python3 scripts/bench/daedaluzz.py --daedaluzz <clone of fuzzland/daedaluzz> \
  --ityfuzz <ityfuzz binary> --work <scratch> --solcjs-dir <dir> --secs 120
```
ItyFuzz on stable: `RUSTC_BOOTSTRAP=1`, edition 2024, bump `time` to 0.3.36, patch `metatype` and
`serde_traitobject` (add `arbitrary_self_types_pointers`, `transmute` for the Send/Sync casts), replace
`downcast_ref_unchecked` with `downcast_ref().unwrap()`, wrap `env::set_var` in `unsafe`,
`#![allow(static_mut_refs)]`.

## Re-run after throughput work (lean execution, predicate hot path, lineage length)

RustyFuzz only, 120 s per maze, seeds 1-3, mazes 0-4 (same instrumented mazes as above).
Bugs counted from `sum(bN) <= 0` invariant violations in campaign artifacts (oracle-based, not the replay judge).

| maze | seed 1 | seed 2 | seed 3 | union |
|---|---|---|---|---|
| 0 | 2 | 0 | 2 | 2 |
| 1 | 3 | 3 | 2 | 5 |
| 2 | 2 | 5 | 3 | 5 |
| 3 | 2 | 2 | 2 | 2 |
| 4 | 3 | 2 | 3 | 3 |

Mean 12.0 / 210 per seed (5.7%), union 17 / 210 (8.1%). Previous single run: 5 / 210; ItyFuzz: 79 / 210.
Executions per 120 s rose from 2-12k to 33-67k. The dominant win was the predicate oracle
(eager hex formatting and whole-manifest evidence on every check), not the EVM.

### With input-to-state (comparison-operand log + `i2s` mutator)

Same setup (120 s, seeds 1-3, mazes 0-4):

| maze | seed 1 | seed 2 | seed 3 | union |
|---|---|---|---|---|
| 0 | 3 | 3 | 2 | 4 |
| 1 | 3 | 2 | 2 | 4 |
| 2 | 4 | 1 | 3 | 5 |
| 3 | 3 | 2 | 2 | 3 |
| 4 | 2 | 5 | 3 | 6 |

Mean 13.3 / 210 per seed (6.3%), union 22 / 210 (10.5%), up from 12.0 / 17. Executions per 120 s: 44-96k.
The gain is small and within seed noise per maze; the union gain (17 -> 22) is the clearer signal.
The same shallow bugs are found every run, so the remaining gap is not guard-value solving.

### With hint share 40% (was 15%) and hot-path fixes (memoised mapping slots, coverage-observe skip)

Same setup (120 s, seeds 1-3, mazes 0-4): per seed 13.7 / 210 (6.5%), union 26 / 210 (12.4%).
Per maze (seed1/2/3, union): m0 2/3/4 u7, m1 6/3/2 u7, m2 1/6/3 u7, m3 2/2/1 u2, m4 3/1/2 u3.
Concolic hints on maze-2 (30k execs): 120k generated, 58k deduplicated, 3.6k applied, 531 successful (15% of applied).
Per-seed variance (+/-3 per maze) is as large as the per-change gains, so the per-seed mean is not distinguishable from 13.3;
the union (17 -> 22 -> 26) is the steadier signal. ItyFuzz: 79 / 210.

### Rarity-weighted snapshot selection + `uint_havoc` (item 9)

A/B at 60 s, seeds 1-3, mazes 0-4 (`RUSTYFUZZ_RARITY=0|1`; `uint_havoc` is on in both, so it is not isolated):

| | bugs / 15 runs | per seed | union | mean execs / 60 s |
|---|---|---|---|---|
| rarity off | 33 | 11.0 | 17 | 53,392 |
| rarity on | 36 | 12.0 | 20 | 44,899 |

Direction is positive but inside seed noise; rarity costs ~16% of execs. Kept on by default.

## Replay-judge result (item 16) — oracle-based scores were inflated

`replay-judge` (src/bin/replay-judge.rs) replays every persisted input on pristine fixture state
(attacker harness + flash-loan setup mirrored) and reads `__bugs[id]` directly from storage.
It consults no RustyFuzz oracle. Mazes 0–4, 60 s, seed 1, single-process:

| maze | oracle-claimed bugs | judge-confirmed |
|------|---------------------|-----------------|
| 0    | 1 ([5])             | 0 |
| 1    | 1 ([16])            | 0 |
| 2    | 3 ([2,26,38])       | 0 |
| 3    | 2 ([3,8])           | 1 ([8]) |
| 4    | 4 ([5,10,11,17])    | 0 |

Every unconfirmed artifact reverts on replay with no storage writes; the campaign logs
"snapshot signal did not survive complete replay from original state" for them and
persists them with `replay_success: false`. The earlier 13.7 (union 26) numbers counted these
heuristic artifacts and must not be quoted as Daedaluzz scores. Judge-verified is ~1/5 mazes.
Open bug: findings raised on snapshot-derived executions are not reproducible from root.

### Root cause and fix (compaction leak)
With `--compact-fork-state`, compacting a non-root snapshot absorbed its warm storage into the
`Arc`-shared `ForkDb` backend, so bugs set in one lineage appeared pre-set for every other snapshot and the
root (state leak; oracle then "found" them on reverting txs). Fix: `ForkDb::detached_clone()` before
compaction of non-root snapshots, plus `findings_reproduce` in artifact persistence: every finding
(pack and predicate) must re-establish on a stateful replay from pristine state or no artifact is written.
Autonomous fixture gate after the fix: 5/5 target-matched finding records
(now also 5/5 judge-confirmed — see the 2026-12-22 status update). Artifact persistence requires a finding to survive
stateful replay, but this gate does not require the confirmation tier,
minimization, or PoC criteria.

### Judge-verified A/B (mazes 0-4, 45 s, seeds 1-2, single-process; confirmed bugs, all stored inputs)
| config | seed 1 | seed 2 | mean | union |
|---|---|---|---|---|
| baseline | 6 | 12 | 9.0 | 14 |
| rarity off | 9 | 12 | 10.5 | 17 |
| i2s off | 7 | 10 | 8.5 | 12 |
| hint 0% | 14 | 8 | 11.0 | 18 |
| uint-havoc off | 10 | 13 | 11.5 | 17 |

Differences are within seed noise (±3-4); no knob is shown to help. i2s is the only one whose removal
lowers both mean and union, and only slightly. The previously reported gains were not demonstrated by
verified counts. Judge-verified baseline ≈ 9/5 mazes per 45 s run vs ItyFuzz 79/210 over the full suite
(not directly comparable: different suite coverage and time).

### Judge-verified long run after oracle fixes (mazes 0-4, 120 s, seeds 1-3, single-process)
Confirmed bugs per seed: 13 / 10 / 15 (mean 12.7), union across seeds 21. Counting is `replay-judge` only
(`scripts/bench/daedaluzz.py` now does the same). Versus the 45 s runs (mean ~9, union 14) more time still
buys more bugs, so the search is not saturated; the shallow bugs (5, 16, 17, 10, 8) are found by every seed.
Oracle fixes: Reentrancy requires the target to have called out (harness dispatch/self-recursion no longer
qualifies); GenericAccounting is informational. Maze artifacts dropped from ~47 to 2 per run; autonomous
gate 5/5 judge-confirmed after the 2026-12-22 judge fix, replay gate 5/5 with
0 false positives on 10 negative controls.

## In-fuzzer symbolic seeding stage (2026-12-21)

The bytecode symbolic executor is now wired into `rusty-fuzz fuzz` as a seeding stage
(`--auto-symseed-budget-secs N`). It runs once in the launcher, writes seeds under
`inputs/symbolic_seeds/`, and both the single-process and brokered paths import them.
For flag-style mapping-sum invariants (Daedaluzz-style `sum(bN) <= 0`, one full-word key per
mapping) the stage picks the concrete-state BFS (`explore`), parallelized across up to 4 worker
processes; the symbolic-depth engine is kept for dynamic types, non-target entry points, and
other predicates. The benchmark script passes the flag (`--auto-symseed-budget-secs`, default
120) and can run RustyFuzz alone when `--ityfuzz` is omitted.

Judge-confirmed bugs, mazes 0-4, seed 1, 4-core sandbox. Each maze ran **120 s symbolic seeding,
then 120 s fuzzing** (about 4 min wall clock per maze):

| maze | bugs | RustyFuzz confirmed | fuzz execs |
|---|---|---|---|
| 0 | 43 | 31 | 12,476 |
| 1 | 40 | 25 | 12,834 |
| 2 | 45 | 31 | 14,240 |
| 3 | 41 | 27 | 27,105 |
| 4 | 41 | 31 | 19,326 |
| **total** | **210** | **145 (69%)** | |

This is above ItyFuzz's earlier 78/210 and close to the 148 reachable ceiling, but it is **not** a
same-budget head-to-head: ItyFuzz was not re-run here, and RustyFuzz used 240 s total per maze
(120 s of it symbolic seeding on 4 cores). The earlier 120 s fuzzing-only run confirmed 12.7 per
seed (union 21), so the gain comes from the symbolic seeding stage.
Reproduce: `python3 scripts/bench/daedaluzz.py --daedaluzz <clone> --work <dir> \
  --solcjs-dir <dir> --mazes 0,1,2,3,4 --secs 120 --seed 1 --auto-symseed-budget-secs 120`.

### Shared 120 s clock (2026-12-21)

The stage now runs in the background alongside the fuzz campaign instead of before it. Both use
one wall-clock budget: `--auto-symseed-budget-secs` is capped to `--duration-secs`. The parallel
BFS writes each found seed as soon as its level completes (atomic rename); both the single-process
loop and brokered workers poll the seed directory and execute new seeds through the harness. The
benchmark counts `replay-judge` confirmed ids from the campaign corpus and from `symbolic_seeds/`.

Maze 0, seed 1, 120 s total:

| run | confirmed |
|---|---|
| shared clock, standalone maze 0 | 23 / 43 |
| shared clock, full-suite run below | 29 / 43 |
| earlier stage: 120 s seeding then 120 s fuzzing (240 s total) | 31 / 43 |

The two 120 s maze-0 runs differ by 6 bugs (timing-dependent polling and parallel BFS ordering).

Full mazes 0-4, seed 1, 4-core sandbox, **one 120 s wall-clock budget per maze** (seeding and
fuzzing together):

| maze | bugs | RustyFuzz confirmed | fuzz execs |
|---|---|---|---|
| 0 | 43 | 29 | 24,976 |
| 1 | 40 | 22 | 36,406 |
| 2 | 45 | 28 | 20,662 |
| 3 | 41 | 27 | 27,965 |
| 4 | 41 | 31 | 27,335 |
| **total** | **210** | **137 (65%)** | |

This is above ItyFuzz's earlier 78/210 and below the earlier 240 s result (145/210). It is still
not a back-to-back head-to-head: ItyFuzz was not re-run in this session, the symbolic BFS uses up
to 4 worker processes while ItyFuzz ran on one core, and RustyFuzz's count includes judge-confirmed
symbolic seeds plus corpus inputs while ItyFuzz's number comes from its typed-bug event.

### Same-budget, same-core back-to-back run (2026-12-21)

Both tools ran in the same session on mazes 0-4, one after the other, each pinned to the same
single CPU with `taskset -c 0` and each given 120 s wall clock per maze. RustyFuzz's background
symbolic BFS was limited to one worker (`RUSTYFUZZ_SYMSEED_JOBS=1`, passed by the new `--cpu`
option of `scripts/bench/daedaluzz.py`); the earlier shared-clock run used up to 4 cores.
ItyFuzz was the official Linux amd64 release binary `nightly-35b7f08` (2025-06-27).
RustyFuzz: single seed (`--rng-seed 1`), single-process, replay-judge confirmed ids from the
campaign corpus and `symbolic_seeds/`. ItyFuzz: ids from its `Invariant "N" violated` output.
Raw output: `benchmarks/results/daedaluzz/h2h_1core_120s.{json,log}`.

| maze | bugs | ItyFuzz | RustyFuzz | both | only ItyFuzz | only RustyFuzz | RustyFuzz execs |
|---|---|---|---|---|---|---|---|
| 0 | 43 | 16 | 12 | 7 | 9 | 5 | 27,967 |
| 1 | 40 | 16 | 18 | 12 | 4 | 6 | 31,780 |
| 2 | 45 | 15 | 18 | 5 | 10 | 13 | 29,295 |
| 3 | 41 | 13 | 22 | 8 | 5 | 14 | 32,837 |
| 4 | 41 | 15 | 19 | 10 | 5 | 9 | 37,654 |
| **total** | **210** | **75 (36%)** | **89 (42%)** | **42** | **33** | **47** | |

Result: RustyFuzz confirmed 89/210 versus ItyFuzz 75/210 on the same one-core, 120 s budget.
RustyFuzz found 47 bugs ItyFuzz did not report and ItyFuzz found 33 that RustyFuzz did not
confirm. The two tools overlap on 42 bugs. RustyFuzz is lower than the 137/210 shared-clock
result above because that run gave its symbolic seeding up to 4 cores and this run gives both
tools one core. Each tool ran once per maze; no seed variance is measured for this row, and
ItyFuzz's run-to-run variance is also unmeasured.

### Five-seed variance run (2026-12-21)

Same setup as above: mazes 0-4, 120 s per run per maze, both tools pinned to CPU 0 with
`taskset -c 0`, RustyFuzz symbolic seeding limited to one worker. Change from the run above:
each tool ran 5 times per maze. `scripts/bench/daedaluzz.py --seeds 1,2,3,4,5` now gives both
tools one run per seed (ItyFuzz has no seed flag; its 5 runs are independent samples). For each
maze, the 5 ItyFuzz runs ran back to back, then the 5 RustyFuzz runs (seed 1-5). RustyFuzz was
rebuilt at commit `f98ee9e`; ItyFuzz is the same release binary. Raw output:
`benchmarks/results/daedaluzz/h2h_1core_120s_seeds1-5.{json,log}`.

Per-seed total bug ids found (out of 210):

| seed | ItyFuzz | RustyFuzz | gap (RustyFuzz - ItyFuzz) |
|---|---|---|---|
| 1 | 76 | 79 | +3 |
| 2 | 82 | 93 | +11 |
| 3 | 78 | 93 | +15 |
| 4 | 78 | 95 | +17 |
| 5 | 77 | 92 | +15 |
| **mean** | **78.2** | **90.4** | **+12.2** |
| **range** | 76-82 | 79-95 | +3 to +17 |
| **sample SD** | 2.3 | 6.5 | 5.6 |

The mean gap of +12.2 has a 95% confidence interval of about +5.3 to +19.1 (t-test, n=5).
RustyFuzz is higher in total in all 5 paired runs. Per maze (mean, range over 5 runs):

| maze | bugs | ItyFuzz mean | ItyFuzz range | RustyFuzz mean | RustyFuzz range | gap mean | gap range |
|---|---|---|---|---|---|---|---|
| 0 | 43 | 14.8 | 13-18 | 7.8 | 4-10 | -7.0 | -10 to -4 |
| 1 | 40 | 16.6 | 16-17 | 20.6 | 16-24 | +4.0 | -1 to +7 |
| 2 | 45 | 16.4 | 15-18 | 21.2 | 19-24 | +4.8 | +3 to +6 |
| 3 | 41 | 15.2 | 15-16 | 23.0 | 22-24 | +7.8 | +7 to +9 |
| 4 | 41 | 15.2 | 14-16 | 17.8 | 10-24 | +2.6 | -6 to +8 |

Union over the 5 runs: ItyFuzz 91/210, RustyFuzz 113/210. Both tools found 74 of the same bug
ids, 17 only ItyFuzz found, and 39 only RustyFuzz found.

What this shows and what it does not show:
- The total lead of RustyFuzz over ItyFuzz is stable across these 5 paired runs (+3 to +17).
- The lead is not stable in every maze: on maze 0 RustyFuzz is lower in all 5 runs, and mazes 1
  and 4 have negative gaps in some runs. Maze-level deltas of a few bugs are within noise.
- RustyFuzz varies more than ItyFuzz in total (SD 6.5 vs 2.3), mostly on mazes 1 and 4.
- This seed-1 row differs from the single run in the section above (RustyFuzz 79 vs 89; maze 0:
  7 vs 12; maze 4: 10 vs 19; ItyFuzz 76 vs 75). The binary is from the same commit, so build,
  machine state and run order add variance beyond the RNG seed. Do not mix rows from the two runs.
- Both tools still found fewer than half the bugs on one core with 120 s per maze.

### Why RustyFuzz loses maze 0 and varies on mazes 1 and 4

Analysis of the existing five-seed results only (`h2h_1core_120s_seeds1-5.json`); no new runs.
"Core" = bug ids confirmed in all 5 seeds; "variable" = confirmed in at least one but not all 5.

| maze | RF core | RF variable | RF union | variable share of RF union | ItyFuzz core | ItyFuzz union |
|---|---|---|---|---|---|---|
| 0 | 4 | 11 | 15 | 73% | 12 | 19 |
| 1 | 16 | 8 | 24 | 33% | 16 | 18 |
| 2 | 17 | 8 | 25 | 32% | 15 | 19 |
| 3 | 22 | 2 | 24 | 8% | 12 | 17 |
| 4 | 10 | 15 | 25 | 60% | 13 | 18 |

**Maze 0 (RustyFuzz lower in 5/5 runs, mean 7.8 vs 14.8).**
- Only 4 bug ids are confirmed by every seed (2, 8, 9, 16). The other 11 of the 15 union ids come and go:
  seeds give 7, 10, 4, 9, 9 confirmed bugs, against ItyFuzz's 14, 18, 14, 15, 13.
- Seven bug ids that ItyFuzz found were never confirmed by RustyFuzz in any of the 5 seeds
  (11, 17, 25, 27, 37, 39, 41). Nine of RustyFuzz's 11 variable ids are in ItyFuzz's always-found set
  (ItyFuzz core = 12 ids), so the loss is mostly RustyFuzz failing to reach ids ItyFuzz reaches every run,
  not a different search direction.
- Guard depth does not explain it. The 7 never-found ids sit behind 4-14 nested `if`s; RustyFuzz's
  always-found ids are behind 5-12 and its sometimes-found ids behind 3-17. Bug depth is in the same range.
- The one-core budget hits maze 0 hardest: the 4-core shared-clock run above confirmed 29/43 on maze 0,
  and the one-core mean is 7.8/43. By comparison maze 3 is 27 on 4 cores vs 23.0 mean on one core.
  The symbolic BFS seed rate is therefore the likely driver; maze 0 loses the most when seeding drops
  from up to 4 workers to 1.

**Mazes 1 and 4 (high RustyFuzz variance).**
- Maze 1 totals per seed: 20, 24, 23, 20, 16. Maze 4: 10, 14, 19, 22, 24. ItyFuzz stays at 14-18 on both.
- Maze 4 rises with seed order inside the same benchmark process (seed 1 -> seed 5 is 10 -> 24 confirmed).
  The RNG seed changes at the same time, so the existing results cannot separate a seed effect from a
  run-order/time effect (cache, CPU state, earlier runs in the same process).
- Maze 4 also has the largest variable share (15 of 25 union ids, 60%). Most variable ids there (11 of 15)
  are ids ItyFuzz finds at least once. Mazes 2 and 3 have much smaller variation (32% and 8%).
- Per-run symbolic seed counts were not logged in this run, so the data cannot separate "fewer symbolic
  seeds produced in 120 s" from "fuzzer did not execute the seeds it got". Logging seed counts per run is
  the next measurement needed.
- Caveat: one sample per (maze, seed); these are correlations, not a controlled experiment.

## Template invariant generation (2026-12-21)

`scripts/bench/symexec/invariant_templates.py` generates an invariant file from the ABI, the solc
storage layout (`extract_layout.js`) and the fixture state, so a contract that matches a common pattern
does not need a hand-written invariant file. Generated files use the existing `--invariants` schema and
predicate language. Templates:

| template | trigger | generated invariant |
|---|---|---|
| `erc20_accounting` | `totalSupply()` + `balanceOf(address)` ABI; supply slot + address-keyed balance mapping | `totalSupply >= sum(tracked balances)` (lower bound; equality over a subset of keys would be unsound) |
| `access_control` | mint-like ABI entry + balance mapping + attacker address | attacker's tracked balance equals its initial value (`sum(attackerBalance) == 0` on the fixtures) |
| `proxy_upgradeability` | `upgradeTo` (+ `initialize`/`ownership`/`implementation`) ABI + owner slot | `owner == expected && implSlot != 0` (EIP-1967 slot; expected = initial owner or fixture victim) |
| `reserve_product` | `reserve0`/`reserve1` slots with non-zero initial values | `reserve0 * reserve1 >= <initial product>` |

Tracked keys are the attacker, the victim and every fixture account for address-keyed mappings, and
every 32-byte calldata word of the fixture's authored transactions for `bytes32` mappings.

Validated with `scripts/bench/symexec/validate_templates.py --solcjs-dir <dir with solc 0.8.30>`
(30 s symbolic budget per case, depth 3, replay-judge on pristine state):

| case | template(s) | seeds | judge-confirmed |
|---|---|---|---|
| known-erc20-bad-mint-inflation | access_control, erc20_accounting | 1 | 1 (`sum(attackerBalanceof) == 0`) |
| known-uninitialized-proxy-takeover | proxy_upgradeability | 1 | 1 (`owner == 0xbbbb... && implSlot != 0`) |
| known-flashloan-price-manipulation | reserve_product | 1 | 1 (`reserve0 * reserve1 >= 1000000000000`) |
| negative control: erc20-owner-mint | access_control, erc20_accounting | 0 | 0 |
| negative control: amm-balanced-swap | reserve_product | 0 | 0 |

Result: 3/3 matched positive fixtures have the template predicate confirmed by replay-judge, and both
safe negative controls have zero candidate seeds and zero confirmed predicates.

Earlier on 2026-12-21 the safe `erc20-owner-mint` control emitted 2 candidate seeds that replay-judge
rejected. Cause: the symbolic keccak was an uninterpreted function, so the solver could make two
different symbolic mapping keys hash to the same storage slot. `approve` wrote
`allowance[attacker][spender]`, and a later `transferFrom` read `allowance[from][attacker]`; the solver
aliased the two slots by picking a colliding preimage, which the real EVM cannot do, so concrete replay
reverted. Fix in `scripts/bench/symexec/symexec.py`: each path records its symbolic SHA3 preimages
(`Path.shas`) and asserts pairwise injectivity between same-length preimages
(`(keccak(x) == keccak(y)) == (x == y)`). After the fix the safe control emits 0 seeds at depth 3
(441 paths explored; before the fix it emitted 2 seeds at depth 2). The 3 positive fixtures still emit
1 seed each and confirm the same predicate; `amm-balanced-swap` still emits 0. The Daedaluzz subset
gate was re-run after this fix and passed (union 6, 0 oracle false positives).
`validate_templates.py` now allows `max(budget + 120, 300)` seconds for symseed, because the positive
fixture's depth-3 search can run past its 30 s budget check (the budget is checked between layers).
`known-bridge-nonce-replay` and
`known-read-only-reentrancy` do not match any of the four templates and still use hand-written files;
Daedaluzz mazes use the instrumented `sum(bN) <= 0` flag invariants, not these templates. The Daedaluzz
subset gate (`validate_daedaluzz_subset.py`, mazes 0 and 3, seeds 1-2, 60 s) passed after the symexec
change: judge-confirmed union 6 (floor 3), 0 oracle-claimed bugs rejected by the judge.

## Methodology and caveats (read before quoting any number)
- Current headline = the five-seed, same-core, same-120 s run below (RustyFuzz 90.4 vs ItyFuzz 78.2).
  Every oracle-counted row earlier in this file is **not comparable / not judge-verified** and is kept only as history.
- Both tools: Daedaluzz mazes 0-4 (210 bugs total), 120 s wall clock per maze per run, pinned to CPU 0
  (`taskset -c 0`), RustyFuzz symbolic seeding limited to one worker (`RUSTYFUZZ_SYMSEED_JOBS=1`).
  Raw output: `benchmarks/results/daedaluzz/h2h_1core_120s_seeds1-5.{json,log}` (git-ignored).
- Seed variance is real and large: RustyFuzz total SD 6.5 across the 5 runs (range 79-95), ItyFuzz SD 2.3
  (range 76-82). Maze-level deltas of a few bugs are within noise. Maze 0 RustyFuzz mean 7.8 vs ItyFuzz 14.8.
- Not apples-to-apples: RustyFuzz gets the ABI and an invariant file and is scored by `replay-judge` reading
  `__bugs[N]` after replaying all stored corpus inputs plus symbolic seeds; ItyFuzz gets bytecode + ABI and is
  scored from its `Invariant "N" violated` output. The symbolic seeding stage is the source of the lead and
  works because the maze state space is tiny.
- "No real-target finding" means: none produced by RustyFuzz in this project's own runs; no
  independently verified novel finding on a live contract is documented.

## Back-to-back head-to-head (same session, same 2-core sandbox, mazes 0-4, 120 s per tool per maze)
Run with `scripts/bench/daedaluzz.py --secs 120 --seeds 1,2,3`; raw output
`benchmarks/results/daedaluzz/h2h_120s_seeds123.log`. ItyFuzz ran once per maze (typed-bug event, one core);
RustyFuzz ran three seeds per maze (replay-judge confirmed).

| maze | bugs | ItyFuzz (1 run) | RustyFuzz per seed (1/2/3) | RustyFuzz union |
|---|---|---|---|---|
| 0 | 43 | 15 | 3 / 2 / 3 | 3 |
| 1 | 40 | 17 | 3 / 1 / 5 | 6 |
| 2 | 45 | 17 | 1 / 2 / 4 | 5 |
| 3 | 41 | 15 | 4 / 2 / 1 | 4 |
| 4 | 41 | 14 | 2 / 3 / 2 | 3 |
| **total** | 210 | **78 (37.1%)** | **13 / 10 / 15 (mean 12.7, 6.0%)** | **21 (10.0%)** |

Result: ItyFuzz finds ~6x more per equal wall-clock; every bug RustyFuzz confirmed was also found by ItyFuzz
(`only_rustyfuzz` empty on all mazes). RustyFuzz's per-seed totals reproduce the earlier 13/10/15 exactly
(deterministic). Zero oracle claims failed judge replay. ItyFuzz variance was not measured (single run).

CI: `scripts/validate_daedaluzz_subset.py` (mazes 0 and 3, seeds 1-2, 60 s) fails on any oracle claim the judge
cannot reproduce or if the judge-confirmed union < 3 (measured 6); wired into the `autonomous-smoke` job.

## Search experiment: origin-bound ("targeted") concolic hints — no gain, left off by default
Diagnosis: the global hint queue applies hints to arbitrary corpus inputs (hint = "tx k, calldata word w"
only makes sense on the path that produced it); only ~8-10% of applied hints yield new coverage.
Change: `TargetedHints` pairs each hint with its origin input; the mutator clones the origin, applies the
hint and executes (`RUSTYFUZZ_TARGETED_HINT_PCT`, single-process path only).
Result (judge-verified, mazes 0-4, 120 s, seeds 1-3, 30% of mutations): per-seed 9 / 18 / 9, mean 12.0,
union 24, versus baseline 13 / 10 / 15, mean 12.7, union 21: within seed noise. Hint success rate on maze 2
(40 s): 8.0% targeted vs 8.6% untargeted. Conclusion: hint/origin mismatch is not the bottleneck; the
default is now 0 (off). Next candidates: per-guard constraint solving across the whole nested guard
(not one comparison flip at a time), and corpus scheduling toward the deepest-guard entries.

## Whole-guard solver experiment (z3) — solver is right, integration did not help
**Ceiling test.** `scripts/bench/solver_ceiling/{solve_guards,gen_inputs}.py` parse each maze's nested guard
conjunction (uint64 wrap semantics), solve it with z3, build wall-avoiding move paths, and replay through
`replay-judge`. Result: every satisfiable guard was solved (<20 s each) and judge-confirmed on the real EVM:
33/43, 26/40, 30/45, 27/41, 31/41 = **147 of 210 bugs are reachable; 63 are provably unsat** (e.g. `p2 != p2`).
So the real ceiling is 147, ItyFuzz's 78 is 53% of it, RustyFuzz's 12.7 is 8.6%, and the 49% target (103) is
70% of the reachable set. (Unsat verdicts come from my parser; sat verdicts are execution-verified.)

**Integration.** `--features smt` + `prefix_flip_groups`: for the deepest symbolic comparisons of an execution
solve "all earlier comparisons keep their outcome AND this one flips" over the observed `SymbolicExpression`s,
queue the full calldata-word set as a group bound to the origin input, apply 30% of mutations.
Findings along the way (fixed): the existing per-waypoint SMT path was unbounded and hung the campaign
(stack-sampled: `Z3_solver_check` under `solve_hint`) and cost ~100 ms/call (10 execs/s); it is now bounded
(timeout+rlimit) and opt-in (`RUSTYFUZZ_SMT_SINGLE`). Result (judge-verified, 120 s, seeds 1-3): per seed 10 / 4 / 8,
mean 7.3, union 13 vs baseline 12.7 / 21: **worse**. Only 2.8% of prefix solves were SAT (687 of 24.5k on maze 2);
the observed symbolic expressions do not capture the 64-bit wrap/mask semantics or storage-derived operands
well enough, and solver children displace productive mutations. Left opt-in
(`RUSTYFUZZ_PREFIX_SOLVE=1`, `RUSTYFUZZ_TARGETED_HINT_PCT`), default off.
**Conclusion:** the solver works when the constraints are exact. The gap is constraint extraction at fuzz time:
the next step is symbolic execution of the target function from bytecode (exact path conditions), not more
tuning of runtime hints.

## Bytecode symbolic execution (scripts/bench/symexec) — reaches the full ceiling
`symexec.py` is a z3-based EVM symbolic executor that works from **runtime bytecode only** (no source, no ABI
parsing): symbolic calldata words, concrete storage, fork on every symbolic JUMPI, solve the path condition at
completed non-reverting paths, then BFS over concrete storage states (multi-tx), keeping the shortest tx
sequence that first sets each `__bugs[id]` slot. Bug-flag slots are excluded from the state key (otherwise the
state space explodes). Lazy forking (no solver call per branch) cut a function run from ~3 s to ~30 ms;
paths on dead branches that hit unsupported opcodes are dropped only if their condition is unsat.
Bug found on the way: Solidity 0.8.2x emits MCOPY (0x5E); without it every bug-writing path died as a "giveup".

Judge-verified (replay-judge on the real EVM, pristine state), single core, 4-7 min per maze:

| maze | bugs found & confirmed | z3-source-parser estimate |
|---|---|---|
| 0 | 33 | 33 |
| 1 | 26 | 26 |
| 2 | 31 | 30 |
| 3 | 27 | 27 |
| 4 | 31 | 31 |
| **total** | **148 / 210 = 70.5%** | 147 |

One bug the source-text parser had called unsat is actually reachable (found by execution, so the 147 ceiling
was 1 low: the reachable set is >=148). Compare ItyFuzz 78/210 (37%), RustyFuzz fuzzing alone ~13/210.
**Caveats:** this is an offline, per-contract analysis (the maze's state space is 49 cells, and everything is
concrete after one call); it is not yet a stage inside `rusty-fuzz fuzz` (no seed-import path exists), unsupported
constructs give up per path (symbolic SHA3 input / memory offsets, external calls, loops), and Daedaluzz is the
friendliest possible target for it (no external calls, no loops, small state). Not evidence about real protocols.

## Seed import + symbolic seeding for real-contract features
**`rusty-fuzz fuzz --seed-inputs DIR`** loads replay-format `EvmInput` JSONs (root-based only, rejected loudly
otherwise) into the initial corpus and executes each once through the full harness before fuzzing, so oracles and
coverage see them immediately (single-process path; the brokered multi-worker path does not import yet).

**Finding-reporting fix this exposed:** `IncrementalChecker` latched the *first* violated predicate, so a sequence
that tripped an easy invariant early hid every deeper one (artifacts showed only bugs 3/10 for seeds that really set
bugs 16, 21, ...). It now records every distinct violated predicate, and `findings_reproduce` checks membership in
that set. Result with symbolic seeds (20 s, seed 1, **artifacts the fuzzer itself verified by stateful replay**):
mazes 0-4 report 33 / 26 / 31 / 27 / 31 = **148**, same as the standalone symbolic run.

**`scripts/bench/symexec/symseed.py`** (bytecode + ABI + invariants -> seeds): ABI-driven selectors for static-param
functions; symbolic storage keys and keccak (uninterpreted function tied to real hashes seen so far); external calls
havoced (free success bit and return bytes; callee side effects not modeled); `--symbolic-depth K` keeps storage
symbolic across K transactions so a value chosen in tx1 is solved jointly with the guard in tx3 (the concrete-state
BFS needs minutes on the Vault test and explodes into thousands of balance states; symbolic depth 3 takes <1 s).
`benchmarks/symexec/vault/` is a small Vault (ERC-20 `transferFrom` call, `mapping(address=>uint)`, a bug that needs a
specific deposit-then-withdraw and one that needs a symbolic mapping key equal to the caller): symseed finds both,
replay-judge confirms both on the real EVM, a seeded fuzz run reports both, an unseeded run of the same budget only b1.
**Still not covered:** dynamic-type params (bytes/arrays/strings), CREATE/CREATE2 constructor effects and deployed
code (a fresh constrained address is returned), callee re-entry, ETH balance transfers (value is recorded), block-
dependent branches beyond constants, symbolic memory offsets, loops past the step cap; invariant watch is limited to
mapping-kind symbols. DELEGATECALL/CALLCODE now dispatch the implementation against caller storage: a proxy fallback
executes the implementation's SSTORE/RETURN on proxy storage instead of havocing the call. Not yet run on any real
deployed protocol.

## Real-protocol test: `benchmarks/historical/known_vulnerable/` (judge-confirmed, generalized judge)
`replay-judge` gained a second, independent check alongside the Daedaluzz bug-id slot reader: it now also
loads the invariants file's named predicates through the **same predicate layer the live campaign uses**
(`rustyfuzz-predicate` via `IncrementalChecker`, reused as-is) and reports every one confirmed false during a
pristine replay, printed on its own `judge_invariants confirmed=N predicates={...}` line. This does not touch
the existing bug-id output (`ids={...}`), so the CI gate and `scripts/bench/daedaluzz.py` are unaffected.

This is what let `symseed.py` be checked against **real vulnerability classes**, not just Daedaluzz mazes:
the repo's own `benchmarks/historical/known_vulnerable/` fixtures (five small, realistic, known-vulnerable
contracts, each with real ABI/bytecode/invariants, already used by other validation scripts).

### Dynamic ABI types + real external-call dispatch (5/5 fixtures now judge-confirmed)

Two follow-on capabilities closed most of the remaining gap:

- **Dynamic ABI types** (`abi_dynamic.py`): `bytes`/`string`/single-level `T[]` parameters are no longer
  skipped. Each dynamic parameter's *length* is tried concretely from a small fixed set (0/1/32); only its
  *content* stays symbolic — enough to reach code that branches on "is this calldata empty" without needing
  a length-indexed induction the executor can't do soundly. Byte-exact validated against `eth_abi` before
  ever running it against a real fixture (caught one padding-direction bug — `ZeroExt` pads the wrong side for
  a big-endian EVM word — this way, rather than via a judge false result).
- **Real external-call dispatch** (`Exec.dispatch_call`): a `CALL`/`STATICCALL` whose target and 4-byte
  selector are concrete, and whose target is another account in the fixture with real bytecode, now actually
  executes that callee's code (real storage reads/writes, real success/revert, real return data) instead of
  havocing it. `symseed.py` builds `code_map`/`callee_storage` from every non-target account in the fixture
  that has bytecode. One real hop deep by default; a callee's own further calls still havoc unless the
  recursion cap is raised. `STATICCALL`'s no-write rule is modeled (a callee path that writes storage during
  a static call reverts the whole call, matching the real EVM).

| fixture | class | symseed result |
|---|---|---|
| known-erc20-bad-mint-inflation | unauthorized mint | both invariants found + judge-confirmed (depth 2) |
| known-uninitialized-proxy-takeover | uninitialized proxy | found + judge-confirmed (depth 1); also reproduced by a **seeded live fuzz campaign** (`Bridge`/`InvariantViolation` + the engine's own `ProxyUpgradeability` oracle both fire) |
| known-bridge-nonce-replay | replay / double-release | found + judge-confirmed (depth 2) |
| known-flashloan-price-manipulation | price manipulation | **now found + judge-confirmed** (depth 1): `swap(uint256,uint256,address,bytes)` needed dynamic-type support for its `bytes` param, and the invariant (`reserve0*reserve1 >= threshold`) needs real dispatch into `token0`/`token1`'s `balanceOf`/`transfer`, previously havoced. Confirmed witness: `swap(876584, 0, 0x0, "")` drains token0 to the zero address with no payment check, dropping the reserve product from 1e12 to ~1.23e11 — a real, judge-replayed exploit, not a model artifact. |
| known-read-only-reentrancy | read-only reentrancy | still not reached — see below; this needed more than dispatch alone |

**Two more genuine soundness bugs found and fixed while validating this (beyond the keccak-axiom bug below,
found in the prior pass):**

1. **Missing floor axiom on the keccak UF.** `read_storage`'s symbolic-key fallback has to ask, for every
   slot it has ever seen in an account's storage, "could this computed (mapping/array) key equal that slot?" —
   including plain, sequentially-assigned declared-variable slots (`totalSupply` at slot 2, say) sitting right
   next to real hash-derived mapping slots in the same account. With nothing ruling it out, z3 was free to
   satisfy a `balanceOf[...]` read by setting the otherwise-unconstrained hash output equal to a totally
   unrelated plain slot a few bytes away — a counterexample that exists only in the model (no real preimage
   hashes to a value that small). Caught via the flashloan fixture: the first symseed run "found" the bug by
   proving `reserve0 == reserve1 == 0`, which the judge correctly rejected (0 confirmed) because on the real
   EVM nothing of the kind happened. **Fix:** every keccak UF gets a floor axiom (`output >= 2**160`) the
   moment it's created — sound, since a real keccak256 output landing below that bound is cryptographically
   negligible, and it can only turn spurious SAT results UNSAT, never the reverse. Re-confirmed zero change to
   the maze pipeline (`explore()` never carries a symbolic key across a SHA3 to begin with) and to the other
   three known_vulnerable fixtures.
2. **`dispatch_call`'s child path forgot in-flight state from outer calls.** A callee's own `Path` was built
   with a fresh, empty `other` dict, so a 2+-hop call chain (A calls B calls C) would have C silently see
   every other account's *pristine initial* storage instead of whatever the chain had already done to it —
   including, on a reentrant callback, this same call's own earlier writes. Fixed by propagating the caller's
   `other` dict (minus the callee's own slot, which is threaded separately) into the child path, and bubbling
   a callee's own further dispatches back up into the caller's `other` on return (discarded on revert, matching
   real EVM rollback semantics). Not yet exercised by any committed fixture at 2+ hops (none of the five needs
   it with dispatch capped at depth 1), so this is a forward-looking correctness fix rather than one with its
   own confirmed before/after — found by code review while scoping read-only-reentrancy's needs, not by a
   judge rejection.

### Why `known-read-only-reentrancy` is still out of reach

Dispatch alone does not unblock it, and getting it working is a materially bigger piece of work than
"dispatch into a known callee," for two compounding reasons specific to this fixture:

1. **The exploit's attacker-side transactions cannot be driven through the target contract at all.** The
   vault's `withdraw()` only triggers the token's ERC-777-style transfer hook (and so the reentrant callback)
   when the *recipient* is a contract; an EOA calling the vault directly never gets the hook. The real exploit
   therefore has to be driven through a *separate* attacker contract (`enterDeposit`/`enterWithdraw`), which
   then calls the vault — i.e. the top-level transaction's target varies per step, and is sometimes a contract
   other than the one under test. `symseed.py`/`explore_sym` currently hard-code "the fixture's `target`
   account's bytecode is the one thing every modeled transaction calls into"; supporting an attacker-contract
   entry point means generalizing that to a *set* of candidate top-level targets, each able to dispatch into
   the others (including back into the real target), and reconciling whose storage is "the" canonical thread
   feeding the next transaction when the entry point changes between steps.
2. **The callback chain reenters the target's own contract mid-execution.** `withdraw` → token `transfer` →
   attacker `onReceive` → vault `balanceOf`/`mintProfit` calls back into the *same* vault address while its
   outer `withdraw` call is still on the stack (that's the entire point of the read-only-reentrancy bug: the
   nested call sees the vault's stale, pre-decrement storage). The dispatch model as it stands treats a
   dispatch target as a fresh call into a *different* contract's state; genuine same-address reentrancy —
   where a nested dispatch must read and write the very storage an outer, not-yet-returned dispatch into that
   address is also live-mutating — isn't something it's been built or tested for yet.
3. Its invariant also needs a `return_value`-kind symbol (the real return value of calling
   `token.balanceOf(vault)`), which the predicate engine doesn't evaluate yet — a smaller, well-scoped addition
   on top of (1) and (2), not a blocker on its own.

### Update 2026-12-21: multi-contract entry and same-address re-entry are implemented; judge still cannot confirm the predicate

`--entry` (top-level transactions target an attacker contract instead of the fixture
`target`) and same-address self-reentrancy (a nested call back into a frame whose own call is
still open uses that frame's live in-progress storage) were added in `cb81096`. A follow-up fix
in `symexec.py`'s `cdbyte` stops wrapping symbolic calldata bytes of a dispatched callee in
`BitVecVal` (previously a z3 parser error).

With those changes, running symseed from the attacker contract:

```
python3 scripts/bench/symexec/symseed.py \
  --fixture benchmarks/historical/known_vulnerable/fixtures/known-read-only-reentrancy.json \
  --abi benchmarks/historical/known_vulnerable/abi/ReentrantAttacker.abi.json \
  --invariants benchmarks/historical/known_vulnerable/known-read-only-reentrancy.invariants.json \
  --entry 0x3300000000000000000000000000000000000003 --symbolic-depth 3 --budget 90 --out <dir>
```

finds `bug_vaultRemainsSolvent.json` at depth 2 (deposit 2, withdraw 0). On real replay the
exploit executes: after the second transaction the vault has credited `vaultBalances[attacker] = 4`
while the hook token holds `2` for the vault (trace via `JUDGE_TRACE=1`), and symseed's model gives
the same numbers (`4 > 2`). `replay-judge` now prints `judge_invariants confirmed=1` with
`sum(vaultBalances) <= poolHolding`: `call_outputs_from` records nested successful calls (not only
`CallKind::Transaction`), and when no recorded output matches `token.balanceOf(vault)`, the judge
re-reads that view symbol on post-transaction state with its single address argument. The symbolic
search and the predicate observation now agree on this fixture.

### Update 2026-12-22: `known-read-only-reentrancy` is judge-confirmed

The first judge-confirmed gate run gave 4/5: the attacker-harness campaign produced
`Reentrancy` records, but `replay-judge` confirmed 0 predicates because
`vaultRemainsSolvent` reads `poolHolding = token.balanceOf(vault)`, a return value from a
nested call the transaction sequence never made. The fix has three parts: (1) the judge
records successful nested CALL/STATICCALL/DELEGATECALL/CALLCODE outputs, not only
top-level outputs; (2) when no recorded output matches a `return_value` symbol, it
re-executes the view call on post-transaction state with an optional single address
argument (defaulting to the manifest target, `vault`, here); (3) the gate passes the
fixture invariant and `auto-symseed` starts symbolic execution at the attacker `--entry`
when it differs from the fixture target. Re-running the gate gives **5/5** judge-confirmed;
`known-read-only-reentrancy` has `judge_predicates=['sum(vaultBalances) <= poolHolding']`
over 49 replayed campaign inputs. This is still a curated offline fixture, not a live
protocol result.

**Scope for "real contract" claims:** these are small single-contract (now: mostly-single-contract, with real
callees) fixtures built for this benchmark, not mainnet protocols (`benchmarks/historical/fixtures/` has real
mainnet-fork exploits like Audius, but with only a handful of explicitly-recorded storage slots and no full
state, so they need the same dispatch machinery plus fuller state capture first). They do exercise real
patterns (ERC-20 accounting, mapping-keyed balances, dynamic-type calldata, cross-contract `balanceOf`/
`transfer` calls, `&&`-combined proxy-slot predicates) that the maze suite does not.
