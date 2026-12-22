# RustyFuzz: bytecode-guided EVM bug hunting with replay-verified findings

Status: working draft, 2026-12-21. All numbers in this paper come from runs in
this repository; the raw files are named where they are not committed. This is
an engineering report, not a claim of production readiness or of a live-protocol
finding.

## Abstract

RustyFuzz is an EVM fuzzer and verification pipeline. Its first aim is not to
report more alarms, but to make each reported bug survive an independent replay.
A bytecode symbolic seeding stage searches the contract's state machine with z3
and feeds replayable transaction sequences into a coverage-guided fuzzer on the
same wall-clock clock. A replay judge executes every stored input on pristine
state and confirms a bug from contract storage, without asking the fuzzer's own
oracles. On the Daedaluzz benchmark (mazes 0-4, 210 assertion bugs), with both
tools pinned to one CPU for 120 s per maze and five paired runs, RustyFuzz
confirmed a mean of 90.4 bugs against ItyFuzz's 78.2 (gap +12.2, 95% CI +5.3 to
+19.1), winning the total in 5/5 runs and losing maze 0 in 5/5. The result comes
from symbolic seeding on a small synthetic state space. No novel live-protocol
finding has been produced yet.

## 1. Problem

Smart-contract bug bounty and audit work has a verification bottleneck. A fuzzer
can emit thousands of candidate crashes, many caused by modelling mistakes,
reverted frames, or stale state. A human must replay each one, check that the
contract really ends in a bad state, and write a proof of concept. Tools that
optimise raw finding count do not solve that bottleneck.

RustyFuzz treats a finding as a claim that must be re-established on a fresh EVM.
The design choices follow from that: a small invariant language with an explicit
unknown state, a single confirmation authority, a separate replay judge, and
evidence artifacts bound to digests.

## 2. Design

### 2.1 Execution and fuzzing

- EVM execution uses revm with fork-state support, an offline fixture mode, and
  a compact fork-state mode (`--compact-fork-state`) that moves warm state into
  an `Arc`-shared backend.
- Mutation is coverage-guided (AFL-style map) with structured calldata mutation,
  a comparison-operand log with an input-to-state mutator, rarity-weighted
  snapshot selection, and a parameterized attacker harness
  (`--attacker-harness`).
- Campaigns run single-process or with brokered workers; every finding is
  persisted only after `findings_reproduce` re-establishes it from pristine
  state.

### 2.2 Invariant predicate layer

Invariants are written in a small expression language over storage slots,
mappings (explicit keys, `sum(...)`) and view-call return values, e.g.
`totalSupply >= sum(balances)`. Evaluation is three-state (true, false,
unknown); `Unknown` can never promote a finding. The same predicate layer is
used by the live campaign, by `replay-judge` and by benchmark scripts, so one
definition of a bug is shared end to end.

### 2.3 Confirmation and evidence

- One `FindingConfirmationGate` routes all promotions to `Confirmed`.
- `replay-judge` replays every stored input on pristine fixture state. For
  Daedaluzz it reads the `__bugs[N]` storage flags directly; for general
  invariants it runs the same predicate layer on the replay and prints each
  confirmed predicate. It never consults a RustyFuzz oracle or heuristic.
- Evidence artifacts are bound to SHA-256 digests; a confirmed tier cannot be
  downgraded by attaching weaker evidence.

### 2.4 Symbolic seeding stage

`scripts/bench/symexec/symexec.py` is a z3-based EVM symbolic executor that
works from runtime bytecode and an ABI. It forks on symbolic branches lazily,
solves a path condition when a path completes, and keeps concrete or symbolic
storage.

`symseed.py` implements two searches:

- a concrete-state BFS, parallel across worker processes, that solves each
  function's guard from a concrete state and emits the shortest transaction
  sequence that reaches a watched slot (used for Daedaluzz-style flag
  invariants);
- a symbolic-depth search that keeps storage symbolic across transactions and
  checks general predicates from `invariants.py` (used for dynamic ABI types,
  multi-contract dispatch, and non-flag predicates).

In the fuzzer, `--auto-symseed-budget-secs N` runs `symseed.py` in the
background alongside the campaign, capped to the campaign's own wall-clock
budget. Seeds are written atomically as they are found and both the
single-process loop and brokered workers import them as transactions through
the real harness. `RUSTYFUZZ_SYMSEED_JOBS` limits the BFS worker count.

Known limits: unsupported constructs drop the path (loops past the step cap,
symbolic memory offsets, callees past the depth cap). DELEGATECALL and CALLCODE
dispatch the implementation code against the caller's own storage; CREATE and
CREATE2 return a fresh constrained 160-bit address but do not model constructor
effects or deployed code, and later calls to that address are havoced. ETH value
is tracked as a symbolic amount and in call records, but account balances and
transfers are not modeled. Unsupported paths fall back to a havoc model for
external calls where applicable.

### 2.5 Multi-contract dispatch and same-address re-entry

In symbolic-depth mode, a `CALL`/`STATICCALL` whose target and selector are
concrete and whose target is a fixture account with bytecode executes that
callee's code: real storage reads/writes, real success/revert and return data,
including `STATICCALL`'s no-write rule. Depth is capped (default one real hop,
up to six in `explore_sym`).

`--entry` lets the top-level transaction call an attacker contract instead of
the fixture `target`. When a nested call targets an address whose own dispatch
frame is still open further up the same call chain, it is treated as
same-address self-reentrancy: it starts from that frame's live, in-progress
storage thread and its writes bubble back to the matching frame on unwind.

As a check, `symseed.py --entry <attacker>` on the read-only reentrancy fixture
finds a 2-transaction witness: after `enterDeposit(2)` and `enterWithdraw(0)`,
the vault has credited `vaultBalances[attacker] = 4` while the hook token holds
`2` for the vault. Real replay shows the same storage values. The replay judge
still reports 0 confirmed because its `return_value` binding resolves only a
transaction's single top-level call output, not a nested `STATICCALL`; the
fixture therefore remains unconfirmed by the judge.

### 2.6 Template invariant generation

Most programs do not ship an invariant file. `invariant_templates.py` builds one
from the ABI, the solc storage layout and the fixture state. The generator only
emits a template when the ABI and storage shape match; it does not guess a slot.

| template | generated invariant |
|---|---|
| ERC-20 accounting | `totalSupply >= sum(tracked balances)` |
| access control | the caller's tracked balance stays at its initial value |
| proxy upgradeability | `owner == expected && implSlot != 0` (EIP-1967 slot) |
| reserve product | `reserve0 * reserve1 >= initial product` |

Tracked mapping keys are the attacker, the victim, fixture accounts (address
keys) and calldata words of the fixture's authored transactions (`bytes32`
keys). The generator is used offline today; the generated file is passed to the
existing `--invariants` flag and therefore to both the fuzzer and `replay-judge`.

### 2.7 Static analysis and PoCs

A Satori static pipeline derives protocol hints and can auto-bind invariants
from compiler storage layouts and ABI artifacts. `validate` and the replay gate
generate offline Foundry PoCs for confirmed cases.

## 3. Results

### 3.1 Daedaluzz head-to-head (five seeds, one core, 120 s per maze)

Mazes 0-4, 210 assertion bugs, both tools pinned to CPU 0, one run of each tool
per seed, seeds 1-5, RustyFuzz symbolic seeding limited to one worker. RustyFuzz
is scored by `replay-judge` (corpus + symbolic seeds); ItyFuzz by its
`Invariant "N" violated` events. RustyFuzz gets ABI + invariant file; ItyFuzz
gets bytecode + ABI. Source: `benchmarks/results/daedaluzz/h2h_1core_120s_seeds1-5.json`
(git-ignored); analysis in [BENCHMARK_VS_ITYFUZZ.md](BENCHMARK_VS_ITYFUZZ.md).

| seed | ItyFuzz | RustyFuzz | gap |
|---|---|---|---|
| 1 | 76 | 79 | +3 |
| 2 | 82 | 93 | +11 |
| 3 | 78 | 93 | +15 |
| 4 | 78 | 95 | +17 |
| 5 | 77 | 92 | +15 |
| mean | 78.2 | 90.4 | +12.2 |
| range | 76-82 | 79-95 | +3 to +17 |

Union over 5 runs: ItyFuzz 91/210, RustyFuzz 113/210; both 74, only ItyFuzz 17,
only RustyFuzz 39.

Per maze, RustyFuzz is lower on maze 0 in all 5 runs (mean 7.8 vs 14.8) and
higher on mazes 1-4 (means 20.6/21.2/23.0/17.8 vs 16.6/16.4/15.2/15.2). Maze 0
also loses the most when moving from the 4-core shared-clock run (29/43) to one
core (7.8/43). RustyFuzz's variance is larger (SD 6.5 vs 2.3); maze 4's counts
rise monotonically across seed order (10, 14, 19, 22, 24), so seed and
run-order effects are not separated. Details and per-bug analysis are in the
benchmark document.

### 3.2 Template invariants on the known-vulnerable fixtures

`validate_templates.py` (30 s symbolic budget, depth 3, replay-judge):

| case | generated template(s) | judge-confirmed |
|---|---|---|
| known-erc20-bad-mint-inflation | access_control, erc20_accounting | 1 (`sum(attackerBalanceof) == 0`) |
| known-uninitialized-proxy-takeover | proxy_upgradeability | 1 (`owner == 0xbbbb... && implSlot != 0`) |
| known-flashloan-price-manipulation | reserve_product | 1 (`reserve0 * reserve1 >= 1000000000000`) |
| negative control erc20-owner-mint | access_control, erc20_accounting | 0 |
| negative control amm-balanced-swap | reserve_product | 0 |

On 2026-12-21 the safe ERC-20 control emitted 2 candidate seeds that the judge
rejected. The cause was a symbolic keccak collision: the solver aliased an
`approve` allowance write to an unrelated `transferFrom` allowance read. The
fix adds pairwise keccak injectivity between symbolic preimages on each path.
The safe control now emits 0 seeds, the 3 positives are unchanged, and the
Daedaluzz subset gate (mazes 0 and 3, seeds 1-2, 60 s) passed after the fix:
judge-confirmed union 6 (floor 3), no oracle-claimed bug rejected by the judge.

The autonomous discovery gate also requires judge confirmation on the campaign
inputs now. It confirms 4 of 5 curated fixtures: bridge replay, mint inflation,
flashloan price manipulation, and proxy takeover. On the fifth fixture,
`known-read-only-reentrancy`, the live attacker-harness campaign produced 48
target-matched `Reentrancy` records, but the judge replayed 25 inputs and
confirmed 0 predicates (the `vaultRemainsSolvent` check needs the nested
`STATICCALL` return value). The CI ratchet is 4.

### 3.3 Real-incident sweep (DeFiHackLabs)

The manifest resolves 401 of 910 incidents offline. An earlier pilot ran 5
Ethereum mainnet and 5 BSC incidents (30 s, 2,500 executions, no ABI, no
invariants, no symbolic seeding): 10/10 campaigns ran, 0 findings. A wider sweep
ran 25 resolved incidents per chain on Ethereum mainnet and BSC with archive
RPC, 45 s and 5,000 executions each, same minimal inputs. All 25 BSC campaigns
exited 0 with 0 findings. On mainnet, 21 campaigns exited 0, 3 ended at the
duration limit (exit 55), and 1 was killed at the 165 s runner timeout. Six
mainnet incidents produced at least one oracle finding record at the target
address (JAY 2 UnintendedPanic, TINU 24 Reentrancy, Pawnfi 1 UnintendedPanic,
Conic02 1 PriceManipulation, Conic 1 Reentrancy, Balancer 12 Reentrancy). These
records are not replay-verified and are not compared with the historical
exploits. The remaining incidents and the other chains were not run.

## 4. Limits

- **No live finding.** No independently verified novel finding on a live
  protocol is documented. The evidence is synthetic mazes, five small fixtures
  written in this repo, and a 50-incident DeFiHackLabs sweep (25 mainnet, 25
  BSC) with 6 mainnet target-matched oracle finding records, none verified as
  the historical exploit, and 0 findings on BSC.
- **One benchmark lead.** The Daedaluzz lead comes from symbolic seeding on a
  49-cell state space with hand-supplied invariants. Daedaluzz has no loops, no
  external calls and a tiny state. Both tools found fewer than half the 210
  bugs in a single run, and RustyFuzz lost maze 0 every time.
- **Template coverage.** Four patterns cover 3 of 5 known-vulnerable fixtures.
  The replay bridge and read-only reentrancy fixtures still use hand-written
  invariants. The templates are not yet wired into `--auto-symseed` without a
  file.
- **Judge return-value rule.** A `return_value` symbol resolves from recorded
  call outputs (including nested successful calls) and, when no matching call
  output exists, by re-reading the view call on post-transaction state with an
  optional single address argument (`owner`/`call_arg`, defaulting to the
  manifest target). The read-only reentrancy fixture (`token.balanceOf(vault)`)
  is now judge-confirmed on campaign inputs. Calls with more than one dynamic
  argument are still outside this re-read path.
- **Symbolic executor.** Dynamic types are limited (single-level, concrete
  length); CREATE/CREATE2 constructor effects and deployed code are not modeled
  (a fresh constrained address is returned); ETH value is recorded but balances
  are not modeled; symbolic memory offsets and loops past the step cap are
  unsupported. DELEGATECALL/CALLCODE dispatch the target code against caller
  storage. External calls past the depth cap use a havoc model. Symbolic keccak
  is an uninterpreted function with known-preimage, floor and injectivity axioms,
  not a cryptographic model; unrelated symbolic preimages are kept distinct, but
  a concrete-string hash not registered in advance is not computed by the solver.
- **DeFiHackLabs.** The pilot used a small budget and no per-incident invariants
  or ABI, so 0/10 is a tooling baseline, not a rate estimate.

## 5. Relation to other tools

ItyFuzz and similar snapshot-based fuzzers explore EVM state with bytecode-level
taint and typed bug events and are fast on raw transactions. RustyFuzz differs
in putting a replay judge and a tri-state invariant layer around the finding,
and in running a bytecode symbolic BFS as a seeding stage under the same clock.
Echidna/Medusa-style invariant fuzzers rely on Solidity harnesses and
user-written invariants; the template generator here is a small step toward
needing fewer hand-written files for standard patterns. Dedicated symbolic
executors (Mythril, Halmos, hevm) are stronger on exact path reasoning but do
not also run a long-running coverage-guided campaign; RustyFuzz uses one as a
seeder, not as the primary search.

## 6. Reproduce

```
cargo build --release --locked --bin rusty-fuzz --bin replay-judge
python3 scripts/bench/symexec/validate_templates.py --solcjs-dir <dir with solc 0.8.30>
python3 scripts/validate_daedaluzz_subset.py --secs 60 --seeds 1,2
python3 scripts/bench/daedaluzz.py --daedaluzz <clone> --ityfuzz <binary> \
  --work <scratch> --solcjs-dir <dir with solc-js> --mazes 0,1,2,3,4 \
  --secs 120 --seeds 1,2,3,4,5 --auto-symseed-budget-secs 120 --cpu 0 \
  --output benchmarks/results/daedaluzz/h2h_1core_120s_seeds1-5.json
```

## 7. Next steps

1. Run RustyFuzz on one authorized target from [TARGETS.md](TARGETS.md) (Nado is
   the first candidate) with a real fork and a harness; a local Nado harness
   bootstrapped in `targets/nado/`, but no live-protocol campaign or finding is
   claimed yet.
2. Log symbolic-seed counts per run to explain maze 0 losses and maze 4 drift.
3. Extend templates (replay protection, solvency via cross-contract views) and
   wire template generation into the auto-symseed path.
5. Run the full DeFiHackLabs sweep with a real time budget and per-incident
   invariants.
