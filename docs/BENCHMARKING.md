# Benchmarking

Status as of **2026-12-06**. This document distinguishes CI regression checks,
offline fixture results, and comparative measurements; none alone establishes a
confirmed finding on a deployed protocol.

## Current validation snapshot

The `main` CI run at `5ea77f5` passed on 2026-12-06. Its autonomous fixture
campaign reported matching findings for **5/5** curated offline vulnerable
fixtures. Each run used a 6,000-execution / 30-second fuzz budget, plus
symbolic-seeding time. The campaign is given fixture bytecode, ABI, applicable
invariants, and an attacker harness; the old gate counted target-matched finding
records, not confirmed/minimized bounty reports or novel real-world bugs.

**Update (2026-12-22):** the gate now requires `replay-judge` to confirm a
predicate from the fixture's own invariant file on the campaign inputs. The
judge-confirmed result is **5/5**. `known-read-only-reentrancy` is confirmed
(`sum(vaultBalances) <= poolHolding`): the judge records nested successful
call outputs and re-reads an unrecorded view symbol (`token.balanceOf(vault)`)
from post-transaction state; auto-symseed also starts at the attacker entry
contract when `--contract` differs from the fixture target. The CI ratchet is 5.

A separate replay regression gate checks the five authored fixture sequences
through typed predicates and offline PoC generation. It is a replay/proof-pipeline
regression, not autonomous discovery. The CI Satori check is a no-LLM static
ingest smoke test, not a vulnerability verdict.

The [Daedaluzz head-to-head](BENCHMARK_VS_ITYFUZZ.md) is the relevant current
tool comparison. It shows a substantial RustyFuzz search gap under that
benchmark's measured setup; no parity or superiority claim is supported.

## Current benchmark coverage

Benchmark manifests and deterministic fixtures live under `benchmarks/`.
The local benchmark integration command is:

```bash
cargo test --test benchmarks --release
```

Historical Stage 0.5 result (not a current full-suite count):

```text
38 passed, 1 ignored
```

Current benchmark classes include local fixtures, cached-fork/blind
rediscovery fixtures, historical fixtures, live-fork manifests, and Daedaluzz
fixtures.

## Local comparison campaigns

The target-matched vulnerable/safe control-pair runner is
`benchmarks/comparison/run.py`. RustyFuzz comparison campaigns run against the
shared local Anvil deployment with chain ID 1 and Cancun-compatible block
semantics. The runner checks target bytecode at the pinned block and validates
each campaign's fork provenance and execution records before reporting metrics.
Campaign output is isolated by run ID; prior results are not removed.

RustyFuzz comparison runs are measurement-only: promotion is disabled so proof
generation failures do not contaminate execution, coverage, or state-exploration
measurements. These runs cannot establish a confirmed finding or a clean
negative. Their status is `measurement_only`; a zero-candidate result must not
be presented as a vulnerability verdict. The mint pair uses the EVM
authorization oracle rather than a blanket `totalSupply == 0` predicate, which
would also fail for legitimate authorized minting.

The per-sequence report includes execution outcomes, ABI-recognized target
calls, successful target calls, coverage/trace novelty, sequence depth, state
novelty, and candidate counts. `coverage_edges_max_sequence` is the maximum
edge count for one sequence, not a campaign-wide unique-edge union.

Historical vulnerable/safe EVM fixtures are exercised offline by
`cargo test --test benchmarks`. They are replayable validation fixtures, not a
claim that a live deployed protocol was fuzzed. Mainnet-fork manifests require
separate authorization, pinned-state validation, and an isolated local fork;
the benchmark runner must never submit generated transactions to a live chain.

## Future measurements

Future benchmark reports should keep orchestration outside the fuzzing kernel
and record:

- executions/sec;
- time to first new edge;
- time to target coverage;
- state corpus growth;
- coverage;
- interesting-input rate;
- interesting-state rate;
- time to known bug;
- false-positive rate;
- memory peak;
- disk writes;
- RPC reads;
- mutation-strategy effectiveness.

No performance improvement is claimed without measured evidence.
