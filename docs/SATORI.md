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
