#!/usr/bin/env python3
"""Satori static-pipeline benchmark gate (REAL — no LLM, no external tools required).

Satori's `ingest` subcommand runs the whole no-LLM static pipeline in one shot
(repo ingestion -> call graph -> critical-function scoring -> packetization),
documented in docs/SATORI.md as not needing `--features llm` or `OPENCODE_API_KEY`.
Despite that, as of this writing `.github/workflows/ci.yml` never actually invokes
`satori ingest` (or any `satori` subcommand) against real Solidity source -- the only
CI coverage touching `satori::` is a single `--features llm` unit test for the Zen
client's JSON parsing. The entire ingest -> graph -> critical-functions -> packets
pipeline has had ZERO end-to-end regression coverage running the real CLI binary
against real source.

This script closes that gap: it runs `rusty-fuzz satori ingest <project>` against
`benchmarks/historical/known_vulnerable` -- real multi-contract Solidity source
modeling known real-world incident patterns (unauthorized mint, flash-loan price
manipulation, uninitialized-proxy takeover, bridge nonce replay, read-only
reentrancy) -- and asserts the pipeline completes and produces non-trivial output:
a parseable run_id, a populated critical_functions.json, and a packets/repo_packet.json
with at least one contract and at least one critical function.

It also reports (informationally, never as a gate failure) whether the run's own
`detected_protocol_hints` include anything other than "Unknown" for this known
corpus, and whether the optional external-analyzer tool_runs (forge/slither) report
`available`. The protocol-hints note is a real, pre-existing gap this script doesn't
fix -- surfaced here so a human can scope follow-up work on the static-detector
heuristics (docs/SATORI.md's own "Expand deterministic DeFi detectors" next step).
forge/slither being `available: false` here is likewise expected and not a failure:
`benchmarks/historical/known_vulnerable` has no `foundry.toml`, this job never opts
in via `RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS`, and satori's external-analyzer path
refuses to run at all without bubblewrap present (a deliberate fail-closed security
choice, not a bug). The dedicated, CI-provisioned version of that check -- where
`available: false` or `success: false` for either tool *is* a hard gate failure -- is
`scripts/validate_satori_external_analyzers.py`, run by a separate CI job.

Run after `cargo build --release --locked --bin rusty-fuzz`.
"""
import argparse
import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

parser = argparse.ArgumentParser()
parser.add_argument('--binary', default='target/release/rusty-fuzz')
parser.add_argument('--project', default='benchmarks/historical/known_vulnerable',
                     help='directory satori ingest is pointed at')
parser.add_argument('--output', type=Path, default=REPO_ROOT / 'benchmarks/results/satori-benchmark')
parser.add_argument('--min-critical-functions', type=int, default=1,
                     help='fail the gate if fewer critical functions are scored (the ratchet)')
args = parser.parse_args()

binary = Path(args.binary)
if not binary.is_absolute():
    binary = REPO_ROOT / binary
project = Path(args.project)
if not project.is_absolute():
    project = REPO_ROOT / project
if not args.output.is_absolute():
    args.output = REPO_ROOT / args.output
args.output.mkdir(parents=True, exist_ok=True)

failures = []

proc = subprocess.run(
    [str(binary), 'satori', 'ingest', str(project)],
    cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
)
stdout = proc.stdout.strip()
print(stdout or '(no stdout)')
if proc.stderr.strip():
    print(proc.stderr.strip())

if proc.returncode != 0:
    failures.append(f'satori ingest exited {proc.returncode}')
    run_id = None
else:
    m = re.search(r'run_id=([A-Za-z0-9_.:-]+)', stdout)
    run_id = m.group(1).rstrip(',') if m else None
    if not run_id:
        failures.append(f'could not parse run_id from satori ingest stdout: {stdout!r}')

report = {
    'measurement': 'satori_static_pipeline_benchmark',
    'project': str(project.relative_to(REPO_ROOT)),
    'run_id': run_id,
    'failures': list(failures),  # may grow below
}

if run_id:
    run_dir = REPO_ROOT / 'satori' / 'runs' / run_id
    expected = ['run.json', 'project.json', 'static_analysis.json', 'graph.json',
                'critical_functions.json', 'packets/repo_packet.json']
    missing = [name for name in expected if not (run_dir / name).is_file()]
    if missing:
        failures.append(f'run directory missing expected artifacts: {missing}')

    critical_functions_count = None
    detected_protocol_hints = None
    tool_runs = None
    cf_path = run_dir / 'critical_functions.json'
    if cf_path.is_file():
        try:
            cf = json.loads(cf_path.read_text())
            critical_functions_count = len(cf) if isinstance(cf, list) else None
        except json.JSONDecodeError:
            failures.append('critical_functions.json is not valid JSON')
    packet_path = run_dir / 'packets' / 'repo_packet.json'
    if packet_path.is_file():
        try:
            packet = json.loads(packet_path.read_text())
            detected_protocol_hints = packet.get('detected_protocol_hints')
            if not packet.get('contracts'):
                failures.append('repo_packet.json has no contracts')
        except json.JSONDecodeError:
            failures.append('repo_packet.json is not valid JSON')
    sa_path = run_dir / 'static_analysis.json'
    if sa_path.is_file():
        try:
            sa = json.loads(sa_path.read_text())
            tool_runs = sa.get('tool_runs')
        except json.JSONDecodeError:
            failures.append('static_analysis.json is not valid JSON')

    report['critical_functions_count'] = critical_functions_count
    report['detected_protocol_hints'] = detected_protocol_hints
    report['tool_runs'] = tool_runs

    if critical_functions_count is not None and critical_functions_count < args.min_critical_functions:
        failures.append(
            f'critical_functions_count={critical_functions_count}, ratchet requires >= '
            f'{args.min_critical_functions}'
        )

    # Informational only -- a known, pre-existing gap flagged for follow-up, not a gate
    # failure: the known_vulnerable corpus's contract names (UnauthMintToken,
    # NoProductCheckPool, ReplayBridge, UninitializedProxy, ReentrantAttacker) are quite
    # distinctive, so "Unknown" protocol hints here is a real signal the static detector
    # heuristics (src/satori/analysis/detectors.rs) under-recognize this corpus -- see
    # docs/SATORI.md's own "Expand deterministic DeFi detectors" next step.
    if detected_protocol_hints == ['Unknown']:
        print('NOTE: detected_protocol_hints == ["Unknown"] on the known_vulnerable corpus -- '
              'the static detectors do not confidently recognize these well-known incident '
              'patterns yet. Not a gate failure; flagged for the detector-heuristics follow-up '
              'in docs/SATORI.md.')
    if tool_runs:
        for tool_run in tool_runs:
            if not tool_run.get('available'):
                print(f"NOTE: external analyzer {tool_run.get('tool')!r} unavailable here "
                      f"({tool_run.get('stderr_snippet')!r}) -- not a failure. forge/slither are "
                      f"opt-in (RUSTYFUZZ_RUN_*) and, once opted in, deliberately refuse to run "
                      f"at all without bubblewrap present (a real sandbox boundary, not just "
                      f"process groups/cgroups) -- see src/satori/containment.rs.")

report['failures'] = failures
report['passed'] = not failures
(args.output / 'measurement.json').write_text(json.dumps(report, indent=2) + '\n')

if failures:
    for failure in failures:
        print(f'GATE FAILURE: {failure}')
    raise SystemExit(1)

print(f"Gate passed: satori ingest ran end-to-end against {project.relative_to(REPO_ROOT)}, "
      f"{report.get('critical_functions_count')} critical functions scored.")
