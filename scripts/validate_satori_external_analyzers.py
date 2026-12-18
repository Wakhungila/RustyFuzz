#!/usr/bin/env python3
"""Satori external-analyzer gate: Slither/Foundry cross-validation actually
running in CI (roadmap item 4), not merely failing closed safely.

`src/satori/containment.rs` deliberately refuses to run Slither or Foundry at
all without bubblewrap present -- a real sandbox boundary, not just process
groups/cgroups -- and `scripts/validate_satori_benchmark.py` has always
treated `available: false` there as an expected, informational environment
fact rather than a failure, precisely because until now nothing in CI
provisioned bubblewrap, Foundry or Slither, so the real cross-validation path
could never have run even once in CI.

This script closes that gap. It assumes the caller (CI) has already installed
bubblewrap, Foundry (`forge`) and Slither, and opted in via
`RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS=1`. It runs `rusty-fuzz satori ingest`
against `benchmarks/satori_external_analyzers/fixtures/vulnerable_vault` -- a
minimal, self-contained Foundry project (so `forge build` has something
Foundry-shaped to compile, unlike `benchmarks/historical/known_vulnerable`,
which has no `foundry.toml`) with a deliberate reentrancy bug -- and asserts,
as a hard gate failure (not a note), that BOTH the `forge` and `slither`
`tool_runs` report `available: true` and `success: true`: the sandboxed
external-analyzer path genuinely executed, not merely that it failed closed.

Two real, independent bugs were found and fixed getting this to pass for the
first time (see the `src/satori/analysis/slither.rs` history for both): (1)
Slither's one writable sandbox bind has to be the project root, not
`analysis_dir`, because `crytic-compile` creates a `crytic-export/` cache
relative to Slither's own cwd as an ordinary side effect of compiling; and
(2) the temporary `--json` artifact must still exist after a successful run
so it can be read back -- it was previously deleted immediately on success,
before ever being read. Both were masked for as long as Slither could never
actually succeed inside the sandbox at all, which is exactly why "it fails
closed safely" was not sufficient evidence that cross-validation worked.

Run after `cargo build --release --locked --bin rusty-fuzz`, with bubblewrap,
Foundry and Slither installed and `RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS=1` set.

Only `forge` and `slither` are hard-gated (`HARD_GATED_TOOLS` below). A later
analyzer, Aderyn (`src/satori/analysis/aderyn.rs`), runs under the same
opt-in flag but is deliberately exempted from the hard gate: Cyfrin retired
Aderyn with no supported install path (crates.io yanked every published
version, the npm package was unpublished, and GitHub stopped shipping release
binaries -- confirmed directly, not assumed, before writing this exemption),
so CI cannot provision it and `available: false` for it is an expected
environment fact, not a regression. Its tool_run is still recorded in
`measurement.json` and reported below informationally so a human reviewing
the evidence artifact can see it was skipped and why.
"""
import argparse
import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Tools this gate actually requires CI to provision and prove ran for real.
# Any other tool_run (e.g. the retired, no-longer-installable `aderyn`) is
# reported informationally but never fails the gate -- see the module
# docstring for why.
HARD_GATED_TOOLS = ('forge', 'slither')

parser = argparse.ArgumentParser()
parser.add_argument('--binary', default='target/release/rusty-fuzz')
parser.add_argument(
    '--project',
    default='benchmarks/satori_external_analyzers/fixtures/vulnerable_vault',
    help='Foundry-compatible directory satori ingest is pointed at',
)
parser.add_argument('--output', type=Path,
                     default=REPO_ROOT / 'benchmarks/results/satori-external-analyzers')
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

env_hint = (
    'RUSTYFUZZ_ALLOW_EXTERNAL_ANALYZERS=1 must be set in the environment this script runs '
    'in (CI sets it on this step); this script does not set it itself, so a failure to opt '
    'in is visible as a genuine `available: false` below rather than silently papered over.'
)

proc = subprocess.run(
    [str(binary), 'satori', 'ingest', str(project)],
    cwd=REPO_ROOT, capture_output=True, text=True, timeout=180,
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
    'measurement': 'satori_external_analyzer_cross_validation',
    'project': str(project.relative_to(REPO_ROOT)),
    'run_id': run_id,
    'failures': list(failures),  # may grow below
}

tool_runs = None
if run_id:
    run_dir = REPO_ROOT / 'satori' / 'runs' / run_id
    sa_path = run_dir / 'static_analysis.json'
    if not sa_path.is_file():
        failures.append(f'{sa_path.relative_to(REPO_ROOT)} missing')
    else:
        try:
            sa = json.loads(sa_path.read_text())
        except json.JSONDecodeError:
            failures.append('static_analysis.json is not valid JSON')
        else:
            tool_runs = sa.get('tool_runs') or []
            seen = {tr.get('tool') for tr in tool_runs}
            for expected_tool in HARD_GATED_TOOLS:
                if expected_tool not in seen:
                    failures.append(f'no tool_run entry for {expected_tool!r}')
            for tool_run in tool_runs:
                tool = tool_run.get('tool')
                if tool not in HARD_GATED_TOOLS:
                    # Informational only -- see HARD_GATED_TOOLS and the
                    # module docstring. Not provisioning this tool in CI is
                    # an expected environment fact, not a gate failure.
                    print(
                        f'(informational, not gated) {tool}: '
                        f'available={tool_run.get("available")}, '
                        f'success={tool_run.get("success")}'
                        + (
                            f', stderr={tool_run.get("stderr_snippet")!r}'
                            if not tool_run.get('available')
                            else ''
                        )
                    )
                    continue
                if not tool_run.get('available'):
                    failures.append(
                        f'{tool}: available=false ({tool_run.get("stderr_snippet")!r}). {env_hint}'
                    )
                elif not tool_run.get('success'):
                    failures.append(
                        f'{tool}: ran but did not succeed '
                        f'(exit_code={tool_run.get("exit_code")}, '
                        f'stderr={tool_run.get("stderr_snippet")!r})'
                    )
                # Only slither's ToolRun carries a persisted JSON artifact.
                # forge's real output is a whole `out/` build-cache directory
                # tree, not one consolidated file, so its `artifact` is None
                # by design (src/satori/analysis/foundry.rs) even on success
                # -- checking it here isn't a real signal for that tool.
                elif tool == 'slither' and not tool_run.get('artifact'):
                    failures.append(f'{tool}: success=true but no artifact was persisted')

report['tool_runs'] = tool_runs
report['failures'] = failures
report['passed'] = not failures
(args.output / 'measurement.json').write_text(json.dumps(report, indent=2) + '\n')

if failures:
    for failure in failures:
        print(f'GATE FAILURE: {failure}')
    raise SystemExit(1)

print('Gate passed: both forge and slither ran to completion through the real bubblewrap '
      'sandbox against a real Foundry project and had their output persisted.')
