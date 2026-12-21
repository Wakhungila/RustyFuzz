#!/usr/bin/env python3
"""DeFiHackLabs real-incident rediscovery runner (MANUAL-RUN ONLY -- not a CI gate).

This is the execution half of the DeFiHackLabs corpus integration: `scripts/
defihacklabs_manifest.py` extracts {chain, fork_block, vulnerable_contract} triples for ~400
resolved real-world incidents from SunWeb3Sec/DeFiHackLabs purely offline (no RPC needed); this
script replays each one as a live `rusty-fuzz fuzz --rpc-url ... --fork-block ... --contract ...`
campaign and reports whether the fuzzer's own mutator/scheduler/attacker-harness/SMT concolic
engine rediscovers *something* flagged against the real vulnerable contract, without ever having
seen the real attack transaction.

WHY THIS ISN'T A CI GATE (unlike validate_autonomous_discovery.py's 5 offline fixtures): each
incident needs an ARCHIVE-capable RPC endpoint for its specific chain at its specific historical
block. That's a real cost/access constraint, not a shortcut avoided for convenience -- public
free RPC endpoints are almost never archive nodes (they serve recent state only), a dozen+ chains
are represented across the manifest, and running ~400 campaigns' worth of archive-node calls on
every CI run would be both expensive and a hard dependency on third-party uptime completely
outside this repo's control. So this script is meant to be run by a human, locally or in a
scheduled (not per-PR) job, against RPC endpoints they provision and pay for themselves -- a
periodic/manual benchmark artifact, the same way a human-run pentest differs from an automated
CI check.

Usage:
    # One-time, offline, no RPC needed:
    python3 scripts/defihacklabs_manifest.py /path/to/DeFiHackLabs/checkout

    # Then, with archive RPC URLs you provision yourself (one env var per chain; a chain with no
    # configured URL is skipped, not failed -- see --rpc-env-map to change the naming scheme):
    export RUSTYFUZZ_RPC_URL_BSC="https://your-archive-node/bsc"
    export RUSTYFUZZ_RPC_URL_ETHEREUM="https://your-archive-node/eth"
    python3 scripts/validate_defihacklabs_rediscovery.py --limit 10 --chain bsc

Unlike validate_autonomous_discovery.py, there is no "rediscovered N/total, ratchet requires >="
gate here and no nonzero exit on a low rediscovery rate -- real incidents are categorically harder
than the hand-written known_vulnerable fixtures (no attacker-contract ABI is known a priori, no
invariants file exists per incident, exploits can need deep multi-step sequences), so a low rate
is the expected, informative starting baseline this corpus exists to measure and improve against,
not a pass/fail bar. It still exits nonzero if the binary itself crashes or every campaign erred
out (a real crash-vs-legitimate-baseline distinction, not a rediscovery-rate judgment).
"""
import argparse
import json
import subprocess
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

parser = argparse.ArgumentParser()
parser.add_argument('--manifest', type=Path, default=REPO_ROOT / 'benchmarks/defihacklabs/manifest.json')
parser.add_argument('--binary', default='target/release/rusty-fuzz')
parser.add_argument('--output', type=Path, default=REPO_ROOT / 'benchmarks/results/defihacklabs-rediscovery')
parser.add_argument('--max-execs', type=int, default=20000,
                     help='higher default than the offline fixtures gate: real incidents have no '
                          'curated ABI/invariants file narrowing the search, so need a larger budget '
                          'to be a meaningful signal at all')
parser.add_argument('--duration-secs', type=int, default=180)
parser.add_argument('--chain', action='append', default=None,
                     help='only run incidents on this chain (repeatable). Default: all chains with '
                          'a configured RPC URL env var.')
parser.add_argument('--limit', type=int, default=None, help='only run the first N matching incidents')
parser.add_argument('--rpc-env-prefix', default='RUSTYFUZZ_RPC_URL_',
                     help='env var RUSTYFUZZ_RPC_URL_<CHAIN upper-cased> supplies the archive RPC '
                          'for that chain; a chain with no such var set is skipped (not failed)')
parser.add_argument('--auto-symseed-budget-secs', type=int, default=15)
args = parser.parse_args()

binary = Path(args.binary)
if not binary.is_absolute():
    binary = REPO_ROOT / binary
if not args.output.is_absolute():
    args.output = REPO_ROOT / args.output
args.output.mkdir(parents=True, exist_ok=True)

import os

manifest = json.loads(args.manifest.read_text())
incidents = [r for r in manifest['incidents'] if r.get('resolved')]
if args.chain:
    wanted = {c.lower() for c in args.chain}
    incidents = [r for r in incidents if r['chain'].lower() in wanted]

results = []
skipped_no_rpc = {}
run_count = 0

with tempfile.TemporaryDirectory(prefix='rustyfuzz-defihacklabs-') as temp_dir:
    for incident in incidents:
        if args.limit is not None and run_count >= args.limit:
            break
        chain = incident['chain']
        rpc_var = f"{args.rpc_env_prefix}{chain.upper()}"
        rpc_url = os.environ.get(rpc_var)
        if not rpc_url:
            skipped_no_rpc[chain] = skipped_no_rpc.get(chain, 0) + 1
            continue
        run_count += 1

        case_id = Path(incident['source_file']).stem
        case_dir = Path(temp_dir) / case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        # `rusty-fuzz fuzz` loads config.toml from the campaign working directory; without one
        # every campaign fails immediately with "No such file or directory".
        (case_dir / 'config.toml').write_text(
            'chain = "evm"\nrpc_url = "http://127.0.0.1:8545"\nfork_block = 0\n'
            f'timeout_secs = {args.duration_secs + 30}\n'
            'corpus_dir = "corpus"\nreport_dir = "reports"\n'
            'llm_enabled = false\nallow_synthetic_fallback = true\n')

        cmd = [
            str(binary), 'fuzz',
            '--rpc-url', rpc_url,
            '--fork-block', str(incident['fork_block']),
            '--contract', incident['vulnerable_contract'],
            '--attacker-harness',
            '--compact-fork-state',
            '--allow-synthetic-fallback',
            '--deterministic',
            '--rng-seed', '1',
            '--max-execs', str(args.max_execs),
            '--duration-secs', str(args.duration_secs),
            '--single-process',
        ]
        if args.auto_symseed_budget_secs > 0:
            cmd.extend(['--auto-symseed-budget-secs', str(args.auto_symseed_budget_secs)])

        start = time.monotonic()
        try:
            proc = subprocess.run(
                cmd, cwd=case_dir, capture_output=True, text=True,
                timeout=args.duration_secs + args.auto_symseed_budget_secs + 120,
                env={**os.environ, 'RUSTYFUZZ_CAMPAIGN_SHUTDOWN_GRACE_SECS': '0'},
            )
            elapsed = time.monotonic() - start
            exit_status = proc.returncode
            stderr_tail = proc.stderr.strip().splitlines()[-5:] if proc.returncode != 0 else []
        except subprocess.TimeoutExpired:
            elapsed = args.duration_secs + 120
            exit_status = 'timeout'
            stderr_tail = []

        finding_count = 0
        kinds = {}
        target = incident['vulnerable_contract'].lower()
        for artifact in case_dir.glob('.rustyfuzz/runs/*/inputs/campaign_artifacts/*.json'):
            try:
                data = json.loads(artifact.read_text())
            except json.JSONDecodeError:
                continue
            for fi in (data.get('findings') or []) if isinstance(data, dict) else []:
                vuln = str(fi.get('vuln'))
                tgt = str(fi.get('target') or '').lower()
                kinds[f'{vuln}@{tgt}'] = kinds.get(f'{vuln}@{tgt}', 0) + 1
                if tgt == target:
                    finding_count += 1

        results.append({
            'case_id': case_id,
            'source_file': incident['source_file'],
            'chain': chain,
            'fork_block': incident['fork_block'],
            'vulnerable_contract': incident['vulnerable_contract'],
            'loss_usd': incident.get('loss_usd'),
            'exit_status': exit_status,
            'elapsed_secs': round(elapsed, 1),
            'finding_count': finding_count,
            'finding_kinds': kinds,
            'rediscovered': finding_count > 0,
            'stderr_tail': stderr_tail,
        })
        print(f"  {case_id} ({chain}@{incident['fork_block']}): exit={exit_status} "
              f"findings={finding_count}")

rediscovered_count = sum(1 for r in results if r['rediscovered'])
report = {
    'measurement': 'defihacklabs_rediscovery_sweep',
    'manifest_source': manifest.get('source'),
    'total_run': len(results),
    'rediscovered': rediscovered_count,
    'rate': f'{rediscovered_count}/{len(results)}' if results else '0/0',
    'skipped_no_rpc_by_chain': skipped_no_rpc,
    'budget': {'max_execs': args.max_execs, 'duration_secs': args.duration_secs},
    'results': results,
}
(args.output / 'measurement.json').write_text(json.dumps(report, indent=2) + '\n')

print(f"\n{len(results)} incidents run, {rediscovered_count} rediscovered "
      f"(informational baseline -- no pass/fail threshold, see this script's own docstring).")
if skipped_no_rpc:
    print(f"Skipped (no {args.rpc_env_prefix}<CHAIN> configured): {skipped_no_rpc}")
if results and all(r['exit_status'] not in (0, 'timeout') for r in results):
    print('GATE FAILURE: every campaign errored out (binary/invocation problem, not a rediscovery-rate issue)')
    raise SystemExit(1)
