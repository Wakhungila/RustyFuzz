#!/usr/bin/env python3
"""Check template-generated invariants (invariant_templates.py) end to end.

For each case: compile the fixture contract's storage layout with solc-js, generate
an invariant file from the ABI + layout + fixture state (no hand-written invariant
file), run symseed.py against it, then replay every seed on pristine state with
`replay-judge` and require the generated predicate to be confirmed for positive
fixtures and never confirmed for safe negative controls.

Run after `cargo build --release --locked --bin replay-judge`. Needs node with
solc installed under --solcjs-dir and python3 with z3 + pycryptodome.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import invariant_templates as tmpl  # noqa: E402

KNOWN = ROOT / 'benchmarks/historical/known_vulnerable'
NEG = ROOT / 'benchmarks/historical/negative_controls'

POSITIVES = [
    ('known-erc20-bad-mint-inflation', 'UnauthMintToken', KNOWN / 'contracts/VulnerableKnownFixtures.sol',
     ['accessControl_attacker_balanceOf_unchanged']),
    ('known-uninitialized-proxy-takeover', 'UninitializedProxy', KNOWN / 'contracts/VulnerableKnownFixtures.sol',
     ['proxyInitializedAndOwnerUnchanged']),
    ('known-flashloan-price-manipulation', 'NoProductCheckPool', KNOWN / 'contracts/VulnerableKnownFixtures.sol',
     ['reserveProductNeverDecreases']),
]
NEGATIVES = [
    ('erc20-owner-mint', 'OwnerMintToken', NEG / 'contracts/Controls.sol'),
    ('amm-balanced-swap', 'NoFlashPool', NEG / 'contracts/Controls.sol'),
]


def compile_layouts(source, solcjs_dir, cache):
    key = str(source)
    if key in cache:
        return cache[key]
    env = dict(os.environ)
    env['NODE_PATH'] = str(Path(solcjs_dir) / 'node_modules')
    p = subprocess.run(['node', str(Path(__file__).resolve().parent / 'extract_layout.js'), str(source)],
                       capture_output=True, text=True, env=env)
    if p.returncode != 0:
        sys.exit(f'extract_layout.js failed for {source}:\n{p.stderr}')
    cache[key] = json.loads(p.stdout)
    return cache[key]


def run_case(fixture, contract, source, solcjs_dir, scratch, budget, depth, judge, negatives):
    layouts = compile_layouts(source, solcjs_dir, scratch.setdefault('_layouts', {}))
    data = layouts[contract]
    stem = Path(fixture).stem
    abi_path = scratch['dir'] / f'{contract}.abi.json'
    abi_path.write_text(json.dumps(data['abi']))
    inv_path = scratch['dir'] / f'{stem}.invariants.json'
    fx = json.load(open(fixture))
    doc, templates, _ = tmpl.generate(fx, data['abi'], layouts, contract)
    inv_path.write_text(json.dumps(doc, indent=2) + '\n')
    if not doc['invariants']:
        return {'fixture': Path(fixture).stem, 'contract': contract, 'templates': templates, 'generated': 0,
                'seeds': 0, 'confirmed': 0, 'confirmed_names': [], 'predicates': [], 'ok': False}
    out = scratch['dir'] / f'seeds_{stem}'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    seed = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent / 'symseed.py'),
         '--fixture', str(fixture), '--abi', str(abi_path), '--invariants', str(inv_path),
         '--symbolic-depth', str(depth), '--budget', str(budget), '--out', str(out)],
        capture_output=True, text=True, timeout=max(budget + 120, 300))
    seeds = len(list(out.glob('*.json')))
    j = subprocess.run(
        [str(judge), '--fixture', str(fixture), '--invariants', str(inv_path), '--inputs', str(out)],
        capture_output=True, text=True)
    m = re.search(r'judge_invariants confirmed=(\d+) predicates=(\{.*\})', j.stdout)
    confirmed = int(m.group(1)) if m else 0
    predicates = sorted(re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(2))) if m else []
    confirmed_names = [i['name'] for i in doc['invariants'] if i['predicate'] in predicates]
    return {'fixture': Path(fixture).stem, 'contract': contract, 'templates': templates,
            'generated': [i['name'] for i in doc['invariants']], 'seeds': seeds,
            'confirmed': confirmed, 'confirmed_names': confirmed_names, 'predicates': predicates,
            'symseed_tail': (seed.stdout + seed.stderr).strip().splitlines()[-1:]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--judge', default=str(ROOT / 'target/release/replay-judge'))
    ap.add_argument('--solcjs-dir', required=True, help='dir containing node_modules/solc 0.8.30')
    ap.add_argument('--budget', type=int, default=45)
    ap.add_argument('--depth', type=int, default=3)
    ap.add_argument('--output', type=Path, default=ROOT / 'benchmarks/results/template-invariants.json')
    a = ap.parse_args()
    failures = []
    rows = []
    with tempfile.TemporaryDirectory(prefix='rustyfuzz-templates-') as td:
        scratch = {'dir': Path(td)}
        for fixture, contract, source, expected in POSITIVES:
            path = KNOWN / 'fixtures' / f'{fixture}.json'
            row = run_case(path, contract, source, a.solcjs_dir, scratch, a.budget, a.depth, a.judge, False)
            row['expected'] = expected
            row['ok'] = any(e in row['confirmed_names'] for e in expected)
            if not row['ok']:
                failures.append(f'{fixture}: expected one of {expected} confirmed, got {row["predicates"]}')
            rows.append(row)
            print(json.dumps(row), flush=True)
        for fixture, contract, source in NEGATIVES:
            path = NEG / 'fixtures' / f'{fixture}.json'
            row = run_case(path, contract, source, a.solcjs_dir, scratch, a.budget, a.depth, a.judge, True)
            row['ok'] = row['confirmed'] == 0
            if not row['ok']:
                failures.append(f'negative control {fixture}: template invariant confirmed: {row["predicates"]}')
            rows.append(row)
            print(json.dumps(row), flush=True)
    out = a.output if a.output.is_absolute() else ROOT / a.output
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({'cases': rows, 'failures': failures}, indent=2) + '\n')
    if failures:
        sys.exit('FAIL:\n  ' + '\n  '.join(failures))
    print(f'template invariant check passed: {len(POSITIVES)} positives confirmed, '
          f'{len(NEGATIVES)} negative controls silent ({out})')


if __name__ == '__main__':
    main()
