#!/usr/bin/env python3
"""Template invariant generation for common contract patterns.

Turns an ABI, a solc storage layout and a fixture into an invariant file for the
existing `--invariants` flag, so a target that matches a common pattern does not
need a hand-written invariant file. Generated invariants use the same predicate
language and symbol schema as `benchmarks/historical/known_vulnerable/*.invariants.json`.

    invariant_templates.py --fixture F.json --abi F.abi.json \\
        --layout layouts.json [--contract Name] --out F.generated.invariants.json

`--layout` is the JSON printed by `extract_layout.js` (or `--source S.sol
--solcjs-dir DIR` to compile it on the fly). `--contract` selects one entry; when
omitted, the contract whose ABI function signatures equal the given ABI is used.

Templates (each only fires when the ABI/layout shape matches; nothing is guessed
when a slot or a key cannot be resolved):
  erc20_accounting     totalSupply >= sum(tracked balances)         (address-keyed balance mapping + supply slot)
  access_control       unprivileged caller's minted balance stays at its initial value
                                                                    (mint-like ABI entry + balance mapping + attacker key)
  proxy_upgradeability owner stays at the expected owner and the EIP-1967 implementation slot is set
                                                                    (upgradeTo/initialize ABI + owner slot)
  reserve_product      reserve0 * reserve1 >= initial product       (reserve0/reserve1 slots + initial values)

Tracked mapping keys come from the fixture: the attacker, the victim and every
fixture account for address-keyed mappings, and every 32-byte calldata word of the
fixture's authored transactions for bytes32-keyed mappings.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from Crypto.Hash import keccak

EIP1967_IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc
ZERO_ADDRESS = '0x' + '00' * 20
HERE = Path(__file__).resolve().parent


def k256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def ident(text: str) -> str:
    out = re.sub(r'[^A-Za-z0-9_]', '_', text).strip('_')
    return out or 'x'


def mapping_slot(base_slot: int, key_hex: str) -> int:
    key = int(key_hex, 16).to_bytes(32, 'big')
    return int.from_bytes(k256(key + base_slot.to_bytes(32, 'big')), 'big')


def parse_layout(layout: dict):
    """Returns ([{label, slot, offset, type, type_label}], {type: label})."""
    types = {k: v.get('label', k) for k, v in layout.get('types', {}).items()}
    entries = []
    for e in layout.get('storage', []):
        entries.append({
            'label': e['label'],
            'slot': int(e['slot']),
            'offset': int(e.get('offset', 0)),
            'width': int(e.get('numberOfBytes', 32)),
            'type_label': types.get(e['type'], e.get('type', '')),
        })
    return entries, types


def parse_mapping(label: str):
    """(key_type, value_type) for a single-level mapping, else None."""
    m = re.fullmatch(r'mapping\((\w+)\s*=>\s*(\w+)\)', label.strip())
    if not m:
        return None
    key_type = m.group(1)
    value_type = m.group(2)
    if 'int' not in value_type:
        return None
    return key_type, value_type


def abi_functions(abi):
    out = {}
    for item in abi:
        if item.get('type') != 'function':
            continue
        sig = f"{item['name']}({','.join(i['type'] for i in item.get('inputs', []))})"
        out.setdefault(item['name'], []).append((sig, item))
    return out


def calldata_words(fx):
    words = set()
    for tx in fx.get('transactions', []):
        data = tx.get('calldata', '0x')[2:]
        body = data[8:]
        for i in range(0, len(body) - 63, 64):
            words.add('0x' + body[i:i + 64])
    return sorted(words)


def tracked_keys(fx, key_type):
    if key_type == 'address':
        seen, keys = set(), []
        candidates = [fx.get('attacker'), fx.get('victim')] + [a['address'] for a in fx.get('accounts', [])]
        for addr in candidates:
            if not addr:
                continue
            k = addr.lower()
            if k != ZERO_ADDRESS and k not in seen:
                seen.add(k)
                keys.append(k)
        return keys
    if key_type == 'bytes32':
        return calldata_words(fx)
    return []


def account_storage(fx, address):
    target = address.lower()
    for acct in fx.get('accounts', []):
        if acct['address'].lower() == target:
            return {int(s['slot'], 16): int(s['value'], 16) for s in acct.get('storage', [])}
    return {}


def initial_mapping_sum(layout_entries, storage, key_type, symbols):
    """Sum of initial values over the symbol's enumerated keys."""
    total = 0
    for sym in symbols.values():
        if sym.get('kind') != 'mapping':
            continue
        base = int(sym['slot'], 16)
        for key in sym.get('keys', []):
            total = (total + storage.get(mapping_slot(base, key), 0)) & ((1 << 256) - 1)
    return total


def match_contract(layouts, abi):
    want_sigs = sorted(sig for lst in abi_functions(abi).values() for sig, _ in lst)
    matches = []
    for name, data in layouts.items():
        if 'storageLayout' not in data:
            continue
        have = sorted(sig for lst in abi_functions(data.get('abi', [])).values() for sig, _ in lst)
        if have == want_sigs:
            matches.append(name)
    return matches[0] if len(matches) == 1 else None


def generate(fx, abi, layouts, contract=None):
    if contract is None:
        contract = match_contract(layouts, abi)
        if contract is None:
            raise SystemExit('cannot pick a unique contract from the layout; pass --contract')
    data = layouts[contract]
    entries, _ = parse_layout(data['storageLayout'])
    fns = abi_functions(abi)
    target = fx['target']
    target_storage = account_storage(fx, target)
    attacker = fx['attacker'].lower()
    expected_owner_addr = (fx.get('victim') or '').lower()

    symbols, invariants, templates = {}, [], []

    def add_symbol(name, spec):
        base = name
        i = 2
        while name in symbols:
            name = f'{base}_{i}'
            i += 1
        symbols[name] = spec
        return name

    uint_slots = {e['label'].lower(): e for e in entries
                  if 'int' in e['type_label'] and e['label'] != ''}
    balance_maps = []
    for e in entries:
        mp = parse_mapping(e['type_label'])
        if not mp or mp[0] != 'address':
            continue
        low = e['label'].lower()
        if any(tag in low for tag in ('balance', 'deposit', 'shares')):
            balance_maps.append(e)

    # --- ERC-20 accounting -----------------------------------------------------
    supply = next((e for e in entries
                   if 'int' in e['type_label'] and 'supply' in e['label'].lower()), None)
    has_erc20 = any('totalSupply' in fns for _ in [0]) and any('balanceOf' in fns for _ in [0])
    if supply is not None and balance_maps and has_erc20:
        keys = tracked_keys(fx, 'address')
        supply_sym = add_symbol(ident(supply['label']), {
            'kind': 'slot', 'slot': hex(supply['slot']), 'offset_bits': supply['offset'] * 8,
            'width_bits': supply['width'] * 8})
        for e in balance_maps:
            map_sym = add_symbol(ident(e['label']), {
                'kind': 'mapping', 'slot': hex(e['slot']), 'offset_bits': 0,
                'width_bits': 256, 'key_type': 'address', 'keys': keys})
            # Only tracked keys are summed, so this is a lower bound (sound for any token with
            # holders outside the tracked set), never a full accounting equality.
            invariants.append({
                'name': 'supplyCoversTrackedBalances',
                'predicate': f'{supply_sym} >= sum({map_sym})'})
            templates.append('erc20_accounting')

    # --- Access control: mint-like entry leaves the caller's value unchanged ---
    mint_fns = [n for n in fns if re.search(r'^(mint|issue|mintTo)$', n, re.I)]
    if mint_fns and balance_maps:
        keys = tracked_keys(fx, 'address')
        if attacker in keys:
            for e in balance_maps:
                sym = add_symbol('attacker' + ident(e['label']).capitalize(), {
                    'kind': 'mapping', 'slot': hex(e['slot']), 'offset_bits': 0,
                    'width_bits': 256, 'key_type': 'address', 'keys': [attacker]})
                initial = target_storage.get(mapping_slot(e['slot'], attacker), 0)
                invariants.append({
                    'name': f'accessControl_attacker_{ident(e["label"])}_unchanged',
                    'predicate': f'sum({sym}) == {initial}'})
                templates.append('access_control')

    # --- Proxy upgradeability ---------------------------------------------------
    owner_entry = next((e for e in entries
                        if e['label'].lower() in ('owner', '_owner', 'admin', 'governor', 'guardian')), None)
    has_proxy = any(n in fns for n in ('upgradeTo', 'upgradeToAndCall')) and (
        any(n in fns for n in ('initialize', 'initializer')) or 'implementation' in fns or 'owner' in fns)
    if owner_entry is not None and has_proxy:
        initial_owner = target_storage.get(owner_entry['slot'], 0)
        expected = hex(initial_owner) if initial_owner else expected_owner_addr
        owner_sym = add_symbol(ident(owner_entry['label']), {
            'kind': 'slot', 'slot': hex(owner_entry['slot']),
            'offset_bits': owner_entry['offset'] * 8, 'width_bits': owner_entry['width'] * 8})
        impl_sym = add_symbol('implSlot', {
            'kind': 'slot', 'slot': hex(EIP1967_IMPL_SLOT), 'offset_bits': 0, 'width_bits': 256})
        invariants.append({
            'name': 'proxyInitializedAndOwnerUnchanged',
            'predicate': f'{owner_sym} == {expected} && {impl_sym} != 0'})
        templates.append('proxy_upgradeability')

    # --- Reserve product --------------------------------------------------------
    r0 = next((e for e in entries if e['label'].lower() in ('reserve0', '_reserve0')), None)
    r1 = next((e for e in entries if e['label'].lower() in ('reserve1', '_reserve1')), None)
    if r0 is not None and r1 is not None and ('reserve0' in fns or 'getReserves' in fns):
        v0 = target_storage.get(r0['slot'], 0)
        v1 = target_storage.get(r1['slot'], 0)
        if v0 > 0 and v1 > 0:
            s0 = add_symbol(ident(r0['label']), {
                'kind': 'slot', 'slot': hex(r0['slot']), 'offset_bits': 0, 'width_bits': 256})
            s1 = add_symbol(ident(r1['label']), {
                'kind': 'slot', 'slot': hex(r1['slot']), 'offset_bits': 0, 'width_bits': 256})
            invariants.append({
                'name': 'reserveProductNeverDecreases',
                'predicate': f'{s0} * {s1} >= {v0 * v1}'})
            templates.append('reserve_product')

    dedup_templates = sorted(set(templates))
    doc = {'target': target, 'symbols': symbols, 'invariants': invariants}
    return doc, dedup_templates, contract


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--fixture', required=True)
    ap.add_argument('--abi', required=True)
    ap.add_argument('--layout', help='JSON from extract_layout.js (or solc storageLayout map)')
    ap.add_argument('--source', help='Solidity file to compile for its storage layout')
    ap.add_argument('--solcjs-dir', help='directory containing node_modules/solc (with --source)')
    ap.add_argument('--contract', help='contract name in the layout')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    fx = json.load(open(a.fixture))
    abi = json.load(open(a.abi))
    if a.layout:
        layouts = json.load(open(a.layout))
    elif a.source:
        env = dict(os.environ)
        if a.solcjs_dir:
            env['NODE_PATH'] = str(Path(a.solcjs_dir) / 'node_modules')
        outp = subprocess.run(['node', str(HERE / 'extract_layout.js'), a.source],
                              capture_output=True, text=True, env=env)
        if outp.returncode != 0:
            sys.exit(f'extract_layout.js failed:\n{outp.stderr}')
        layouts = json.loads(outp.stdout)
    else:
        sys.exit('pass --layout or --source')
    doc, templates, contract = generate(fx, abi, layouts, a.contract)
    Path(a.out).write_text(json.dumps(doc, indent=2) + '\n')
    print(f'{a.out}: contract={contract} templates={templates} '
          f'symbols={len(doc["symbols"])} invariants={len(doc["invariants"])}')
    if not doc['invariants']:
        print('no template matched this contract')


if __name__ == '__main__':
    main()
