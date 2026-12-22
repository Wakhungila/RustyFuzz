#!/usr/bin/env python3
"""Symbolic seeding for RustyFuzz: bytecode + ABI + invariants -> replay-format seed inputs.

    symseed.py --fixture F.json --abi F.abi.json --invariants F.invariants.json --out DIR
    rusty-fuzz fuzz ... --seed-inputs DIR

Explores the target's state machine with z3 (see symexec.py), writes the shortest tx sequence that
violates each watched mapping invariant (`bug<id>.json`) and, with --emit-states N, the sequences
reaching the N shallowest distinct storage states (`state<i>.json`) as general-purpose seeds.
Supported: functions with static word-sized params; in --symbolic-depth mode, also `bytes`/`string`
and single-level `T[]` params with a concretely-chosen length and symbolic content (abi_dynamic.py) —
one variant per tried length, so e.g. a `bytes calldata` param is tried both empty and non-empty.
Concrete/symbolic storage keys, mappings via keccak. In --symbolic-depth mode, a CALL/STATICCALL
whose target and 4-byte selector are concrete and whose target is another account IN THE FIXTURE
with real bytecode is actually dispatched into that callee's code (real effects, real success/
revert, real return data) rather than havoced; depth is capped at `call_depth_cap` real hops (a
callee's own calls past the cap are still havoced). A call back into an address whose own dispatch
is still open further up the SAME chain (same-address self-reentrancy — e.g. a token's transfer
hook calling back into the attacker contract that's mid-transaction, which itself calls back into
the victim contract while ITS OWN outer call hasn't returned) is also dispatched for real, against
that frame's own live, in-progress storage, not a fresh snapshot — see symexec.Exec's `ancestors`
chain. Use --entry to explore from an account other than --fixture's `target` as the top-level
transaction (e.g. an attacker contract whose own entry points call into the real target), needed
whenever the real exploit's entry point isn't the target's own ABI. DELEGATECALL and CALLCODE
dispatch into the callee's code against the caller's own storage thread (proxy fallback ->
implementation). CREATE and CREATE2 return a fresh constrained 160-bit address but do not execute
the constructor or deploy code (a later call to that address is havoced). Anything outside what
real dispatch covers (an unknown/symbolic target, the depth cap, or a callee path this can't
finish) still falls back to the old havoc model (free success bit, free return bytes, callee
effects not modeled). Not supported (path is dropped and counted as a giveup): tuple/nested-
array/more-than-two-dynamic-param functions, loops past the step cap, symbolic memory
offsets/lengths.
"""
import argparse, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from symexec import *
from invariants import load_invariants
import abi_dynamic

STATIC = re.compile(r"^(u?int\d*|address|bool|bytes\d+)$")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", required=True); ap.add_argument("--abi", required=True)
    ap.add_argument("--invariants"); ap.add_argument("--out", required=True)
    ap.add_argument("--budget", type=int, default=600); ap.add_argument("--symbolic-depth", type=int, default=0, help="multi-tx symbolic execution depth (storage kept symbolic); 0 = concrete-state BFS"); ap.add_argument("--emit-states", type=int, default=0)
    ap.add_argument("--jobs", type=int, default=None, help="worker processes for concrete-state BFS (default: RUSTYFUZZ_SYMSEED_JOBS, else up to 4 cores)")
    ap.add_argument("--entry", help="account address to explore as the top-level transaction target, "
                     "instead of --fixture's own `target` (e.g. an attacker contract whose entry "
                     "points call into the real target). Needs --entry-abi. The real `target` stays "
                     "reachable as a normal dispatched callee (and, on a callback, as a self-"
                     "reentrant one — see symexec.Exec.dispatch_call), and an invariant symbol whose "
                     "storage lives on `target` rather than --entry resolves correctly as long as "
                     "its spec names \"owner\": \"<target address>\"")
    ap.add_argument("--entry-abi", help="ABI of --entry, if different from --abi")
    a = ap.parse_args()
    if a.jobs is None and os.environ.get("RUSTYFUZZ_SYMSEED_JOBS"):
        a.jobs = int(os.environ["RUSTYFUZZ_SYMSEED_JOBS"])
    fx = json.load(open(a.fixture)); abi = json.load(open(a.abi))
    victim = fx["target"].lower()
    entry = (a.entry or fx["target"]).lower()
    acct = next(x for x in fx["accounts"] if x["address"].lower() == entry)
    code = bytes.fromhex(acct["runtime_bytecode"][2:])
    init = {int(s["slot"], 16): int(s["value"], 16) for s in acct.get("storage", [])}
    if a.entry and a.entry.lower() != fx["target"].lower():
        abi = json.load(open(a.entry_abi)) if a.entry_abi else abi
    # Real external-call dispatch (symexec.Exec.dispatch_call, --symbolic-depth only): every OTHER
    # account in the fixture that actually has bytecode is a callee the entry point's own CALL/
    # STATICCALLs can be run into for real, instead of havoced. Accounts with no code (EOAs) are
    # left out, so a call to one still falls back to the old havoc path (correctly — a real "call"
    # to an EOA always just succeeds with empty returndata, which havoc already approximates fine).
    # A callback into `entry` ITSELF (e.g. --entry is an attacker contract and the real `target`
    # calls back into it mid-transaction) is NOT handled here — it's genuine same-address self-
    # reentrancy, recognized dynamically via Exec's `ancestors` chain instead, so entry's own address
    # is deliberately excluded from code_map the same as the old single-target code always excluded
    # whichever address it was directly executing.
    code_map, callee_storage = {}, {}
    for acc in fx["accounts"]:
        if acc["address"].lower() == entry: continue
        rb = acc.get("runtime_bytecode", "0x")
        if len(rb) <= 2: continue
        addr_i = int(acc["address"], 16)
        code_map[addr_i] = bytes.fromhex(rb[2:])
        callee_storage[addr_i] = {int(s["slot"], 16): int(s["value"], 16) for s in acc.get("storage", [])}
    widths, skipped, dyn_variants = {}, [], 0
    for f in abi:
        if f.get("type") != "function" or f.get("stateMutability") in ("view", "pure"): continue
        types = [i["type"] for i in f["inputs"]]
        if all(STATIC.match(t) for t in types):
            widths[f"{f['name']}({','.join(types)})"] = len(types)
        elif a.symbolic_depth and all(abi_dynamic.supported(t) for t in types):
            for label, spec in abi_dynamic.variants_for(f["name"], types):
                widths[label] = spec
            dyn_variants += 1
        else:
            skipped.append(f["name"])
    # Legacy watch-dict: every mapping-kind symbol's enumerated keys, used by `explore()` (the
    # concrete-state BFS, validated on Daedaluzz) and as `explore_sym`'s fallback when the invariants
    # file has no `invariants` predicate list (just bare `symbols`, as Daedaluzz's do).
    watch, inv_doc = {}, None
    if a.invariants:
        inv_doc = json.load(open(a.invariants))
        if entry != victim:
            # Existing invariant files were authored assuming target == entry, so a "slot"/"mapping"
            # symbol names no "owner" explicitly, and a "return_value" symbol relied on self_addr
            # (the executing path's own address) being the right balanceOf(...)-style argument.
            # With --entry pointed at a different (e.g. attacker) contract, default every such
            # symbol's owner to the real `target` instead, so they keep resolving against (and
            # asking about) the same account they always meant, without editing the file.
            for sym in inv_doc.get("symbols", {}).values():
                if sym.get("kind") in ("slot", "mapping", "return_value") and "owner" not in sym:
                    sym["owner"] = victim
        for name, sym in inv_doc.get("symbols", {}).items():
            if sym.get("kind") != "mapping": continue
            for key in sym.get("keys", []):
                slot = int(sym["slot"], 16).to_bytes(32, "big")
                preimage = bytes.fromhex(key[2:]).rjust(32, b"\0") + slot
                # Needed for `explore_sym` (storage/calldata stay symbolic across txs); a no-op
                # for `explore` (the concrete-state BFS), which never carries a symbolic key
                # across the SHA3 that derives a mapping slot in the first place.
                register_known_hash(preimage)
                h = int.from_bytes(k256(preimage), "big")
                watch[h] = name
    caller = int(fx["attacker"], 16)

    def mapping_sum_only(doc):
        """True only for flag-style mapping predicates: every invariant is exactly
        `sum(<mapping>) <= 0`, `sum(<mapping>) == 0`, or `sum(<mapping>) < 1`, and that mapping
        symbol holds one full 256-bit word per key at a single enumerated key. For that shape a
        nonzero write to the key is equivalent to a predicate violation, which is what the
        concrete-state BFS (`explore`) watches natively. Multi-key sums (modular wrap can cancel
        several nonzero entries), packed/offset values, other predicate shapes, and files with no
        predicate list still need the symbolic-depth engine."""
        invs = doc.get("invariants") if doc else None
        if not invs:
            return False
        syms = doc.get("symbols", {})
        for inv in invs:
            m = re.fullmatch(r"\s*sum\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*"
                             r"(?:<=\s*0|==\s*0|<\s*1)\s*", inv.get("predicate", ""))
            if not m:
                return False
            sym = syms.get(m.group(1), {})
            if sym.get("kind") != "mapping":
                return False
            if len(sym.get("keys", [])) != 1:
                return False
            if sym.get("offset_bits", 0) != 0 or sym.get("width_bits", 256) != 256:
                return False
        return True

    # The symbolic-depth engine is needed for dynamic types, a non-victim entry point, or
    # predicates that are not flag-style mapping-sum watches. Otherwise the concrete-state BFS
    # is both faster and the engine validated on the Daedaluzz mazes.
    use_symbolic = bool(a.symbolic_depth) and not (
        watch and entry == victim and mapping_sum_only(inv_doc)
    )
    print(f"entry={entry} funcs/variants={len(widths)} (dynamic-type functions expanded: {dyn_variants}) "
          f"skipped(unsupported params)={skipped} watched={len(watch)} engine={'symbolic' if use_symbolic else 'bfs'}")
    os.makedirs(a.out, exist_ok=True)

    def dump(seq, name):
        txs = []
        for sig, args in seq:
            data = list(selector(sig) + b"".join(x.to_bytes(32, "big") for x in args))
            txs.append({"input": data, "caller": fx["attacker"], "to": acct["address"], "value": "0x0", "is_victim": False})
        final = os.path.join(a.out, name)
        tmp = final + f".tmp.{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump({"txs": txs, "base_snapshot_id": 0}, f)
        os.replace(tmp, final)

    dumped = set()

    def stream_found(label, seq):
        dumped.add(label)
        dump(seq, f"bug_{label}.json")

    if use_symbolic:
        # General invariant predicates (any comparison over `sum(mapping)` / masked `slot` symbols,
        # not just "some mapping entry became non-zero") are only usable in the symbolic-depth mode,
        # because checking one needs the whole-path storage model, not a single write.
        if inv_doc and inv_doc.get("invariants"):
            symbols, preds = load_invariants(inv_doc)
            found, stats = explore_sym(code, widths, init, invariants=(symbols, preds),
                                        depth=a.symbolic_depth, budget_s=a.budget, caller=caller,
                                        code_map=code_map, callee_storage=callee_storage, self_addr=int(entry, 16))
        else:
            found, stats = explore_sym(code, widths, init, watch=watch, depth=a.symbolic_depth,
                                        budget_s=a.budget, caller=caller,
                                        code_map=code_map, callee_storage=callee_storage, self_addr=int(entry, 16))
        seen = {}
    else:
        found, seen, stats = explore(code, widths, 0, init, watch, budget_s=a.budget, caller=caller,
                                     jobs=a.jobs, on_found=stream_found)

    for label, seq in found.items():
        if label not in dumped:
            dump(seq, f"bug_{label}.json")
    n = 0
    if a.emit_states:
        for st, seq in sorted(seen.items(), key=lambda kv: len(kv[1])):
            if not seq or n >= a.emit_states: continue
            dump(seq, f"state{n}.json"); n += 1
    denom = len(inv_doc["invariants"]) if (use_symbolic and inv_doc and inv_doc.get("invariants")) else len(watch)
    print(f"SYMSEED found={len(found)}/{denom} states_seen={len(seen)} state_seeds={n} stats={stats}")


if __name__ == "__main__":
    main()
