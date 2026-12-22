#!/usr/bin/env python3
"""Differential harness: RustyFuzz symbolic vs concrete execution.

Runs the Rust concrete-runner (revm ground truth) and symexec (Python symbolic
executor) on the same sequence spec. If symexec predicts different final
storage, the mismatch is reported as a soundness bug and exits non-zero.

Usage:
    python3 differential.py spec.json [--runner /path/to/concrete-runner]
"""
import argparse, json, os, subprocess, sys
import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import symexec  # noqa: E402


def parse_hex(s):
    s = (s or "").strip()
    if s.startswith("0x"):
        s = s[2:]
    return bytes.fromhex(s) if s else b""


def parse_int(s):
    s = (s or "").strip()
    if not s:
        return 0
    return int(s, 16) if s.startswith("0x") else int(s, 16)


def symexec_final_store(spec):
    """Run symexec on the concrete tx sequence from the spec."""
    code = parse_hex(spec["bytecode"])
    store = {}
    for sl in spec.get("storage", []):
        store[parse_int(sl["slot"])] = parse_int(sl["value"])
    results = []
    for i, tx in enumerate(spec.get("txs", [])):
        calldata = parse_hex(tx.get("calldata", ""))
        caller = parse_int(tx.get("caller", "0x" + "11" * 20))
        call_value = parse_int(tx.get("value", "0x0"))
        ex = symexec.Exec(code, [], b"", caller=caller, calldata_bytes=calldata, call_value=call_value)
        done = ex.run(dict(store))
        if not done:
            results.append((i, "no-path", store))
            continue
        # Concrete calldata: pick the unique non-giveup completed path whose path condition
        # holds for this input. Lazy forking returns infeasible paths too, so the first
        # completed path is not necessarily the one this calldata takes.
        chosen = None
        for p, res in done:
            if res not in ("stop", "return"):
                continue
            s = z3.Solver()
            s.set("timeout", 5000)
            s.add(*p.cons)
            if s.check() == z3.sat:
                chosen = (p, res)
                break
        if chosen is None:
            results.append((i, "giveup", store))
            continue
        p, res = chosen
        for k, v in p.wlog:
            kc = symexec.conc(k)
            vc = symexec.conc(v)
            if kc is None or vc is None:
                results.append((i, "non-concrete-write", store))
                break
            store[kc] = vc
        results.append((i, res, dict(store)))
    return store, results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("spec", help="JSON sequence spec (same format as concrete-runner)")
    ap.add_argument("--runner", default=None, help="path to concrete-runner binary")
    args = ap.parse_args()

    runner = args.runner
    if runner is None:
        repo = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
        runner = os.path.join(repo, "target", "debug", "concrete-runner")
    if not os.path.exists(runner):
        print("concrete-runner not found; build with: cargo build --bin concrete-runner", file=sys.stderr)
        sys.exit(2)

    with open(args.spec) as f:
        spec = json.load(f)

    out = subprocess.run([runner, "--input", args.spec], capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stderr, file=sys.stderr)
        sys.exit(out.returncode)
    concrete = {parse_int(k): parse_int(v) for k, v in json.loads(out.stdout)["final_storage"].items()}

    symbolic, results = symexec_final_store(spec)

    # Normalize: compare full storage maps (drop zero-valued entries from symexec,
    # keep every slot the concrete backend reports).
    sym_clean = {k: v for k, v in symbolic.items() if v != 0}
    conc_clean = dict(concrete)
    mismatches = []
    for slot in sorted(set(sym_clean) | set(conc_clean)):
        sv = sym_clean.get(slot, 0)
        cv = conc_clean.get(slot, 0)
        if sv != cv:
            mismatches.append((slot, sv, cv))

    print("SYMEXEC FINAL STORAGE:", {hex(k): hex(v) for k, v in sorted(sym_clean.items())})
    print("CONCRETE FINAL STORAGE:", {hex(k): hex(v) for k, v in sorted(conc_clean.items())})
    for i, res, _ in results:
        print(f"  tx {i}: symexec={res}")

    if mismatches:
        print("\nSOUNDNESS BUG: symexec and concrete execution disagree:")
        for slot, sv, cv in mismatches:
            print(f"  slot {hex(slot)}: symexec={hex(sv)} concrete={hex(cv)}")
        sys.exit(1)
    print("\nOK: symexec matches concrete execution.")


if __name__ == "__main__":
    main()
