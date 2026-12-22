#!/usr/bin/env python3
"""Randomized differential test: symexec vs revm concrete-runner.

Generates random programs over the opcode subset symexec claims to model
(arithmetic, bitwise, comparisons, calldata, caller, callvalue, storage,
memory, branches), runs scripts/bench/symexec/differential.py on each case,
and fails if the symbolic final storage differs from revm's.

Usage:
    python3 fuzz_differential.py [--cases 200] [--seed 1] [--out /tmp/symdiff_fail]
"""
import argparse
import json
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DIFFERENTIAL = os.path.join(HERE, "differential.py")
BINARY_OPS = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,  # ADD MUL SUB DIV SDIV MOD SMOD
    0x10, 0x11, 0x12, 0x13, 0x14,              # LT GT SLT SGT EQ
    0x16, 0x17, 0x18, 0x1B, 0x1C, 0x1D,        # AND OR XOR SHL SHR SAR
]
UNARY_OPS = [0x15, 0x19]  # ISZERO NOT


class Asm:
    def __init__(self):
        self.items = []
        self.labels = 0

    def op(self, value):
        self.items.append(("raw", bytes([value])))

    def raw(self, data):
        self.items.append(("raw", bytes(data)))

    def push(self, value, width=None):
        if width is None:
            width = max(1, (value.bit_length() + 7) // 8)
        value &= (1 << (8 * width)) - 1
        self.raw(bytes([0x5F + width]) + value.to_bytes(width, "big"))

    def new_label(self):
        self.labels += 1
        return f"L{self.labels}"

    def mark(self, label):
        self.items.append(("label", label))

    def push_label(self, label):
        self.items.append(("push_label", label))

    def assemble(self):
        # Two passes: sizes are fixed (PUSH2 for labels), so offsets are stable.
        offsets, pos = {}, 0
        for kind, value in self.items:
            if kind == "label":
                offsets[value] = pos
            elif kind == "push_label":
                pos += 3
            else:
                pos += len(value)
        out = bytearray()
        for kind, value in self.items:
            if kind == "label":
                out.append(0x5B)
            elif kind == "push_label":
                if value not in offsets:
                    raise ValueError(f"undefined label {value}")
                out.append(0x61)  # PUSH2
                out += offsets[value].to_bytes(2, "big")
            else:
                out += value
        return bytes(out)


def gen_expr(asm, rng, depth):
    """Emit bytecode that pushes exactly one 256-bit value."""
    if depth > 0 and rng.random() < 0.45:
        gen_expr(asm, rng, depth - 1)
        gen_expr(asm, rng, depth - 1)
        asm.op(rng.choice(BINARY_OPS))
        return
    if depth > 0 and rng.random() < 0.15:
        gen_expr(asm, rng, depth - 1)
        asm.op(rng.choice(UNARY_OPS))
        return
    leaf = rng.randrange(9)
    if leaf == 0:
        asm.push(rng.getrandbits(256), 32)
    elif leaf == 1:
        asm.push(rng.randrange(0, 256), 1)
    elif leaf == 2:
        asm.push(rng.choice([0, 32, 64]))
        asm.op(0x35)  # CALLDATALOAD
    elif leaf == 3:
        asm.op(0x33)  # CALLER
    elif leaf == 4:
        asm.op(0x34)  # CALLVALUE
    elif leaf == 5:
        asm.op(0x36)  # CALLDATASIZE
    elif leaf in (6, 7):
        asm.push(rng.randrange(0, 4))
        asm.op(0x54)  # SLOAD
    else:
        # memory round trip: value -> MSTORE(off) -> MLOAD(off)
        off = rng.choice([0, 32, 64])
        gen_expr(asm, rng, max(0, depth - 1))
        asm.push(off)
        asm.op(0x52)  # MSTORE
        asm.push(off)
        asm.op(0x51)  # MLOAD


def gen_stores(asm, rng, count):
    for _ in range(count):
        gen_expr(asm, rng, rng.randrange(0, 3))
        asm.push(rng.randrange(0, 4))
        asm.op(0x55)  # SSTORE


def gen_program(rng):
    asm = Asm()
    if rng.random() < 0.5:
        # Branch: concrete condition since calldata is concrete in this harness.
        gen_expr(asm, rng, rng.randrange(0, 2))
        asm.push(1)
        asm.op(0x16)  # AND -> condition in {0, 1}
        false_label, end_label = asm.new_label(), asm.new_label()
        asm.push_label(false_label)
        asm.op(0x57)  # JUMPI
        gen_stores(asm, rng, rng.randrange(1, 3))
        asm.push_label(end_label)
        asm.op(0x56)  # JUMP
        asm.mark(false_label)
        gen_stores(asm, rng, rng.randrange(1, 3))
        asm.mark(end_label)
    else:
        gen_stores(asm, rng, rng.randrange(1, 4))
    asm.op(0x00)  # STOP
    return asm.assemble()


def gen_spec(rng):
    ntx = rng.randrange(1, 3)
    txs = []
    for _ in range(ntx):
        calldata = rng.randbytes(rng.choice([0, 32, 64, 96, 128]))
        txs.append({
            "caller": "0x" + rng.getrandbits(160).to_bytes(20, "big").hex(),
            "calldata": "0x" + calldata.hex(),
            "value": hex(rng.choice([0, 0, 1, 7, rng.randrange(0, 1 << 64)])),
        })
    storage = [
        {"slot": hex(i), "value": hex(rng.getrandbits(64))}
        for i in range(rng.randrange(0, 4))
    ]
    return {
        "bytecode": "0x" + gen_program(rng).hex(),
        "storage": storage,
        "txs": txs,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default=tempfile.gettempdir() + "/symdiff_fail")
    ap.add_argument("--runner", default=None)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    os.makedirs(args.out, exist_ok=True)
    mismatches = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(args.cases):
            spec = gen_spec(rng)
            path = os.path.join(tmp, "spec.json")
            with open(path, "w") as f:
                json.dump(spec, f)
            cmd = [sys.executable, DIFFERENTIAL, path]
            if args.runner:
                cmd += ["--runner", args.runner]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode == 0:
                continue
            mismatches += 1
            saved = os.path.join(args.out, f"case_{i}.json")
            with open(saved, "w") as f:
                json.dump(spec, f)
            print(f"MISMATCH case {i} (saved {saved})")
            print(proc.stdout.strip())
            if proc.stderr.strip():
                print(proc.stderr.strip())
            if mismatches >= 3:
                break
    if mismatches:
        print(f"FAIL: {mismatches} soundness mismatch(es) in {args.cases} cases")
        sys.exit(1)
    print(f"OK: {args.cases} random programs agree between symexec and revm")
    # remove stale failures from earlier runs
    for name in os.listdir(args.out):
        if name.startswith("case_"):
            os.remove(os.path.join(args.out, name))


if __name__ == "__main__":
    main()
