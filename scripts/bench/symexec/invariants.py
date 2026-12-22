#!/usr/bin/env python3
"""Evaluates RustyFuzz invariant-file predicates (the `symbols` + `invariants` shape shared by
Daedaluzz mazes and the historical real-protocol fixtures) as z3 expressions over a path's storage,
so the symbolic executor can search for a transaction sequence that makes a predicate false —
without any contract-specific logic.

Predicate grammar (matches what's observed in the repo's own `*.invariants.json` files):
    predicate := or_expr
    or_expr   := and_expr ('||' and_expr)*
    and_expr  := cmp ('&&' cmp)*
    cmp       := expr (cmpop expr)?
    expr      := term (('+' | '-') term)*
    term      := factor ('*' factor)*
    factor    := '(' expr ')' | NUMBER | 'sum' '(' IDENT ')' | IDENT
    cmpop     := '==' | '!=' | '<=' | '>=' | '<' | '>'
NUMBER is decimal or 0x-hex. A bare cmp with no cmpop evaluates to "expr != 0", so `&&`/`||` can
combine either comparisons or bare truthiness checks.
"""
import re
import z3

from symexec import BV, M, Exec, Path, k256, read_storage, register_known_hash


class Symbol:
    __slots__ = ("name", "kind", "slot", "offset_bits", "width_bits", "keys", "call_target",
                 "selector_bytes", "value_cache", "owner")

    def __init__(self, name, spec):
        self.name = name
        self.kind = spec["kind"]  # "slot" | "mapping" | "return_value"
        self.offset_bits = spec.get("offset_bits", 0)
        self.width_bits = spec.get("width_bits", 256)
        self.keys = spec.get("keys", [])  # mapping: explicit enumerated keys, each a hex string
        # owner: which account's storage a "slot"/"mapping" symbol lives in, when that differs from
        # the contract symbolic execution is directly dispatching as its own entry point (e.g. the
        # entry is an attacker contract and this symbol names the real VICTIM contract's own ledger).
        # None (the default, and the only case before self-reentrancy support) means "the executing
        # path's own storage" — read straight off `p`, exactly as before. Resolved against `p.other`
        # (the same per-account storage bookkeeping real cross-contract dispatch already maintains)
        # when set and different from the execution's own self_addr.
        owner = spec.get("owner")
        self.owner = int(owner, 16) if owner else None
        if self.kind == "return_value":
            # `slot` is overloaded here to carry the callee's 4-byte call selector, not a real
            # storage slot (there's nothing to parse for a cross-contract view call otherwise).
            self.slot = None
            self.call_target = int(spec["call_target"], 16)
            self.selector_bytes = int(spec["slot"], 16).to_bytes(4, "big")
        else:
            self.slot = int(spec["slot"], 16)
            self.call_target = None
            self.selector_bytes = None

    def _storage_path(self, p, ctx):
        """The Path whose .init/.wlog this symbol's slot/mapping reads should resolve against: `p`
        itself (the default), or a lightweight read-only view over `p.other[owner]` when `owner` is
        set and isn't the currently-executing contract's own address."""
        if self.owner is None or self.owner == ctx.get("self_addr"):
            return p
        init, wlog = p.other.get(self.owner, ({}, []))
        view = Path.__new__(Path)
        view.init, view.wlog = init, wlog
        return view

    def mapping_slot(self, key_hex):
        key_bytes = bytes.fromhex(key_hex[2:]).rjust(32, b"\0")[-32:]
        slot_bytes = self.slot.to_bytes(32, "big")
        preimage = key_bytes + slot_bytes
        register_known_hash(preimage)  # so a symbolic write that truly lands here is solvable
        return int.from_bytes(k256(preimage), "big")

    def value(self, p, ctx=None):
        """This symbol's current z3 value in path `p` (post sum/mask as the invariant file defines it).

        `ctx`: {"code_map", "callee_storage", "self_addr"} — only consulted for a "return_value"
        symbol, to actually dispatch the cross-contract view call (see `_call_value`)."""
        ctx = ctx or {}
        if self.kind == "mapping":
            sp = self._storage_path(p, ctx)
            total = BV(0)
            for key_hex in self.keys:
                total = total + read_storage(sp, BV(self.mapping_slot(key_hex)))
            return z3.simplify(total)
        if self.kind == "return_value":
            return self._call_value(p, ctx)
        sp = self._storage_path(p, ctx)
        raw = read_storage(sp, BV(self.slot))
        if self.offset_bits == 0 and self.width_bits == 256:
            return raw
        mask = BV((1 << self.width_bits) - 1)
        return z3.simplify(z3.LShR(raw, self.offset_bits) & mask)

    def _call_value(self, p, ctx):
        """Evaluates a "return_value" symbol by actually dispatching a real STATICCALL into
        `call_target`'s bytecode (selector = `self.selector_bytes`, sole argument = `self.owner` if
        set, else the executing contract's own address — the natural shape for a
        `balanceOf(address)`-style view call that reports what some other contract thinks that
        account holds), the same real-dispatch machinery `Exec.dispatch_call` uses for an
        in-execution CALL/STATICCALL, reused here because the invariant is checked only after a
        transaction completes, not from inside a step. `owner` matters whenever the path being
        checked isn't itself the account the balance question is about — e.g. `self_addr` is an
        attacker contract used as the symbolic-exploration entry point (see symseed.py's --entry),
        but the question is what some OTHER contract (`owner`, the real victim) holds.

        Falls back to a constant 0 (never raises) when the callee's bytecode isn't in this
        fixture, or every callee path reverted/gave up: an invariant built on a symbol that can
        only ever read as 0 is still sound (just unsatisfiable rather than silently wrong), which
        is the same fail-closed shape `dispatch_call`'s own havoc-fallback uses."""
        code_map = ctx.get("code_map") or {}
        callee_storage = ctx.get("callee_storage") or {}
        self_addr = ctx.get("self_addr")
        arg_addr = self.owner if self.owner is not None else self_addr
        code = code_map.get(self.call_target)
        if code is None or self_addr is None or arg_addr is None:
            return BV(0)
        init0, wlog0 = p.other.get(self.call_target, (dict(callee_storage.get(self.call_target, {})), []))
        child = Path({})
        child.init, child.wlog = init0, list(wlog0)
        child.cons, child.nfresh = list(p.cons), p.nfresh
        child.shas = list(p.shas)
        # Same nested-call bookkeeping as dispatch_call: forget call_target's own prior-path entry
        # (we're about to give the callee its real current one via init0/wlog0 above) but keep every
        # OTHER account's in-flight state, in case the callee itself dispatches further.
        child.other = {a: (d, list(w)) for a, (d, w) in p.other.items() if a != self.call_target}
        calldata = [z3.BitVecVal(b, 8) for b in self.selector_bytes] + \
                   [z3.BitVecVal(b, 8) for b in arg_addr.to_bytes(32, "big")]
        callee_exec = Exec(code, [], b"", caller=self_addr, code_map=code_map, callee_storage=callee_storage,
                           self_addr=self.call_target, call_depth=0, call_depth_cap=1, calldata_bytes=calldata)
        value = BV(0)
        for sub_p, res in callee_exec.run({}, base=child):
            if res not in ("return", "stop"):
                continue  # revert/giveup/invalid: no return data, same as the BV(0) default
            ret = sub_p.ret
            ret_word = z3.simplify(z3.Concat(*[ret[j] if j < len(ret) else z3.BitVecVal(0, 8) for j in range(32)]))
            # This outcome's own branch conditions, beyond what `p` already carried going in —
            # mutually exclusive across outcomes by construction (ordinary JUMPI-fork semantics),
            # so a plain nested If over them (rather than adding them to p.cons) is sound.
            extra_cons = sub_p.cons[len(p.cons):]
            cond = z3.And(*extra_cons) if extra_cons else z3.BoolVal(True)
            value = z3.If(cond, ret_word, value)
        return z3.simplify(value)


TOKEN_RE = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|==|!=|<=|>=|&&|\|\||<|>|[()+\-*]|[A-Za-z_][A-Za-z0-9_]*)")


def tokenize(text):
    toks, i = [], 0
    while i < len(text):
        m = TOKEN_RE.match(text, i)
        if not m or m.end() == i:
            if text[i:].strip() == "":
                break
            raise ValueError(f"cannot tokenize {text!r} at {i}")
        if m.group(1):
            toks.append(m.group(1))
        i = m.end()
    return toks


class Predicate:
    """Parses once; `violated(p, symbols)` evaluates against a path's storage every call."""

    def __init__(self, text):
        self.text = text
        self.toks = tokenize(text)
        self.i = 0

    def _peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _eat(self, tok=None):
        t = self._peek()
        if tok is not None and t != tok:
            raise ValueError(f"expected {tok!r} in {self.text!r}, got {t!r}")
        self.i += 1
        return t

    def parse(self, symbols):
        self.i = 0
        v = self._or(symbols)
        if self.i != len(self.toks):
            raise ValueError(f"trailing tokens in {self.text!r}: {self.toks[self.i:]}")
        return v

    def _or(self, symbols):
        v = self._and(symbols)
        while self._peek() == "||":
            self._eat(); v = z3.Or(v, self._and(symbols))
        return v

    def _and(self, symbols):
        v = self._cmp(symbols)
        while self._peek() == "&&":
            self._eat(); v = z3.And(v, self._cmp(symbols))
        return v

    def _cmp(self, symbols):
        lhs = self._expr(symbols)
        cmp = self._peek()
        if cmp in ("==", "!=", "<=", ">=", "<", ">"):
            self._eat()
            rhs = self._expr(symbols)
            return {"==": lhs == rhs, "!=": lhs != rhs, "<=": z3.ULE(lhs, rhs), ">=": z3.UGE(lhs, rhs),
                    "<": z3.ULT(lhs, rhs), ">": z3.UGT(lhs, rhs)}[cmp]
        return lhs != BV(0)

    def _expr(self, symbols):
        v = self._term(symbols)
        while self._peek() in ("+", "-"):
            op = self._eat()
            rhs = self._term(symbols)
            v = v + rhs if op == "+" else v - rhs
        return v

    def _term(self, symbols):
        v = self._factor(symbols)
        while self._peek() == "*":
            self._eat()
            v = v * self._factor(symbols)
        return v

    def _factor(self, symbols):
        t = self._peek()
        if t == "(":
            self._eat("(")
            v = self._expr(symbols)
            self._eat(")")
            return v
        if t == "sum":
            self._eat("sum"); self._eat("("); name = self._eat(); self._eat(")")
            return symbols[name].value_cache
        if re.fullmatch(r"0x[0-9a-fA-F]+", t or ""):
            self._eat(); return BV(int(t, 16))
        if re.fullmatch(r"\d+", t or ""):
            self._eat(); return BV(int(t))
        self._eat()
        return symbols[t].value_cache


def load_invariants(doc):
    """doc: parsed `*.invariants.json`. Returns (symbols: {name: Symbol}, predicates: [(name, Predicate)])."""
    symbols = {name: Symbol(name, spec) for name, spec in doc.get("symbols", {}).items()}
    preds = [(inv["name"], Predicate(inv["predicate"])) for inv in doc.get("invariants", [])]
    return symbols, preds


def violations_at(p, symbols, preds, solver_extra=None, code_map=None, callee_storage=None, self_addr=None):
    """For path `p`, returns [(name, z3 BoolRef condition-for-violation)] — one entry per invariant
    whose negation (the invariant failing) is not syntactically impossible; caller `z3.Solver`-checks
    each alongside `p.cons` (and `solver_extra`, e.g. output-arg bindings) to see if it's reachable.

    `code_map`/`callee_storage`/`self_addr`: only consulted by a "return_value" symbol's real
    cross-contract dispatch (see `Symbol._call_value`); ignored otherwise."""
    ctx = {"code_map": code_map, "callee_storage": callee_storage, "self_addr": self_addr}
    for sym in symbols.values():
        sym.value_cache = sym.value(p, ctx)
    out = []
    for name, pred in preds:
        held = pred.parse(symbols)
        out.append((name, z3.Not(held)))
    return out
