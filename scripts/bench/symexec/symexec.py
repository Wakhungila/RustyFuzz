#!/usr/bin/env python3
"""Bytecode symbolic executor (z3) for RustyFuzz.

Executes EVM *runtime bytecode* with symbolic calldata and a concrete starting
storage, forks on every symbolic JUMPI, and returns for each completed path:
exact path condition, final storage and the model (calldata words) reaching it.
`explore()` chains this over concrete storage states (multi-tx BFS), recording
the shortest tx sequence that first sets every storage slot of interest.

No source or ABI parsing: only bytecode, selectors and a fixture.
"""
import json, os, sys, time
import z3
from Crypto.Hash import keccak

M = (1 << 256) - 1
BV = lambda v: z3.BitVecVal(v & M, 256)


def k256(b):
    k = keccak.new(digest_bits=256); k.update(bytes(b)); return k.digest()


# Concrete keccak preimages seen so far, by length: {n: {hash: preimage bytes}}. Used to tie the
# uninterpreted keccak applied to symbolic input to the real hashes already in storage.
KNOWN_HASHES = {}


def register_known_hash(preimage: bytes):
    """Tells the symbolic SHA3 model that `preimage` is a real preimage, so a symbolic input
    forced equal to `keccak(preimage)` is also forced equal to `preimage` (see the keccak axiom
    in `Exec.step_until_fork`'s SHA3 case). Without this, a mapping key named only in the
    invariants file (never passed as *concrete* calldata during the symbolic run) has no axiom,
    and z3 can satisfy "write lands on this slot" by picking an arbitrary, unconstrained symbolic
    key whose uninterpreted hash it is merely free to set equal to the target slot — a modeling
    artifact, not a real path. Call this for every key a predicate/watch dict names, before
    exploring, so results they produce reproduce on the real EVM."""
    KNOWN_HASHES.setdefault(len(preimage), {})[int.from_bytes(k256(preimage), "big")] = preimage


class Giveup(Exception):
    pass


def disasm_jumpdests(code):
    jd, i = set(), 0
    while i < len(code):
        op = code[i]
        if op == 0x5B: jd.add(i)
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return jd


class Path:
    __slots__ = ("pc", "stack", "mem", "init", "wlog", "cons", "steps", "giveup_reason", "calls", "rd", "nfresh",
                 "other", "ret", "pend", "shas")

    def __init__(self, store):
        self.pc, self.stack, self.mem, self.cons, self.steps = 0, [], {}, [], 0
        self.init, self.wlog, self.calls, self.rd, self.nfresh = dict(store), [], [], [], 0
        # Symbolic SHA3 preimages seen on this path: [(byte_len, z3 8*nv-bit expr)]. Used to assert
        # keccak injectivity between them (see the SHA3 case in step_until_fork).
        self.shas = []
        self.other, self.ret = {}, []  # other: {addr: (init_dict, wlog_list)} for dispatched callees
        # pend: {addr -> wlog_list} — final storage writes for a LIVE ANCESTOR account (one whose own
        # dispatch frame is still open further up the call stack, reached via self-reentrancy; see
        # Exec.dispatch_call) that haven't yet been applied to that ancestor's own Path because this
        # path hasn't unwound back to that frame. Resolved (and removed) at the matching frame's own
        # CALL-handling site in step_until_fork; any remaining entries keep propagating up via this
        # field on this path's own eventual outcome.
        self.pend = {}

    def fork(self):
        p = Path.__new__(Path)
        p.pc, p.stack, p.mem, p.cons, p.steps = self.pc, list(self.stack), dict(self.mem), list(self.cons), self.steps
        p.init, p.wlog, p.calls, p.rd, p.nfresh = self.init, list(self.wlog), list(self.calls), list(self.rd), self.nfresh
        p.other = {a: (d, list(w)) for a, (d, w) in self.other.items()}
        p.ret = list(self.ret)
        p.pend = {a: list(w) for a, w in self.pend.items()}
        p.shas = list(self.shas)
        return p

    @property
    def writes(self):  # (slot expr, value expr) in program order
        return self.wlog


def conc(e):
    e = z3.simplify(e)
    return e.as_long() if z3.is_bv_value(e) else None


def need(e, what):
    v = conc(e)
    if v is None: raise Giveup(what)
    return v


def read_storage(p, k):
    """Value at symbolic/concrete slot `k` in path `p`'s storage (init overridden by wlog, in order)."""
    kc = conc(k)
    if kc is not None: base = BV(p.init.get(kc, 0))
    else:
        base = BV(0)
        for ik, iv in p.init.items(): base = z3.If(k == BV(ik), BV(iv), base)
    for wk, wv in p.wlog:
        wc = conc(wk)
        if kc is not None and wc is not None:
            if kc == wc: base = wv
        else: base = z3.If(k == wk, wv, base)
    return z3.simplify(base)


class Exec:
    def __init__(self, code, calldata_words, selector, caller=int('13' * 20, 16), timeout_ms=3000, max_steps=200000,
                 calldata_bytes=None, code_map=None, callee_storage=None, self_addr=None, call_depth=0,
                 call_depth_cap=1, ancestors=None, ancestor_code=None, call_value=0):
        self.code, self.jd = code, disasm_jumpdests(code)
        self.sel = selector
        self.W = calldata_words
        self.cdbytes = calldata_bytes  # raw byte list (dispatched callee); overrides sel/W when set
        self.cdsize = len(calldata_bytes) if calldata_bytes is not None else 4 + 32 * len(calldata_words)
        self.caller = caller
        self.call_value = call_value
        self.timeout, self.max_steps = timeout_ms, max_steps
        # Real external-call dispatch (see the CALL/STATICCALL case): code_map gives the bytecode of
        # OTHER accounts this execution is allowed to actually call into (vs. the default of havocing
        # an unknown callee with a free success bit and free return bytes). self_addr is this
        # execution's own address, needed so the dispatched callee's CALLER() resolves correctly.
        # call_depth/call_depth_cap bound the recursion (a callee's own calls are still havoced once
        # the cap is hit, so reentrancy beyond one hop falls back to the old approximation).
        self.code_map, self.self_addr = code_map or {}, self_addr
        self.callee_storage = callee_storage or {}  # {addr: {slot: value}}, each callee's fixture-initial storage
        self.call_depth, self.call_depth_cap = call_depth, call_depth_cap
        # ancestors: {addr -> Path} for every frame currently open further up the (synchronous,
        # Python-call-stack-mirrored) dispatch chain, keyed by that frame's own address — including
        # frames several real hops away (A calls B calls C calls back A: A is still an ancestor when
        # C is executing). ancestor_code: {addr -> bytecode} for those same frames, since an ancestor
        # account need not be (and for the chain's own entry point, by construction is not) in
        # code_map, which only lists OTHER accounts. A dispatched CALL/STATICCALL whose target matches
        # a live ancestor is genuine same-address self-reentrancy (dispatch_call branches on this),
        # rather than a fresh/havoced callee — the nested execution reads and writes that ancestor's
        # own, still-in-progress storage thread instead of a pristine snapshot.
        self.ancestors = ancestors or {}
        self.ancestor_code = ancestor_code or {}

    def dispatch_call(self, p, addr_c, data, osv, static, call_value=0, delegate=False, preserve_caller=False):
        """Actually executes a known callee's bytecode for a CALL/STATICCALL whose target and 4-byte
        selector are concrete (argument bytes past the selector may still be symbolic). One real
        dispatch can itself branch (the callee has its own JUMPIs), so this returns a list of outcome
        dicts — one per callee execution path that reached RETURN/REVERT/a bare STOP — for the caller
        to turn into sibling forks, the same way a JUMPI fork works. An empty list (every callee path
        gave up) tells the caller to fall back to havocing the whole call, so a callee this can't
        fully handle never kills the parent path outright.

        DELEGATECALL/CALLCODE (`delegate=True`): the callee's code runs against the CALLER's own
        storage thread (p.init/p.wlog), keeps msg.sender for DELEGATECALL (preserve_caller) or the
        caller contract for CALLCODE, and keeps the caller's self address for storage/identity. This
        is what lets a proxy fallback actually execute the implementation's code on proxy storage.

        Self-reentrancy: when `addr_c` matches a LIVE ancestor (self.ancestors), the callee isn't a
        fresh/3rd-party account — it's that same still-open frame being re-entered. The nested
        execution starts from that ancestor's own current (possibly mid-function, "stale") storage
        thread rather than a pristine snapshot, and its writes are threaded back up via `pending`
        (see step_until_fork's CALL case) to land on that ancestor's own continuing Path once
        execution unwinds back to it, instead of the normal `other`/`other_extra` bookkeeping used
        for ordinary 3rd-party callees."""
        self_reentrant = (not delegate) and addr_c in self.ancestors
        if delegate:
            callee_code = self.code_map.get(addr_c)
            if callee_code is None:
                return []
            init0, wlog0 = p.init, list(p.wlog)
        elif self_reentrant:
            anc = self.ancestors[addr_c]
            callee_code = self.ancestor_code[addr_c]
            init0, wlog0 = anc.init, list(anc.wlog)
        else:
            callee_code = self.code_map[addr_c]
            init0, wlog0 = p.other.get(addr_c, (dict(self.callee_storage.get(addr_c, {})), []))
        child = Path({})
        child.init, child.wlog = init0, list(wlog0)
        child.cons, child.nfresh = list(p.cons), p.nfresh
        child.shas = list(p.shas)
        # The callee may itself dispatch further (A calls B calls C): without this, the callee's own
        # Path would start with an EMPTY `other`, forgetting every account this whole call chain has
        # already touched (including, on a reentrant callback, THIS SAME path's other in-flight
        # state) — so a 2+-hop chain would silently fall back to each account's pristine initial
        # storage instead of its real current state.
        child.other = {a: (d, list(w)) for a, (d, w) in p.other.items() if delegate or a != addr_c}
        child_ancestors = dict(self.ancestors)
        child_ancestor_code = dict(self.ancestor_code)
        if self.self_addr is not None and not delegate:
            # This frame itself becomes an ancestor for the callee (and anything IT calls), so a
            # callback that lands back on THIS address — at any further depth — is recognized too.
            child_ancestors[self.self_addr] = p
            child_ancestor_code[self.self_addr] = self.code
        if delegate:
            callee_caller = self.caller if preserve_caller else (self.self_addr if self.self_addr is not None else self.caller)
            callee_self = self.self_addr
        else:
            callee_caller = self.self_addr if self.self_addr is not None else self.caller
            callee_self = addr_c
        callee_exec = Exec(callee_code, [], b"", caller=callee_caller,
                            timeout_ms=self.timeout, max_steps=self.max_steps, calldata_bytes=data,
                            code_map=self.code_map, callee_storage=self.callee_storage, self_addr=callee_self,
                            call_depth=self.call_depth + 1, call_depth_cap=self.call_depth_cap,
                            ancestors=child_ancestors, ancestor_code=child_ancestor_code,
                            call_value=call_value)
        outcomes = []
        for sub_p, res in callee_exec.run({}, base=child):
            # STATICCALL forbids the callee from writing its own storage; the real EVM reverts the
            # whole call if it tries, so a path that wrote something is a revert here, not a return.
            wrote = len(sub_p.wlog) > len(wlog0)
            # other_extra: any THIRD-party account this callee itself dispatched into (nested calls),
            # to merge into the caller's own `other`. A revert (or a static-call's forbidden write)
            # undoes everything this call did, nested dispatches included, so those cases contribute
            # none; a successful return/stop keeps them (minus addr_c itself, already in other_entry).
            no_extra = {}
            extra = {a: v for a, v in sub_p.other.items() if delegate or a != addr_c}
            # pending: writes destined for a live ancestor OTHER than addr_c itself (reached by some
            # deeper self-reentrant hop inside this callee), still waiting to reach their own frame —
            # carried forward regardless of how addr_c's own call resolves, UNLESS this whole call
            # reverted (reverts undo everything, pending writes included, same as other_extra).
            def other_entry_and_pending(ok_outcome):
                if delegate:
                    oe = (init0, wlog0)
                elif self_reentrant:
                    oe = (init0, wlog0)  # unused when self_reentrant; pending carries the real result
                else:
                    oe = (sub_p.init, sub_p.wlog) if ok_outcome else (init0, wlog0)
                if not ok_outcome:
                    return oe, {}
                pend = {a: list(w) for a, w in sub_p.pend.items() if a != addr_c}
                if self_reentrant:
                    pend[addr_c] = sub_p.wlog
                return oe, pend
            delegate_wlog = (list(sub_p.wlog) if res in ("return", "stop") else list(wlog0)) if delegate else None
            if static and wrote:
                oe, pend = other_entry_and_pending(False)
                outcomes.append(dict(ok=BV(0), ret=[], cons=sub_p.cons, other_entry=oe, other_extra=no_extra, pending=pend, delegate_wlog=(list(wlog0) if delegate else None)))
            elif res == "return":
                oe, pend = other_entry_and_pending(True)
                outcomes.append(dict(ok=BV(1), ret=sub_p.ret, cons=sub_p.cons, other_entry=oe, other_extra=extra, pending=pend, delegate_wlog=delegate_wlog))
            elif res == "revert":
                oe, pend = other_entry_and_pending(False)
                outcomes.append(dict(ok=BV(0), ret=[], cons=sub_p.cons, other_entry=oe, other_extra=no_extra, pending=pend, delegate_wlog=delegate_wlog))
            elif res == "stop":
                # A bare STOP returns no data but is still success, same as a real EVM call.
                oe, pend = other_entry_and_pending(True)
                outcomes.append(dict(ok=BV(1), ret=[], cons=sub_p.cons, other_entry=oe, other_extra=extra, pending=pend, delegate_wlog=delegate_wlog))
            # "giveup"/"invalid": dropped. If every outcome is dropped, the caller falls back to havoc.
        return outcomes

    # ---- calldata ----
    def cdbyte(self, i):
        if self.cdbytes is not None:
            if i >= self.cdsize:
                return z3.BitVecVal(0, 8)
            b = self.cdbytes[i]
            # Dispatched calldata bytes come from the caller's memory and may themselves be symbolic
            # (not just concrete ints) — never wrap an existing z3 expression in BitVecVal.
            return z3.simplify(b) if z3.is_expr(b) else z3.BitVecVal(b, 8)
        if i < 4: return z3.BitVecVal(self.sel[i], 8)
        if i >= self.cdsize: return z3.BitVecVal(0, 8)
        w, o = divmod(i - 4, 32)
        return z3.Extract(255 - 8 * o, 248 - 8 * o, self.W[w])

    def cdload(self, off):
        if self.cdbytes is None and (off - 4) % 32 == 0 and 4 <= off < self.cdsize: return self.W[(off - 4) // 32]
        return z3.Concat(*[self.cdbyte(off + j) for j in range(32)])

    # ---- memory ----
    def mload(self, p, off):
        return z3.simplify(z3.Concat(*[p.mem.get(off + j, z3.BitVecVal(0, 8)) for j in range(32)]))

    def mstore(self, p, off, v):
        for j in range(32): p.mem[off + j] = z3.simplify(z3.Extract(255 - 8 * j, 248 - 8 * j, v))

    def sload(self, p, k):
        return read_storage(p, k)

    lazy = True  # skip solver calls at forks; only completed non-revert paths are solved

    def feasible(self, cons):
        if self.lazy: return True
        s = z3.Solver(); s.set("timeout", self.timeout); s.add(*cons)
        r = s.check()
        return r != z3.unsat  # treat unknown as feasible

    def feasible_real(self, cons):
        s = z3.Solver(); s.set("timeout", 5000); s.add(*cons)
        return s.check() != z3.unsat

    def run(self, store, base=None):
        """Execute one transaction. With `base`, continue symbolically from a previous
        transaction's path (its storage writes, path condition, calls) instead of concrete storage."""
        p0 = Path(store)
        if base is not None:
            p0.init, p0.wlog, p0.cons, p0.calls, p0.nfresh = base.init, list(base.wlog), list(base.cons), list(base.calls), base.nfresh
            p0.shas = list(base.shas)
            # Carry dispatched-callee state across transactions too, the same as the target's own
            # storage: a callee's balance/allowance set in tx1 must still hold in tx3's dispatch.
            p0.other = {a: (d, list(w)) for a, (d, w) in base.other.items()}
        done, work = [], [p0]
        while work:
            p = work.pop()
            try:
                res = self.step_until_fork(p, work)
            except Giveup as g:
                if not self.feasible_real(p.cons): continue  # dead path, not a real giveup
                res = "giveup"; p.giveup_reason = str(g)
            if res is not None: done.append((p, res))
        return done

    def step_until_fork(self, p, work):
        code = self.code
        st = p.stack
        while True:
            p.steps += 1
            if p.steps > self.max_steps: raise Giveup("steps")
            if p.pc >= len(code): return "stop"
            op = code[p.pc]
            if 0x60 <= op <= 0x7F:
                n = op - 0x5F
                st.append(BV(int.from_bytes(code[p.pc + 1:p.pc + 1 + n].ljust(n, b"\0"), "big"))); p.pc += 1 + n; continue
            if 0x80 <= op <= 0x8F: st.append(st[-(op - 0x7F)]); p.pc += 1; continue
            if 0x90 <= op <= 0x9F:
                n = op - 0x8F; st[-1], st[-1 - n] = st[-1 - n], st[-1]; p.pc += 1; continue
            p.pc += 1
            if op == 0x00: return "stop"
            elif op == 0x01: b, a = st.pop(), st.pop(); st.append(a + b)
            elif op == 0x02: b, a = st.pop(), st.pop(); st.append(a * b)
            elif op == 0x03: a, b = st.pop(), st.pop(); st.append(a - b)
            elif op == 0x04: a, b = st.pop(), st.pop(); st.append(z3.If(b == 0, BV(0), z3.UDiv(a, b)))
            elif op == 0x05: a, b = st.pop(), st.pop(); st.append(z3.If(b == 0, BV(0), a / b))
            elif op == 0x06: a, b = st.pop(), st.pop(); st.append(z3.If(b == 0, BV(0), z3.URem(a, b)))
            elif op == 0x07: a, b = st.pop(), st.pop(); st.append(z3.If(b == 0, BV(0), z3.SRem(a, b)))
            elif op == 0x0A:
                b, e = st.pop(), st.pop()
                bv, ev = conc(b), conc(e)
                if bv is None or ev is None: raise Giveup("symbolic exp")
                st.append(BV(pow(bv, ev, 1 << 256)))
            elif op == 0x0B:
                b, x = st.pop(), st.pop(); bv = need(b, "signextend")
                if bv >= 31: st.append(x)
                else:
                    bits = 8 * (bv + 1); st.append(z3.SignExt(256 - bits, z3.Extract(bits - 1, 0, x)))
            elif op == 0x10: a, b = st.pop(), st.pop(); st.append(z3.If(z3.ULT(a, b), BV(1), BV(0)))
            elif op == 0x11: a, b = st.pop(), st.pop(); st.append(z3.If(z3.UGT(a, b), BV(1), BV(0)))
            elif op == 0x12: a, b = st.pop(), st.pop(); st.append(z3.If(a < b, BV(1), BV(0)))
            elif op == 0x13: a, b = st.pop(), st.pop(); st.append(z3.If(a > b, BV(1), BV(0)))
            elif op == 0x14: a, b = st.pop(), st.pop(); st.append(z3.If(a == b, BV(1), BV(0)))
            elif op == 0x15: a = st.pop(); st.append(z3.If(a == 0, BV(1), BV(0)))
            elif op == 0x16: a, b = st.pop(), st.pop(); st.append(a & b)
            elif op == 0x17: a, b = st.pop(), st.pop(); st.append(a | b)
            elif op == 0x18: a, b = st.pop(), st.pop(); st.append(a ^ b)
            elif op == 0x19: a = st.pop(); st.append(~a)
            elif op == 0x1A:
                i, x = st.pop(), st.pop(); iv = need(i, "byte")
                st.append(z3.ZeroExt(248, z3.Extract(255 - 8 * iv, 248 - 8 * iv, x)) if iv < 32 else BV(0))
            elif op == 0x1B: s, x = st.pop(), st.pop(); st.append(x << s)
            elif op == 0x1C: s, x = st.pop(), st.pop(); st.append(z3.LShR(x, s))
            elif op == 0x1D: s, x = st.pop(), st.pop(); st.append(x >> s)
            elif op == 0x20:
                o, n = st.pop(), st.pop(); ov, nv = need(o, "sha3 off"), need(n, "sha3 len")
                es = [z3.simplify(p.mem.get(ov + j, z3.BitVecVal(0, 8))) for j in range(nv)]
                if all(z3.is_bv_value(e) for e in es):
                    pre = bytes(e.as_long() for e in es); h = int.from_bytes(k256(pre), "big")
                    KNOWN_HASHES.setdefault(nv, {})[h] = pre
                    st.append(BV(h))
                elif nv == 0: raise Giveup("empty symbolic sha3")
                else:
                    # Symbolic preimage: uninterpreted per-length function. Equal inputs give equal
                    # slots (what mapping lookups need); collisions with concrete hashes are ignored.
                    f = z3.Function(f"keccak{nv}", z3.BitVecSort(8 * nv), z3.BitVecSort(256))
                    x = es[0] if nv == 1 else z3.Concat(*es)
                    # Injectivity between this preimage and every earlier symbolic preimage of the
                    # same length on this path: equal hashes iff equal preimages. Without this an
                    # uninterpreted keccak is free to make two DIFFERENT symbolic mapping keys
                    # collide, so e.g. an `allowance[owner][spender]` write is read back through an
                    # unrelated `allowance[otherOwner][attacker]` read and the solver reports a
                    # path the real EVM cannot take (seen on the safe erc20-owner-mint control:
                    # transferFrom aliasing an approve on an unrelated allowance slot).
                    for pnv, y in p.shas:
                        if pnv == nv:
                            p.cons.append((f(x) == f(y)) == (x == y))
                    # Axioms: for every known real preimage, UF(x)==hash  <=>  x==preimage.
                    for h, pre in list(KNOWN_HASHES.get(nv, {}).items())[:64]:
                        p.cons.append((x == z3.BitVecVal(int.from_bytes(pre, "big"), 8 * nv)) == (f(x) == BV(h)))
                    p.shas.append((nv, x))
                    # Floor axiom: a real keccak256 output is, for cryptographic purposes, never a
                    # "small" number — in particular never one of Solidity's own sequentially
                    # assigned plain storage slots (0, 1, 2, ...). Without this, `read_storage`'s
                    # generic symbolic-key fallback (which has to consider "could this computed key
                    # equal THAT slot" for every slot it has seen) is free to satisfy a mapping/array
                    # read by colliding an otherwise-unconstrained hash output with an unrelated plain
                    # slot (e.g. `totalSupply`) a few bytes away in the very same account's storage —
                    # a counterexample that exists only in the model, not on the real EVM, since no
                    # real preimage hashes to a value that small. (Caught on known-flashloan-price-
                    # manipulation: without this, the solver "proved" `reserve0=reserve1=0` by setting
                    # a `balanceOf` mapping slot equal to token0's own `totalSupply` slot.)
                    p.cons.append(z3.UGE(f(x), BV(1 << 160)))
                    st.append(f(x))
            elif op == 0x30:
                # ADDRESS: this execution's own address. Real dispatch (see dispatch_call) needs the
                # true self_addr here whenever a contract's own bytecode uses `address(this)` for
                # anything that matters downstream (e.g. the recipient of a token transfer it
                # initiates) — a hardcoded placeholder would silently misdirect that to the wrong
                # account, found via exactly that: a deposit's transferFrom recipient landing on a
                # fixed constant instead of the real contract, making its balance unrecoverable by
                # any later real dispatch into that contract. Falls back to the historical fixed
                # placeholder only when self_addr isn't set (single-target callers that never cared).
                st.append(BV(self.self_addr if self.self_addr is not None else 0x6200000000000000000000000000000000000001))
            elif op == 0x32 or op == 0x33: st.append(BV(self.caller))
            elif op == 0x34: st.append(BV(self.call_value))
            elif op == 0x35: st.append(self.cdload(need(st.pop(), "calldataload off")))
            elif op == 0x36: st.append(BV(self.cdsize))
            elif op == 0x37:
                d, o, n = st.pop(), st.pop(), st.pop(); dv, ov, nv = need(d, "cdcopy"), need(o, "cdcopy"), need(n, "cdcopy")
                for j in range(nv): p.mem[dv + j] = self.cdbyte(ov + j)
            elif op == 0x38: st.append(BV(len(code)))
            elif op == 0x39:
                d, o, n = st.pop(), st.pop(), st.pop(); dv, ov, nv = need(d, "codecopy"), need(o, "codecopy"), need(n, "codecopy")
                for j in range(nv): p.mem[dv + j] = z3.BitVecVal(code[ov + j] if ov + j < len(code) else 0, 8)
            elif op == 0x3A: st.append(BV(0))
            elif op == 0x41 or op == 0x42 or op == 0x43 or op == 0x44 or op == 0x45 or op == 0x46 or op == 0x48:
                st.append(BV({0x42: 1000, 0x43: 1, 0x45: 30000000, 0x46: 1}.get(op, 0)))
            elif op == 0x31 or op == 0x47:
                if op == 0x31: st.pop()
                p.nfresh += 1; st.append(z3.BitVec(f"bal{p.nfresh}", 256))
            elif op == 0x3B: st.pop(); st.append(BV(1))  # assume callees have code
            elif op == 0x3D: st.append(BV(len(p.rd)))
            elif op == 0x3E:
                d, o, n = st.pop(), st.pop(), st.pop(); dv, ov, nv = need(d, "rdcopy"), need(o, "rdcopy"), need(n, "rdcopy")
                if ov + nv > len(p.rd): return "revert"
                for j in range(nv): p.mem[dv + j] = p.rd[ov + j]
            elif op in (0xF1, 0xF2, 0xF4, 0xFA):
                st.pop()  # gas
                to = st.pop()
                val = st.pop() if op in (0xF1, 0xF2) else BV(0)
                io, isz, oo, osz = st.pop(), st.pop(), st.pop(), st.pop()
                iov, isv, oov, osv = need(io, "call in"), need(isz, "call insize"), need(oo, "call out"), need(osz, "call outsize")
                data = [p.mem.get(iov + j, z3.BitVecVal(0, 8)) for j in range(isv)]
                addr_c = conc(to)
                # Real dispatch for CALL/STATICCALL, and for DELEGATECALL/CALLCODE against the
                # caller's own storage thread (proxy fallback -> implementation code). Needs a
                # concrete target with known bytecode, a concrete 4-byte selector (so which function
                # runs is fixed, even if its argument bytes are symbolic), and depth under the cap.
                outcomes = None
                vc = conc(val)
                delegate = op in (0xF2, 0xF4)
                if delegate:
                    dispatchable = addr_c is not None and addr_c in self.code_map
                else:
                    dispatchable = addr_c is not None and (addr_c in self.code_map or addr_c in self.ancestors)
                if dispatchable and self.call_depth < self.call_depth_cap:
                    if len(data) >= 4 and all(conc(b) is not None for b in data[:4]):
                        if op == 0xF4:
                            outcomes = self.dispatch_call(p, addr_c, data, osv, static=False,
                                                           call_value=self.call_value, delegate=True,
                                                           preserve_caller=True) or None
                        elif op == 0xF2:
                            outcomes = self.dispatch_call(p, addr_c, data, osv, static=False,
                                                           call_value=(vc if vc is not None else 0),
                                                           delegate=True, preserve_caller=False) or None
                        else:
                            outcomes = self.dispatch_call(p, addr_c, data, osv, static=(op == 0xFA),
                                                           call_value=(vc if vc is not None else 0)) or None
                if outcomes:
                    base_snap = p.fork()  # state right after popping this call's own args
                    for i, outcome in enumerate(outcomes):
                        tgt = p if i == 0 else base_snap.fork()
                        if delegate:
                            # Storage belongs to the caller's account; the callee's writes land
                            # directly on this frame's own thread, not on the target's storage.
                            tgt.wlog = list(outcome["delegate_wlog"])
                        elif addr_c not in self.ancestors:
                            # Ordinary 3rd-party callee: its post-call storage thread is tracked in
                            # `other`, same as always.
                            tgt.other[addr_c] = outcome["other_entry"]
                        tgt.other.update(outcome["other_extra"])
                        # pending: writes for a live ancestor (possibly addr_c itself, possibly one
                        # reached deeper inside this call). Apply the entry for THIS frame's own
                        # address directly (it's this frame's own storage continuing); anything else
                        # keeps propagating up via tgt.pend until it reaches its own matching frame.
                        pend = dict(outcome.get("pending", {}))
                        if self.self_addr is not None and self.self_addr in pend:
                            tgt.wlog = pend.pop(self.self_addr)
                        if pend:
                            tgt.pend = {**tgt.pend, **pend}
                        tgt.cons = outcome["cons"]
                        tgt.rd = outcome["ret"]
                        for j in range(osv):
                            tgt.mem[oov + j] = outcome["ret"][j] if j < len(outcome["ret"]) else z3.BitVecVal(0, 8)
                        tgt.calls.append(dict(kind=op, to=BV(addr_c), value=z3.simplify(val), data=data,
                                               ok=outcome["ok"], dispatched=True))
                        tgt.stack.append(outcome["ok"])
                        if i > 0: work.append(tgt)
                    continue
                p.nfresh += 1; n = p.nfresh
                ok = z3.BitVec(f"callok{n}", 256)
                p.cons.append(z3.Or(ok == 0, ok == 1))
                p.calls.append(dict(kind=op, to=z3.simplify(to), value=z3.simplify(val), data=data, ok=ok))
                # Havoc the callee: success is a free bit, returned bytes are free (the callee's
                # own state effects, e.g. re-entry, are NOT modeled). The fallback for anything
                # dispatch doesn't cover: an unknown or symbolic target, a symbolic selector,
                # the depth cap, or a callee whose every path gave up.
                p.rd = [z3.BitVec(f"rd{n}_{j}", 8) for j in range(osv)]
                for j in range(osv): p.mem[oov + j] = p.rd[j]
                st.append(ok)
            elif op == 0x50: st.pop()
            elif op == 0x51: st.append(self.mload(p, need(st.pop(), "mload off")))
            elif op == 0x52: o, v = st.pop(), st.pop(); self.mstore(p, need(o, "mstore off"), v)
            elif op == 0x53:
                o, v = st.pop(), st.pop(); p.mem[need(o, "mstore8 off")] = z3.simplify(z3.Extract(7, 0, v))
            elif op == 0x54: st.append(self.sload(p, st.pop()))
            elif op == 0x55:
                k, v = st.pop(), st.pop(); p.wlog.append((z3.simplify(k), z3.simplify(v)))
            elif op == 0x56:
                t = need(st.pop(), "jump target")
                if t not in self.jd: return "invalid"
                p.pc = t
            elif op == 0x57:
                t, c = st.pop(), st.pop(); tv = need(t, "jumpi target")
                cv = conc(c)
                if cv is not None:
                    if cv != 0:
                        if tv not in self.jd: return "invalid"
                        p.pc = tv
                    continue
                cond = z3.simplify(c != 0)
                taken_c, fall_c = p.cons + [cond], p.cons + [z3.Not(cond)]
                tk = tv in self.jd and self.feasible(taken_c)
                fl = self.feasible(fall_c)
                if tk and fl:
                    q = p.fork(); q.cons = taken_c; q.pc = tv; work.append(q)
                    p.cons = fall_c
                elif tk: p.cons = taken_c; p.pc = tv
                elif fl: p.cons = fall_c
                else: return "infeasible"
            elif op == 0x58: st.append(BV(p.pc - 1))
            elif op == 0x59: st.append(BV((max(p.mem) // 32 + 1) * 32 if p.mem else 0))
            elif op == 0x5A: st.append(BV(10 ** 7))
            elif op == 0x5B: pass
            elif op == 0x5E:
                d, o, n = st.pop(), st.pop(), st.pop(); dv, ov, nv = need(d, "mcopy"), need(o, "mcopy"), need(n, "mcopy")
                tmp = [p.mem.get(ov + j, z3.BitVec if False else z3.BitVecVal(0, 8)) for j in range(nv)]
                for j in range(nv): p.mem[dv + j] = tmp[j]
            elif op == 0x5F: st.append(BV(0))
            elif 0xA0 <= op <= 0xA4:
                for _ in range(2 + op - 0xA0): st.pop()
            elif op in (0xF0, 0xF5):
                # CREATE / CREATE2: consume the init-code arguments and return a fresh, non-zero
                # 160-bit address. Constructor execution and deployed code are not modeled (a
                # later call to this address is havoced like any other unknown callee), but the
                # factory function no longer gives up, so callers can explore past deployments.
                if op == 0xF0:
                    v, o, n = st.pop(), st.pop(), st.pop()
                else:
                    v, o, n, _salt = st.pop(), st.pop(), st.pop(), st.pop()
                ov, nv = need(o, "create off"), need(n, "create size")
                init = [p.mem.get(ov + j, z3.BitVecVal(0, 8)) for j in range(nv)]
                p.nfresh += 1
                addr = z3.BitVec(f"created{p.nfresh}", 256)
                p.cons.append(z3.And(z3.Extract(255, 160, addr) == 0, addr != 0))
                p.calls.append(dict(kind=op, to=addr, value=z3.simplify(v), data=init, ok=BV(1), dispatched=False))
                st.append(addr)
            elif op == 0xF3:
                o, sz = st.pop(), st.pop()
                ov, szv = need(o, "return off"), need(sz, "return size")
                p.ret = [p.mem.get(ov + j, z3.BitVecVal(0, 8)) for j in range(szv)]
                return "return"
            elif op == 0xFD:
                st.pop(), st.pop()  # offset, size (revert reason data; unused — only ok=0 matters to the caller)
                return "revert"
            elif op == 0xFE: return "invalid"
            else:
                raise Giveup(f"opcode 0x{op:02x} at {p.pc - 1}")


def selector(sig): return k256(sig.encode())[:4]


def solve_path(p, W):
    s = z3.Solver(); s.set("timeout", 20000); s.add(*p.cons)
    if s.check() != z3.sat: return None
    m = s.model()
    return [m.eval(w, model_completion=True).as_long() for w in W], m


def solve_path_with(p, W, extra):
    s = z3.Solver(); s.set("timeout", 20000); s.add(*p.cons); s.add(extra)
    if s.check() != z3.sat: return None
    m = s.model()
    return [m.eval(w, model_completion=True).as_long() for w in W], m


def final_store(p, m):
    """Concrete storage after the path under model m (symbolic keys/values evaluated)."""
    d = dict(p.init)
    for k, v in p.wlog:
        d[m.eval(k, model_completion=True).as_long()] = m.eval(v, model_completion=True).as_long()
    return d


def freeze(p, m):
    return tuple(sorted((k, v) for k, v in final_store(p, m).items() if v))


_BFS_CTX = {}


def _bfs_init(code, caller, watch):
    _BFS_CTX["code"] = code
    _BFS_CTX["caller"] = caller
    _BFS_CTX["watch"] = watch


def _watch_hits(p, m, watch):
    hits = []
    for slot, val in p.wlog:
        sl = m.eval(slot, model_completion=True).as_long()
        if sl in watch and m.eval(val, model_completion=True).as_long() != 0:
            hits.append(watch[sl])
    return hits


def _bfs_state(task):
    """Run every signature on one concrete storage state; solve each completed path with its
    full accumulated path condition (all JUMPI conditions along that path). Returns per-signature
    results for the parent to merge in deterministic order.

    This function is a module-level worker so it can run in a process pool. It does not touch
    `seen`/`found`; the parent does the first-seen deduplication and label filtering.
    """
    stt, specs, deadline = task
    code, caller, watch = _BFS_CTX["code"], _BFS_CTX["caller"], _BFS_CTX["watch"]
    out = []
    for sig, sel, nargs in specs:
        if time.time() > deadline:
            break
        W = [z3.BitVec(f"a{i}", 256) for i in range(nargs)]
        ex = Exec(code, W, sel, caller=caller)
        rec = dict(sig=sig, paths=0, calls=0, giveup=0, sat=0, unsat=0,
                   reasons={}, found=[], outcomes=[])
        for p, res in ex.run(dict(stt)):
            rec["paths"] += 1
            rec["calls"] += len(p.calls)
            if res == "giveup":
                rec["giveup"] += 1
                rec["reasons"][p.giveup_reason] = rec["reasons"].get(p.giveup_reason, 0) + 1
                # still harvest bug writes made before the unsupported construct
                if p.wlog and time.time() <= deadline:
                    r = solve_path(p, W)
                    if r:
                        for lab in _watch_hits(p, r[1], watch):
                            rec["found"].append((lab, r[0]))
                continue
            if res not in ("stop", "return"):
                continue
            if time.time() > deadline:
                continue
            r = solve_path(p, W)
            if r is None:
                rec["unsat"] += 1
                continue
            rec["sat"] += 1
            args, m = r
            if p.wlog and freeze(p, m) == tuple(kv for kv in stt):
                # The arbitrary model made the call a no-op on storage (e.g. amount=0). Ask for
                # one that changes some slot, so the state machine actually advances.
                base = Path(dict(stt))
                diff = z3.Or(*[v != ex.sload(base, k) for k, v in p.wlog])
                r2 = solve_path_with(p, W, diff)
                if r2:
                    args, m = r2
            for lab in _watch_hits(p, m, watch):
                rec["found"].append((lab, args))
            new = tuple(kv for kv in freeze(p, m) if kv[0] not in watch)
            rec["outcomes"].append((new, args))
        out.append(rec)
    return out


def explore(code, sigs, nargs, init_store, watch, max_states=100000, max_frontier=40, budget_s=600,
            caller=int('13' * 20, 16), log=print, jobs=None, on_found=None):
    """BFS over concrete storage states.

    sigs: list of signatures (each takes `nargs` words) or {sig: nargs}.
    watch: {slot -> label}; the shortest tx sequence that first writes a non-zero value
    to a watched slot is returned in `found`. `seen` maps every distinct (non-watched)
    storage state to the shortest sequence reaching it, so callers can also seed from states.

    `jobs`: worker processes for exploring one frontier level in parallel (default: up to 4).
    Results are merged in task order, so the generated sequences do not depend on timing.
    `on_found(label, seq)`: optional callback called as soon as a label is found in the parent,
    so long runs can write seeds while the search is still running.
    """
    if jobs is None:
        jobs = min(4, os.cpu_count() or 1)
    t0 = time.time()
    deadline = t0 + budget_s
    widths = sigs if isinstance(sigs, dict) else {s: nargs for s in sigs}
    specs = [(s, selector(s), n) for s, n in widths.items()]
    start = tuple(sorted((k, v) for k, v in init_store.items() if v and k not in watch))
    seen, frontier, found = {start: []}, [start], {}
    stats = dict(paths=0, giveup=0, sat=0, unsat=0, calls=0)
    reasons = {}

    pool = None
    if jobs > 1:
        import multiprocessing as mp
        ctx = mp.get_context("spawn")
        pool = ctx.Pool(processes=jobs, initializer=_bfs_init, initargs=(code, caller, watch))
    else:
        _bfs_init(code, caller, watch)
    try:
        while frontier and len(seen) < max_states and time.time() < deadline:
            level = frontier[:max_frontier]
            tasks = [(stt, specs, deadline) for stt in level]
            if pool is not None:
                level_results = pool.map(_bfs_state, tasks, chunksize=1)
            else:
                level_results = [_bfs_state(t) for t in tasks]
            nxt = []
            for stt, recs in zip(level, level_results):
                seq_base = seen[stt]
                for rec in recs:
                    stats["paths"] += rec["paths"]
                    stats["calls"] += rec["calls"]
                    stats["giveup"] += rec["giveup"]
                    stats["sat"] += rec["sat"]
                    stats["unsat"] += rec["unsat"]
                    for reason, count in rec["reasons"].items():
                        reasons[reason] = reasons.get(reason, 0) + count
                    for lab, args in rec["found"]:
                        if lab not in found:
                            seq = seq_base + [(rec["sig"], args)]
                            found[lab] = seq
                            if on_found is not None:
                                on_found(lab, seq)
                    for new, args in rec["outcomes"]:
                        if new not in seen:
                            seen[new] = seq_base + [(rec["sig"], args)]
                            nxt.append(new)
            frontier = nxt
            log(f"depth frontier={len(frontier)} states={len(seen)} found={len(found)} {stats} t={time.time()-t0:.0f}s")
    finally:
        if pool is not None:
            pool.close()
            pool.join()
    if reasons: log(f"giveup reasons: {sorted(reasons.items(), key=lambda x: -x[1])[:5]}")
    return found, seen, stats


def explore_sym(code, widths, init_store, watch=None, invariants=None, depth=3, max_paths=300,
                 budget_s=600, caller=int('13' * 20, 16), log=print,
                 code_map=None, callee_storage=None, self_addr=None, call_depth_cap=6):
    """Multi-transaction symbolic execution: storage stays symbolic across `depth` transactions, so a
    value chosen in tx1 (e.g. a deposit amount) is solved jointly with the guard in tx3. Returns
    ({label: [(sig, words), ...]}, stats) — `words` is every calldata word after the selector, in
    order, which `symseed.dump()` just concatenates; it isn't necessarily one word per ABI argument
    (see `widths` below), but turning it back into calldata bytes doesn't need to know the ABI.

    `widths`: {dict-key -> spec}. dict-key is also used as the real function-signature text to hash
    for the selector *unless* spec is a `(sig_text, words_factory)` tuple — needed so dynamic-type
    functions can appear more than once (one key per tried length/shape), all hashing to the same
    real selector. spec is one of:
      int                       — nargs static head words, auto-named (the original behavior)
      (sig_text, int)           — nargs head words, named/hashed under sig_text instead of the key
      (sig_text, factory)       — factory(prefix) -> list[z3 256-bit word expr]; for dynamic types
                                  (see `abi_dynamic.build_words`), where the word count and layout
                                  depend on a chosen length, not just the type list.

    Pass exactly one of:
      watch:      {slot -> label} (Daedaluzz-style: label found once that slot is written non-zero)
      invariants: (symbols, preds) from `invariants.load_invariants` — the general case, usable on any
                  contract: label found once some invariant's predicate is reachably false.
    """
    import random
    assert (watch is None) != (invariants is None), "pass exactly one of watch=, invariants="
    t0, rnd = time.time(), random.Random(0)
    specs = {}  # key -> (sig_text, nargs_or_factory)
    for key, spec in widths.items():
        specs[key] = spec if isinstance(spec, tuple) else (key, spec)
    sels = {key: selector(sig) for key, (sig, _) in specs.items()}
    found, stats = {}, dict(paths=0, giveup=0, sat=0, calls=0)
    layer = [(Path(init_store), [])]  # (path after k txs, [(sig, word exprs)])
    all_labels = set(watch.values()) if watch is not None else {name for name, _ in invariants[1]}
    for t in range(depth):
        nxt = []
        for base, trail in layer:
            for key, sel in sels.items():
                if time.time() - t0 > budget_s: break
                sig, nargs_or_factory = specs[key]
                W = (nargs_or_factory(f"a{t}_{key}_") if callable(nargs_or_factory) else
                     [z3.BitVec(f"a{t}_{key}_{i}", 256) for i in range(nargs_or_factory)])
                ex = Exec(code, W, sel, caller=caller, code_map=code_map, callee_storage=callee_storage,
                          self_addr=self_addr, call_depth_cap=call_depth_cap)
                for p, res in ex.run(init_store, base=base):
                    stats["paths"] += 1; stats["calls"] += len(p.calls)
                    if res == "giveup": stats["giveup"] += 1; continue
                    if res not in ("stop", "return"): continue
                    tr = trail + [(sig, W)]
                    nxt.append((p, tr))
        rnd.shuffle(nxt)
        # keep feasible paths only, capped, preferring those that wrote storage
        keep = []
        for p, tr in sorted(nxt, key=lambda x: -len(x[0].wlog))[: max_paths * 3]:
            s_ = z3.Solver(); s_.set("timeout", 5000); s_.add(*p.cons)
            if s_.check() == z3.sat:
                stats["sat"] += 1; keep.append((p, tr))
                if len(keep) >= max_paths: break
        for p, tr in keep:
            if watch is not None:
                wl = set(watch)
                hit = [z3.And(k == BV(h), v != 0) for k, v in p.wlog for h in wl]
                if not hit: continue
                checks = []
                for label_h in list(wl):
                    lab = watch[label_h]
                    if lab in found: continue
                    c = [z3.And(k == BV(label_h), v != 0) for k, v in p.wlog]
                    checks.append((lab, z3.Or(*c) if c else z3.BoolVal(False)))
            else:
                import invariants as invariants_mod  # local: invariants.py imports from this module
                symbols, preds = invariants
                checks = [(name, cond) for name, cond in invariants_mod.violations_at(
                    p, symbols, preds, code_map=code_map, callee_storage=callee_storage, self_addr=self_addr)
                          if name not in found]
            for lab, cond in checks:
                s_ = z3.Solver(); s_.set("timeout", 10000); s_.add(*p.cons); s_.add(cond)
                if s_.check() == z3.sat:
                    m = s_.model()
                    found[lab] = [(sg, [m.eval(w, model_completion=True).as_long() for w in Wt]) for sg, Wt in tr]
        layer = keep
        log(f"sym depth {t+1}: layer={len(layer)} found={len(found)} {stats} t={time.time()-t0:.0f}s")
        if len(found) == len(all_labels) or time.time() - t0 > budget_s: break
    return found, stats
