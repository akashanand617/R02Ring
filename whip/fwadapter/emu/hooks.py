"""E-HOOK-EQUIV, E-GESTURE and E-DISCONNECT for the ``stk_core`` hooks (design 8.2).

Every hook site and callee is a located ``SiteMap`` symbol. Runs:

=================  ==========================================  =====================
hook               driven span                                 boundaries (stubs)
=================  ==========================================  =====================
sensor gate        ``sensor_enable`` -> ``sensor_enable_resume``  ``indicator_cancel``
idle guard         ``idle_site`` -> ``idle_site + 4``          (none)
chip control       ``chip_control`` entry -> return            ``chip_write``
disconnect         ``disc_hook`` -> ``disc_hook + 4``          ``disc_cleanup``, ``timer_stop_delete``
=================  ==========================================  =====================

E-HOOK-EQUIV: with raw mode in {0, 1, 3, 5, 255} (and every link state and idle
request byte tried), base and output are observably identical at the end of
the span: r4..r11 and sp; every RAM write outside dead callee frames; every
boundary call (name, r0 and any of r1..r3 the callee's entry block reads; the
chip-write payload bytes); the state bytes; r0 unless the continuation
overwrites it before reading it; where the base span contains no call, also
r1..r3 and r12 (and lr where the enclosing function saves it at entry and never
reads it). After a span whose base contains a call, r1..r3, r12 and lr are
AAPCS caller-clobbered and are not compared. The NZCV flags are compared; a
difference is accepted ONLY for flag bits that every continuation overwrites
before reading them (span end, or every BL return site of a whole function,
which must then have no stored code pointer), decided by a Thumb-1 per-flag
liveness walk. The entry hooks pass the caller's ``lr`` in ``r3``; runs start
with ``r3`` holding a canary DIFFERENT from ``lr``, so a helper that does not
receive the caller's ``lr`` returns to, or pushes, the canary and differs.
Only the single padding word of the base's entry ``push {r3, ...}`` (where the
base stores the caller's r3 and the hook stores lr) is not compared.

The proof includes a handoff self-test: each entry hook's ``mov r3,lr`` is
replaced by ``nop`` in a mutant, and E-HOOK-EQUIV must FAIL on every mutant.

The proof includes the D8 self-test: each instruction a RESUMING helper (sensor
gate, idle guard) replays from a displaced original (found by matching the
base's displaced halfwords inside the helper export) is replaced by ``nop`` in
a mutant, and E-HOOK-EQUIV must FAIL on every mutant. A surviving mutant, or a
resuming helper with no mutant, fails the proof.

E-GESTURE: mode 4 makes ``sensor_enable`` return to its caller with no call
and no RAM write, maps only chip-control RUN to the base's STOP payload, and
makes the idle guard return zero with Z set only while the link state is
connected (2); every other case equals the base.

E-DISCONNECT: in ONE persistent machine the output runs ``A1 04`` (the slot
passed to ``timer_create`` is recorded), then the disconnect span: the vendor
cleanup is called FIRST, then ``timer_stop_delete`` with that same slot; the
mode byte (layout B: and the active byte) is cleared and nothing else in the
state block is written. With other modes the span equals the base.

Limits: callees are boundaries; behaviour is what application code does with
the modelled state, not physical sensor, LED or radio behaviour. Liveness is a
bounded static walk (conservative: an unproven bit counts as live).
"""
from __future__ import annotations

from dataclasses import dataclass

from whip.fwadapter import thumb
from whip.fwadapter.contracts import EmuContext, ProofResult
from whip.fwadapter.emu import a1 as a1_mod
from whip.fwadapter.emu.harness import (
    LIMITS, SCRATCH, SENTINEL, STACK_TOP, Call, EmuFault, Machine, RunResult,
)

EQUIV_ID, GESTURE_ID, DISCONNECT_ID = "E-HOOK-EQUIV", "E-GESTURE", "E-DISCONNECT"
OTHER_MODES = (0, 1, 3, 5, 255)
GESTURE = 4
CONNECTED = 2
LINKS = (0, CONNECTED, 3)
PENDING = (0, 1, 255)
SENSOR_ARGS = (0x40, 0x800, 0xFFFF)       # owner masks: PPG raw, raw motion, all
CHIP_OPS = (0, 1, 2, 3, 255)
CHIP_STOP_OP, CHIP_RUN_OP = 0, 1           # fixed by the 48-byte chip_control anchor
IDLE_REQUEST_OFFSET = 6                    # ``ldrb r0,[r4,#6]`` replayed by the idle guard
STACK_FLOOR = SCRATCH + 0x400              # [STACK_FLOOR, STACK_TOP) is the emulated stack
N_FLAG, Z_FLAG, C_FLAG, V_FLAG = 0b1000, 0b0100, 0b0010, 0b0001
ALL_FLAGS = 0b1111
LIVENESS_DEPTH = 48
STUB_RETURN = 0x5EED
CHIP_WRITE_RETURN = 0x1234
CANARY = {f"r{i}": 0xC0DE0000 | i for i in range(13)}
LIMIT = "hook spans with located callees as boundaries; " + LIMITS

# The conservative flag decoder is shared with the static removed-call liveness
# (thumb-correctness-r3-01): ONE implementation in ``whip.fwadapter.liveness``.
from whip.fwadapter.liveness import COND_READS, flag_effect  # noqa: E402,F401
NZ, NZCV = N_FLAG | Z_FLAG, ALL_FLAGS


# --------------------------------------------------------- static helpers --
def _cs():
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.detail = True
    return md


def _insns(data: bytes, bias: int, off: int, n: int = 16):
    return list(_cs().disasm(data[off:off + 4 * n], off + bias))[:n]


def _is_flow(insn) -> bool:
    """Branch, call, return, interrupt or any write to pc (pop {..., pc}, mov pc)."""
    import capstone
    if any(g in insn.groups for g in (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL,
                                       capstone.CS_GRP_RET, capstone.CS_GRP_INT)):
        return True
    return "pc" in {insn.reg_name(x) for x in insn.regs_access()[1]}


def entry_arg_regs(data: bytes, bias: int, entry: int) -> frozenset[int]:
    """r0..r3 read before written in a callee's straight-line entry block (push ignored)."""
    written, read = set(), set()
    for insn in _insns(data, bias, entry):
        if insn.mnemonic.startswith("push"):
            continue
        r, w = insn.regs_access()
        names = {insn.reg_name(x) for x in r}
        for i in range(4):
            if f"r{i}" in names and i not in written:
                read.add(i)
        written |= {i for i in range(4) if f"r{i}" in {insn.reg_name(x) for x in w}}
        if _is_flow(insn):
            break
    return frozenset(read)


def r0_dead_after(data: bytes, bias: int, off: int) -> bool:
    """True when the straight-line code at ``off`` overwrites r0 before reading it."""
    for insn in _insns(data, bias, off, 8):
        r, w = insn.regs_access()
        if "r0" in {insn.reg_name(x) for x in r}:
            return False
        if "r0" in {insn.reg_name(x) for x in w}:
            return True
        if _is_flow(insn):
            return False
    return False


def lr_dead_in_function(cm, data: bytes, bias: int, fn: int) -> bool:
    """The function saves lr at entry (push) and no other instruction reads lr."""
    if thumb.hw(data, fn) & 0xFF00 != 0xB500:
        return False
    md = _cs()
    for o in cm.functions[fn]:
        if o == fn:
            continue
        ins = cm.insns[o]
        for insn in md.disasm(data[o:o + ins.length], o + bias):
            if "lr" in {insn.reg_name(x) for x in insn.regs_access()[0]}:
                return False
    return True


def flags_dead_after(data: bytes, off: int, mask: int, *, depth: int = LIVENESS_DEPTH) -> bool:
    """True when every path from ``off`` overwrites each bit of ``mask`` before reading it."""
    todo, seen = [(off, mask, 0)], set()
    while todo:
        o, pending, n = todo.pop()
        if (o, pending) in seen:
            continue
        seen.add((o, pending))
        if n >= depth or not 0 <= o < len(data) - 1:
            return False
        reads, writes, flow = flag_effect(data, o)
        if reads & pending:
            return False
        pending &= ~writes
        if not pending or flow == "end":
            continue
        if flow == "unknown":
            return False
        if flow == "b":
            todo.append((thumb.b_target(data, o), pending, n + 1))
        elif flow == "bcc":
            todo.append((thumb.bcc(data, o)[1], pending, n + 1))
            todo.append((o + 2, pending, n + 1))
        else:
            todo.append((o + (4 if thumb.is_32bit(thumb.hw(data, o)) else 2), pending, n + 1))
    return True


def r3_padding_push(data: bytes, entry: int) -> int:
    """Words pushed by an entry ``push {r3, ...}`` whose lowest register is r3, else 0."""
    h = thumb.hw(data, entry)
    if h & 0xFE00 != 0xB400 or h & 0x0F != 0x08:
        return 0
    return bin(h & 0xFF).count("1") + (1 if h & 0x100 else 0)


def _code_pointer_words(data: bytes, bias: int, fn: int) -> list[int]:
    want = ((fn + bias) | 1).to_bytes(4, "little")
    return [w for w in range(0, len(data) - 3, 4) if data[w:w + 4] == want]


# ----------------------------------------------------------------- bench --
@dataclass
class _Obs:
    reached: str
    sp_delta: int
    regs: dict
    flags: int
    writes: tuple
    calls: tuple
    chip: tuple
    state: tuple


class Bench:
    """One machine per image: located boundaries + a RAM snapshot restored before every run."""

    def __init__(self, data: bytes, sitemap):
        self.sm = sitemap
        self.m = Machine(data)
        self.chip: list = []
        s = sitemap.symbols

        def chip_write(machine: Machine, call: Call) -> int:
            self.chip.append((call.args[0], machine.read(call.args[1], call.args[2])))
            return CHIP_WRITE_RETURN

        self.m.stub(s["indicator_cancel"], "indicator_cancel", ret=STUB_RETURN)
        self.m.stub(s["chip_write"], "chip_write", chip_write)
        self.m.stub(s["disc_cleanup"], "disc_cleanup", ret=STUB_RETURN)
        self.m.stub(s["timer_stop_delete"], "timer_stop_delete", ret=0)
        self.ram = self.m.snapshot()
        self.args = {name: entry_arg_regs(data, sitemap.bias, s[name]) | {0}
                     for name in ("indicator_cancel", "chip_write", "disc_cleanup", "timer_stop_delete")}

    def state(self) -> tuple:
        s = self.sm.symbols
        out = [self.m.u8(s["mode_byte_ram"]), self.m.u8(s["link_state_ram"])]
        if self.sm.layout == "B":
            out.append(self.m.u8(s["active_byte_ram"]))
        return tuple(out)

    def run(self, entry: int, *, mode: int, link: int = CONNECTED, pending: int | None = None,
            regs: dict | None = None, stop_at: int | None = None) -> tuple[RunResult, list]:
        s = self.sm.symbols
        self.m.restore(self.ram)
        self.m.write(s["mode_byte_ram"], bytes([mode]))
        if self.sm.layout == "B":
            self.m.write(s["active_byte_ram"], bytes([1 if mode else 0]))
        self.m.write(s["link_state_ram"], bytes([link]))
        if pending is not None:
            self.m.write(s["accel_driver_base_ram"] + IDLE_REQUEST_OFFSET, bytes([pending]))
        self.chip = []
        res = self.m.run(entry, regs=regs, stop_at=stop_at)
        return res, list(self.chip)

    def observe(self, res: RunResult, chip: list, *, regs, pad_words: int = 0) -> _Obs:
        """``pad_words``: size of the entry ``push {r3, ...}`` whose r3 word is
        padding; only that ONE stack word (start_sp - 4 * pad_words) is not
        compared (the base pushes the caller's r3, the hook pushes lr there)."""
        final_sp = res.regs["sp"]
        pad = res.start_sp - 4 * pad_words if pad_words else None
        writes = tuple(w for w in res.writes if not (STACK_FLOOR <= w[0] < final_sp) and w[0] != pad)
        calls = tuple((c.name, tuple(c.args[i] for i in sorted(self.args.get(c.name, {0}))))
                      for c in res.calls)
        return _Obs(reached=res.reached, sp_delta=final_sp - res.start_sp,
                    regs={r: res.regs[r] for r in regs}, flags=res.flags,
                    writes=writes, calls=calls, chip=tuple(chip), state=self.state())


def _diff(a: _Obs, b: _Obs) -> tuple[list[str], int]:
    """(differing fields other than flags, differing flag bits)."""
    out = [f for f in ("reached", "sp_delta", "regs", "writes", "calls", "chip", "state")
           if getattr(a, f) != getattr(b, f)]
    return out, a.flags ^ b.flags


# --------------------------------------------------------------- spans ----
def spans(base: bytes, sm, cm) -> dict:
    """Driven span, compared registers and flag continuations for each hook (base facts)."""
    s = sm.symbols
    preserved = ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "sp")
    idle_lr = () if lr_dead_in_function(cm, base, sm.bias, cm.enclosing(s["idle_site"])) else ("lr",)
    sensor_r0 = () if r0_dead_after(base, sm.bias, s["sensor_enable_resume"]) else ("r0",)
    disc_r0 = () if r0_dead_after(base, sm.bias, s["disc_hook"] + 4) else ("r0",)
    chip = s["chip_control"]
    chip_conts = tuple(c + 4 for c in cm.callers(chip)) if not _code_pointer_words(base, sm.bias, chip) else None
    return {
        "sensor_enable": dict(entry=s["sensor_enable"], stop=s["sensor_enable_resume"],
                              regs=sensor_r0 + preserved, conts=(s["sensor_enable_resume"],),
                              pad_words=r3_padding_push(base, s["sensor_enable"])),
        "idle_site": dict(entry=s["idle_site"], stop=s["idle_site"] + 4,
                          regs=("r0", "r1", "r2", "r3", "r12") + preserved + idle_lr, conts=(s["idle_site"] + 4,)),
        "chip_control": dict(entry=chip, stop=None, regs=("r0",) + preserved, conts=chip_conts),
        "disc_hook": dict(entry=s["disc_hook"], stop=s["disc_hook"] + 4,
                          regs=disc_r0 + preserved, conts=(s["disc_hook"] + 4,)),
    }


def _cases(name: str, modes):
    if name == "sensor_enable":
        return [dict(mode=m, arg=a) for m in modes for a in SENSOR_ARGS]
    if name == "idle_site":
        return [dict(mode=m, link=lk, pending=p) for m in modes for lk in LINKS for p in PENDING]
    if name == "chip_control":
        return [dict(mode=m, op=op) for m in modes for op in CHIP_OPS]
    return [dict(mode=m) for m in modes]


def _regs_for(name: str, case: dict, sm) -> dict:
    # r3 starts as a canary DIFFERENT from lr (SENTINEL|1): an entry hook that
    # does not hand the caller's lr over in r3 (``mov r3,lr``) then returns or
    # pushes the canary and the run differs from the base (thumb-r1-02).
    regs = dict(CANARY)
    if name == "sensor_enable":
        regs.update(r0=case["arg"])
    elif name == "chip_control":
        regs.update(r0=case["op"])
    elif name == "idle_site":
        regs["r4"] = sm.symbols["accel_driver_base_ram"]
    return regs


def _flags_ok(base: bytes, span: dict, bits: int, cache: dict) -> bool:
    if not bits:
        return True
    if span["conts"] is None:
        return False
    key = (span["entry"], bits)
    if key not in cache:
        cache[key] = all(flags_dead_after(base, c, bits) for c in span["conts"])
    return cache[key]


def _equiv_family(base: bytes, bb: Bench, ob: Bench, span: dict, name: str, cache: dict,
                  modes=OTHER_MODES) -> tuple[int, list, list]:
    count, bad, accepted = 0, [], []
    for case in _cases(name, modes):
        kw = dict(mode=case["mode"], link=case.get("link", CONNECTED), pending=case.get("pending"),
                  regs=_regs_for(name, case, bb.sm), stop_at=span["stop"])
        try:
            rb, cb = bb.run(span["entry"], **kw)
            ro, co = ob.run(span["entry"], **kw)
        except EmuFault as exc:
            bad.append((name, case, "fault", exc.reason))
            continue
        pad = span.get("pad_words", 0)
        fields, bits = _diff(bb.observe(rb, cb, regs=span["regs"], pad_words=pad),
                             ob.observe(ro, co, regs=span["regs"], pad_words=pad))
        count += 1
        if fields:
            bad.append((name, case, fields))
        elif bits:
            if _flags_ok(base, span, bits, cache):
                accepted.append((name, case, f"flags {bits:04b} differ but are dead at every continuation"))
            else:
                bad.append((name, case, f"flags {bits:04b} differ and may be read"))
    return count, bad, accepted


def hook_equivalence(base: bytes, output: bytes, sm, cm, families=None) -> tuple[int, list, list]:
    sp_ = spans(base, sm, cm)
    bb, ob = Bench(base, sm), Bench(output, sm)
    total, bad, accepted, cache = 0, [], [], {}
    for name in families or sp_:
        n, b, a = _equiv_family(base, bb, ob, sp_[name], name, cache)
        total += n
        bad += b
        accepted += a
    return total, bad, accepted


# ------------------------------------------------------------- D8 mutants --
# Helpers that replay displaced instructions and then RESUME original code (D8's
# defect class). The chip-control helper is a whole-function re-implementation
# that never resumes: it is compared in full over every op and mode instead,
# and NOP mutants of it can be genuinely equivalent (its first ``movs r1,#0``
# is overwritten before use on every path), so they are not D8 mutants.
REPLAYING = {"sensor_enable_gate": ("sensor_enable", "sensor_enable", 4),
             "idle_guard": ("idle_site", "idle_site", 4)}


def replay_mutants(base: bytes, output: bytes, sm, exports: dict) -> list[tuple[str, str, bytes]]:
    """(label, family, mutant image): one replayed instruction NOP'd inside a helper export."""
    s = sm.symbols
    starts = sorted(exports.values())
    out = []
    for export, (family, symbol, length) in REPLAYING.items():
        if export not in exports:
            continue
        displaced = base[s[symbol]:s[symbol] + length]
        lo = exports[export]
        later = [x for x in starts if x > lo]
        hi = later[0] if later else lo + 0x40
        k = 0
        while k < len(displaced):
            if thumb.is_32bit(thumb.hw(displaced, k)):
                k += 4
                continue
            half = displaced[k:k + 2]
            hits = [o for o in range(lo, hi - 1, 2) if output[o:o + 2] == half]
            if hits:
                mut = bytearray(output)
                mut[hits[0]:hits[0] + 2] = thumb.NOP
                out.append((f"{export}: nop {half.hex()} @{hits[0]:#x}", family, bytes(mut)))
            k += 2
    return out


# ------------------------------------------------------------------ proofs --
ENTRY_HOOK_PREFIX = bytes.fromhex("7346")       # mov r3,lr: the caller's lr handed to the helper


def handoff_mutants(output: bytes, sm) -> list[tuple[str, str, bytes]]:
    """(label, family, mutant): the entry hook's ``mov r3,lr`` replaced by ``nop``."""
    out = []
    for family in ("sensor_enable", "chip_control"):
        site = sm.symbols[family]
        if output[site:site + 2] == ENTRY_HOOK_PREFIX:
            mut = bytearray(output)
            mut[site:site + 2] = thumb.NOP
            out.append((f"{family}: mov r3,lr removed @{site:#x}", family, bytes(mut)))
    return out


def prove_equiv(ctx: EmuContext, cm) -> ProofResult:
    sm = ctx.base_sitemap
    try:
        count, bad, accepted = hook_equivalence(ctx.base, ctx.output, sm, cm)
    except EmuFault as exc:
        return ProofResult(EQUIV_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    d8, families = [], set()
    handoff = []
    for label, family, mutant in handoff_mutants(ctx.output, sm):
        try:
            _, mbad, _ = hook_equivalence(ctx.base, mutant, sm, cm, families=(family,))
            killed = bool(mbad)
        except EmuFault:
            killed = True
        handoff.append({"mutant": label, "killed": killed})
    if len(handoff) != 2:
        bad.append(("handoff self-test: an entry hook has no mov r3,lr mutant", [h["mutant"] for h in handoff]))
    bad += [("handoff mutant survived", r["mutant"]) for r in handoff if not r["killed"]]
    for label, family, mutant in replay_mutants(ctx.base, ctx.output, sm, dict(ctx.helper_exports)):
        try:
            _, mbad, _ = hook_equivalence(ctx.base, mutant, sm, cm, families=(family,))
            killed = bool(mbad)
        except EmuFault:
            killed = True
        d8.append({"mutant": label, "killed": killed})
        families.add(family)
    want = {fam for exp, (fam, _, _) in REPLAYING.items() if exp in ctx.helper_exports}
    if not want or families != want:
        bad.append(("D8 self-test: a replaying helper has no mutant", sorted(want - families)))
    bad += [("D8 mutant survived", r["mutant"]) for r in d8 if not r["killed"]]
    accepted_summary = sorted({a[2] + f" ({a[0]})" for a in accepted})
    return ProofResult(EQUIV_ID, not bad, {"cases": count, "modes": list(OTHER_MODES), "d8": d8,
                                           "handoff": handoff,
                                           "accepted_flag_differences": accepted_summary,
                                           "problems": [str(b) for b in bad[:24]]}, LIMIT)


GESTURE_CHECKS = ("sensor_enable in mode 4", "chip RUN in mode 4", "idle guard connected mode 4")


# Clause-level decisions of the gesture checks (test-quality-r3): each returns
# the violated clauses. ``_clause_self_test`` feeds every function synthetic
# observations that violate exactly ONE clause and requires exactly that clause
# back, so a deleted or weakened clause fails the proof even when the
# vendor-base control would still fire through another clause.
def _sensor_clauses(reached, balanced, calls, live) -> list[str]:
    out = []
    if reached != "return":
        out.append("not returned")
    if not balanced:
        out.append("stack unbalanced")
    if calls:
        out.append("calls out")
    if live:
        out.append("live writes")
    return out


def _chip_run_clauses(co, cb, stop_payload, balanced, r0_out, r0_base) -> list[str]:
    out = []
    if stop_payload is None or co != stop_payload:
        out.append("not the STOP payload")
    if co == cb:
        out.append("vendor RUN payload")
    if not balanced:
        out.append("stack unbalanced")
    if r0_out != r0_base:
        out.append("r0 differs")
    return out


def _idle_clauses(r0, flags, writes_out, writes_base) -> list[str]:
    out = []
    if r0 != 0:
        out.append("r0 not 0")
    if not flags & Z_FLAG:
        out.append("Z clear")
    if writes_out != writes_base:
        out.append("writes differ")
    return out


def _clause_self_test() -> list[tuple]:
    """Synthetic single-clause violations; returns the cases that misreport."""
    stop, vendor, other = [(0x7B, b"\x00")], [(0x7B, b"\x5a")], [(0x7B, b"\x11")]
    w1, w2 = ((1, 1),), ((1, 2),)            # (address, value): synthetic, only compared
    cases = [
        (_sensor_clauses, ("stop", True, (), ()), ["not returned"]),
        (_sensor_clauses, ("return", False, (), ()), ["stack unbalanced"]),
        (_sensor_clauses, ("return", True, ("call",), ()), ["calls out"]),
        (_sensor_clauses, ("return", True, (), w1), ["live writes"]),
        (_sensor_clauses, ("return", True, (), ()), []),
        (_chip_run_clauses, (other, vendor, stop, True, 0, 0), ["not the STOP payload"]),
        (_chip_run_clauses, ([(0x7B, b"\x01")], vendor, stop, True, 0, 0), ["not the STOP payload"]),
        (_chip_run_clauses, (stop, stop, stop, True, 0, 0), ["vendor RUN payload"]),
        (_chip_run_clauses, (stop, vendor, stop, False, 0, 0), ["stack unbalanced"]),
        (_chip_run_clauses, (stop, vendor, stop, True, 1, 0), ["r0 differs"]),
        (_chip_run_clauses, (stop, vendor, None, True, 0, 0), ["not the STOP payload"]),
        (_chip_run_clauses, (stop, vendor, stop, True, 0, 0), []),
        (_idle_clauses, (1, Z_FLAG, w1, w1), ["r0 not 0"]),
        (_idle_clauses, (0, 0, w1, w1), ["Z clear"]),
        (_idle_clauses, (0, Z_FLAG, w1, w2), ["writes differ"]),
        (_idle_clauses, (0, Z_FLAG, w1, w1), []),
    ]
    return [(fn.__name__, args, want, got) for fn, args, want in cases if (got := fn(*args)) != want]


def prove_gesture(ctx: EmuContext, cm) -> ProofResult:
    """E-GESTURE plus its negative control (test-quality-r2): the same checks
    run with the unmodified BASE as the "output" must fire for every gesture
    rule (the vendor sensor gate calls out in mode 4, its chip control writes
    RUN, its idle consumer returns the pending byte). A deleted or weakened
    check therefore fails the proof."""
    sm = ctx.base_sitemap
    try:
        bb, ob = Bench(ctx.base, sm), Bench(ctx.output, sm)
        bad, cases, stop_payload, run_payload = _gesture_problems(ctx.base, sm, cm, bb, ob)
        control, _, _, _ = _gesture_problems(ctx.base, sm, cm, bb, Bench(ctx.base, sm))
    except EmuFault as exc:
        return ProofResult(GESTURE_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    fired = {c[0] for c in control}
    silent = [c for c in GESTURE_CHECKS if c not in fired]
    if silent:
        bad.append(("E-GESTURE self-test: checks did not fire on the vendor base", silent))
    misreported = _clause_self_test()
    if misreported:
        bad.append(("E-GESTURE self-test: clause controls misreported", misreported[:8]))
    detail = {"cases": cases, "chip_stop_payload": [(hex(a), p.hex()) for a, p in stop_payload or []],
              "chip_run_payload_base": [(hex(a), p.hex()) for a, p in run_payload or []],
              "self_test_fired": sorted(fired & set(GESTURE_CHECKS)),
              "problems": [str(b) for b in bad[:24]]}
    return ProofResult(GESTURE_ID, not bad, detail, LIMIT)


def _gesture_problems(base: bytes, sm, cm, bb: "Bench", ob: "Bench"):
    """(problems, cases, base STOP payload, base RUN payload) of the gesture rules for output bench ``ob``."""
    s = sm.symbols
    bad, cases = [], 0
    for arg in SENSOR_ARGS:
        res, _chip = ob.run(s["sensor_enable"], mode=GESTURE, regs={**CANARY, "r0": arg})
        live = [w for w in res.writes if not (STACK_FLOOR <= w[0] < STACK_TOP)]
        cases += 1
        why = _sensor_clauses(res.reached, res.balanced, res.calls, live)
        if why:
            bad.append(("sensor_enable in mode 4", hex(arg), why, res.reached, [c.name for c in res.calls],
                        live[:4]))
    sp_ = spans(base, sm, cm)
    stop_payload, run_payload = None, None
    for op in CHIP_OPS:
        regs = {**CANARY, "r0": op}
        rb, cb = bb.run(s["chip_control"], mode=GESTURE, regs=regs)
        ro, co = ob.run(s["chip_control"], mode=GESTURE, regs=regs)
        cases += 1
        if op == CHIP_STOP_OP:
            stop_payload = cb
        if op == CHIP_RUN_OP:
            run_payload = cb
            why = _chip_run_clauses(co, cb, stop_payload, ro.balanced, ro.regs["r0"], rb.regs["r0"])
            if why:
                bad.append(("chip RUN in mode 4", why, [(hex(a), p.hex()) for a, p in co]))
        else:
            fields, bits = _diff(bb.observe(rb, cb, regs=("r0", "sp")), ob.observe(ro, co, regs=("r0", "sp")))
            if fields or (bits and not _flags_ok(base, sp_["chip_control"], bits, {})):
                bad.append(("chip op in mode 4 differs from base", op, fields, bits))
    for link in LINKS:
        for pending in PENDING:
            kw = dict(mode=GESTURE, link=link, pending=pending,
                      regs={**CANARY, "r4": s["accel_driver_base_ram"]}, stop_at=s["idle_site"] + 4)
            rb, _ = bb.run(s["idle_site"], **kw)
            ro, _ = ob.run(s["idle_site"], **kw)
            cases += 1
            if link == CONNECTED:
                why = _idle_clauses(ro.regs["r0"], ro.flags, ro.writes, rb.writes)
                if why:
                    bad.append(("idle guard connected mode 4", pending, why, hex(ro.regs["r0"]), ro.flags))
            elif (ro.regs["r0"], ro.flags & NZ) != (rb.regs["r0"], rb.flags & NZ):
                bad.append(("idle guard unconnected mode 4", link, pending))
    return bad, cases, stop_payload, run_payload


def prove_disconnect(ctx: EmuContext, cm) -> ProofResult:
    sm = ctx.base_sitemap
    s = sm.symbols
    bad = []
    created: list = []
    try:
        m = Machine(ctx.output)

        def record_create(machine: Machine, call: Call) -> int:
            created.append(call.args[0])
            if machine.u32(call.args[0]) == 0:
                machine.write(call.args[0], (0xA1A1A1A0).to_bytes(4, "little"))
            return 0

        for name in a1_mod.STUBS:
            m.stub(s[name], name, record_create if name == "timer_create" else None)
        m.stub(s["disc_cleanup"], "disc_cleanup", ret=STUB_RETURN)
        m.write(SCRATCH, a1_mod.packet(0x04))
        r = m.run(s["a1_handler"], regs={"r0": SCRATCH})
        if r.reached != "return" or not r.balanced or len(created) != 1:
            bad.append(("A1 04 before disconnect", r.reached, [hex(x) for x in created]))
        m.write(s["link_state_ram"], bytes([CONNECTED]))
        res = m.run(s["disc_hook"], regs=dict(CANARY), stop_at=s["disc_hook"] + 4)
        names = [c.name for c in res.calls]
        stops = [c.args[0] for c in res.calls if c.name == "timer_stop_delete"]
        if names != ["disc_cleanup", "timer_stop_delete"]:
            bad.append(("disconnect call order", names))
        if not created or stops != created[-1:]:
            bad.append(("timer_stop_delete slot differs from the timer_create slot",
                        [hex(x) for x in stops], [hex(x) for x in created]))
        state_lo, state_hi = s["state_base_ram"], s["state_base_ram"] + a1_mod.STATE_SPAN
        state_writes = sorted({a for a, _, _ in res.writes if state_lo <= a < state_hi})
        want = sorted({s["mode_byte_ram"]} | ({s["active_byte_ram"]} if sm.layout == "B" else set()))
        if state_writes != want or m.u8(s["mode_byte_ram"]) != 0 or \
                (sm.layout == "B" and m.u8(s["active_byte_ram"]) != 0):
            bad.append(("state after disconnect", [hex(a) for a in state_writes], [hex(a) for a in want]))
        sp_ = spans(ctx.base, sm, cm)
        bb, ob = Bench(ctx.base, sm), Bench(ctx.output, sm)
        _, other, _ = _equiv_family(ctx.base, bb, ob, sp_["disc_hook"], "disc_hook", {})
        bad += other
    except EmuFault as exc:
        return ProofResult(DISCONNECT_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    return ProofResult(DISCONNECT_ID, not bad, {"timer_create_slots": [hex(x) for x in created],
                                                "problems": [str(b) for b in bad[:16]]}, LIMIT)
