"""E-IDLE-HOLD: the accelerometer idle machine does not take its low-power path while
Gesture is active and connected (docs/UNIFIED_ADAPTER_PHASE2.md 7.2).

Required by the STK8321 driver (``drivers.stk8321.DRIVER.emu_proofs``) for every
profile whose features call the driver's hooks. Every address is a located
``SiteMap`` symbol; no offsets live here.

The run is the enclosing function of ``idle_site`` (the accelerometer idle
state machine), driven in two steps on ONE machine:

1. its straight-line prologue (entry up to the first flow instruction), which
   pushes the frame and loads its working registers. The prologue must contain
   exactly one ``ldr r4, =accel_driver_base_ram`` (the located symbol) and end
   with ``r4`` inside the 256-byte driver block from it (on every archived
   RT02CR base it is ``+ 0x30``); otherwise the proof fails;
2. from ``idle_site`` with exactly those registers and that stack, to the
   function's return. Every BL callee inside the function is a recording
   boundary (located function entries; ROM calls are trapped by the harness).

The idle-request byte is ``[r4 + 6]`` with the prologue's real ``r4`` (the byte
the idle guard's replayed ``ldrb r0,[r4,#6]`` reads; ``emu.hooks.IDLE_REQUEST_OFFSET``).
(E-GESTURE starts AT ``idle_site`` with ``r4 = accel_driver_base_ram`` and is
consistent with itself; this proof uses the value the function really loads.)
An observation is: how the run ended, the final ``sp`` (must equal the stack
top: the frame was popped), ``r4``..``r11``, every RAM write outside the
emulated stack, and every boundary call (name and the arguments its entry block
reads; ``r0``/``r1`` for ROM calls).

Rules:

(a) output with mode 4, link 2 (connected) and pending 1 or 255 equals the
    base with pending 0, and output pending 0 equals base pending 0;
(b) negative control: base with pending 1 differs from base with pending 0
    (else the proof is vacuous and FAILS);
(c) for mode != 4 or link != 2, output equals base for every pending value;
(d) mutant: the output with the idle-site bytes restored to the base's makes
    rule (a) fail (else the proof cannot see the hook and FAILS).

Limits: this shows what application code asks for with the modelled state; it
does NOT show that the STK8321 delivers fresh samples, how often the idle
machine runs, or anything about a ring (physical gate). Callees are
boundaries: their own behaviour is not modelled.
"""
from __future__ import annotations

from whip.fwadapter import thumb
from whip.fwadapter.contracts import EmuContext, ProofResult
from whip.fwadapter.emu import register_runner
from whip.fwadapter.emu.harness import LIMITS, STACK_TOP, EmuFault, Machine

PROOF_ID = "E-IDLE-HOLD"
GESTURE = 4
CONNECTED = 2
OTHER_MODES = (0, 1, 3, 5, 255)
LINKS = (0, CONNECTED, 3)
PENDING = (0, 1, 255)
HOLD_PENDING = (1, 255)
STUB_RETURN = 0x5EED            # nonzero: a boundary "succeeded", so the vendor path runs to its writes
CANARY = {f"r{i}": 0xC0DE0000 | i for i in range(13)}
STRUCT_WINDOW = 0x100           # r4 = located base + a small struct offset (layouts A/B: + 0x30)
PRESERVED = ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11")
FLOW_KINDS = frozenset({"b", "bcc", "bx", "bl", "pop_pc", "mov_pc", "udf", "invalid"})
LIMIT = ("idle state machine from idle_site to its return; callees are recording boundaries; "
         "does not show fresh STK8321 samples (physical gate). " + LIMITS)


def _idle_request_offset() -> int:
    from whip.fwadapter.emu.hooks import IDLE_REQUEST_OFFSET
    return IDLE_REQUEST_OFFSET


def prologue_end(cm, fn: int) -> int:
    """First flow instruction of ``fn`` in address order (the straight-line prologue ends there)."""
    for off in sorted(cm.functions[fn]):
        if cm.insns[off].kind in FLOW_KINDS:
            return off
    raise EmuFault("idle-prologue-without-flow", fn=hex(fn))


def callees(cm, fn: int) -> tuple[int, ...]:
    """Located flash function entries called by BL from ``fn`` (ROM targets are trapped instead)."""
    out = set()
    for off in cm.functions[fn]:
        ins = cm.insns[off]
        if ins.kind == "bl" and ins.target is not None and ins.target >= 0 and cm.is_entry(ins.target):
            out.add(ins.target)
    return tuple(sorted(out))


class IdleBench:
    """One machine per image, boundaries from the BASE function, RAM restored before every run."""

    def __init__(self, data: bytes, sm, base_cm):
        from whip.fwadapter.emu.hooks import entry_arg_regs
        self.sm = sm
        s = sm.symbols
        self.idle = s["idle_site"]
        self.fn = base_cm.enclosing(self.idle)
        if self.fn is None:
            raise EmuFault("idle-site-outside-a-function", idle=hex(self.idle))
        self.pro_end = prologue_end(base_cm, self.fn)
        if not self.fn < self.pro_end <= self.idle:
            raise EmuFault("idle-site-inside-the-prologue", idle=hex(self.idle), prologue_end=hex(self.pro_end))
        loads = [o for o in sorted(base_cm.functions[self.fn]) if self.fn <= o < self.pro_end
                 and (lit := thumb.ldr_literal(base_cm.data, o)) is not None and lit[0] == 4
                 and lit[2] == s["accel_driver_base_ram"]]
        if len(loads) != 1:
            raise EmuFault("idle-prologue-base-load", loads=[hex(o) for o in loads])
        self.m = Machine(data)
        self.args = {}
        for t in callees(base_cm, self.fn):
            name = f"callee:{t:#x}"
            self.m.stub(t, name, ret=STUB_RETURN)
            self.args[name] = sorted(entry_arg_regs(data, sm.bias, t) | {0})
        self.ram = self.m.snapshot()
        self.stack_floor = STACK_TOP - 0x1000

    def observe(self, *, mode: int, link: int, pending: int) -> tuple:
        s, m = self.sm.symbols, self.m
        m.restore(self.ram)
        m.write(s["mode_byte_ram"], bytes([mode]))
        if self.sm.layout == "B":
            m.write(s["active_byte_ram"], bytes([1 if mode else 0]))
        m.write(s["link_state_ram"], bytes([link]))
        pro = m.run(self.fn, regs=dict(CANARY), stop_at=self.pro_end)
        r4 = pro.regs["r4"]
        if not 0 <= r4 - s["accel_driver_base_ram"] < STRUCT_WINDOW:
            raise EmuFault("idle-prologue-r4", r4=hex(r4), base=hex(s["accel_driver_base_ram"]))
        m.write(r4 + _idle_request_offset(), bytes([pending]))
        regs = {f"r{i}": pro.regs[f"r{i}"] for i in range(13)}
        res = m.run(self.idle, regs=regs, sp=pro.regs["sp"])
        writes = tuple(w for w in res.writes if not (self.stack_floor <= w[0] < STACK_TOP))
        calls = tuple((c.name, tuple(c.args[i] for i in (self.args.get(c.name) or (0, 1)))) for c in res.calls)
        return (res.reached, res.regs["sp"] == STACK_TOP, tuple(res.regs[r] for r in PRESERVED), writes, calls)


def _hold_problems(bb: IdleBench, ob: IdleBench) -> list:
    """Rule (a): connected Gesture holds the vendor's no-request path for every pending value."""
    bad = []
    want = bb.observe(mode=GESTURE, link=CONNECTED, pending=0)
    for p in (0,) + HOLD_PENDING:
        got = ob.observe(mode=GESTURE, link=CONNECTED, pending=p)
        if got != want:
            bad.append(("hold: mode 4 connected differs from base pending 0", p))
    return bad


def check(base: bytes, output: bytes, sm, cm) -> tuple[bool, dict]:
    """(passed, detail) of rules (a)..(d) for ``output`` against ``base``."""
    bad, cases = [], 0
    bb, ob = IdleBench(base, sm, cm), IdleBench(output, sm, cm)
    hold = _hold_problems(bb, ob)
    bad += hold
    cases += 1 + len(HOLD_PENDING) + 1
    p0 = bb.observe(mode=GESTURE, link=CONNECTED, pending=0)
    p1 = bb.observe(mode=GESTURE, link=CONNECTED, pending=1)
    control_fired = p0 != p1
    if not control_fired:
        bad.append(("negative control: base pending 1 equals base pending 0 (vacuous)",))
    for mode in OTHER_MODES + (GESTURE,):
        for link in LINKS:
            if mode == GESTURE and link == CONNECTED:
                continue
            for p in PENDING:
                cases += 1
                if ob.observe(mode=mode, link=link, pending=p) != bb.observe(mode=mode, link=link, pending=p):
                    bad.append(("output differs from base outside connected Gesture", mode, link, p))
    idle = sm.symbols["idle_site"]
    mutant = bytearray(output)
    mutant[idle:idle + 4] = base[idle:idle + 4]
    mutant_killed = bool(_hold_problems(bb, IdleBench(bytes(mutant), sm, cm)))
    if output[idle:idle + 4] == base[idle:idle + 4]:
        mutant_killed = False
    if not mutant_killed:
        bad.append(("mutant: idle-site hook removed and rule (a) still holds",))
    detail = {"cases": cases, "function": hex(bb.fn), "prologue_end": hex(bb.pro_end),
              "boundaries": sorted(bb.args), "negative_control_fired": control_fired,
              "mutant_killed": mutant_killed, "problems": [str(b) for b in bad[:24]]}
    return not bad, detail


def prove(ctx: EmuContext, cm) -> ProofResult:
    try:
        ok, detail = check(ctx.base, ctx.output, ctx.base_sitemap, cm)
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    return ProofResult(PROOF_ID, ok, detail, LIMIT)


register_runner(PROOF_ID, prove)
