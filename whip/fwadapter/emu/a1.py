"""E-A1: the raw-mode command path ``A1 04``, ``A1 04``, ``A1 05``, ``A1 02`` (design 8.2, F7).

The located A1 handler is driven from its entry, in ONE persistent machine,
with a 16-byte packet in RAM. Boundaries (all located SiteMap entries, never
constants): ``owner_release``, ``owner_request``, ``accel_wake`` (running past
it reaches an uninitialised RAM function pointer), ``timer_create``,
``timer_stop_delete``, ``producer`` (the one-shot call) and ``notify_enqueue``
(the reply). Everything else executes.

Asserted on the output:

* every A1 run returns to its caller with a balanced stack;
* ``A1 04`` writes the state block only at the located layout addresses (mode
  byte; on layout B also the active byte), leaves mode 4 (layout B active 1),
  and passes ``timer_slot_ram`` and the producer to ``timer_create`` with the
  period ``4 << shift`` (shift decoded from the located raw-timer window);
  the immediate byte itself is 4;
* ``A1 05`` clears the mode byte (layout B: both bytes) and passes the SAME slot
  to ``timer_stop_delete``;
* ``stk_core``: mode 4 is stored BEFORE the ``accel_wake`` boundary,
  ``owner_release(0xFFFF)`` precedes it and ``owner_request`` is never called;
* no reply is the refusal ``A1 FF``.

Negative controls run inside the proof (test-quality-r2): with the handler's
charging check stubbed to 1 the output must reply ``A1 FF`` and the refusal
check must fire; for ``stk_core`` the three ordering checks must fire on the
unmodified base (which requests the optical owner and never wakes the
accelerometer). A deleted or weakened check therefore fails E-A1.

Limits: callees are boundaries, so this is what the handler asks for (stores,
timer arguments, calls), not that a timer fires at 25 Hz or that motion is fresh.
"""
from __future__ import annotations

from whip.fwadapter import thumb
from whip.fwadapter.contracts import EmuContext, ProofResult
from whip.fwadapter.emu.harness import LIMITS, SCRATCH, Call, EmuFault, Machine

PROOF_ID = "E-A1"
SEQUENCE = (0x04, 0x04, 0x05, 0x02)
A1 = 0xA1
REFUSED = 0xFF
GESTURE_MODE = 4
RATE_IMMEDIATE = 4                    # 25 Hz on the measured lineage (period = imm * 10 ms delivered)
OWNER_ALL = 0xFFFF
STATE_SPAN = 0x10                     # state block [state_base, state_base + 0x10) precedes the timer slot
LIMIT = "A1 command path with located callees as boundaries; " + LIMITS
LEASE_ONLY_RECIPES = frozenset({"lis2dw12_core"})   # E4: repeated A1 04 renews a lease only
LIS_LEASE_OFFSET = 4                                # lease byte of the LIS2DW12 session's raw state
STUBS = ("owner_release", "owner_request", "accel_wake", "timer_create", "timer_stop_delete",
         "producer", "notify_enqueue")


def packet(sub: int) -> bytes:
    body = bytes([A1, sub]) + bytes(13)
    return body + bytes([sum(body) & 0xFF])


def charging_check(data: bytes, sitemap) -> int:
    """File offset of the function the A1 handler calls first (the charging
    check whose nonzero result makes the handler reply ``A1 FF``): the first
    ``<bl>`` of the catalogue's ``a1_handler`` anchor."""
    from whip.fwadapter import sigdsl
    from whip.fwadapter import signatures as S
    sig = sigdsl.compile(S.ANCHORS["a1_handler"].text)
    first = next(i for i in range(0, len(sig) - 3, 2) if sig.mask[i:i + 4] == bytes.fromhex("00f800d0"))
    return thumb.bl_target(data, sitemap.symbols["a1_handler"] + first)


def drive(data: bytes, sitemap, sequence=SEQUENCE, *, charging: bool = False) -> list[dict]:
    """Run the handler for each sub-command; one record per packet. Raises EmuFault.

    ``charging=True`` stubs the handler's charging check to return 1: the
    handler must then refuse every command with ``A1 FF`` (negative control).
    """
    s = sitemap.symbols
    m = Machine(data)
    if charging:
        m.stub(charging_check(data, sitemap), "charging_check", ret=1)
    mode_addr = s["mode_byte_ram"]
    marks: dict = {}

    def recorder(name):
        def handler(machine: Machine, call: Call) -> int:
            if name == "accel_wake":
                marks.setdefault("mode_at_wake", []).append(machine.u8(mode_addr))
            if name == "notify_enqueue":
                marks.setdefault("replies", []).append(machine.read(call.args[0], 16))
            if name == "timer_create":
                handle = machine.u32(call.args[0])
                if handle == 0:
                    machine.write(call.args[0], (0xA1A1A1A0).to_bytes(4, "little"))
            return 0
        return handler

    for name in STUBS:
        m.stub(s[name], name, recorder(name))
    out = []
    for sub in sequence:
        marks.clear()
        m.write(SCRATCH, packet(sub))
        res = m.run(s["a1_handler"], regs={"r0": SCRATCH})
        if res.reached != "return" or not res.balanced:
            raise EmuFault("a1-not-balanced", sub=sub, sp=hex(res.regs["sp"]))
        out.append({
            "sub": sub, "calls": [(c.name, tuple(c.args)) for c in res.calls],
            "writes": [w for w in res.writes if s["state_base_ram"] <= w[0] < s["state_base_ram"] + STATE_SPAN],
            "mode": m.u8(mode_addr), "active": m.u8(s["state_base_ram"]),
            "mode_at_wake": list(marks.get("mode_at_wake", [])),
            "replies": [r.hex() for r in marks.get("replies", [])],
        })
    return out


def _period(data: bytes, sitemap) -> tuple[int, int]:
    imm = sitemap.symbols["raw_timer_imm"]
    shift = (thumb.hw(data, imm + 4) >> 6) & 0x1F       # lsls r2,r2,#shift (fixed by the raw-timer shape)
    return data[imm], shift


def check(output: bytes, sitemap, recipe: str, runs: list[dict]) -> list:
    s, bad = sitemap.symbols, []
    imm, shift = _period(output, sitemap)
    if imm != RATE_IMMEDIATE:
        bad.append(("rate immediate", imm))
    allowed = {s["mode_byte_ram"]} | ({s["active_byte_ram"]} if sitemap.layout == "B" else set())
    # Phase 2 (E4): the LIS2DW12 session renews a lease on a repeated A1 04
    # (lease byte = state base + LIS_LEASE_OFFSET) instead of re-creating the timer.
    lease_only = recipe in LEASE_ONLY_RECIPES
    if lease_only:
        allowed = allowed | {s["state_base_ram"] + LIS_LEASE_OFFSET}
    slot, producer = s["timer_slot_ram"], (s["producer"] + sitemap.bias) | 1
    created_slots = []
    in_gesture = False
    for r in runs:
        names = [n for n, _ in r["calls"]]
        renew, in_gesture = lease_only and r["sub"] == 0x04 and in_gesture, \
            r["mode"] == GESTURE_MODE and (sitemap.layout != "B" or r["active"] == 1)
        if any(rep[:4] == f"{A1:02x}{REFUSED:02x}" for rep in r["replies"]):
            bad.append((r["sub"], "refused with A1 FF"))
        stray = sorted({hex(a) for a, _, _ in r["writes"]} - {hex(a) for a in allowed})
        if stray:
            bad.append((r["sub"], "state writes outside the located layout", stray))
        if renew:
            # repeated A1 04 while Gesture is active: no call at all, only the lease byte cleared
            lease_writes = [(a, v) for a, _, v in r["writes"]]
            if r["calls"] or lease_writes != [(s["state_base_ram"] + LIS_LEASE_OFFSET, 0)]:
                bad.append((r["sub"], "repeated A1 04 is not lease-only", names, lease_writes))
            if r["mode"] != GESTURE_MODE or (sitemap.layout == "B" and r["active"] != 1):
                bad.append((r["sub"], "state after A1 04", r["mode"], r["active"]))
        elif r["sub"] == 0x04:
            creates = [a for n, a in r["calls"] if n == "timer_create"]
            if len(creates) != 1 or creates[0][0] != slot or creates[0][1] != producer \
                    or creates[0][2] != RATE_IMMEDIATE << shift:
                bad.append((r["sub"], "timer_create arguments", [tuple(map(hex, a)) for a in creates]))
            created_slots += [a[0] for a in creates]
            if r["mode"] != GESTURE_MODE or (sitemap.layout == "B" and r["active"] != 1):
                bad.append((r["sub"], "state after A1 04", r["mode"], r["active"]))
            if recipe == "stk_core":
                if "owner_request" in names:
                    bad.append((r["sub"], "owner_request still called"))
                if r["mode_at_wake"] != [GESTURE_MODE]:
                    bad.append((r["sub"], "mode before accel_wake", r["mode_at_wake"]))
                rel = [i for i, (n, a) in enumerate(r["calls"]) if n == "owner_release" and a[0] == OWNER_ALL]
                wake = names.index("accel_wake") if "accel_wake" in names else -1
                if not rel or wake < rel[0]:
                    bad.append((r["sub"], "owner_release(0xFFFF) must precede accel_wake"))
        elif r["sub"] == 0x05:
            stops = [a for n, a in r["calls"] if n == "timer_stop_delete"]
            if len(stops) != 1 or stops[0][0] != slot or (created_slots and stops[0][0] != created_slots[-1]):
                bad.append((r["sub"], "timer_stop_delete argument", [tuple(map(hex, a)) for a in stops]))
            if r["mode"] != 0 or (sitemap.layout == "B" and r["active"] != 0):
                bad.append((r["sub"], "state after A1 05", r["mode"], r["active"]))
        elif r["sub"] == 0x02 and r["mode"] != 0:
            bad.append((r["sub"], "mode after A1 02", r["mode"]))
    return bad


def _summary(runs: list[dict]) -> list[dict]:
    return [{"sub": f"{r['sub']:02x}", "calls": [(n, [hex(x) for x in a[:3]]) for n, a in r["calls"]],
             "state_writes": [(hex(a), n, hex(v)) for a, n, v in r["writes"]],
             "mode": r["mode"], "active": r["active"], "mode_at_wake": r["mode_at_wake"],
             "replies": r["replies"]} for r in runs]


# Checks of ``check`` that the in-proof negative controls must see fire
# (test-quality-r2): a check that is deleted or weakened then fails the proof.
REFUSAL_CHECK = "refused with A1 FF"
STK_ORDER_CHECKS = ("owner_request still called", "mode before accel_wake",
                    "owner_release(0xFFFF) must precede accel_wake")


def _fired(problems) -> set[str]:
    return {p[1] for p in problems if len(p) > 1 and isinstance(p[1], str)}


def self_test(ctx: EmuContext, base_runs) -> list:
    """Negative controls: the refusal check on a charging run of the OUTPUT,
    and (stk_core) the ordering checks on the unmodified BASE, must fire."""
    sm = ctx.base_sitemap
    bad = []
    refused = check(ctx.output, sm, ctx.recipe, drive(ctx.output, sm, charging=True))
    if REFUSAL_CHECK not in _fired(refused):
        bad.append(("E-A1 self-test: the A1 FF refusal check did not fire on a charging run",))
    if ctx.recipe == "stk_core":
        missing = [c for c in STK_ORDER_CHECKS if c not in _fired(check(ctx.base, sm, ctx.recipe, base_runs))]
        if missing:
            bad.append(("E-A1 self-test: checks did not fire on the vendor base", missing))
    return bad


def prove(ctx: EmuContext) -> ProofResult:
    sm = ctx.base_sitemap
    try:
        base_runs = drive(ctx.base, sm)
        out_runs = drive(ctx.output, sm)
        controls = self_test(ctx, base_runs)
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    bad = check(ctx.output, sm, ctx.recipe, out_runs) + controls
    base_imm, shift = _period(ctx.base, sm)
    detail = {"layout": sm.layout, "timer_slot": hex(sm.symbols["timer_slot_ram"]),
              "base_period": base_imm << shift, "output_period": _period(ctx.output, sm)[0] << shift,
              "output": _summary(out_runs), "base": _summary(base_runs), "problems": bad}
    return ProofResult(PROOF_ID, not bad, detail, LIMIT)


def check_vendor(data: bytes, sitemap, runs: list[dict]) -> list:
    """Vendor semantics of the located layout (F7): what onboarding expects before any edit."""
    s, bad = sitemap.symbols, []
    imm, shift = _period(data, sitemap)
    slot, producer = s["timer_slot_ram"], (s["producer"] + sitemap.bias) | 1
    allowed = {s["mode_byte_ram"]} | ({s["active_byte_ram"]} if sitemap.layout == "B" else set())
    for r in runs:
        stray = sorted({hex(a) for a, _, _ in r["writes"]} - {hex(a) for a in allowed})
        if stray:
            bad.append((r["sub"], "state writes outside the located layout", stray))
        if r["sub"] == 0x04:
            creates = [a for n, a in r["calls"] if n == "timer_create"]
            if [a[:3] for a in creates] != [(slot, producer, imm << shift)]:
                bad.append((r["sub"], "timer_create arguments", [tuple(map(hex, a)) for a in creates]))
            if r["mode"] != GESTURE_MODE or (sitemap.layout == "B" and r["active"] != 1):
                bad.append((r["sub"], "state after A1 04", r["mode"], r["active"]))
        if r["sub"] == 0x05:
            stops = [a[0] for n, a in r["calls"] if n == "timer_stop_delete"]
            if stops != [slot] or r["mode"] != 0:
                bad.append((r["sub"], "A1 05", [hex(x) for x in stops], r["mode"]))
    return bad


def prove_vendor(data: bytes, sitemap) -> ProofResult:
    """E-A1 on an unmodified image (onboarding COMPARED state)."""
    try:
        runs = drive(data, sitemap)
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"image": "vendor", "fault": exc.reason, **exc.detail}, LIMIT)
    bad = check_vendor(data, sitemap, runs)
    imm, shift = _period(data, sitemap)
    return ProofResult(PROOF_ID, not bad, {"image": "vendor", "period": imm << shift, "layout": sitemap.layout,
                                           "runs": _summary(runs), "problems": bad}, LIMIT)
