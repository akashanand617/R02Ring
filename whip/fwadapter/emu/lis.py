"""E-LIS: the LIS2DW12 Gesture session's helpers and hooks under emulation (phase 2, 7.3; E4).

Port of ``tests/test_fwrt12col_unified.py::_HelperHarness`` to LOCATED symbols
(SiteMap plus the LIS2DW12 driver's ``DriverSites``, passed in
``EmuContext.driver_symbols``) and the plan's helper exports; no offset lives
here. Every stock callee is a recording boundary in ``harness.Machine``:
``lis_write`` (records register, value), ``producer``, ``owner_release``,
``owner_request``, ``timer_stop_delete``, ``disc_cleanup`` (clobbers r0..r3),
``motion_state_set`` (reads the 3-byte request; returns 0 when the modelled
motion mode changes), ``motion_release`` and ``timer_create``.

Cases (raw state block ``S = state_base_ram``: active S+0, mode S+1, lease S+4):

* configuration helper, every mode 0..255: mode 4 writes exactly
  WAKE_UP_THS 0x01, CTRL6 0x10, CTRL1 g (g in {0x61, 0x51}); any other mode
  writes exactly CTRL1 0x32 (tail call); no other call;
* the located LIS2DW12 register block run from ``lis_branch`` to ``x48_end``
  in base and output: with mode 0 the write sequences are equal; with mode 4
  the base's CTRL1 0x32 write is replaced by exactly the three Gesture writes;
* first ``A1 04`` (raw_start_config with r6 = 0, r7 = S): the three Gesture
  writes, then ``producer(0)``; lease byte cleared; r4..r11 and sp preserved;
* the A1 04 gate driven from ``arm04`` (r6 = 0, r7 = S): active 1 + mode 4
  stops at ``a1_handler_exit`` with NO call and only the lease byte cleared;
  every other (active, mode) stops at ``raw_timer_path`` after exactly
  ``owner_release``, ``owner_request(0x40)`` with active 1, mode 4;
* ``A1 05`` restore (r0 = ``timer_slot_ram``): ``owner_release(0x40)``,
  ``timer_stop_delete(slot)``, CTRL1 0x32, CTRL6 0x50, WAKE_UP_THS 0x41, the
  3B setter with {mode 0, sensitivity 1, arg 0}, ``motion_release(1)``; S+0..S+4
  cleared;
* disconnect, every mode 0..255: ``disc_cleanup`` first; mode 4 then runs the
  same restore with the located timer slot; any other mode makes no other call
  and writes no state byte (equal to the base's single cleanup call);
* lease: 249 ticks make no call and count S+4; the 250th runs the restore.

In-proof negative controls (each must make its case FAIL, else the proof is
vacuous and fails): restore WAKE_UP_THS 0x41 -> 0x40; the gate's lease clear
removed; the configuration's ``cmp r0,#4`` -> ``#5``; the lease limit 250 -> 251.

Limits: callees are boundaries and RAM starts from the image's reset copy;
this is what application code asks of the LIS2DW12 driver, not whether the
sensor delivers fresh samples, how Health resumes, or battery cost.
"""
from __future__ import annotations

from whip.fwadapter.contracts import EmuContext, ProofResult
from whip.fwadapter.emu.harness import LIMITS, STACK_TOP, Call, EmuFault, Machine

PROOF_ID = "E-LIS"
GESTURE = 4
LEASE_TICKS = 250
GESTURE_CTRL1 = (0x61, 0x51)
CTRL1, CTRL6, WAKE = 0x20, 0x25, 0x34
STOCK_WRITES = [(CTRL1, 0x32), (CTRL6, 0x50), (WAKE, 0x41)]
OWNER_RAW = 0x40
EXPORTS = ("lis2dw12_gesture_config", "raw_start_config", "restore_stock", "disconnect_restore", "lease_tick",
           "raw_first_entry")
STUBS = ("lis_write", "producer", "owner_release", "owner_request", "timer_stop_delete", "disc_cleanup",
         "motion_state_set", "motion_release", "timer_create")
CANARY = {f"r{i}": 0x41410000 + i for i in (4, 5, 8, 9, 10, 11)}
LIMIT = ("LIS2DW12 helpers and hooks with located callees as boundaries; " + LIMITS)


class Bench:
    """One machine over an image with every LIS-session callee a recording stub."""

    def __init__(self, data: bytes, syms):
        self.m = Machine(data)
        self.s = syms
        self.motion = 3

        def motion_set(machine: Machine, call: Call) -> int:
            req = machine.read(call.args[0], 3)
            changed = req[0] != self.motion
            self.motion = req[0]
            return 0 if changed else 1

        def clobber(machine: Machine, call: Call) -> int:
            for r in ("r1", "r2", "r3"):
                machine.set_reg(r, 0xDEAD0000 | int(r[1]))
            return 0xDEAD0000

        handlers = {"motion_state_set": motion_set, "disc_cleanup": clobber}
        for name in STUBS:
            self.m.stub(syms[name], name, handlers.get(name), ret=1 if name == "lis_write" else 0)

    def state(self, b: bytes) -> None:
        self.m.write(self.s["state_base_ram"], b)

    def read_state(self) -> bytes:
        return self.m.read(self.s["state_base_ram"], 5)

    def run(self, entry: int, *, regs=None, stop_at=None, a1=False):
        r = dict(CANARY)
        if a1:
            r.update(r6=0, r7=self.s["state_base_ram"])
        r.update(regs or {})
        res = self.m.run(entry, regs=r, stop_at=stop_at)
        bad = []
        if stop_at is None:
            if not res.balanced:
                bad.append("stack not balanced")
            kept = {k: res.regs[k] for k in CANARY} | ({"r6": res.regs["r6"], "r7": res.regs["r7"]} if a1 else {})
            want = dict(CANARY) | ({"r6": 0, "r7": self.s["state_base_ram"]} if a1 else {})
            if kept != want:
                bad.append(("callee-saved registers changed", sorted(k for k in want if kept[k] != want[k])))
        return res, bad


def calls(res) -> list[tuple]:
    out = []
    for c in res.calls:
        if c.name == "lis_write":
            out.append(("write", c.args[0] & 0xFF, c.args[1] & 0xFF))
        elif c.name in ("producer", "owner_release", "owner_request", "timer_stop_delete", "motion_release"):
            out.append((c.name, c.args[0]))
        else:
            out.append((c.name,))
    return out


def _gesture_writes(cs) -> int | None:
    """The Gesture CTRL1 when ``cs`` begins with exactly the three Gesture writes, else None."""
    if len(cs) >= 3 and cs[0] == ("write", WAKE, 0x01) and cs[1] == ("write", CTRL6, 0x10) \
            and cs[2][:2] == ("write", CTRL1) and cs[2][2] in GESTURE_CTRL1:
        return cs[2][2]
    return None


def _restore_ok(cs, slot) -> bool:
    return cs == [("owner_release", OWNER_RAW), ("timer_stop_delete", slot)] \
        + [("write", r, v) for r, v in STOCK_WRITES] + [("motion_state_set",), ("motion_release", 1)]


# ------------------------------------------------------------------ cases --
def case_config(b: Bench, x) -> list:
    bad, seen = [], set()
    for mode in range(256):
        b.state(bytes([0xA5, mode, 0, 0, 0xE7]))
        res, rb = b.run(x["lis2dw12_gesture_config"])
        cs = calls(res)
        if mode == GESTURE:
            g = _gesture_writes(cs)
            seen.add(g)
            ok = g is not None and len(cs) == 3
        else:
            ok = cs == [("write", CTRL1, 0x32)]
        if not ok or rb:
            bad.append(("config", mode, cs, rb))
            break
    return bad, seen


def case_first_entry(b: Bench, x) -> list:
    b.state(bytes([0xA5, GESTURE, 0, 0, 0xE7]))
    res, rb = b.run(x["raw_start_config"], a1=True)
    cs = calls(res)
    ok = _gesture_writes(cs) is not None and cs[3:] == [("producer", 0)] and b.read_state()[4] == 0
    return [] if ok and not rb else [("first A1 04", cs, b.read_state().hex(), rb)]


def case_gate(b: Bench, gate: int, exit_: int, path: int) -> list:
    bad = []
    b.state(bytes([1, GESTURE, 0, 0, LEASE_TICKS - 1]))
    try:
        res, _ = b.run(gate, a1=True, stop_at=exit_)
        if calls(res) != [] or b.read_state() != bytes([1, GESTURE, 0, 0, 0]):
            bad.append(("repeated A1 04 is not lease-only", calls(res), b.read_state().hex()))
    except EmuFault as exc:
        bad.append(("repeated A1 04 did not reach a1_handler_exit", exc.reason))
    for active, mode in ((0, GESTURE), (1, 0), (0, 0), (1, 5)):
        b.state(bytes([active, mode, 0, 0, 0xA5]))
        try:
            res, _ = b.run(gate, a1=True, stop_at=path)
            cs = calls(res)
            if [c[0] for c in cs] != ["owner_release", "owner_request"] or cs[1][1] != OWNER_RAW \
                    or b.read_state() != bytes([1, GESTURE, 0, 0, 0xA5]):
                bad.append(("first A1 04 gate", active, mode, cs, b.read_state().hex()))
        except EmuFault as exc:
            bad.append(("first A1 04 did not reach raw_timer_path", active, mode, exc.reason))
    return bad


def case_restore(b: Bench, x, slot: int) -> list:
    b.motion = 3
    b.state(bytes([1, GESTURE, 0, 0, 0x33]))
    res, rb = b.run(x["restore_stock"], regs={"r0": slot})
    cs = calls(res)
    req = [c for c in res.calls if c.name == "motion_state_set"]
    ok = _restore_ok(cs, slot) and b.read_state() == bytes(5) and b.motion == 0
    if req and b.m.read(req[0].args[0], 3) != bytes([0, 1, 0]):
        ok = False
    return [] if ok and not rb else [("A1 05 restore", cs, b.read_state().hex(), rb)]


def case_disconnect(b: Bench, x, slot: int) -> list:
    for mode in range(256):
        b.motion = 3
        b.state(bytes([0xA5, mode, 0, 0, 0xE7]))
        res, rb = b.run(x["disconnect_restore"])
        cs = calls(res)
        if mode == GESTURE:
            ok = cs[:1] == [("disc_cleanup",)] and _restore_ok(cs[1:], slot) and b.read_state() == bytes(5)
        else:
            lo = b.s["state_base_ram"]
            ok = cs == [("disc_cleanup",)] and not [a for a, _, _ in res.writes if lo <= a < lo + 0x10] \
                and b.read_state() == bytes([0xA5, mode, 0, 0, 0xE7])
        if not ok or rb:
            return [("disconnect", mode, cs, b.read_state().hex(), rb)]
    return []


def case_lease(b: Bench, x, slot: int) -> list:
    b.state(bytes([1, GESTURE, 0, 0, 0]))
    for tick in range(1, LEASE_TICKS):
        res, rb = b.run(x["lease_tick"])
        if calls(res) or b.read_state()[4] != tick or rb:
            return [("lease tick", tick, calls(res), rb)]
    res, rb = b.run(x["lease_tick"])
    if not _restore_ok(calls(res), slot) or b.read_state() != bytes(5) or rb:
        return [("lease expiry", calls(res), b.read_state().hex(), rb)]
    return []


def case_block(base: bytes, output: bytes, syms, sm) -> tuple[list, set]:
    """The LIS2DW12 register block: Health equals the base; Gesture replaces only CTRL1 0x32."""
    s = sm.symbols
    bad, seen, seq = [], set(), {}
    for name, data in (("base", base), ("output", output)):
        b = Bench(data, syms)
        for mode in (0, GESTURE):
            b.state(bytes([1 if mode else 0, mode, 0, 0, 0]))
            res = b.m.run(s["lis_branch"], regs=dict(CANARY), stop_at=s["x48_end"])
            seq[(name, mode)] = calls(res)
    if seq[("output", 0)] != seq[("base", 0)]:
        bad.append(("Health register block differs from base", seq[("output", 0)], seq[("base", 0)]))
    b4, o4 = seq[("base", GESTURE)], seq[("output", GESTURE)]
    i = b4.index(("write", CTRL1, 0x32)) if ("write", CTRL1, 0x32) in b4 else -1
    g = _gesture_writes(o4[i:]) if i >= 0 else None
    seen.add(g)
    if i < 0 or g is None or o4[:i] != b4[:i] or o4[i + 3:] != b4[i + 1:]:
        bad.append(("Gesture register block is not base with CTRL1 0x32 -> three Gesture writes", o4, b4))
    return bad, seen


def check(base: bytes, output: bytes, sm, syms, exports, *, only: str | None = None) -> tuple[list, set]:
    """Every case (or one named case) on ``output``; returns (problems, Gesture CTRL1 values seen)."""
    bad, seen = [], set()
    missing = [e for e in EXPORTS if e not in exports]
    if missing:
        return [("missing helper exports", missing)], seen
    b = Bench(output, syms)
    slot = syms["timer_slot_ram"]
    run = {
        "config": lambda: case_config(b, exports),
        "first": lambda: (case_first_entry(b, exports), set()),
        "gate": lambda: (case_gate(b, sm.symbols["arm04"], syms["a1_handler_exit"], syms["raw_timer_path"]), set()),
        "restore": lambda: (case_restore(b, exports, slot), set()),
        "disconnect": lambda: (case_disconnect(b, exports, slot), set()),
        "lease": lambda: (case_lease(b, exports, slot), set()),
        "block": lambda: case_block(base, output, syms, sm),
    }
    for name, fn in run.items():
        if only is not None and name != only:
            continue
        try:
            got, s_ = fn()
        except EmuFault as exc:
            got, s_ = [(name, "fault", exc.reason, dict(exc.detail))], set()
        bad += got
        seen |= s_
    return bad, seen


def _find(data: bytes, lo: int, hi: int, pat: bytes) -> int | None:
    hits = [i for i in range(lo, hi - len(pat) + 1, 2) if data[i:i + len(pat)] == pat]
    return hits[0] if len(hits) == 1 else None


def mutants(output: bytes, sm, syms, exports) -> list[tuple[str, str, bytes | None]]:
    """(name, case it must break, mutated image or None when the mutation site is not unique)."""
    out = []
    def mut(name, case, lo, hi, old, new):
        at = _find(output, lo, hi, old)
        if at is None:
            out.append((name, case, None))
            return
        b = bytearray(output)
        b[at:at + len(old)] = new
        out.append((name, case, bytes(b)))
    x = exports
    mut("restore WAKE_UP_THS 0x41 -> 0x40", "restore", x["restore_stock"], x["disconnect_restore"],
        bytes.fromhex("41213420"), bytes.fromhex("40213420"))
    gate = sm.symbols["arm04"]
    mut("gate lease clear removed", "gate", gate, gate + 22, bytes.fromhex("3e71"), bytes.fromhex("00bf"))
    mut("config cmp r0,#4 -> #5", "config", x["lis2dw12_gesture_config"], x["raw_start_config"],
        bytes.fromhex("0428"), bytes.fromhex("0528"))
    mut("lease limit 250 -> 251", "lease", x["lease_tick"], x["raw_first_entry"],
        bytes.fromhex("fa28"), bytes.fromhex("fb28"))
    return out


def prove(ctx: EmuContext, cm) -> ProofResult:
    from whip.fwadapter import features
    sm = ctx.base_sitemap
    try:
        syms = dict(features.symbols(sm, ctx.driver_symbols or {}))
    except Exception as exc:  # noqa: BLE001 - a shadowing driver symbol fails the proof
        return ProofResult(PROOF_ID, False, {"error": str(exc)}, LIMIT)
    need = [n for n in STUBS + ("a1_handler_exit", "raw_timer_path", "timer_slot_ram") if n not in syms]
    if need:
        return ProofResult(PROOF_ID, False, {"reason": "located symbols missing", "missing": need}, LIMIT)
    exports = dict(ctx.helper_exports)
    try:
        bad, seen = check(ctx.base, ctx.output, sm, syms, exports)
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"fault": exc.reason, "detail": dict(exc.detail)}, LIMIT)
    if len({g for g in seen if g is not None}) != 1:
        bad.append(("Gesture CTRL1 differs between entry paths or is missing", sorted(map(str, seen))))
    controls = []
    if not bad:
        for name, case, image in mutants(ctx.output, sm, syms, exports):
            if image is None:
                controls.append((name, "mutation site not unique"))
                bad.append(("negative control could not be built", name))
                continue
            mb, _ = check(ctx.base, image, sm, syms, exports, only=case)
            controls.append((name, "killed" if mb else "SURVIVED"))
            if not mb:
                bad.append(("negative control survived", name))
    detail = {"problems": bad[:8], "negative_controls": controls,
              "gesture_ctrl1": sorted(hex(g) for g in seen if g is not None),
              "cases": ["config x256", "register block base/output", "first A1 04", "A1 04 gate x5", "A1 05 restore",
                        "disconnect x256", "lease 250 ticks"]}
    return ProofResult(PROOF_ID, not bad, detail, LIMIT)


def _runner(ctx, cm):
    return prove(ctx, cm)


from whip.fwadapter.emu import register_runner  # noqa: E402

register_runner(PROOF_ID, _runner)
