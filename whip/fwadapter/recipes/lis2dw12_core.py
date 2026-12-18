"""LIS2DW12 / RT12COL stages over located symbols (design 6.7, phase 2 7.3).

``v1_extras_stage`` re-expresses the two non-rate edits of the archived
RT12COL V1 image through the locator (reproduction-only recipe ``rt12col_v1``):

* raw owner: at ``raw_start`` the ``movs r0,#1; lsls r0,#11`` owner (0x800)
  becomes ``movs r0,#0x40; nop`` (the stock exclusive raw owner 0x40);
* optical record (``optical_record_stage``, also its own feature): the raw
  optical arm's ``ldr`` becomes ``b optical_return_tail`` so the owner bit is
  recorded without a mode-7 start.

``lis_gesture_session`` (phase 2, E4) is the RT12COL V6 "sleep fix" design
written once over located symbols: SiteMap symbols plus the LIS2DW12
driver's own ``DriverSites`` (``drivers/lis2dw12.py``). Template
``lis2dw12_v6`` (212 bytes, NOT admitted) is placed at ``x48_start`` in the
retired 0x48-sensor branch.

=====================  ===================  ==================================================
edit (role)            site                 new bytes
=====================  ===================  ==================================================
``x48_beq``            SiteMap ``x48_beq``  ``beq x48_redirect_island`` (retire the 0x48 branch)
``helper:x48-branch``  ``x48_start``        template ``lis2dw12_v6`` (14 bl, 1 b11, 1 lit slot)
``lis_active_odr``     driver, 8 B          ``bl lis2dw12_gesture_config; nop; nop``
``raw_start_gate``     SiteMap ``arm04``    22-byte lease gate: active=1 AND mode=4 -> clear the
                                            lease byte and ``b a1_handler_exit``; otherwise
                                            ``bl raw_first_entry; b raw_timer_path``
``raw_oneshot_call``   driver, 4 B          ``bl raw_start_config`` (writes, then the original producer)
``raw_stop_call``      SiteMap, 4 B         ``bl restore_stock`` (A1 05 exit)
``disc_hook``          SiteMap, 4 B         ``bl disconnect_restore``
``lease_body``         SiteMap, 10 B        ``bl lease_tick; b lease_epilogue; nop; nop``
=====================  ===================  ==================================================

Gesture writes WAKE_UP_THS 0x01, CTRL6 0x10, CTRL1 0x61 (200 Hz; the
``lis_gesture_session_odr100`` variant writes 0x51, the V7 comparison);
every exit (A1 05, disconnect, 250-tick lease expiry) restores exact stock
CTRL1 0x32, CTRL6 0x50, WAKE_UP_THS 0x41. These are what the application
code asks for under emulation (E-LIS), not what a ring does.

Preconditions refused rather than assumed (``CONSTRAINT``/``FORM_UNKNOWN``):
the template's fixed offsets (mode = state+1, active = state+0, timer slot =
state+0x10) must equal the located RAM symbols; ``arm04``/``arm05`` must show
the r7 = raw-state, r6 = zero handler context the gate relies on; each
replaced call must call what the design replaces. Not shown here: that byte
state+4 is otherwise unused (taken from the reviewed V6 design).
"""
from __future__ import annotations

import dataclasses
import json

from whip.fwadapter import helpers, thumb
from whip.fwadapter.contracts import Refusal, RefusalCode
from whip.fwadapter.plan import Edit
from whip.fwadapter.recipes import StageOut

R = RefusalCode
RAW_OWNER_EXCLUSIVE = bytes.fromhex("402000bf")     # movs r0,#0x40; nop
OWNER_BITS_SITE = bytes.fromhex("0120c002")         # movs r0,#1; lsls r0,r0,#11
OPTICAL_LDR_OFFSET = 14                             # ``..48`` inside the optical-arm anchor
TEMPLATE = "lis2dw12_v6"
CTRL1_200HZ, CTRL1_100HZ = 0x61, 0x51
GATE_LEN = 22
GATE_PREFIX = bytes.fromhex("3878012804d17878042801d13e71")   # ldrb/cmp/bne x2; strb r6,[r7,#4]
ARM04_TAIL = bytes.fromhex("0420787001203870")      # movs r0,#4; strb r0,[r7,#1]; movs r0,#1; strb r0,[r7]
ARM05_CLEAR = bytes.fromhex("7e703e70")             # strb r6,[r7,#1]; strb r6,[r7]  (r6 is the zero register)
LEASE_BODY_OLD = bytes.fromhex("ff21f5316420")      # movs r1,#0xff; adds r1,#0xf5; movs r0,#0x64 (+ bl)
STATE_OFFSETS = {"active_byte_ram": 0, "mode_byte_ram": 1, "timer_slot_ram": 0x10}
KNOWN_GAPS = (
    "LIS2DW12 Gesture (CTRL1 0x61/0x51, CTRL6 0x10, WAKE_UP_THS 0x01) and its exact-stock restore are shown "
    "under emulation only; sample freshness, Health continuity and battery are physical gates",
    "the lease byte (raw state +4) is assumed unused by stock code (reviewed V6 design, not re-derived here)",
    "raw_first_entry passes raw state +0x20 to owner_release where stock A1 04 passes 0xFFFF (reproduced "
    "unchanged from the reviewed V6 helper)",
)


def _refuse(code, role, **detail):
    raise Refusal(code, "P6", {"role": role, **detail})


def optical_record_stage(ctx) -> StageOut:
    """The raw optical arm records ownership without starting mode-7 optics."""
    d, sm = ctx.data, ctx.sitemap
    out = StageOut()
    arm = sm.symbols["optical_arm"] + OPTICAL_LDR_OFFSET
    tail = sm.symbols["optical_return_tail"]
    if thumb.ldr_literal(d, arm) is None:
        raise Refusal(R.FORM_UNKNOWN, "P6", {"role": "optical_record", "bytes": d[arm:arm + 2].hex()})
    out.edits.append(Edit(arm, d[arm:arm + 2], thumb.encode_b(arm, tail), "redirect", "optical_record",
                          "record raw ownership without starting mode-7 optics"))
    out.bl_targets[arm] = (tail, "optical_return_tail", "b")
    return out


def v1_extras_stage(ctx) -> StageOut:
    d, sm = ctx.data, ctx.sitemap
    if sm.layout != "B":
        raise Refusal(R.RECIPE_NONE, "P5", {"stage": "rt12col_v1_extras", "layout": sm.layout})
    out = StageOut()
    rs = sm.symbols["raw_start"]
    if d[rs:rs + 4] != OWNER_BITS_SITE:
        raise Refusal(R.FORM_UNKNOWN, "P6", {"role": "raw_owner", "bytes": d[rs:rs + 4].hex()})
    out.edits.append(Edit(rs, d[rs:rs + 4], RAW_OWNER_EXCLUSIVE, "hook", "raw_owner",
                          "A1 04 raw owner 0x800 -> exclusive stock owner 0x40"))
    opt = optical_record_stage(ctx)
    out.edits += opt.edits
    out.bl_targets.update(opt.bl_targets)
    return out


def template_parameters(name: str = TEMPLATE) -> dict:
    """The ``parameters`` block of a template JSON (``gesture_ctrl1``: offset, default, allowed)."""
    doc = json.loads((helpers.TEMPLATE_DIR / f"{name}.json").read_text())
    return dict(doc.get("parameters") or {})


def _with_ctrl1(tpl, ctrl1: int):
    p = template_parameters(tpl.name).get("gesture_ctrl1")
    if p is None or ctrl1 not in p["allowed"] or tpl.code[p["offset"]] != p["default"] \
            or tpl.code[p["offset"] + 1] != 0x21:
        raise Refusal(R.CONSTRAINT, "P6", {"template": tpl.name, "parameter": "gesture_ctrl1", "value": hex(ctrl1)})
    if ctrl1 == p["default"]:
        return tpl
    code = bytearray(tpl.code)
    code[p["offset"]] = ctrl1
    return dataclasses.replace(tpl, code=bytes(code))


def _check_context(d: bytes, sm, syms) -> None:
    """Refuse unless the located layout is the one the template and gate are written for."""
    base = syms["state_base_ram"]
    for name, off in STATE_OFFSETS.items():
        if syms.get(name) != base + off:
            _refuse(R.CONSTRAINT, "state_layout", symbol=name, have=hex(syms.get(name) or 0),
                    want=hex(base + off), reason="template offsets differ from the located RAM layout")
    a = sm.symbols["arm04"]
    if not (thumb.ldr_literal(d, a) is not None and thumb.bl_target(d, a + 2) == syms["owner_release"]
            and d[a + 6:a + 10] == OWNER_BITS_SITE and thumb.bl_target(d, a + 10) == syms["owner_request"]
            and d[a + 14:a + 22] == ARM04_TAIL and thumb.b_target(d, a + 22) == syms["raw_timer_path"]):
        _refuse(R.FORM_UNKNOWN, "raw_start_gate", bytes=d[a:a + 24].hex(),
                reason="arm04 is not 'release; request 0x800; mode 4/active 1 via r7; b raw_timer_path'")
    a5 = sm.symbols["arm05"]
    if d[a5:a5 + 4] != OWNER_BITS_SITE or thumb.bl_target(d, a5 + 4) != syms["owner_release"] \
            or d[a5 + 8:a5 + 12] != ARM05_CLEAR:
        _refuse(R.FORM_UNKNOWN, "raw_start_gate", bytes=d[a5:a5 + 12].hex(),
                reason="arm05 does not show r6 as the handler's zero register on the r7 raw state")


def _gate_bytes(gate: int, exit_: int, first_entry: int, timer_path: int) -> bytes:
    return (GATE_PREFIX + thumb.encode_b(gate + 14, exit_) + helpers.call_hook(gate + 16, first_entry)
            + thumb.encode_b(gate + 20, timer_path))


def gesture_session_stage(ctx, ctrl1: int = CTRL1_200HZ) -> StageOut:
    from whip.fwadapter import features
    from whip.fwadapter.recipes import stk_core
    d, sm, tpl = ctx.data, ctx.sitemap, ctx.template
    if sm.layout != "B":
        raise Refusal(R.RECIPE_NONE, "P5", {"stage": "lis_gesture_session", "layout": sm.layout})
    if ctx.placement != "x48-branch":
        raise Refusal(R.RECIPE_NONE, "P5", {"stage": "lis_gesture_session", "placement": ctx.placement,
                                            "reason": "the LIS2DW12 session is written for the x48-branch host"})
    if tpl is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"stage": "lis_gesture_session", "reason": "no helper template"})
    helpers.check_requires(tpl, ctx.facts)
    syms = features.symbols(sm, ctx.driver_sites)
    _check_context(d, sm, syms)
    tpl = _with_ctrl1(tpl, ctrl1)
    start, end, role = stk_core.host_region(ctx)
    if len(tpl.code) > end - start:
        raise Refusal(R.HELPER_CAPACITY, "P5", {"template": tpl.name, "size": len(tpl.code), "capacity": end - start})
    blob = helpers.instantiate(tpl, syms, host=start, bias=sm.bias, validate=stk_core._validator(ctx))
    exports = {name: start + off for name, off in tpl.exports.items()}
    out = StageOut()
    out.exports.update(exports)
    for s in tpl.slots:
        # A ``b11`` slot encodes a Thumb-1 ``b``; the plan's edge table names the encoding.
        out.bl_targets[start + s.offset] = (syms[s.symbol] + s.addend, s.symbol, "b" if s.kind == "b11" else s.kind)

    def hook(off, n, new, role_, why, targets):
        out.edits.append(Edit(off, d[off:off + n], new, "hook", role_, why))
        out.bl_targets.update(targets)

    beq = sm.sites["x48_beq"].offset
    island = sm.symbols["x48_redirect_island"]
    out.edits.append(Edit(beq, d[beq:beq + 2], thumb.encode_bcc(0, beq, island), "redirect", "x48_beq",
                          "retire the 0x48-sensor branch: beq to the existing b shared_return"))
    out.bl_targets[beq] = (island, "x48_redirect_island", "bcc")
    out.edits.append(Edit(start, d[start:start + len(blob)], blob, "helper", role,
                          f"template {tpl.name} ({len(blob)} B of {end - start} B host), Gesture CTRL1 {ctrl1:#04x}"))
    odr = syms["lis_active_odr"]
    if d[odr:odr + 4] != bytes([0x32, 0x21, 0x20, 0x20]) or thumb.bl_target(d, odr + 4) != syms["lis_write"]:
        _refuse(R.FORM_UNKNOWN, "lis_active_odr", bytes=d[odr:odr + 8].hex())
    hook(odr, 8, helpers.call_hook(odr, exports["lis2dw12_gesture_config"]) + thumb.NOP2, "lis_active_odr",
         "full LIS2DW12 configuration: stock CTRL1 0x32 in Health, Gesture registers in mode 4",
         {odr: (exports["lis2dw12_gesture_config"], "lis2dw12_gesture_config", "bl")})
    gate = sm.symbols["arm04"]
    exit_, path = syms["a1_handler_exit"], syms["raw_timer_path"]
    if thumb.b_target(d, exit_) != sm.symbols["lease_epilogue"]:
        _refuse(R.FORM_UNKNOWN, "raw_start_gate", reason="a1_handler_exit is not b lease_epilogue")
    hook(gate, GATE_LEN, _gate_bytes(gate, exit_, exports["raw_first_entry"], path), "raw_start_gate",
         "repeated A1 04 in Gesture renews only the lease; first entry records owner 0x40 and mode 4",
         {gate + 14: (exit_, "a1_handler_exit", "b"), gate + 16: (exports["raw_first_entry"], "raw_first_entry", "bl"),
          gate + 20: (path, "raw_timer_path", "b")})
    one = syms["raw_oneshot_call"]
    if thumb.bl_target(d, one) != sm.symbols["producer"]:
        _refuse(R.FORM_UNKNOWN, "raw_oneshot_call", bytes=d[one:one + 4].hex())
    hook(one, 4, helpers.call_hook(one, exports["raw_start_config"]), "raw_oneshot_call",
         "first entry: Gesture registers, then the original one-shot producer",
         {one: (exports["raw_start_config"], "raw_start_config", "bl")})
    stop = sm.symbols["raw_stop_call"]
    if thumb.bl_target(d, stop) != syms["timer_stop_delete"]:
        _refuse(R.FORM_UNKNOWN, "raw_stop_call", bytes=d[stop:stop + 4].hex())
    hook(stop, 4, helpers.call_hook(stop, exports["restore_stock"]), "raw_stop_call",
         "A1 05: release owner 0x40, stop/delete the raw timer, restore exact stock LIS2DW12 registers",
         {stop: (exports["restore_stock"], "restore_stock", "bl")})
    dh = sm.symbols["disc_hook"]
    if thumb.bl_target(d, dh) != syms["disc_cleanup"]:
        _refuse(R.FORM_UNKNOWN, "disc_hook", bytes=d[dh:dh + 4].hex())
    hook(dh, 4, helpers.call_hook(dh, exports["disconnect_restore"]), "disc_hook",
         "vendor cleanup, then (mode 4 only) the common exact-stock restore",
         {dh: (exports["disconnect_restore"], "disconnect_restore", "bl")})
    lb, ep = sm.symbols["lease_body"], sm.symbols["lease_epilogue"]
    if d[lb:lb + 6] != LEASE_BODY_OLD or thumb.bl_target(d, lb + 6) is None or ep != lb + 10:
        _refuse(R.FORM_UNKNOWN, "lease_body", bytes=d[lb:lb + 10].hex())
    hook(lb, 10, helpers.call_hook(lb, exports["lease_tick"]) + thumb.encode_b(lb + 4, ep) + thumb.NOP2,
         "lease_body", "count producer ticks; 250 ticks (10 s) without A1 04 runs the common restore",
         {lb: (exports["lease_tick"], "lease_tick", "bl"), lb + 4: (ep, "lease_epilogue", "b")})
    out.notes.extend(KNOWN_GAPS)
    return out


def gesture_session_odr100_stage(ctx) -> StageOut:
    return gesture_session_stage(ctx, CTRL1_100HZ)


# ------------------------------------------------- phase-2 declarations --
# Discovered by ``whip.fwadapter.features``.
from whip.fwadapter.features import Feature  # noqa: E402
from whip.fwadapter.plan import VersionStamp  # noqa: E402
from whip.fwadapter.recipes import RUNTIME_LIS, RUNTIME_RATE, FeatureReproduction, Recipe  # noqa: E402
from whip.fwadapter.signatures import CHIP_ID_LIS2DW12  # noqa: E402

HID_NOT_PORTED = ("ring-sent HID gave no working control on the phone; V8-V10 are oracle "
                  "reproductions only")
_DRIVER_SYMBOLS = frozenset({"lis_write", "lis_active_odr", "raw_oneshot_call", "a1_handler_exit",
                             "raw_timer_path", "motion_state_set", "motion_release"})
_SESSION_SYMBOLS = frozenset({"arm04", "arm05", "raw_stop_call", "lease_body", "lease_epilogue", "disc_hook",
                              "disc_cleanup", "producer", "owner_release", "owner_request", "timer_stop_delete",
                              "x48_start", "x48_end", "x48_redirect_island", "state_base_ram", "mode_byte_ram",
                              "active_byte_ram", "timer_slot_ram"}) | _DRIVER_SYMBOLS
_SESSION_SUMMARY = ("LIS2DW12 Health-default / temporary-Gesture session (RT12COL V6 'sleep fix'): A1 04 writes "
                    "WAKE_UP_THS 0x01, CTRL6 0x10, CTRL1 {ctrl1}; repeated A1 04 renews a 10 s lease only; "
                    "A1 05/A1 02, disconnect and lease expiry restore exact stock 0x32/0x50/0x41")

FEATURES = (
    Feature(name="rt12col_v1_extras",
            summary="RT12COL V1: A1 04 raw owner 0x800 -> exclusive 0x40; raw optical arm records "
                    "ownership without a mode-7 start",
            stage=v1_extras_stage, requires_symbols=frozenset({"raw_start", "optical_arm", "optical_return_tail"}),
            requires_parts=frozenset({"LIS2DW12"}), layouts=frozenset({"B"}), reproduction_only=True,
            conflicts=frozenset({"optical_record"})),
    Feature(name="optical_record",
            summary="raw optical arm records the raw owner bit without starting mode-7 optics",
            stage=optical_record_stage, requires_symbols=frozenset({"optical_arm", "optical_return_tail"}),
            layouts=frozenset({"B"}), conflicts=frozenset({"rt12col_v1_extras"})),
    Feature(name="lis_gesture_session", summary=_SESSION_SUMMARY.format(ctrl1="0x61 (200 Hz LP2)"),
            stage=gesture_session_stage, requires_symbols=_SESSION_SYMBOLS,
            requires_parts=frozenset({"LIS2DW12"}), layouts=frozenset({"B"}), needs_template=True,
            emu_proofs=("E-LIS",), runtime={"motion_hold": True, "lease_s": 10, "lease_renewal": "lease-only"},
            conflicts=frozenset({"lis_gesture_session_odr100", "rt12col_v1_extras"})),
    Feature(name="lis_gesture_session_odr100", summary=_SESSION_SUMMARY.format(ctrl1="0x51 (100 Hz LP2, V7 "
                                                                                   "comparison)"),
            stage=gesture_session_odr100_stage, requires_symbols=_SESSION_SYMBOLS,
            requires_parts=frozenset({"LIS2DW12"}), layouts=frozenset({"B"}), needs_template=True,
            emu_proofs=("E-LIS",), runtime={"motion_hold": True, "lease_s": 10, "lease_renewal": "lease-only"},
            reproduction_only=True, conflicts=frozenset({"lis_gesture_session", "rt12col_v1_extras"})),
    Feature(name="hid", summary="ring-sent Bluetooth HID (RT12COL V8-V10 bridge)", stage=None,
            status="not-ported", not_ported_reason=HID_NOT_PORTED),
)

_LIS = frozenset({CHIP_ID_LIS2DW12})
_V6_FEATURES = ("rate25", "optical_record", "lis_gesture_session")
_V7_FEATURES = ("rate25", "optical_record", "lis_gesture_session_odr100")
V6_STAMP = VersionStamp(date="260927", wrapper=True, release="1.00.06_")
V7_STAMP = VersionStamp(date="260927", wrapper=True, release="1.00.07_")

PROFILES = (
    Recipe("lis2dw12_core", _V6_FEATURES, "lis2dw12_core", True, False, _LIS, frozenset({"B"}), RUNTIME_LIS,
           features=_V6_FEATURES),
    Recipe("rt12col_v1", ("rate25", "rt12col_v1_extras"), "rate25", False, True,
           _LIS, frozenset({"B"}), RUNTIME_RATE),
    # Fixed-stamp reproduction profiles (feature path == oracle builder).
    Recipe("rt12col_v1_pinned", ("rate25", "rt12col_v1_extras"), "rate25", False, True,
           _LIS, frozenset({"B"}), RUNTIME_RATE,
           features=("rate25", "rt12col_v1_extras"),
           stamp=VersionStamp(date="260927", wrapper=True, release="1.00.01_")),
    Recipe("rt12col_v6", _V6_FEATURES, "lis2dw12_core", True, True, _LIS, frozenset({"B"}), RUNTIME_LIS,
           features=_V6_FEATURES, stamp=V6_STAMP),
    Recipe("rt12col_v7", _V7_FEATURES, "lis2dw12_core", True, True, _LIS, frozenset({"B"}), RUNTIME_LIS,
           features=_V7_FEATURES, stamp=V7_STAMP),
)

_STOCK = ("firmware/rt12col-stock-1.00.00.bin", "b180b27a3fddd24db8a49de7c6b0041b94621062187300ceeb79af3d7908c639")
REPRODUCTIONS = (
    FeatureReproduction(
        row_id="rt12col/v1-feature-path", base_file=_STOCK[0], base_sha256=_STOCK[1],
        profile="rt12col_v1_pinned", chip_id=CHIP_ID_LIS2DW12, placement="x48-branch",
        pin="52736f328dd2ea60e284a25438284447b54837e93a0dbcc2da88737968b4483b",
        pin_source="firmware/SHA256SUMS", oracle_builder="whip.fwrt12col_unified:build_v1"),
    FeatureReproduction(
        row_id="rt12col/v6-feature-path", base_file=_STOCK[0], base_sha256=_STOCK[1],
        profile="rt12col_v6", chip_id=CHIP_ID_LIS2DW12, placement="x48-branch",
        pin="e92c5bc0d2751c3348aeea56ece4e5b5693baf1f6ba45c2a869c2d79729e134d",
        pin_source="firmware/SHA256SUMS", oracle_builder="whip.fwrt12col_unified:build_v6"),
    FeatureReproduction(
        row_id="rt12col/v7-feature-path", base_file=_STOCK[0], base_sha256=_STOCK[1],
        profile="rt12col_v7", chip_id=CHIP_ID_LIS2DW12, placement="x48-branch",
        pin="cb815abea8d0ed0b4734b83790a45f632113e0bed4184de606b897727d4e9bd5",
        pin_source="firmware/SHA256SUMS", oracle_builder="whip.fwrt12col_unified:build_v7"),
)
