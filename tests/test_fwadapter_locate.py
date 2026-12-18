"""Signature locator: golden equality, builder-constant equality, refusals (design 6.4, 10).

The golden table is transcribed from the design documents. Separately, every
site the existing exact-SHA builders hard-code is asserted equal to the located
symbol, so the locator finds the SAME sites on each known image.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

import pytest

from whip import fwoptical, fwoptical_unified, fwrt12col, fwrt12col_unified, fwimage
from whip.fwadapter import container, sigdsl, thumb
from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import REVOKED_SHA256, Refusal, RefusalCode
from whip.fwadapter.identify import identify
from whip.fwadapter.locate import locate, locate_report
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = json.loads((ROOT / "tests" / "data" / "fwadapter_golden.json").read_text())


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


@lru_cache(maxsize=None)
def sitemap(name: str):
    return locate(image(name))


def golden(key: str) -> tuple[str, dict]:
    if key in GOLDEN["images"]:
        g = GOLDEN["images"][key]
        return g["file"], g
    sib = GOLDEN["siblings"][key]
    g = dict(GOLDEN["images"][sib["same_as"]])
    g["raw_timer_value"] = sib["raw_timer_value"]
    return sib["file"], g


def h(x: str) -> int:
    return int(x, 16)


@pytest.mark.parametrize("key", ["stock", "25hz", "rt12", "33hz", "50hz"])
def test_golden_equality(key):
    name, g = golden(key)
    sm = sitemap(name)
    assert sm.layout == g["layout"]
    assert dict(sm.symbols) == {k: h(v) for k, v in g["symbols"].items()}
    assert [(o, s) for o, s, _ in sm.notify_calls] == [(h(o), s) for o, s in g["notify_calls"]]
    kinds = {k for _, _, k in sm.notify_calls if True}
    assert ("nop" in kinds) == (g["notify_form"] == "upstream")
    assert list(sm.queue_retry_limits) == [h(x) for x in g["queue_retry_limits"]]
    svc = {s.kind: s for s in sm.services}
    for kind, row in g["services"].items():
        assert svc[kind].call_site == h(row["call"]) and svc[kind].add_fn == h(row["add_fn"])
        assert svc[kind].database == h(row["database"]) and svc[kind].size == h(row["size"])
        if "callback_table" in row:
            assert svc[kind].callback_table == h(row["callback_table"])
    assert [tuple(map(h, r)) for r in g["version_records"]] == [tuple(r) for r in sm.version_records]
    assert [w for w, _ in sm.coincidences] == [h(x) for x in g["coincidences"]]
    assert image(name)[sm.symbols["raw_timer_imm"]] == h(g["raw_timer_value"])
    dfu = svc["DFU"]
    cbs = [(thumb.u32(image(name), dfu.callback_table + 4 * i) & ~1) - sm.bias for i in range(3)]
    assert cbs == [h(x) for x in g["dfu_callbacks"]]
    assert sm.symbols["dfu_timer_fn"] in sm.dfu_closure and sm.symbols["rx_prelude"] in sm.dfu_closure
    # The judge's heuristic walk counted 17; a BL-only closure is 18. The
    # complete closure (code pointers loaded by closure functions) adds the DFU
    # timer-callback stub, which is reached only through timer_create's
    # callback argument (boot-services-r1-02): 19 on every map, stub protected.
    # boot-services-r2-02: the DFU closure ALSO holds the command state machine
    # (dispatcher, START..END handlers, reply callback and its setter).
    from whip.fwadapter.locate import _run
    ctx = _run(image(name))
    assert len(ctx.extra["dfu_callback_closure"]) == 19
    m = ctx.extra["dfu_machine"]
    for role in ("init_handler", "dispatcher", "reply_setter", "reply_callback", "reply_registrar"):
        assert m[role] in sm.dfu_closure, role
    assert set(ctx.extra["dfu_callback_closure"]) < set(sm.dfu_closure)
    lo, hi = map(h, g["dfu_timer_callback_stub"])
    assert lo in sm.dfu_closure
    assert all(any(a <= o < b for a, b, _ in sm.protected) for o in range(lo, hi))
    # DIS registers [cb, 0, 0]: the table is located and protected (boot-services-r1-03).
    dis_cb = svc["DIS"].callback_table
    assert dis_cb is not None and all(any(a <= o < b for a, b, _ in sm.protected) for o in range(dis_cb, dis_cb + 12))


def test_locator_equals_rt02cr_builder_constants():
    sm = sitemap("rt02cr-25hz.bin")
    fee7 = [s for s in sm.services if s.kind == "FEE7"][0]
    uart = [s for s in sm.services if s.kind == "UART"][0]
    assert fee7.call_site == fwoptical_unified.FEE7_SETUP_CALL
    assert uart.call_site != fwoptical_unified.FEE7_SETUP_CALL
    assert fee7.database == fwoptical_unified.HELPER_OFFSET
    assert fee7.size == fwoptical_unified.HELPER_CAPACITY
    assert sm.symbols["sensor_enable"] == fwoptical_unified.SENSOR_ENTRY == fwoptical.SENSOR_ENABLE_OFFSET
    assert sm.symbols["idle_site"] == fwoptical_unified.IDLE_REQUEST == fwoptical.IDLE_REQUEST_OFFSET
    assert sm.symbols["chip_control"] == fwoptical_unified.CHIP_CONTROL
    assert sm.symbols["raw_start"] == fwoptical_unified.RAW_START == fwoptical.RAW_START_OFFSET
    assert sm.symbols["disc_hook"] == fwoptical_unified.DISCONNECT_HOOK == fwoptical.DISCONNECT_HOOK_OFFSET
    assert sm.symbols["dfu_timer_imm"] in fwimage.DO_NOT_PATCH
    # optical-off v2 edits the VC30F RUN immediate inside chip_control.
    run = fwoptical.CHIP_RUN_OFFSET
    assert sm.symbols["chip_control"] < run < sm.symbols["chip_control"] + 48
    assert image("rt02cr-25hz.bin")[run:run + 2] == bytes.fromhex("5a20")


def test_locator_equals_rt12col_builder_constants():
    sm = sitemap("rt12col-stock-1.00.00.bin")
    m = fwrt12col_unified
    assert tuple(o for o, s, _ in sm.notify_calls if s in (1, 2, 5)) == m.SUPPRESSED_NOTIFY_CALLS
    assert sm.symbols["raw_start"] == m.RAW_OWNER_LOAD
    assert sm.symbols["arm04"] == m.RAW_START_GATE
    assert sm.symbols["raw_stop_call"] == m.RAW_STOP_CALL
    assert sm.symbols["raw_timer_imm"] == m.RAW_TIMER_IMMEDIATE
    assert sm.symbols["disc_hook"] == m.DISCONNECT_HOOK
    assert tuple(sm.queue_retry_limits) == m.QUEUE_RETRY_LIMITS
    assert sm.symbols["conn_param_call"] == m.CONNECTION_PARAMETER_CALL
    assert sm.symbols["maintenance_literal"] == m.MAINTENANCE_TIMER_LITERAL
    assert sm.symbols["optical_arm"] + 14 == m.RAW_OPTICAL_ARM
    assert sm.symbols["lease_body"] == m.RAW_LEASE_BODY
    assert sm.symbols["lease_epilogue"] == m.RAW_LEASE_EPILOGUE
    assert sm.sites["x48_beq"].offset == m.LIS2DW12_OTHER_SENSOR_BRANCH
    assert sm.symbols["x48_start"] == m.LIS2DW12_CONFIG_HELPER == m.LIS2DW12_ODR_HELPER
    assert sm.symbols["chip_selector"] + 2 == m.HID_STK_INIT_BRANCH
    assert sm.symbols["lis_branch"] + 0x20 == m.LIS2DW12_ACTIVE_ODR   # CTRL1 write in the LIS block
    assert tuple(r for r, _ in sm.version_records) == m.RUNTIME_RELEASE_OFFSETS
    assert tuple(d for _, d in sm.version_records) == m.RUNTIME_DATE_OFFSETS
    assert sm.symbols["dfu_timer_imm"] == fwrt12col.DFU_REASSEMBLY_TIMER_OFFSET
    for call_site, target in m.V6_HELPER_CALLS.items():
        if target in (0x1DEE,):
            assert target == sm.symbols["producer"]
    assert {m.V6_HELPER_CALLS[0xC0AC], m.V6_HELPER_CALLS[0xC0B2], m.V6_HELPER_CALLS[0xC0EC],
            m.V6_HELPER_CALLS[0xC126]} == {sm.symbols["owner_release"], sm.symbols["timer_stop_delete"],
                                           sm.symbols["disc_cleanup"], sm.symbols["owner_request"]}
    oneshot = [o for o in range(sm.symbols["a1_handler"], sm.symbols["a1_handler"] + 0x300, 2)
               if thumb.bl_target(image("rt12col-stock-1.00.00.bin"), o) == sm.symbols["producer"]]
    assert oneshot == [m.RAW_START_ONESHOT_CALL]
    d = image("rt12col-stock-1.00.00.bin")
    for name, off in (("hid_consumer_press", m.HID_CONSUMER_PRESS), ("hid_consumer_release", m.HID_CONSUMER_RELEASE),
                      ("hid_mouse_sender", m.HID_MOUSE_SEND)):
        assert sigdsl.search(d, sigdsl.compile(S.ANCHORS[name].text)) == [off]
    assert sm.symbols["hid_notify"] != m.HID_REPORT_SEND       # V9/V10's mid-function target


def test_locator_is_deterministic():
    d = image("rt02cr-stock-3.12.02.bin")
    assert locate(d).digest == locate(bytes(d)).digest


def test_standin_offsets_are_not_25hz_roles_on_stock():
    sm = sitemap("rt02cr-stock-3.12.02.bin")
    fee7 = [s for s in sm.services if s.kind == "FEE7"][0]
    assert fee7.call_site != 0x74B6 and sm.symbols["dfu_timer_imm"] != 0x7ED4
    assert sm.symbols["raw_timer_imm"] != 0x2248
    assert any(lo <= 0x80F8 < hi for lo, hi, _ in sm.protected)
    assert not any(lo <= 0x7ED4 < hi for lo, hi, _ in sm.protected)
    assert sigdsl.search(image("rt02cr-stock-3.12.02.bin"), sigdsl.compile(S.ANCHORS["queue_retry_b"].text)) == [0x7ED4]


# Phase 2 (E2): the D507 3.12.91/3.12.92 images change only rate25-view sites
# (raw immediate, notify calls), which locate accepts in upstream form exactly
# as on the 25 Hz base; locate() therefore accepts them, and plan() refuses them
# as derived, non-base-eligible ledger rows (ALREADY_PATCHED at P2, phase-2
# review regression-and-safety-04; tests/test_fwadapter_d507.py).
RATE_VIEW_DERIVED_ROWS = ("rt02cr/d507-25hz-3.12.91", "rt02cr/d507-accel-3.12.92")
_RATE_VIEW_SHA = {r["file_sha256"] for r in Ledger.load_default().rows if r["id"] in RATE_VIEW_DERIVED_ROWS}
assert len(_RATE_VIEW_SHA) == len(RATE_VIEW_DERIVED_ROWS)
PATCHED = [p.name for p in sorted(FW.glob("*.bin"))
           if ("experimental" in p.name) and hashlib.sha256(p.read_bytes()).hexdigest() not in REVOKED_SHA256
           and hashlib.sha256(p.read_bytes()).hexdigest() not in _RATE_VIEW_SHA]


@pytest.mark.parametrize("name", PATCHED)
def test_archived_patched_images_refuse_already_patched(name):
    with pytest.raises(Refusal) as exc:
        locate(image(name))
    assert exc.value.code is RefusalCode.ALREADY_PATCHED


def test_revoked_rt12col_images_refused_by_identify():
    for p in sorted(FW.glob("rt12col-*.bin")):
        d = p.read_bytes()
        if hashlib.sha256(d).hexdigest() in REVOKED_SHA256:
            with pytest.raises(Refusal) as exc:
                identify(d)
            assert exc.value.code is RefusalCode.DENY_REVOKED


def test_compact_build_refuses_and_disconnect_retarget_is_detected():
    built = fwoptical_unified.build(image("rt02cr-25hz.bin"))
    with pytest.raises(Refusal) as exc:
        locate(built)
    assert exc.value.code is RefusalCode.ALREADY_PATCHED
    rep = locate_report(built)
    disc = rep["group:disconnect"]
    assert disc.code is RefusalCode.ALREADY_PATCHED and "cleanup" in disc.detail["reason"]
    assert rep["group:services"].code is RefusalCode.ALREADY_PATCHED


def _mutated(name: str, off: int, new: bytes) -> bytes:
    """In-memory mutant with only the body sum recomputed (so I2 passes)."""
    d = bytearray(image(name))
    d[off:off + len(new)] = new
    d[container.BODY_SUM_OFFSET:container.BODY_SUM_OFFSET + 4] = \
        (sum(d[container.WRAPPER_SIZE:]) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(d)


ANCHOR_GROUP = {"service_setup": "services", "dfu_timer": "dfu", "rx_prelude": "dfu", "cd_handler": "cd",
                "legacy_gate": "cd", "a1_handler": "a1", "producer": "a1", "optical_arm": "optical",
                "chip_control": "chip", "idle": "accel", "accel_wake": "accel", "chip_selector": "accel",
                "disc_hook": "disconnect", "queue_retry_b": "rate", "conn_param": "rate",
                "maintenance": "rate", "lease": "rate", "hid_mouse_sender": "hid",
                "hid_consumer_press": "hid", "hid_consumer_release": "hid"}


@pytest.mark.parametrize("role", sorted(ANCHOR_GROUP))
def test_flipped_fixed_byte_refuses_sig_missing(role):
    name = "rt02cr-stock-3.12.02.bin"
    sig = sigdsl.compile(S.ANCHORS[role].text)
    hit = sigdsl.search(image(name), sig)[0]
    i = next(k for k, m in enumerate(sig.mask) if m == 0xFF)
    bad = _mutated(name, hit + i, bytes([image(name)[hit + i] ^ 0x5A]))
    rep = locate_report(bad)
    ref = rep[f"group:{ANCHOR_GROUP[role]}"]
    assert ref.code in (RefusalCode.SIG_MISSING, RefusalCode.ALREADY_PATCHED), (role, ref)


@pytest.mark.parametrize("role", sorted(ANCHOR_GROUP))
def test_copied_window_refuses_sig_ambiguous(role):
    name = "rt02cr-stock-3.12.02.bin"
    d = image(name)
    sig = sigdsl.compile(S.ANCHORS[role].text)
    hit = sigdsl.search(d, sig)[0]
    sm = sitemap(name)
    hid = [s for s in sm.services if s.kind == "HID"][0]
    dest = hid.database + 0x60
    bad = _mutated(name, dest, d[hit:hit + len(sig)])
    ref = locate_report(bad)[f"group:{ANCHOR_GROUP[role]}"]
    assert ref.code is RefusalCode.SIG_AMBIGUOUS, (role, ref)


def test_flipped_bl_displacement_refuses():
    name = "rt02cr-stock-3.12.02.bin"
    sm = sitemap(name)
    stop = sm.symbols["raw_stop_call"]
    bad = _mutated(name, stop, thumb.encode_bl(stop, sm.symbols["timer_stop_delete"] + 2))
    ref = locate_report(bad)["group:a1"]
    assert ref.code in (RefusalCode.BAD_OPERAND, RefusalCode.TARGET_SIG)
    other = sm.symbols["timer_create"]
    bad = _mutated(name, stop, thumb.encode_bl(stop, other))
    assert locate_report(bad)["group:a1"].code is RefusalCode.TARGET_SIG


def test_third_arm04_form_refuses_form_unknown():
    sm = sitemap("rt02cr-stock-3.12.02.bin")
    off = sm.symbols["arm04"] + 14                          # ``movs r0,#4``
    assert image("rt02cr-stock-3.12.02.bin")[off:off + 2] == bytes.fromhex("0420")
    bad = _mutated("rt02cr-stock-3.12.02.bin", off, bytes.fromhex("0520"))
    assert locate_report(bad)["group:a1"].code is RefusalCode.FORM_UNKNOWN


def test_one_notify_nop_refuses_form_mixed():
    sm = sitemap("rt02cr-stock-3.12.02.bin")
    slot = [o for o, s, _ in sm.notify_calls if s == 2][0]
    bad = _mutated("rt02cr-stock-3.12.02.bin", slot, thumb.NOP2)
    with pytest.raises(Refusal) as exc:
        locate(bad)
    assert exc.value.code is RefusalCode.FORM_MIXED


def test_raw_immediate_seven_refuses_form_unknown():
    sm = sitemap("rt02cr-25hz.bin")
    bad = _mutated("rt02cr-25hz.bin", sm.symbols["raw_timer_imm"], bytes([7]))
    with pytest.raises(Refusal) as exc:
        locate(bad)
    assert exc.value.code is RefusalCode.FORM_UNKNOWN


def test_coincidence_adjudicated_and_literal_pointer_refused():
    sm = sitemap("rt02cr-25hz.bin")
    assert [w for w, _ in sm.coincidences] == [0x1C738]
    assert image("rt02cr-25hz.bin")[0x1C738:0x1C73C] == bytes.fromhex("00208300")
    st = sitemap("rt02cr-stock-3.12.02.bin")
    lit = st.symbols["maintenance_literal"]
    value = (st.symbols["x48_start"] + 0x20 + st.bias).to_bytes(4, "little")
    bad = _mutated("rt02cr-stock-3.12.02.bin", lit, value)
    ref = locate_report(bad)["group:accel"]
    assert ref.code is RefusalCode.CONSTRAINT and ref.detail.get("kind") == "ldr literal"


def test_dfu_timer_unlocated_refuses_protect_unlocated():
    sm = sitemap("rt02cr-stock-3.12.02.bin")
    anchor = sm.symbols["dfu_timer_imm"] - 6
    bad = _mutated("rt02cr-stock-3.12.02.bin", anchor, bytes.fromhex("2178"))
    with pytest.raises(Refusal) as exc:
        locate(bad)
    assert exc.value.code is RefusalCode.PROTECT_UNLOCATED


def test_locate_rejects_identity_of_other_bytes():
    with pytest.raises(Refusal):
        locate(image("rt02cr-25hz.bin"), identity=identify(image("rt02cr-33hz.bin")))


# ---------------------------------------------- extended (phase 2/3) sites --
from whip.fwadapter.locate import locate_extended  # noqa: E402


@pytest.mark.parametrize("key", ["stock", "25hz"])
def test_extended_sites_equal_families_doc(key):
    name, g = golden(key)
    ext = locate_extended(image(name), sitemap(name))
    for role, value in g["extended"].items():
        assert ext[role] == h(value), role


def test_extended_sites_equal_every_rt12col_builder_constant():
    name = "rt12col-stock-1.00.00.bin"
    sm, ext, m = sitemap(name), locate_extended(image(name), sitemap(name)), fwrt12col_unified
    assert ext["lis_ctrl1_write"] == m.LIS2DW12_ACTIVE_ODR
    assert ext["a1_oneshot_call"] == m.RAW_START_ONESHOT_CALL
    gate = m.RAW_START_GATE_BYTES
    assert thumb.b_target(gate, 14) + m.RAW_START_GATE == ext["a1_epilogue"]          # builder's inline 0x22ee
    assert thumb.b_target(gate, 20) + m.RAW_START_GATE == ext["raw_timer_path"]       # builder's inline 0x2240
    symbols = {**sm.symbols, **{k: v for k, v in ext.items() if isinstance(v, int)}}
    located = set(symbols.values())
    helper_region = range(m.LIS2DW12_CONFIG_HELPER, m.HELPER_REGION_END + 2)
    for table in (m.HELPER_CALLS, m.V6_HELPER_CALLS):
        for target in table.values():
            assert target in located or target in helper_region, hex(target)
    assert ext["lis_writer"] == m.V6_HELPER_CALLS[0xC088]
    assert ext["motion_setter"] == m.V6_HELPER_CALLS[0xC0D8] and ext["motion_release"] == m.V6_HELPER_CALLS[0xC0E2]
    assert ext["dispatch_3b_hook"] == m.HID_DISPATCH_HOOK and ext["handler_3b"] == m.HID_3B_HANDLER
    assert ext["hid_swipe_scheduler"] == m.HID_SWIPE_SCHEDULER
    assert ext["hid_consumer_press"] == m.HID_CONSUMER_PRESS == m.HID_HYBRID_PRESS
    assert ext["hid_consumer_press"] + 2 == m.HID_HYBRID_RELEASE
    assert ext["hid_consumer_release"] == m.HID_CONSUMER_RELEASE
    assert ext["hid_mouse_sender"] == m.HID_MOUSE_SEND
    assert tuple(ext["hid_native_release_calls"]) == m.HID_NATIVE_RELEASE_CALLS
    assert ext["stk_init_branch"] == m.HID_STK_INIT_BRANCH and ext["stk_reset_branch"] == m.HID_STK_RESET_BRANCH
    assert ext["stk_init"] == m.HID_BRIDGE == m.HID_WHEEL_HELPER_END and ext["stk_init_end"] == m.HID_BRIDGE_END
    assert ext["stk_active"] == m.HID_WHEEL_HELPER
    assert (ext["hid_map_iphone"], ext["hid_map_touch"]) == m.HID_FULL_REPORT_MAPS
    assert (ext["hid_map_iphone_consumer"], ext["hid_map_touch_consumer"]) == m.HID_HYBRID_REPORT_MAPS
    for site, target in m.HID_BRIDGE_CALLS.items():
        assert target in located, hex(target)
    # V9/V10's sender BL target is mid-function: never a located entry (design F16).
    assert m.HID_REPORT_SEND not in located and m.HID_REPORT_SEND != sm.symbols["hid_notify"]
