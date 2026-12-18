"""E-HOOK-EQUIV / E-GESTURE / E-DISCONNECT (engineer C).

Template A (the pinned compact blob) on the 25 Hz map must agree with the
existing pinned facts in tests/test_fwoptical_unified.py; template B must pass
on BOTH layout-B maps (stock 3.12.02 and RT12COL 1.00.00, the design's
admission criterion); D8 mutants must die; the layout-A template forced onto
layout B (D9) must fail E-DISCONNECT. Offline, in memory.
"""
from __future__ import annotations

import dataclasses

from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip import fwoptical_unified as fu
from whip.fwadapter import helpers
from whip.fwadapter.contracts import EmuContext
from whip.fwadapter.emu import harness, hooks
from whip.fwadapter.plan import VersionStamp

FW = Path(__file__).resolve().parents[1] / "firmware"


def _ctx(base: bytes, out: bytes, sm, exports) -> EmuContext:
    return EmuContext("stk_core", sm.layout, base, out, sm, dict(exports), (), None)


@pytest.fixture(scope="module")
def builds():
    out = {}
    base = (FW / "rt02cr-25hz.bin").read_bytes()
    sm = fa.locate(base)
    out["compact"] = (base, fu.build(base), sm, {k: fu.HELPER_OFFSET + v for k, v in fu.HELPERS.items()})
    for key, name in (("stock", "rt02cr-stock-3.12.02.bin"), ("rt12", "rt12col-stock-1.00.00.bin")):
        b = (FW / name).read_bytes()
        if key == "rt12":
            # Phase-2 review regression-and-safety-03: plan() refuses STK8321 profiles on
            # RT12COL (its family documents LIS2DW12 only). The STK hooks over the RT12COL
            # code map stay a second-map EMULATION witness only, via a test-only family
            # row that also lists STK8321 (never a supported plan).
            from whip.fwadapter import families
            with pytest.raises(fa.Refusal):
                fa.plan(b, recipe="stk_core", assume_chip_id=0x23, stamp=VersionStamp.none())
            orig = families.row
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(families, "row", lambda hw: dataclasses.replace(
                    orig(hw), accel_parts=tuple(orig(hw).accel_parts) + ("STK8321",)) if orig(hw) else None)
                p = fa.plan(b, recipe="stk_core", assume_chip_id=0x23, stamp=VersionStamp.none())
        else:
            p = fa.plan(b, recipe="stk_core", assume_chip_id=0x23, stamp=VersionStamp.none())
        assert p.template == "stk_gesture_b"
        out[key] = (b, fa.materialise(p), p.sitemap, dict(p.helper_exports))
    return out


@pytest.mark.parametrize("key", ["compact", "stock", "rt12"])
def test_all_three_hook_proofs_pass(builds, key):
    base, out, sm, exports = builds[key]
    cm = harness.code_map(base)
    ctx = _ctx(base, out, sm, exports)
    eq = hooks.prove_equiv(ctx, cm)
    assert eq.passed, eq.detail
    assert eq.detail["cases"] == 5 * 3 + 5 * 3 * 3 + 5 * 5 + 5
    assert len(eq.detail["d8"]) == 4 and all(r["killed"] for r in eq.detail["d8"])
    g = hooks.prove_gesture(ctx, cm)
    assert g.passed, g.detail
    assert g.detail["chip_stop_payload"] == [("0x7b", "00")]
    assert g.detail["chip_run_payload_base"] == [("0x7b", "5a")]
    d = hooks.prove_disconnect(ctx, cm)
    assert d.passed, d.detail
    assert d.detail["timer_create_slots"] == [hex(sm.symbols["timer_slot_ram"])]


def test_compact_agrees_with_the_pinned_exact_image_facts(builds):
    base, out, sm, exports = builds["compact"]
    # tests/test_fwoptical_unified.py: the disconnect stops 0x209CBC; mode byte 0x209CAC; link 0x209E09.
    assert sm.symbols["timer_slot_ram"] == 0x209CBC and sm.symbols["mode_byte_ram"] == 0x209CAC
    assert sm.symbols["link_state_ram"] == 0x209E09
    assert hooks.prove_disconnect(_ctx(base, out, sm, exports), harness.code_map(base)).detail[
        "timer_create_slots"] == ["0x209cbc"]


def test_d9_layout_a_template_forced_onto_layout_b_fails_disconnect(builds):
    base, out, sm, exports = builds["stock"]
    tpl_a, _ = helpers.load("stk_compact_a")
    host = sm.symbols["x48_start"]
    forced = helpers.instantiate(tpl_a, sm.symbols, host=host, bias=sm.bias)   # bypasses check_requires
    assert tpl_a.exports == helpers.load("stk_gesture_b")[0].exports            # hooks still land on exports
    mut = bytearray(out)
    mut[host:host + len(forced)] = forced
    res = hooks.prove_disconnect(_ctx(base, bytes(mut), sm, exports), harness.code_map(base))
    assert not res.passed
    assert any("slot differs" in p or "state after disconnect" in p for p in res.detail["problems"])
    with pytest.raises(fa.Refusal) as exc:
        helpers.check_requires(tpl_a, {"layout": "B", "chip_id": 0x23})
    assert exc.value.code is fa.RefusalCode.TEMPLATE_LAYOUT


def test_helper_writing_a_wrong_run_value_breaks_equivalence(builds):
    base, out, sm, exports = builds["stock"]
    lo = exports["chip_control"]
    i = out.index(bytes.fromhex("5a20"), lo, exports["disconnect_cleanup"])     # movs r0,#0x5a in the helper
    mut = bytearray(out)
    mut[i] = 0x5B
    _, bad, _ = hooks.hook_equivalence(base, bytes(mut), sm, harness.code_map(base), families=("chip_control",))
    assert bad and all(b[0] == "chip_control" for b in bad)


def test_gesture_gate_that_still_calls_the_optical_path_fails(builds):
    base, out, sm, exports = builds["stock"]
    lo = exports["sensor_enable_gate"]
    i = out.index(bytes.fromhex("0429"), lo, lo + 8)                             # cmp r1,#4
    mut = bytearray(out)
    mut[i] = 0x05                                                                # cmp r1,#5: mode 4 not gated
    res = hooks.prove_gesture(_ctx(base, bytes(mut), sm, exports), harness.code_map(base))
    assert not res.passed and any("sensor_enable in mode 4" in p for p in res.detail["problems"])


def test_replay_mutants_are_found_from_the_base_displaced_code(builds):
    base, out, sm, exports = builds["stock"]
    labels = [m[0] for m in hooks.replay_mutants(base, out, sm, exports)]
    assert labels == [
        f"sensor_enable_gate: nop f8b5 @{exports['sensor_enable_gate'] + 10:#x}",
        f"sensor_enable_gate: nop 0446 @{exports['sensor_enable_gate'] + 12:#x}",
        f"idle_guard: nop a079 @{exports['idle_guard'] + 20:#x}",
        f"idle_guard: nop 0028 @{exports['idle_guard'] + 22:#x}",
    ]


# --------------------------------------------------------- liveness units --
def test_flag_liveness_walk():
    beq, cmp0, movs0, bcs, bl = "00d0", "0028", "0020", "00d2", "00f000f8"
    d = bytes.fromhex(beq + cmp0)
    assert not hooks.flags_dead_after(d, 0, hooks.Z_FLAG)                 # beq reads Z first
    assert hooks.flags_dead_after(bytes.fromhex(cmp0 + beq), 0, hooks.ALL_FLAGS)
    assert hooks.flags_dead_after(bytes.fromhex(movs0 + bcs), 0, hooks.Z_FLAG)
    assert not hooks.flags_dead_after(bytes.fromhex(movs0 + bcs), 0, hooks.C_FLAG)   # movs keeps C
    assert hooks.flags_dead_after(bytes.fromhex(bl + beq), 0, hooks.ALL_FLAGS)      # AAPCS boundary
    assert not hooks.flags_dead_after(bytes.fromhex("00df" + cmp0), 0, hooks.Z_FLAG)  # svc: unknown


def test_register_liveness_on_the_stock_sites():
    base = (FW / "rt02cr-stock-3.12.02.bin").read_bytes()
    sm = fa.locate(base)
    cm = harness.code_map(base)
    assert hooks.r0_dead_after(base, sm.bias, sm.symbols["disc_hook"] + 4)          # mov r0, r4 follows
    assert hooks.lr_dead_in_function(cm, base, sm.bias, cm.enclosing(sm.symbols["idle_site"]))
    assert hooks.entry_arg_regs(base, sm.bias, sm.symbols["indicator_cancel"]) == frozenset()
    assert hooks.entry_arg_regs(base, sm.bias, sm.symbols["chip_write"]) == frozenset({0, 1, 2})
