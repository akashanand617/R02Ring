"""E-A1 (engineer C): store addresses and timer slot per layout (F7), and refusals.

Offline, in memory. Golden values come from tests/data/fwadapter_golden.json.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip import fwoptical_unified as fu
from whip.fwadapter.contracts import EmuContext
from whip.fwadapter.emu import a1
from whip.fwadapter.plan import VersionStamp

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = json.loads((ROOT / "tests" / "data" / "fwadapter_golden.json").read_text())["images"]
MAPS = {"stock": "rt02cr-stock-3.12.02.bin", "25hz": "rt02cr-25hz.bin", "rt12": "rt12col-stock-1.00.00.bin"}


def _g(key: str, name: str) -> int:
    return int(GOLDEN[key]["symbols"][name], 16)


@pytest.fixture(scope="module")
def located():
    return {k: ((FW / v).read_bytes(), fa.locate((FW / v).read_bytes())) for k, v in MAPS.items()}


@pytest.mark.parametrize("key", list(MAPS))
def test_vendor_a1_stores_and_timer_follow_the_located_layout(located, key):
    data, sm = located[key]
    runs = a1.drive(data, sm)
    a104, _, a105, a102 = runs
    mode, base, slot = _g(key, "mode_byte_ram"), _g(key, "state_base_ram"), _g(key, "timer_slot_ram")
    producer = (_g(key, "producer") + sm.bias) | 1
    if GOLDEN[key]["layout"] == "A":
        assert mode == base and {a for a, _, _ in a104["writes"]} == {mode}
    else:
        assert mode == base + 1 and [(a, v) for a, _, v in a104["writes"]] == [(mode, 4), (base, 1)]
    creates = [args for name, args in a104["calls"] if name == "timer_create"]
    assert creates == [(slot, producer, int(GOLDEN[key]["raw_timer_value"], 16) << 3, 1)]
    assert [n for n, _ in a104["calls"]] == ["owner_release", "owner_request", "timer_create", "producer"]
    assert [args[0] for name, args in a104["calls"] if name.startswith("owner")] == [0xFFFF, 0x800]
    assert [args[0] for name, args in a105["calls"] if name == "timer_stop_delete"] == [slot]
    assert a105["mode"] == 0 and a102["mode"] == 0
    assert a1.prove_vendor(data, sm).passed


def test_compact_candidate_passes_e_a1_and_stores_mode_before_wake(located):
    base, sm = located["25hz"]
    ctx = EmuContext("stk_core", "A", base, fu.build(base), sm, dict(fu.HELPERS), (), None)
    res = a1.prove(ctx)
    assert res.passed, res.detail
    first = res.detail["output"][0]
    assert first["mode_at_wake"] == [4]
    assert "owner_request" not in [n for n, _ in first["calls"]]
    assert res.detail["output_period"] == 32 and res.detail["base_period"] == 32


def test_stk_core_on_stock_sets_rate_four_and_keeps_layout_b(located):
    base, _ = located["stock"]
    p = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=VersionStamp.none())
    out = fa.materialise(p)
    res = a1.prove(EmuContext("stk_core", "B", base, out, p.sitemap, dict(p.helper_exports), (), None))
    assert res.passed, res.detail
    assert res.detail["base_period"] == 0x7D << 3 and res.detail["output_period"] == 4 << 3
    w = res.detail["output"][0]["state_writes"]
    assert {a for a, _, _ in w} == {hex(_g("stock", "mode_byte_ram")), hex(_g("stock", "state_base_ram"))}


def test_wrong_rate_immediate_is_refused(located):
    base, sm = located["25hz"]
    cand = bytearray(fu.build(base))
    cand[sm.symbols["raw_timer_imm"]] = 7
    res = a1.prove(EmuContext("stk_core", "A", base, bytes(cand), sm, dict(fu.HELPERS), (), None))
    assert not res.passed and ("rate immediate", 7) in res.detail["problems"]


def test_stk_core_output_that_still_requests_the_optical_owner_is_refused(located):
    base, sm = located["25hz"]
    # rate25-only output: owner_request(0x800) is still called and no wake precedes the stores.
    # (rate25 on the 25 Hz base edits nothing; a zero-edit plan now refuses at
    # P7, so the version date is stamped to give the plan one edit.)
    p = fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=VersionStamp(date="261216", wrapper=False))
    res = a1.prove(EmuContext("stk_core", "A", base, fa.materialise(p), sm, {}, (), None))
    assert not res.passed
    assert any("owner_request still called" in str(x) for x in res.detail["problems"])


def test_a1_05_must_stop_the_created_slot(located):
    base, sm = located["stock"]
    p = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=VersionStamp.none())
    out = bytearray(fa.materialise(p))
    stop = sm.symbols["raw_stop_call"]
    out[stop - 2:stop] = bytes.fromhex("0c38")        # subs r0,#0x0c instead of #0x10: wrong slot
    res = a1.prove(EmuContext("stk_core", "B", base, bytes(out), sm, dict(p.helper_exports), (), None))
    assert not res.passed and any("timer_stop_delete" in str(x) for x in res.detail["problems"])
