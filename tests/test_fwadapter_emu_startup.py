"""E-STARTUP (engineer C): emulated service registration, F6 and its negative controls.

Offline: images are read from firmware/ and modified only in memory. Nothing
here touches a ring. The fixture from the fake-ring module fails the module if
firmware/, data/ or ios/ change.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip import fwoptical_unified as fu
from whip.fwadapter.contracts import EmuContext
from whip.fwadapter.emu import harness, startup
from whip.fwadapter.plan import VersionStamp

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = json.loads((ROOT / "tests" / "data" / "fwadapter_golden.json").read_text())["images"]
MAPS = {"stock": "rt02cr-stock-3.12.02.bin", "25hz": "rt02cr-25hz.bin", "rt12": "rt12col-stock-1.00.00.bin"}
F6_ORDER = ["UART", "DFU", "DIS", "FEE7", "HID"]
F6_SIZES = [0xA8, 0xA8, 0xFC, 0xFC, 0x2F4]
SERVER_INIT, ADD_SERVICE = 0x3100, 0x3102


def _img(name: str) -> bytes:
    return (FW / name).read_bytes()


def _sym(key: str, name: str) -> int:
    return int(GOLDEN[key]["symbols"][name], 16)


@pytest.fixture(scope="module")
def located():
    return {k: (_img(v), fa.locate(_img(v))) for k, v in MAPS.items()}


def _ctx(base, output, sm, expected, recipe="stk_core"):
    return EmuContext(recipe=recipe, layout=sm.layout, base=base, output=output, base_sitemap=sm,
                      helper_exports={}, expected_services_out=tuple(expected), fingerprint=None)


@pytest.mark.parametrize("key", list(MAPS))
def test_f6_registration_on_every_vendor_map(located, key):
    data, sm = located[key]
    tr = startup.trace(data, _sym(key, "service_setup"))
    assert tr.declared == 5 and tr.executed == 235
    assert [r.kind for r in tr.registrations] == F6_ORDER
    assert [r.size for r in tr.registrations] == F6_SIZES
    assert [r.service_id for r in tr.registrations] == [0, 1, 2, 3, 4]
    # Route 2 (execution) equals route 1 (static content classification) and the golden table.
    assert [(r.kind, r.database) for r in tr.registrations] == [(s.kind, s.database) for s in sm.services]
    golden = GOLDEN[key]["services"]
    assert {r.kind: (r.database, r.size) for r in tr.registrations} == \
        {k: (int(v["database"], 16), int(v["size"], 16)) for k, v in golden.items()}
    assert [op[1] for op in tr.other_ops[:3]] == [0x3104, 0x3200, 0x3202]
    assert startup.prove_vendor(data, sm).passed


def test_gateway_is_derived_not_assumed(located):
    gateways = {startup.trace(d, sm.symbols["service_setup"]).gateway for d, sm in located.values()}
    assert len(gateways) == 1                     # one ROM gateway, found as the first trapped call


def test_compact_fee7_build_fails_e_startup_with_the_named_4_of_5_hazards(located):
    """Regression (boot-services-r1-01): the pinned compact fee7-db candidate
    (7e2b3e2e...) declares server_init(5) and adds four services, and HID's
    assigned service ID moves from 4 to 3. Before the fix E-STARTUP PASSED it;
    now it fails with each hazard named. Its registered kinds are still the
    four kept services, and UART is untouched."""
    base, sm = located["25hz"]
    cand = fu.build(base)
    res = startup.prove(_ctx(base, cand, sm, ["UART", "DFU", "DIS", "HID"]))
    assert not res.passed
    assert [k for k, *_ in res.detail["output"]] == ["UART", "DFU", "DIS", "HID"]
    problems = " ".join(str(p) for p in res.detail["problems"])
    assert "declares 5 services but registers 4" in problems
    assert "service IDs renumbered" in problems and "('HID', 4, 3)" in problems
    assert "service-ID argument changed" in problems
    assert res.detail["declared_output"] == 5 and res.detail["registered_output"] == 4
    # The UART registration is untouched (the revoked image's defect class).
    assert cand[0x749A:0x749E] == base[0x749A:0x749E]
    # Expecting all five services from this output must fail.
    assert not startup.prove(_ctx(base, cand, sm, F6_ORDER)).passed


def test_negative_control_stub_at_uart_call_loses_uart(located):
    base, sm = located["25hz"]
    uart = next(s for s in sm.services if s.kind == "UART")
    mut = bytearray(base)
    mut[uart.call_site:uart.call_site + 4] = bytes.fromhex("ff2000bf")   # not refreshed: never a valid image
    res = startup.prove(_ctx(base, bytes(mut), sm, ["UART", "DFU", "DIS", "HID"]))
    assert not res.passed
    assert [k for k, *_ in res.detail["output"]] == ["DFU", "DIS", "FEE7", "HID"]


def test_negative_control_helper_over_fee7_database_with_call_intact(located):
    base, sm = located["25hz"]
    mut = bytearray(base)
    mut[fu.HELPER_OFFSET:fu.HELPER_OFFSET + len(fu.HELPER_BLOB)] = fu.HELPER_BLOB
    for expected in (F6_ORDER, ["UART", "DFU", "DIS", "HID"]):
        res = startup.prove(_ctx(base, bytes(mut), sm, expected))
        assert not res.passed
        assert [k for k, *_ in res.detail["output"]] == ["UART", "DFU", "DIS", None, "HID"]


def test_x48_build_on_stock_registers_all_five_unchanged(located):
    base, _ = located["stock"]
    p = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=VersionStamp.none())
    out = fa.materialise(p)
    res = startup.prove(_ctx(base, out, p.sitemap, F6_ORDER))
    assert res.passed, res.detail
    assert res.detail["r3_diffs"] == [] and res.detail["base"] == res.detail["output"]


def test_null_function_pointer_is_a_fault_not_a_skip(located):
    base, sm = located["stock"]
    setup = sm.symbols["service_setup"]
    for code, reason in (("00239847", None),                   # movs r3,#0; blx r3 (ARM-state null)
                         ("01239847", "rom-outside-imports")):  # movs r3,#1; blx r3 (Thumb null)
        mut = bytearray(base)
        mut[setup + 4:setup + 8] = bytes.fromhex(code)          # in place of the first BL
        with pytest.raises(harness.EmuFault) as exc:
            startup.trace(bytes(mut), setup)
        if reason is not None:
            assert exc.value.reason == reason
        res = startup.prove(_ctx(base, bytes(mut), sm, F6_ORDER))
        assert not res.passed and "fault" in res.detail


def test_gateway_argument_into_changed_bytes_is_refused(located):
    base, sm = located["25hz"]
    fee7 = next(s for s in sm.services if s.kind == "FEE7")
    mut = bytearray(base)
    mut[fee7.database + 0x40] ^= 0xFF                  # change a byte inside a registered database
    res = startup.prove(_ctx(base, bytes(mut), sm, F6_ORDER))
    assert not res.passed
    assert any("database bytes changed" in str(p) or "changed span" in str(p) for p in res.detail["problems"])
