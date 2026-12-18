"""Layout-B STK helper template (engineer C; design 8.5, contract K11).

Pinned bytes are authoritative. Checks that need clang skip with an explicit
``toolchain-unavailable`` message, never pass silently. Offline; the generator
writes only into pytest's tmp_path here.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip import fwoptical_unified as fu
from whip.fwadapter import helpers
from whip.fwadapter.tools import gen_template as gen

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
PINNED = ROOT / "whip" / "fwadapter" / "templates" / "stk_gesture_b.json"
needs_clang = pytest.mark.skipif(gen.clang() is None, reason=gen.TOOLCHAIN_UNAVAILABLE)


@pytest.fixture(scope="module")
def stock():
    data = (FW / "rt02cr-stock-3.12.02.bin").read_bytes()
    return data, fa.locate(data)


def test_pinned_template_loads_self_checks_and_records_its_admission():
    tpl, meta = helpers.load("stk_gesture_b")
    doc = json.loads(PINNED.read_text())
    assert len(tpl.code) == 188 and tpl.align == 4
    assert tpl.requires == frozenset({"layout:B", "chip:0x23"})
    assert tpl.exports == {"sensor_enable_gate": 0, "idle_guard": 36, "chip_control": 72,
                           "disconnect_cleanup": 144}
    assert meta["admitted"] is True and doc["admission"].startswith("ADMITTED by Akash Anand, 2026-12-17")
    assert doc["source_sha256"] == hashlib.sha256((ROOT / doc["source"]).read_bytes()).hexdigest()
    assert {s.symbol for s in tpl.slots} == {"mode_byte_ram", "state_base_ram", "link_state_ram",
                                            "indicator_cancel", "sensor_enable_resume", "chip_write",
                                            "disc_cleanup", "timer_stop_delete"}


def test_reference_symbols_are_the_located_stock_values(stock):
    data, sm = stock
    tpl, meta = helpers.load("stk_gesture_b")
    assert all(sm.symbols[k] == v for k, v in tpl.reference_symbols.items())
    assert meta["reference_host_offset"] == sm.symbols["x48_start"] and meta["reference_bias"] == sm.bias
    ref = helpers.instantiate(tpl, sm.symbols, host=sm.symbols["x48_start"], bias=sm.bias)
    assert hashlib.sha256(ref).hexdigest() == tpl.reference_sha256


def test_slot_property_only_slot_bytes_depend_on_symbols(stock):
    data, sm = stock
    tpl, _ = helpers.load("stk_gesture_b")
    rt12 = fa.locate((FW / "rt12col-stock-1.00.00.bin").read_bytes())
    a = helpers.instantiate(tpl, sm.symbols, host=sm.symbols["x48_start"], bias=sm.bias)
    b = helpers.instantiate(tpl, rt12.symbols, host=rt12.symbols["x48_start"], bias=rt12.bias)
    slot_bytes = {s.offset + i for s in tpl.slots for i in range(4)}
    diff = {i for i in range(len(a)) if a[i] != b[i]}
    assert diff and diff <= slot_bytes
    assert all(a[i] == tpl.code[i] for i in range(len(a)) if i not in slot_bytes)


def test_layout_a_template_is_refused_on_layout_b(stock):
    data, _ = stock
    with pytest.raises(fa.Refusal) as exc:
        fa.plan(data, recipe="stk_core", placement="fee7-db", template="stk_compact_a",
                assume_chip_id=0x23, stamp=fa.VersionStamp.none())
    assert exc.value.code is fa.RefusalCode.TEMPLATE_LAYOUT


@needs_clang
def test_layout_a_parameters_reproduce_the_pinned_compact_blob():
    base = (FW / "rt02cr-25hz.bin").read_bytes()
    sm = fa.locate(base)
    blob, exports = gen.assemble(gen.params_for(sm.symbols, sm.bias, sm.layout), 0)
    assert blob == fu.HELPER_BLOB and exports == fu.HELPERS


@needs_clang
def test_pinned_b_bytes_match_a_fresh_clang_run_with_the_real_stock_values(stock):
    data, sm = stock
    tpl, _ = helpers.load("stk_gesture_b")
    real, exports = gen.assemble(gen.params_for(sm.symbols, sm.bias, sm.layout), 1)
    assert real == helpers.instantiate(tpl, sm.symbols, host=sm.symbols["x48_start"], bias=sm.bias)
    assert exports == tpl.exports


@needs_clang
def test_generator_round_trip_equals_the_pinned_json(stock, tmp_path):
    data, _ = stock
    doc = gen.generate(data)
    pinned = json.loads(PINNED.read_text())
    doc.pop("toolchain"), pinned.pop("toolchain")
    # the generator emits an unadmitted template; admission is a separate human edit
    assert doc.pop("admitted") is False and pinned.pop("admitted") is True
    doc.pop("admission"), pinned.pop("admission")
    assert doc == pinned
    out = tmp_path / "t.json"
    assert gen.main(["--reference", str(FW / "rt02cr-stock-3.12.02.bin"), "--out", str(out)]) == 0
    with pytest.raises(FileExistsError):
        gen.main(["--reference", str(FW / "rt02cr-stock-3.12.02.bin"), "--out", str(out)])


@needs_clang
def test_generator_refuses_relocations_and_leaked_parameters(tmp_path, monkeypatch):
    bad = tmp_path / "bad.S"
    bad.write_text(".syntax unified\n.thumb\n.section .text.sensor_enable_gate,\"ax\",%progbits\n"
                   "sensor_enable_gate:\n    bl external_symbol\n")
    with pytest.raises(gen.GenError, match="relocation"):
        gen.assemble({}, 1, source=bad)
    leak = tmp_path / "leak.S"
    # A parameter leaking into an immediate (bits that differ between the two sentinel runs).
    src = gen.SOURCE.read_text().replace("cmp     r1, #4", "movs    r2, #((RAW_MODE >> 20) & 0xff)\n    cmp     r1, #4", 1)
    leak.write_text(src)
    monkeypatch.setattr(gen, "SOURCE", leak)
    with pytest.raises(gen.GenError, match="outside slots|whole parameter"):
        gen.derive_slots(1)
