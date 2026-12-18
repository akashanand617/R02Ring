"""Protected set and typed carve-outs (design 6.6, 10)."""
from __future__ import annotations

import importlib
from functools import lru_cache
from pathlib import Path

import pytest

from whip.fwadapter import protect
from whip.fwadapter.contracts import PAYLOAD_START, Refusal, RefusalCode
from whip.fwadapter.locate import _Ctx, locate
from whip.fwadapter.plan import Edit, check_edits

FW = Path(__file__).resolve().parents[1] / "firmware"


@lru_cache(maxsize=None)
def mapped(name: str):
    d = (FW / name).read_bytes()
    return d, locate(d), _Ctx(d).cm


@pytest.mark.parametrize("name", ["rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin"])
def test_one_edit_inside_each_protected_range_refuses(name):
    d, sm, cm = mapped(name)
    tested = 0
    for lo, hi, reason in sm.protected:
        off = max(lo, PAYLOAD_START)
        off += (-off) % 4
        if off >= hi:
            continue
        edit = Edit(off, d[off:off + 1], bytes([d[off] ^ 1]), "helper", "probe", reason)
        with pytest.raises(Refusal) as exc:
            check_edits(d, sm, [edit], cm=cm)
        assert exc.value.code is RefusalCode.EDIT_PROTECTED, reason
        tested += 1
    assert tested >= 40


def test_protected_set_covers_required_items():
    d, sm, cm = mapped("rt02cr-25hz.bin")
    reasons = {r for _, _, r in sm.protected}
    for need in ("container header", "reset pool", "service setup", "UART database", "DFU database",
                 "DIS database", "FEE7 database", "HID database", "CRC-16 table", "DFU forward closure",
                 "DFU reassembly timer immediate", "CD handler", "UART notify enqueue",
                 "legacy gate and fast dispatcher", "receive prelude", "UART 128-bit UUID",
                 "relocated overlay"):
        assert need in reasons, need
    assert protect.protected_hit(sm.protected, sm.symbols["dfu_timer_imm"], 1)
    for f in sm.dfu_closure:
        for lo, hi in cm.spans(f):
            assert protect.protected_hit(sm.protected, lo, hi - lo)


def test_retry_limits_outside_protection_on_known_maps():
    for name in ("rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin"):
        _, sm, _ = mapped(name)
        for off in sm.queue_retry_limits:
            assert not protect.protected_hit(sm.protected, off, 1), (name, hex(off))
        assert {k for _, _, k in sm.carve_outs} == {"fee7_call", "fee7_db"}


def test_fee7_call_carve_out_requires_its_kind():
    d, sm, cm = mapped("rt02cr-25hz.bin")
    fee7 = [s for s in sm.services if s.kind == "FEE7"][0]
    uart = [s for s in sm.services if s.kind == "UART"][0]
    retire = bytes.fromhex("ff2000bf")
    edit = Edit(fee7.call_site, d[fee7.call_site:fee7.call_site + 4], retire, "retire_call", "fee7_call", "t")
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [edit], cm=cm)                         # no carve kind declared
    assert exc.value.code is RefusalCode.EDIT_PROTECTED
    check_edits(d, sm, [edit], cm=cm, carve_kinds=frozenset({protect.CARVE_FEE7_CALL}))
    wrong = Edit(uart.call_site, d[uart.call_site:uart.call_site + 4], retire, "retire_call", "fee7_call", "t")
    with pytest.raises(Refusal) as exc:                           # the UART call is never carved out
        check_edits(d, sm, [wrong], cm=cm, carve_kinds=frozenset({protect.CARVE_FEE7_CALL}))
    assert exc.value.code is RefusalCode.EDIT_PROTECTED


def test_edit_checks_old_bytes_overlap_and_boundary():
    d, sm, cm = mapped("rt02cr-stock-3.12.02.bin")
    imm = sm.symbols["raw_timer_imm"]
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [Edit(imm, b"\x04", b"\x04", "imm", "raw_timer_imm", "t")], cm=cm)
    assert exc.value.code is RefusalCode.EDIT_OLD_MISMATCH
    a = Edit(imm, d[imm:imm + 1], b"\x04", "imm", "raw_timer_imm", "t")
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [a, a], cm=cm)
    assert exc.value.code is RefusalCode.EDIT_OVERLAP
    se = sm.symbols["sensor_enable"]
    with pytest.raises(Refusal) as exc:                            # starts mid-instruction
        check_edits(d, sm, [Edit(se + 5, d[se + 5:se + 7], b"\x00\xbf", "hook", "x", "t")], cm=cm)
    assert exc.value.code is RefusalCode.EDIT_BOUNDARY


def test_dfu_signature_broken_means_no_build():
    d = bytearray((FW / "rt02cr-25hz.bin").read_bytes())
    _, sm, _ = mapped("rt02cr-25hz.bin")
    d[sm.symbols["dfu_timer_imm"] - 6] ^= 0x01
    d[0x0C:0x10] = (sum(d[0x50:]) & 0xFFFFFFFF).to_bytes(4, "little")
    pipeline = importlib.import_module("whip.fwadapter.pipeline")
    from whip.fwadapter.plan import VersionStamp
    with pytest.raises(Refusal) as exc:
        pipeline.plan(bytes(d), assume_chip_id=0x23, stamp=VersionStamp.none())
    assert exc.value.code is RefusalCode.PROTECT_UNLOCATED
