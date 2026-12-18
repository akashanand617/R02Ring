"""Chip-ID attestation plan and parser (engineer C; design 8.4, K7/K10).

The plan is executed only against the SIMULATED ring of
tests/fwadapter_fake_ring.py (B's executor). Nothing touches a device.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import acquire, attest
from whip.fwadapter.contracts import ReadResult, RefusalCode, RingIdentity
from whip.fwadapter.plan import VersionStamp

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = json.loads((ROOT / "tests" / "data" / "fwadapter_golden.json").read_text())["images"]
MAPS = {"stock": "rt02cr-stock-3.12.02.bin", "25hz": "rt02cr-25hz.bin", "rt12": "rt12col-stock-1.00.00.bin"}
STOCK_RING = RingIdentity("FAKE-STOCK", "COLMI R02_STOCK", "RT02CR_V3.1", "RT02CR_3.12.02_260824")


@pytest.fixture(scope="module")
def stock():
    data = (FW / MAPS["stock"]).read_bytes()
    return data, fa.identify(data), fa.locate(data)


def _execute(memory_partition: bytes, plan, chip: int, **fault):
    ring = fr.FakeRing(fr.partition_memory(memory_partition, {plan.reads[1][0]: bytes([chip])}),
                       dis=plan.ring, faults=fr.FaultPlan(**fault))
    out = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    if out.error is not None:
        return ring, out.error
    return ring, asyncio.run(acquire.finish_session(ring, out.result))


@pytest.mark.parametrize("key", list(MAPS))
def test_chip_id_address_is_derived_from_code_and_equals_f15(key):
    data = (FW / MAPS[key]).read_bytes()
    assert attest.chip_id_address(data, fa.locate(data)) == int(GOLDEN[key]["symbols"]["accel_driver_base_ram"], 16)


def test_plan_shape_and_executor_rules(stock):
    data, ident, sm = stock
    plan = attest.plan_chip_id(ident, sm, STOCK_RING, header=data[0x50:0x450], data=data)
    assert plan.purpose == "chip-id-attestation" and plan.repeats == 2 and plan.max_requests() == 4
    assert plan.reads == ((0x826000, 14), (0x20BD98, 1))
    assert plan.expect_base == (data[0x50:0x5E].hex(), None)
    acquire.validate_read_plan(plan)                            # B's executor rules accept it
    assert acquire.read_plan_from_json(acquire.read_plan_to_json(plan)) == plan


def test_simulated_ring_with_stk_attests_and_p4_accepts(stock):
    data, ident, sm = stock
    plan = attest.plan_chip_id(ident, sm, STOCK_RING, header=data[0x50:0x450], data=data)
    ring, result = _execute(data[0x50:], plan, 0x23)
    # 4 planned requests + the executor's trailing sentinel re-read of read 0.
    assert result.disconnect_confirmed and ring.only_cd01_and_battery() and len(ring.cd_reads) == 5
    assert ring.cd_reads[-1] == plan.reads[0]
    att = attest.parse_chip_id(plan, result, identity=ident)
    assert att.chip_id == 0x23 and att.chip_id_addr == sm.symbols["accel_driver_base_ram"] and att.reads_equal
    p = fa.plan(data, attestation=att, attestation_evidence=(plan, result), stamp=VersionStamp.none())
    assert p.facts["chip_id_source"] == "attested" and p.recipe == "stk_core"


@pytest.mark.parametrize("chip", [0x48, 0x00, 0xFF, 0x11])
def test_unknown_chip_ids_refuse(stock, chip):
    data, ident, sm = stock
    plan = attest.plan_chip_id(ident, sm, STOCK_RING, header=data[0x50:0x450], data=data)
    _, result = _execute(data[0x50:], plan, chip)
    with pytest.raises(fa.Refusal) as exc:
        attest.parse_chip_id(plan, result, identity=ident)
    assert exc.value.code is RefusalCode.ATTEST_CHIP


def test_lis2dw12_attestation_selects_no_stk_recipe(stock):
    data, ident, sm = stock
    plan = attest.plan_chip_id(ident, sm, STOCK_RING, header=data[0x50:0x450], data=data)
    _, result = _execute(data[0x50:], plan, 0x44)
    att = attest.parse_chip_id(plan, result, identity=ident)
    with pytest.raises(fa.Refusal) as exc:
        fa.plan(data, recipe="stk_core", attestation=att, attestation_evidence=(plan, result),
                stamp=VersionStamp.none())
    assert exc.value.code is RefusalCode.RECIPE_NONE


def test_header_of_another_image_disagreeing_passes_and_no_disconnect_refuse(stock):
    data, ident, sm = stock
    plan = attest.plan_chip_id(ident, sm, STOCK_RING, header=data[0x50:0x450], data=data)
    other = (FW / MAPS["25hz"]).read_bytes()
    _, result = _execute(other[0x50:], plan, 0x23)                 # a ring holding another image
    with pytest.raises(fa.Refusal) as exc:
        attest.parse_chip_id(plan, result, identity=ident)
    assert exc.value.code is RefusalCode.ATTEST_CHIP and "header" in exc.value.detail["reason"]
    _, err = _execute(data[0x50:], plan, 0x23, flip_bit=(3, 0))    # second pass chip byte differs
    assert isinstance(err, fa.Refusal) and err.code is RefusalCode.ACQ_DISAGREE
    _, good = _execute(data[0x50:], plan, 0x23)
    with pytest.raises(fa.Refusal):
        attest.parse_chip_id(plan, dataclasses.replace(good, disconnect_confirmed=False), identity=ident)
    forged = ReadResult(plan_sha256="0" * 64, replies=good.replies, transcript_sha256=good.transcript_sha256,
                        disconnect_confirmed=True)
    with pytest.raises(fa.Refusal):
        attest.parse_chip_id(plan, forged, identity=ident)


def test_plan_refuses_a_ring_whose_dis_differs_from_the_image(stock):
    data, ident, sm = stock
    d507 = RingIdentity("FAKE-D507", "COLMI R02_D507", "RT02CR_V3.1", "RT02CR_3.12.92_260428")
    with pytest.raises(fa.Refusal) as exc:
        attest.plan_chip_id(ident, sm, d507, header=data[0x50:0x450], data=data)
    assert exc.value.code is RefusalCode.ATTEST_CHIP           # 3.12.92 is never assumed to be 3.12.02
    rt12 = RingIdentity("FAKE-RT12", "R02_RT12", "RT12COL_V1.0", "RT12COL_1.00.00_260520")
    with pytest.raises(fa.Refusal):
        attest.plan_chip_id(ident, sm, rt12, header=data[0x50:0x450], data=data)


def test_selector_that_reads_another_byte_refuses(stock):
    data, ident, sm = stock
    mut = bytearray(data)
    sel = sm.symbols["chip_selector"]
    ldrb = next(o for o in range(sel - 2, sel - 24, -2) if mut[o + 1] == 0x78 and mut[o] & 7 == 0)
    mut[ldrb] |= 1 << 6                                          # ldrb r0,[r0,#1]
    with pytest.raises(fa.Refusal) as exc:
        attest.chip_id_address(bytes(mut), sm)
    assert exc.value.code is RefusalCode.ATTEST_CHIP
