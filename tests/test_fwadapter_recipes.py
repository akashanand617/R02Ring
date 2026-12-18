"""Recipes, templates, tier agreement and the oracle tier (design 6.7, 10).

Acceptance (in memory, no file written):
* portable stk_core + fee7-db on the 25 Hz base == fwoptical_unified.patch_map()
  and SHA-256 7e2b3e2e...1243 byte for byte;
* rate25 + V1 extras on RT12COL stock == legacy_patch_map() and the V1 pin;
* every oracle row reproduces its pin and firmware/SHA256SUMS; non-revoked
  rows equal the archived files byte for byte.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip import fwoptical_unified, fwrt12col_unified
from whip.fwadapter import helpers, thumb
from whip.fwadapter.contracts import REVOKED_SHA256, Refusal, RefusalCode, SensorAttestation, RingIdentity
from whip.fwadapter.recipes import oracle

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
COMPACT_SHA = "7e2b3e2e61906031f5b79262ca39022fc34518ab421f814a586f9e49f8691243"
NONE = fa.VersionStamp.none()


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


def sums() -> dict[str, str]:
    out = {}
    for line in (FW / "SHA256SUMS").read_text().splitlines():
        if line.strip():
            digest, name = line.split()
            out[name] = digest
    return out


def test_portable_compact_equals_patch_map_and_pinned_sha():
    base = image("rt02cr-25hz.bin")
    p = fa.plan(base, recipe="stk_core", placement="fee7-db", assume_chip_id=0x23, stamp=NONE)
    assert {e.offset: e.new for e in p.edits} == fwoptical_unified.patch_map()
    out = fa.materialise(p)
    assert hashlib.sha256(out).hexdigest() == COMPACT_SHA
    assert out == fwoptical_unified.build(base)
    assert p.tier_ceiling == "REPRODUCTION_ONLY"
    fee7 = [s for s in p.sitemap.services if s.kind == "FEE7"][0]
    uart = [s for s in p.sitemap.services if s.kind == "UART"][0]
    retired = [e for e in p.edits if e.kind == "retire_call"]
    assert [e.offset for e in retired] == [fee7.call_site] and fee7.call_site != uart.call_site


def test_portable_rt12col_v1_equals_legacy_map_and_pin():
    base = image("rt12col-stock-1.00.00.bin")
    stamp = fa.VersionStamp(date="260927", wrapper=True, release="1.00.01_")
    p = fa.plan(base, recipe="rt12col_v1", assume_chip_id=0x44, stamp=stamp)
    assert {e.offset: e.new for e in p.edits} == fwrt12col_unified.legacy_patch_map()
    out = fa.materialise(p)
    assert hashlib.sha256(out).hexdigest() == fwrt12col_unified.LEGACY_CANDIDATE_SHA256
    assert out == image("rt12col-25hz-health-default-gesture-v1-experimental.bin")
    assert p.tier_ceiling == "REPRODUCTION_ONLY"


@pytest.mark.parametrize("name,old", [("rt02cr-33hz.bin", 3), ("rt02cr-low-latency.bin", 2)])
def test_rate25_on_siblings_sets_only_the_immediate(name, old):
    p = fa.plan(image(name), recipe="rate25", assume_chip_id=0x23, stamp=NONE)
    assert [(e.role, e.old, e.new) for e in p.edits] == [("raw_timer_imm", bytes([old]), b"\x04")]
    out = fa.materialise(p)
    assert out[0x450:] == image("rt02cr-25hz.bin")[0x450:]       # same payload as the 25 Hz image


def test_rate25_on_the_25hz_base_is_empty_and_the_empty_plan_refuses():
    """Regression (safety-gates-r1-13): rate25 on the 25 Hz base yields no edit;
    a zero-edit plan used to be accepted and then crash build() with an
    untyped IndexError. It now refuses RECIPE_NONE at P7."""
    from whip.fwadapter import recipes as recipes_mod
    from whip.fwadapter.locate import _Ctx
    base = image("rt02cr-25hz.bin")
    sm, c = fa.locate(base), _Ctx(base)
    ctx = recipes_mod.RecipeContext(data=base, sitemap=sm, identity=fa.identify(base), facts={"chip_id": 0x23},
                                    placement="x48-branch", template=None, cm=c.cm, ram_range=c.ram_range)
    assert recipes_mod.stage_fn("rate25")(ctx).edits == []
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RefusalCode.RECIPE_NONE and exc.value.stage == "P7"


def test_rate25_on_stock_edits_exactly_the_five_classes():
    p = fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="rate25", assume_chip_id=0x23, stamp=NONE)
    roles = sorted(e.role for e in p.edits)
    assert roles == sorted(["notify_call_1", "notify_call_2", "notify_call_5", "conn_param_call",
                            "maintenance_literal", "raw_timer_imm",
                            "queue_retry_uart_limit", "queue_retry_uart_delay",
                            "queue_retry_dfu_limit", "queue_retry_dfu_delay"])
    assert p.tier_ceiling == "ANALYSIS_ONLY"


def test_every_oracle_row_reproduces_pins_and_sha256sums():
    listed = sums()
    bases = {"rt02cr/25hz": image("rt02cr-25hz.bin"), "rt12col/stock-1.00.00": image("rt12col-stock-1.00.00.bin")}
    assert len(oracle.ROWS) == 12
    for row in oracle.ROWS:
        digest = oracle.reproduce_digest(row.row_id, bases[row.base_row])
        assert digest == oracle.pinned_sha256(row), row.row_id
        if row.archive:
            assert listed[row.archive] == digest, row.row_id
        if digest in REVOKED_SHA256:
            with pytest.raises(Refusal) as exc:
                oracle.reproduce(row.row_id, bases[row.base_row])
            assert exc.value.code is RefusalCode.DENY_REVOKED
        else:
            out = fa.reproduce(row.row_id, bases[row.base_row])
            if row.archive:
                assert out == image(row.archive), row.row_id


def test_rt12col_versions_each_pinned_in_sha256sums():
    listed = sums()
    rt12 = [r for r in oracle.ROWS if r.row_id.startswith("rt12col/")]
    assert [r.row_id for r in rt12] == ["rt12col/v1", "rt12col/v2", "rt12col/v3", "rt12col/v4-lp2",
                                        "rt12col/v5-lp1", "rt12col/v6", "rt12col/v7", "rt12col/v8",
                                        "rt12col/v9", "rt12col/v10"]
    for r in rt12:
        assert listed[r.archive] == oracle.pinned_sha256(r)
    with pytest.raises(Refusal):
        oracle._builder("whip.fwrt12col_unified:build")            # defaults to revoked V4


def test_x48_branch_build_keeps_ble_setup_identical():
    base = image("rt02cr-25hz.bin")
    p = fa.plan(base, recipe="stk_core", placement="x48-branch", assume_chip_id=0x23, stamp=NONE)
    out = fa.materialise(p)
    sm = p.sitemap
    lo, hi = sm.symbols["service_setup"], sm.symbols["service_setup"] + 52
    assert out[lo:hi] == base[lo:hi]
    for s in sm.services:
        assert out[s.database:s.database + s.size] == base[s.database:s.database + s.size]
        assert out[s.call_site:s.call_site + 4] == base[s.call_site:s.call_site + 4]
    start, end = sm.symbols["x48_start"], sm.symbols["x48_end"]
    tpl, _ = helpers.load("stk_compact_a")
    assert out[start + len(tpl.code):end] == base[start + len(tpl.code):end]
    beq = sm.sites["x48_beq"].offset
    assert thumb.bcc(out, beq) == (0, sm.symbols["x48_redirect_island"])
    assert p.tier_ceiling == "ANALYSIS_ONLY"
    assert any("decision 12.1" in r for r in p.tier_reasons)


def test_template_file_matches_generator_and_reference():
    doc = json.loads((ROOT / "whip" / "fwadapter" / "templates" / "stk_compact_a.json").read_text())
    assert doc == helpers.generate_stk_compact_a()
    tpl, meta = helpers.load("stk_compact_a")
    sm = fa.locate(image("rt02cr-25hz.bin"))
    for k, v in tpl.reference_symbols.items():
        assert sm.symbols[k] == v, k
    blob = helpers.instantiate(tpl, sm.symbols, host=meta["reference_host_offset"], bias=sm.bias)
    assert blob == fwoptical_unified.HELPER_BLOB
    assert hashlib.sha256(blob).hexdigest() == tpl.reference_sha256


def test_instantiate_changes_only_slot_bytes():
    tpl, _ = helpers.load("stk_compact_a")
    a = fa.locate(image("rt02cr-25hz.bin")).symbols
    b = {k: v + (0x10 if k.endswith("_ram") else 0x20) for k, v in a.items()}
    x = helpers.instantiate(tpl, a, host=0x1000, bias=0x825FB0)
    y = helpers.instantiate(tpl, b, host=0x1000, bias=0x825FB0)
    slot_bytes = {s.offset + i for s in tpl.slots for i in range(4)}
    diff = {i for i in range(len(x)) if x[i] != y[i]}
    assert diff and diff <= slot_bytes
    with pytest.raises(Refusal) as exc:
        helpers.instantiate(tpl, {k: v for k, v in a.items() if k != "link_state_ram"}, host=0x1000, bias=0)
    assert exc.value.code is RefusalCode.RELOC_UNBOUND
    with pytest.raises(Refusal) as exc:
        helpers.instantiate(tpl, a, host=0x1002, bias=0)
    assert exc.value.code is RefusalCode.RELOC_RANGE


def test_layout_a_template_on_layout_b_refuses():
    with pytest.raises(Refusal) as exc:
        fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="stk_core", template="stk_compact_a",
                assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RefusalCode.TEMPLATE_LAYOUT


def test_layout_b_stk_build_needs_c_template():
    tpl_b = ROOT / "whip" / "fwadapter" / "templates" / "stk_gesture_b.json"
    if tpl_b.exists():
        p = fa.plan(image("rt02cr-stock-3.12.02.bin"), assume_chip_id=0x23, stamp=NONE)
        assert p.template == "stk_gesture_b" and p.tier_ceiling == "ANALYSIS_ONLY"
    else:
        with pytest.raises(Refusal) as exc:
            fa.plan(image("rt02cr-stock-3.12.02.bin"), assume_chip_id=0x23, stamp=NONE)
        assert exc.value.code is RefusalCode.RECIPE_NONE


@pytest.mark.parametrize("name,chip,code", [
    ("rt02cr-25hz.bin", 0x44, RefusalCode.RECIPE_NONE),            # no layout-A LIS template
    ("rt02cr-25hz.bin", 0x48, RefusalCode.ATTESTATION_MISMATCH),
    # (phase 2, E4: rt12col-stock with 0x44 now plans lis2dw12_core; see tests/test_fwadapter_lis.py)
])
def test_recipe_selection_refusals(name, chip, code):
    with pytest.raises(Refusal) as exc:
        fa.plan(image(name), assume_chip_id=chip, stamp=NONE)
    assert exc.value.code is code


def test_missing_attestation_and_stamp_refuse():
    with pytest.raises(Refusal) as exc:
        fa.plan(image("rt02cr-25hz.bin"), stamp=NONE)
    assert exc.value.code is RefusalCode.ATTESTATION_MISSING
    with pytest.raises(Refusal) as exc:
        fa.plan(image("rt02cr-25hz.bin"), assume_chip_id=0x23)
    assert exc.value.code is RefusalCode.STAMP_UNDECIDED


def _attestation(base: bytes, **over) -> SensorAttestation:
    from dataclasses import replace
    from tests.fwadapter_fake_ring import attested
    att, _ = attested(base)
    return replace(att, **over)


def test_attestation_binding():
    from tests.fwadapter_fake_ring import attested
    base = image("rt02cr-25hz.bin")
    att, evidence = attested(base)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=NONE)
    assert p.facts["chip_id_source"] == "attested"
    for over in ({"base_payload_sha256": "f" * 64}, {"chip_id_addr": 0x20BD98}, {"reads_equal": False}):
        with pytest.raises(Refusal) as exc:
            fa.plan(base, attestation=_attestation(base, **over), attestation_evidence=evidence, stamp=NONE)
        assert exc.value.code is RefusalCode.ATTESTATION_MISMATCH
    with pytest.raises(Refusal) as exc:              # a 0x48 reply: parse_chip_id refuses the evidence
        fa.plan(base, attestation=att, attestation_evidence=_chip48_evidence(base), stamp=NONE)
    assert exc.value.code is RefusalCode.ATTESTATION_MISMATCH


def _chip48_evidence(base: bytes):
    from tests.fwadapter_fake_ring import attested
    att, (plan, result) = attested(base)
    one = (result.replies[0], bytes([0x48]))
    from dataclasses import replace
    return plan, replace(result, replies=one + one)


def test_hand_written_attestation_without_an_executed_read_is_refused():
    """Regression (safety-gates-r1-05): P4 used to accept ANY SensorAttestation
    whose payload hash, address, reads_equal flag and hardware matched, so a
    hand-written JSON lifted the 'chip ID assumed' cap. It now needs the
    executed ReadPlan and ReadResult and re-derives the attestation."""
    from dataclasses import replace
    from tests.fwadapter_fake_ring import attested
    base = image("rt02cr-25hz.bin")
    att, (plan, result) = attested(base)
    forged = replace(att, plan_sha256="0" * 64, transcript_sha256="1" * 64)
    for kwargs in ({"attestation": forged},                                       # no evidence at all
                   {"attestation": forged, "attestation_evidence": (plan, result)},  # not what the plan gives
                   {"attestation": att, "attestation_evidence": (plan, replace(result, disconnect_confirmed=False))},
                   {"attestation": att, "attestation_evidence": (plan, replace(result, plan_sha256="2" * 64))},
                   {"attestation": replace(att, ring=replace(att.ring, dis_firmware="RT02CR_3.12.92_260428")),
                    "attestation_evidence": (plan, result)}):
        with pytest.raises(Refusal) as exc:
            fa.plan(base, stamp=NONE, **kwargs)
        assert exc.value.code is RefusalCode.ATTESTATION_MISMATCH, kwargs.keys()


def test_date_stamp_rewrites_three_records_and_wrapper():
    base = image("rt02cr-25hz.bin")
    p = fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=fa.VersionStamp(date="900001"))
    out = fa.materialise(p)
    for _, date in p.sitemap.version_records:
        assert out[date:date + 6] == b"900001"
    assert out[0x10:0x30].split(b"\0")[0] == b"RT02CR_3.12.07_900001"
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=fa.VersionStamp(date="9x0001"))
    assert exc.value.code is RefusalCode.STAMP_UNDECIDED
