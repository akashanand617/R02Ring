"""Chip-ID attestation on a ring running a LEDGERED DERIVED build of the planned base.

D507 runs 3.12.92 (``rt02cr/d507-accel-3.12.92``, ``base_row`` = the 3.12.01 restore
image). ``attest.plan_chip_id`` on the 3.12.01 container accepts that ring only through
``attest.installed_derived_build``: the derived row declares this base, its archived file
re-hashes to the row, the bytes the chip-ID address derivation reads are untouched by its
edits and the address recomputes equal on both images. Every execution here is against
the SIMULATED ring of tests/fwadapter_fake_ring.py; nothing touches a device.
"""
from __future__ import annotations

import dataclasses
import json
import shutil
from pathlib import Path

import pytest

import whip.fwadapter as fa
from probe import fwadapter_acquire as acq_cli
from probe import fwadapter_onboard as onboard_cli
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import acquire, attest, onboard
from whip.fwadapter.contracts import PAYLOAD_START, ReadPlan, RefusalCode, RingIdentity
from whip.fwadapter.fingerprint import request_count
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
BASE_FILE = FW / "rt02cr-d507-stock-3.12.01-restore.bin"
G92_FILE = FW / "rt02cr-d507-25hz-accel-3.12.92-experimental.bin"
G91_FILE = FW / "rt02cr-d507-25hz-3.12.91-experimental.bin"
ROW92, ROW91, BASE_ROW = "rt02cr/d507-accel-3.12.92", "rt02cr/d507-25hz-3.12.91", "rt02cr/d507-stock-3.12.01"
DIS92, DIS91, DIS01 = "RT02CR_3.12.92_260428", "RT02CR_3.12.91_260428", "RT02CR_3.12.01_260428"
CHIP_ADDR = 0x20BD88
RING92 = dataclasses.replace(fr.D507, dis_firmware=DIS92)
STAMP = fa.VersionStamp(date=None, wrapper=True, release="3.12.94_")
R = RefusalCode


@pytest.fixture(scope="module")
def base():
    data = BASE_FILE.read_bytes()
    ident = fa.identify(data)
    return data, ident, fa.locate(data, identity=ident)


def _ring(dis: str) -> RingIdentity:
    return dataclasses.replace(fr.D507, dis_firmware=dis)


def _ledger(mutate) -> Ledger:
    """A copy of the default ledger with rows changed by ``mutate(rows)`` (never ledger.json)."""
    rows = [dict(r) for r in Ledger.load_default().rows]
    mutate(rows)
    return Ledger(rows, source_sha256="test-derived")


def _row(rows, rid):
    return next(r for r in rows if r["id"] == rid)


def _refuses(code, fn, *args, **kwargs):
    with pytest.raises(fa.Refusal) as exc:
        fn(*args, **kwargs)
    assert exc.value.code is code, exc.value
    return exc.value


def _plan92(base, **kw):
    data, ident, sm = base
    return attest.plan_chip_id(ident, sm, RING92, header=data[0x50:0x450], data=data, **kw)


def _execute(plan, container: bytes, chip: int = 0x23):
    memory = fr.container_memory(container, {plan.reads[1][0]: bytes([chip])})
    return fr.verified_result(plan, memory, dis=plan.ring)


@pytest.fixture(scope="module")
def executed(base):
    plan = _plan92(base)
    result = _execute(plan, G92_FILE.read_bytes())
    return plan, result, attest.parse_chip_id(plan, result, identity=base[1])


# -- accept path -------------------------------------------------------------------------
def test_ledger_declares_the_d507_derived_rows_base():
    led = Ledger.load_default()
    for rid in (ROW91, ROW92):
        assert led.row(rid)["kind"] == "derived" and led.row(rid)["base_row"] == BASE_ROW
    assert led.row(BASE_ROW)["base_eligible"] and led.row(BASE_ROW)["sitemap_digest"]


def test_installed_derived_build_proof_for_392(base):
    data, ident, sm = base
    ib = attest.installed_derived_build(ident, sm, RING92, data=data)
    g92 = G92_FILE.read_bytes()
    row = Ledger.load_default().row(ROW92)
    assert ib.row == ROW92 and ib.dis_firmware == DIS92
    assert (ib.file_sha256, ib.payload_sha256) == (row["file_sha256"], row["payload_sha256"])
    assert ib.path == "firmware/" + G92_FILE.name
    assert ib.header_prefix == g92[PAYLOAD_START - 0x400:][:14]
    assert ib.chip_id_addr == CHIP_ADDR == attest.chip_id_address(data, sm)
    # the derivation read no byte the derived build changed (the 7 edits + header SHA/sums)
    differing = {i for i in range(len(data)) if data[i] != g92[i]}
    assert ib.differing_bytes == len(differing) > 0
    assert not {i for lo, n in ib.derivation_spans for i in range(lo, lo + n)} & differing
    # recomputed on the derived image with its own located SiteMap: same address
    d_ident = fa.identify(g92)
    assert attest.chip_id_address(g92, fa.locate(g92, identity=d_ident)) == CHIP_ADDR


def test_plan_on_base_for_a_392_ring(base):
    plan = _plan92(base)
    row = Ledger.load_default().row(ROW92)
    assert plan.installed_build == (ROW92, row["file_sha256"], row["payload_sha256"])
    assert plan.reads == ((0x826000, 14), (CHIP_ADDR, 1)) and plan.repeats == 2
    assert plan.expect_base == (G92_FILE.read_bytes()[0x50:0x50 + 14].hex(), None)
    assert request_count(plan) == 5                      # 2 reads x 2 + the executor's sentinel
    again = acquire.read_plan_from_json(json.loads(json.dumps(acquire.read_plan_to_json(plan))))
    assert again == plan and again.sha256() == plan.sha256()


def test_plan_on_base_for_a_391_ring(base):
    data, ident, sm = base
    plan = attest.plan_chip_id(ident, sm, _ring(DIS91), header=data[0x50:0x450], data=data)
    assert plan.installed_build[0] == ROW91 and plan.reads[1] == (CHIP_ADDR, 1)


def test_base_ring_plan_is_unchanged(base):
    data, ident, sm = base
    plan = attest.plan_chip_id(ident, sm, _ring(DIS01), header=data[0x50:0x450], data=data)
    assert plan.installed_build is None and "installed_build" not in acquire.read_plan_to_json(plan)
    from whip.fwadapter.contracts import canonical_sha256
    legacy = canonical_sha256({"schema": plan.schema, "purpose": plan.purpose, "ring": vars(plan.ring),
                               "reads": plan.reads, "repeats": plan.repeats,
                               "expect_target": plan.expect_target, "expect_base": plan.expect_base})
    assert plan.sha256() == legacy


def test_simulated_392_ring_attests_and_records_the_installed_build(base, executed):
    plan, result, att = executed
    assert result.disconnect_confirmed and acquire.result_simulated(result)
    assert att.chip_id == 0x23 and att.chip_id_addr == CHIP_ADDR and att.reads_equal
    assert att.installed_build == plan.installed_build and att.ring.dis_firmware == DIS92
    assert att.base_payload_sha256 == base[1].payload_sha256


def test_lean_candidate_drops_chip_id_assumed_and_records_attested_on(base, executed):
    plan, result, att = executed
    p = fa.plan(base[0], recipe="d507_gesture_lean", placement="x48-branch", stamp=STAMP,
                attestation=att, attestation_evidence=(plan, result))
    assert "chip ID assumed, not attested" not in p.tier_reasons
    assert p.facts["chip_id_source"] == "attested" and p.facts["attestation_session"] == "simulated"
    assert p.facts["attested_on"] == {"dis_firmware": DIS92, "installed_build": list(plan.installed_build)}
    assert any(DIS92 in n and ROW92 in n for n in p.facts["notes"])


def test_cli_attest_plan_for_a_392_ring(tmp_path, capsys, executed):
    ring_json = tmp_path / "ring.json"
    ring_json.write_text(json.dumps(vars(RING92)))
    out = tmp_path / "plan.json"
    assert onboard_cli.main(["attest-plan", str(BASE_FILE), "--ring", str(ring_json), "--out", str(out)]) == 0
    printed = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    plan = acquire.read_plan_from_json(json.loads(out.read_text()))
    assert plan == executed[0] and printed["requests"] == 5 and printed["installed_build"][0] == ROW92


def test_acquire_read_plan_gate_accepts_the_392_plan(tmp_path, base):
    plan = _plan92(base)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(acquire.read_plan_to_json(plan)))
    ring = fr.FakeRing(fr.container_memory(G92_FILE.read_bytes(), {CHIP_ADDR: b"\x23"}), dis=RING92)
    gates = ["--address", RING92.address, "--expected-name-suffix", "R02_D507",
             "--expected-hardware", "RT02CR_V3.1", "--expected-firmware", DIS92,
             "--confirmed-idle-clients",
             "--reply-timeout", "2", "--spacing", "0"]
    out = tmp_path / "acq"
    code = acq_cli.main(["read-plan", *gates, "--out", str(out), "--plan", str(path),
                         "--confirm-plan-sha256", plan.sha256()], connector=fr.fake_connector(ring))
    assert code == acq_cli.EXIT_OK and len(ring.cd_reads) == 5
    result = acquire.load_read_result(out, plan)
    att = attest.parse_chip_id(plan, result, identity=base[1])
    assert att.chip_id == 0x23 and att.installed_build == plan.installed_build


# -- refusals -----------------------------------------------------------------------------
@pytest.mark.parametrize("dis", ["RT02CR_3.12.93_260428", "RT02CR_3.12.02_260824", "RT02CR_3.12.07_260514",
                                 "RT12COL_1.00.01_260927"])
def test_unledgered_or_foreign_dis_refuses(base, dis):
    data, ident, sm = base
    exc = _refuses(R.ATTEST_CHIP, attest.plan_chip_id, ident, sm, _ring(dis), header=data[0x50:0x450], data=data)
    assert "installed" in exc.stage or "plan" in exc.stage


def test_derived_path_needs_the_container(base):
    _, ident, sm = base
    _refuses(R.ATTEST_CHIP, attest.plan_chip_id, ident, sm, RING92, header=BASE_FILE.read_bytes()[0x50:0x450])


def test_hardware_mismatch_refuses(base):
    data, ident, sm = base
    ring = dataclasses.replace(RING92, dis_hardware="RT12COL_V1.0")
    _refuses(R.ATTEST_CHIP, attest.plan_chip_id, ident, sm, ring, header=data[0x50:0x450], data=data)


def test_derived_row_of_a_different_base_refuses(base):
    led = _ledger(lambda rows: _row(rows, ROW92).update(base_row="rt02cr/stock-3.12.02"))
    exc = _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led)
    assert exc.detail["declared_base"] == "rt02cr/stock-3.12.02"


def test_derived_row_without_a_declared_base_refuses(base):
    led = _ledger(lambda rows: _row(rows, ROW92).pop("base_row"))
    _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led)


def test_planning_another_base_for_a_392_ring_refuses():
    data = (FW / "rt02cr-stock-3.12.02.bin").read_bytes()
    ident = fa.identify(data)
    sm = fa.locate(data, identity=ident)
    exc = _refuses(R.ATTEST_CHIP, attest.plan_chip_id, ident, sm, RING92, header=data[0x50:0x450], data=data)
    assert exc.detail.get("declared_base") == BASE_ROW


def test_ambiguous_dis_refuses(base):
    def add(rows):
        dup = dict(_row(rows, ROW92), id="rt02cr/d507-dup", file_sha256="1" * 64, payload_sha256="2" * 64)
        rows.append(dup)
    _refuses(R.ATTEST_CHIP, _plan92, base, ledger=_ledger(add))


def test_non_derived_row_with_the_dis_refuses(base):
    led = _ledger(lambda rows: _row(rows, ROW92).update(kind="vendor"))
    _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led)


def test_derived_file_hash_mismatch_refuses(base):
    # payload hash in the row differs from the archived file's
    led = _ledger(lambda rows: _row(rows, ROW92).update(payload_sha256="3" * 64))
    _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led)
    # file hash in the row matches no archived file
    led = _ledger(lambda rows: _row(rows, ROW92).update(file_sha256="4" * 64))
    exc = _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led)
    assert "no archived file" in exc.detail["reason"]


def test_tampered_archive_copy_is_not_accepted(base, tmp_path):
    g92 = bytearray(G92_FILE.read_bytes())
    g92[0x1F02] ^= 0xFF                                  # inside a version record, not the derivation
    (tmp_path / G92_FILE.name).write_bytes(bytes(g92))
    exc = _refuses(R.ATTEST_CHIP, _plan92, base, firmware_dir=tmp_path)
    assert "no archived file" in exc.detail["reason"]


def test_edit_touching_the_address_derivation_refuses(base, tmp_path):
    import hashlib
    data, ident, sm = base
    spans = attest.installed_derived_build(ident, sm, RING92, data=data).derivation_spans
    lit_off = spans[-1][0]                               # the ldr literal word holding the RAM base
    g = bytearray(G92_FILE.read_bytes())
    g[lit_off] ^= 0x04
    (tmp_path / "tampered.bin").write_bytes(bytes(g))
    fsha, psha = hashlib.sha256(bytes(g)).hexdigest(), hashlib.sha256(bytes(g[PAYLOAD_START:])).hexdigest()
    led = _ledger(lambda rows: _row(rows, ROW92).update(file_sha256=fsha, payload_sha256=psha))
    exc = _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led, firmware_dir=tmp_path)
    assert exc.detail["reason"] == "the derived build's edits touch the chip-ID address derivation"


def test_contradicting_reproduction_declaration_refuses(base, monkeypatch):
    from whip.fwadapter import recipes
    real = recipes.reproductions()
    fake = tuple(dataclasses.replace(r, base_sha256="5" * 64) if r.row_id == ROW92 else r for r in real)
    monkeypatch.setattr(recipes, "reproductions", lambda: fake)
    _refuses(R.ATTEST_CHIP, _plan92, base)


def test_planning_on_the_derived_image_still_refuses():
    g92 = G92_FILE.read_bytes()
    _refuses(R.ATTEST_CHIP, onboard.derived_attestation_plan, g92, RING92)


# -- parse / pipeline re-derivation ---------------------------------------------------------
def test_parse_refuses_installed_build_disagreeing_with_dis(base):
    data, ident, sm = base
    # base-ring plan relabelled as taken on a derived build
    plan = attest.plan_chip_id(ident, sm, _ring(DIS01), header=data[0x50:0x450], data=data)
    forged = dataclasses.replace(plan, installed_build=_plan92(base).installed_build)
    result = _execute(forged, data)
    _refuses(R.ATTEST_CHIP, attest.parse_chip_id, forged, result, identity=ident)
    # derived-ring plan with the installed build stripped
    stripped = dataclasses.replace(_plan92(base), installed_build=None)
    result = _execute(stripped, G92_FILE.read_bytes())
    _refuses(R.ATTEST_CHIP, attest.parse_chip_id, stripped, result, identity=ident)


def test_check_installed_rederives_the_claim(base, executed):
    data, ident, sm = base
    plan = executed[0]
    assert attest.check_installed(plan, ident, sm, data=data).row == ROW92
    other = dataclasses.replace(plan, installed_build=(ROW91,) + plan.installed_build[1:])
    _refuses(R.ATTEST_CHIP, attest.check_installed, other, ident, sm, data=data)
    led = _ledger(lambda rows: _row(rows, ROW92).pop("base_row"))
    _refuses(R.ATTEST_CHIP, attest.check_installed, plan, ident, sm, data=data, ledger=led)


def test_pipeline_refuses_attestation_with_installed_build_stripped(base, executed):
    plan, result, att = executed
    forged = dataclasses.replace(att, installed_build=None)
    _refuses(R.ATTESTATION_MISMATCH, fa.plan, base[0], recipe="d507_gesture_lean", stamp=STAMP,
             attestation=forged, attestation_evidence=(plan, result))


def test_pipeline_refuses_when_the_ledger_no_longer_declares_the_base(base, executed):
    plan, result, att = executed
    led = _ledger(lambda rows: _row(rows, ROW92).pop("base_row"))
    exc = _refuses(R.ATTESTATION_MISMATCH, fa.plan, base[0], recipe="d507_gesture_lean", stamp=STAMP,
                   attestation=att, attestation_evidence=(plan, result), ledger=led)
    assert exc.detail["cause"] == R.ATTEST_CHIP.value


def test_read_plan_validation_of_installed_build(base):
    plan = _plan92(base)
    for bad in ((ROW92,), (ROW92, "x" * 64, "y" * 64), (ROW92, plan.installed_build[1].upper(), "a" * 64)):
        _refuses(R.ACQ_PLAN, acquire.validate_read_plan, dataclasses.replace(plan, installed_build=bad))
    fp_plan = ReadPlan(purpose="base-fingerprint", ring=RING92, reads=((0x826000, 14),), repeats=1,
                       expect_target=(None,), expect_base=(None,), installed_build=plan.installed_build)
    _refuses(R.ACQ_PLAN, acquire.validate_read_plan, fp_plan)


def test_derived_file_that_does_not_identify_refuses_attest_chip(base, tmp_path):
    import hashlib
    g = bytearray(G92_FILE.read_bytes())
    g[0x1F02] ^= 0x01                                    # version record byte; body sum left stale
    (tmp_path / "stale.bin").write_bytes(bytes(g))
    fsha, psha = hashlib.sha256(bytes(g)).hexdigest(), hashlib.sha256(bytes(g[PAYLOAD_START:])).hexdigest()
    led = _ledger(lambda rows: _row(rows, ROW92).update(file_sha256=fsha, payload_sha256=psha))
    exc = _refuses(R.ATTEST_CHIP, _plan92, base, ledger=led, firmware_dir=tmp_path)
    assert exc.detail["cause"] == R.CONTAINER.value
