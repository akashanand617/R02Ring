"""Capability manifest (docs/UNIFIED_ADAPTER_PHASE2.md 4.9, section 8 E6).

Offline only. The OFFLINE_PROVEN build below uses the real default emulation runner with a test-only
reviewed ledger row and a SIMULATED attestation (device stand-in), exactly as tests/test_fwadapter_pipeline
does, and writes only under tmp_path. Nothing here says a ring ran any of these images.
"""
from __future__ import annotations

import copy
import hashlib
import json
from functools import lru_cache
from pathlib import Path

import jsonschema
import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import capabilities as caps
from whip.fwadapter import drivers, recipes, signal_contract
from whip.fwadapter.contracts import Refusal, RefusalCode, canonical_sha256
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
DATED = fa.VersionStamp(date="261216", wrapper=True)


@lru_cache(maxsize=None)
def img(name: str) -> bytes:
    return (FW / name).read_bytes()


@lru_cache(maxsize=None)
def proven():
    """OFFLINE_PROVEN in memory (layout-A 25 Hz base, reviewed test row, simulated attestation)."""
    base = img("rt02cr-25hz.bin")
    ident = fa.identify(base)
    row = dict(Ledger.load_default().row("rt02cr/25hz"))
    row.update(reviewed_by="test", approved_placements=["x48-branch"], sitemap_digest=fa.locate(base).digest)
    led = Ledger.load_default().without(ident.file_sha256, ident.payload_sha256).with_rows(row)
    att, evidence = fr.attested(base, device_stand_in=True)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    return fa.build(p, ledger=led, determinism=False)


@lru_cache(maxsize=None)
def proven_caps():
    r = proven()
    sig = signal_contract.check(r.image, reference_base=r.base, part=r.plan.facts["driver_part"],
                                emu_results=r.proofs)
    return sig, caps.from_result(r, signal=sig)


def reseal(doc):
    d = copy.deepcopy(doc)
    d.pop("capabilities_sha256", None)
    d["capabilities_sha256"] = canonical_sha256(d)
    return d


def reproduction_doc(row_id):
    rep = {r.row_id: r for r in recipes.reproductions()}[row_id]
    base = (ROOT / rep.base_file).read_bytes()
    prof = recipes.RECIPES[rep.profile]
    out = fa.materialise(fa.plan(base, recipe=rep.profile, placement=rep.placement, assume_chip_id=rep.chip_id,
                                 stamp=prof.stamp))
    assert hashlib.sha256(out).hexdigest() == rep.pin
    sig = signal_contract.check(out, reference_base=base, part=drivers.for_chip(rep.chip_id).part)
    return rep, out, caps.from_reproduction(rep, out, signal=sig, base=base)


# ------------------------------------------------------------ schema ----
def test_the_schema_is_a_valid_draft_2020_12_schema_and_every_key_is_required():
    s = caps.schema()
    jsonschema.Draft202012Validator.check_schema(s)
    assert s["additionalProperties"] is False and set(s["required"]) == set(s["properties"])
    for k, v in s["properties"].items():
        if v.get("type") == "object":
            assert v["additionalProperties"] is False and set(v["required"]) == set(v["properties"]), k


# ------------------------------------------------- from a real build ----
def test_offline_proven_document_validates_and_cross_checks_the_manifest():
    r = proven()
    sig, doc = proven_caps()
    assert r.tier == "OFFLINE_PROVEN" and doc["tier"] == "OFFLINE_PROVEN"
    assert caps.verify(doc, manifest=r.manifest) == []
    assert doc["physically_validated"] is False and doc["flash_blockers"] == r.manifest["flash_blockers"]
    assert doc["manifest_sha256"] == r.manifest["manifest_sha256"]
    assert doc["image"]["sha256"] == hashlib.sha256(r.image).hexdigest() == r.manifest["output"]["sha256"]
    assert doc["image"]["expected_post_flash_dis"] == "RT02CR_3.12.07_261216"
    assert doc["image"]["dfu_init_type"] == 4 and doc["image"]["family"] == "rt02cr"
    assert doc["base"]["sha256"] == hashlib.sha256(r.base).hexdigest() and doc["base"]["sha_scheme"] == "payload"
    assert doc["driver"] == {"part": "STK8321", "chip_id": 0x23, "chip_id_source": "attested"}
    assert doc["features"] == ["rate25", "gesture_core"] and doc["health_default"] is True
    assert doc["hid"] == {"status": "not ported", "version": 0}


def test_the_hold_is_kept_until_a_hardware_measurement_is_recorded(monkeypatch):
    """d507-candidate-01: passed emulated proofs alone never drop the host 3B hold."""
    r = proven()
    sig, doc = proven_caps()
    passed = {p.id for p in r.proofs if p.passed}
    assert {"E-IDLE-HOLD", "E-GESTURE"} <= passed
    assert doc["motion_hold"]["host_3b_hold_required"] is True
    assert {"E-IDLE-HOLD", "E-GESTURE"} <= set(doc["proofs_passed"])
    assert "emulation only" in doc["motion_hold"]["basis"]
    assert signal_contract.HOLD_FREE_MEASURED == {}
    # the same image reported without those proofs keeps the host hold too
    bare = signal_contract.check(r.image, reference_base=r.base, part="STK8321")
    assert caps.from_result(r, signal=bare)["motion_hold"]["host_3b_hold_required"] is True
    # only a recorded hardware measurement AND both proofs drop it
    monkeypatch.setitem(signal_contract.HOLD_FREE_MEASURED, hashlib.sha256(r.image).hexdigest(), "test-record")
    sig2 = signal_contract.check(r.image, reference_base=r.base, part="STK8321", emu_results=r.proofs)
    doc2 = caps.from_result(r, signal=sig2)
    assert doc2["motion_hold"]["host_3b_hold_required"] is False and "test-record" in doc2["motion_hold"]["basis"]
    assert caps.verify(doc2, manifest=r.manifest) == []
    assert caps.from_result(r, signal=bare)["motion_hold"]["host_3b_hold_required"] is True


def test_stream_signal_and_lease_fields_follow_the_image():
    sig, doc = proven_caps()
    gs = doc["gesture_stream"]
    assert gs["supported"] and gs["enter"] == "A1 04" and gs["exit"] == ["A1 05", "A1 02"]
    assert gs["raw_period_immediate"] == 4 and gs["rate_hz_claim"] == 25 and gs["a1_subtypes_streamed"] == [3]
    assert "not derived from the instruction" in gs["rate_basis"]
    assert doc["signal"]["range_register"] == {"register": "0xf", "value": "0x5"}
    assert doc["signal"]["full_scale_g"] == 4 and doc["signal"]["counts_per_g"] == 8005
    assert doc["signal"]["frame_builder_unchanged"] is True and doc["signal"]["axis_map"] == "rt02cr"
    assert doc["lease"] == {"seconds": 0, "renewal": None}


def test_fingerprint_and_rollback_come_from_the_manifest():
    r = proven()
    _, doc = proven_caps()
    fp = r.manifest["fingerprint"]
    assert doc["fingerprint"] == {"reads": fp["reads"], "bytes": fp["bytes"], "plan_sha256": fp["sha256"],
                                  "ring_bound": False}
    assert doc["rollback"]["sha256"] == r.manifest["rollback"]["sha256"]
    assert doc["rollback"]["content_authenticated"] is r.manifest["rollback"]["content_authenticated"]


def test_dumps_is_canonical_and_the_hash_is_reproducible():
    _, doc = proven_caps()
    text = caps.dumps(doc)
    assert json.loads(text) == doc and text.endswith("\n") and caps.dumps(json.loads(text)) == text
    assert reseal(doc) == doc


# ------------------------------------------------------ reproductions ----
@pytest.mark.parametrize("row_id", ["rt02cr/d507-25hz-3.12.91", "rt02cr/d507-accel-3.12.92"])
def test_d507_reproductions_report_the_host_hold_like_ring_profile(row_id):
    from whip import ring_profile
    rep, out, doc = reproduction_doc(row_id)
    assert caps.verify(doc) == []
    assert doc["tier"] == "REPRODUCTION_ONLY" and doc["manifest_sha256"] is None
    assert doc["motion_hold"]["host_3b_hold_required"] is True
    assert ring_profile.needs_host_motion_hold(doc["image"]["expected_post_flash_dis"]) is True
    assert doc["proofs_passed"] == [] and doc["health_default"] is False
    assert doc["gesture_stream"]["raw_period_immediate"] == 4 and doc["gesture_stream"]["rate_hz_claim"] == 25
    assert doc["gesture_stream"]["a1_subtypes_streamed"] == ([3] if "accel" in row_id else [1, 2, 3, 5])
    assert doc["base"]["ledger_row"] == "rt02cr/d507-stock-3.12.01" and doc["base"]["sha_scheme"] == "payload"
    assert doc["image"]["sha256"] == rep.pin and doc["driver"]["chip_id_source"] == "assumed"


def test_only_the_rate_view_still_streams_every_subtype():
    _, _, d91 = reproduction_doc("rt02cr/d507-25hz-3.12.91")
    assert d91["gesture_stream"]["a1_subtypes_streamed"] == [1, 2, 3, 5]


@pytest.mark.parametrize("row_id,hold_lis", [("rt12col/v6-feature-path", True), ("rt12col/v7-feature-path", True)])
def test_rt12col_reproductions_have_a_lease_and_keep_the_host_hold(row_id, hold_lis):
    _, _, doc = reproduction_doc(row_id)
    assert caps.verify(doc) == []
    assert doc["signal"]["axis_map"] == "rt12col" and doc["signal"]["range_register"]["register"] == "0x25"
    assert doc["lease"] == {"seconds": 10, "renewal": "lease-only"}
    assert doc["motion_hold"]["host_3b_hold_required"] is hold_lis and doc["health_default"] is True


# -------------------------------------------------- verify can fail ----
def _bad(doc, mutate):
    d = copy.deepcopy(doc)
    mutate(d)
    return reseal(d)


@pytest.mark.parametrize("mutate,needle", [
    (lambda d: d.__setitem__("physically_validated", True), "physically_validated"),
    (lambda d: d.__setitem__("flash_blockers", []), "flash_blockers"),
    (lambda d: d["gesture_stream"].__setitem__("raw_period_immediate", 3), "rate_hz_claim is 25"),
    (lambda d: d["gesture_stream"].__setitem__("rate_hz_claim", None), "no rate claim"),
    (lambda d: d["motion_hold"].__setitem__("host_3b_hold_required", False) or d.__setitem__("proofs_passed", []),
     "host_3b_hold_required is false"),
    # d507-candidate-01: passed emulated proofs without a recorded hardware measurement
    (lambda d: d["motion_hold"].__setitem__("host_3b_hold_required", False),
     "without a recorded hardware measurement"),
    (lambda d: d["lease"].__setitem__("seconds", 5), "lease"),
    (lambda d: d.__setitem__("extra", 1), "schema"),
    (lambda d: d["hid"].__setitem__("status", "ported"), "schema"),
    (lambda d: d["image"].__setitem__("sha256", "xyz"), "schema"),
    (lambda d: d.__setitem__("schema", "whip.fwadapter.capabilities.v0"), "schema"),
    (lambda d: d.pop("signal"), "schema"),
    (lambda d: d["gesture_stream"].__setitem__("a1_subtypes_streamed", [1]), "subtype-3"),
])
def test_verify_rejects_each_broken_invariant(mutate, needle):
    _, doc = proven_caps()
    problems = caps.verify(_bad(doc, mutate))
    assert problems and any(needle in p for p in problems), problems


def test_verify_rejects_a_tampered_document_without_resealing():
    _, doc = proven_caps()
    d = copy.deepcopy(doc)
    d["tier"] = "ANALYSIS_ONLY"
    assert caps.verify(d) == ["capabilities self-hash mismatch"]


def test_verify_cross_checks_the_manifest():
    r = proven()
    _, doc = proven_caps()
    assert caps.verify(_bad(doc, lambda d: d.__setitem__("tier", "ANALYSIS_ONLY")), manifest=r.manifest)
    assert any("manifest_sha256" in p for p in caps.verify(
        _bad(doc, lambda d: d.__setitem__("manifest_sha256", "0" * 64)), manifest=r.manifest))
    assert any("proofs_passed" in p for p in caps.verify(
        _bad(doc, lambda d: d.__setitem__("proofs_passed", ["E-A1"])), manifest=r.manifest))
    assert any("image sha256" in p for p in caps.verify(
        _bad(doc, lambda d: d["image"].__setitem__("sha256", "1" * 64)), manifest=r.manifest))
    forged = dict(r.manifest, tier="ANALYSIS_ONLY")
    assert any("does not verify" in p for p in caps.verify(doc, manifest=forged))


def test_an_offline_proven_claim_needs_a_manifest():
    _, doc = proven_caps()
    assert any("needs a build manifest" in p for p in caps.verify(_bad(doc, lambda d: d.__setitem__(
        "manifest_sha256", None))))


# ---------------------------------------------------------------- emit ----
def test_emit_writes_capabilities_after_the_image_and_it_verifies(tmp_path):
    r = proven()
    out = fa.emit(r, tmp_path / "proven")
    d = tmp_path / "proven"
    assert sorted(p.name for p in d.iterdir()) == sorted(["manifest.json", "fingerprint.json", out.name,
                                                          "capabilities.json"])
    doc = json.loads((d / "capabilities.json").read_text())
    assert caps.verify(doc, manifest=json.loads((d / "manifest.json").read_text())) == []
    assert doc["image"]["sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    assert (d / "capabilities.json").read_text() == caps.dumps(proven_caps()[1])
    with pytest.raises(Refusal) as exc:
        fa.emit(r, d)
    assert exc.value.code is RefusalCode.OUT_EXISTS


def test_a_capabilities_failure_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(caps, "verify", lambda doc, **kw: ["forced problem"])
    with pytest.raises(Refusal) as exc:
        fa.emit(proven(), tmp_path / "none")
    assert exc.value.code is RefusalCode.PROOF_FAILED and not (tmp_path / "none").exists()
    assert "nothing was written" in exc.value.not_done


# ------------------------------------------------------------------ CLI ----
def test_cli_writes_only_capabilities_json_and_refuses_protected_roots(tmp_path, capsys):
    from probe import fwadapter as cli
    out = tmp_path / "caps"
    assert cli.main(["capabilities", "--reproduction", "rt02cr/d507-accel-3.12.92", "--out", str(out)]) == 0
    assert [p.name for p in out.iterdir()] == ["capabilities.json"]
    assert cli.main(["capabilities", "--verify", str(out / "capabilities.json")]) == 0
    assert "capabilities OK" in capsys.readouterr().out
    assert cli.main(["capabilities", "--reproduction", "rt02cr/d507-accel-3.12.92", "--out", str(out)]) == 2
    forbidden = ROOT / "firmware" / "caps-test"
    assert cli.main(["capabilities", "--reproduction", "rt02cr/d507-accel-3.12.92", "--out", str(forbidden)]) == 2
    assert not forbidden.exists()
    assert cli.main(["capabilities", "--reproduction", "no/such-row", "--out", str(tmp_path / "x")]) == 2
    assert not (tmp_path / "x").exists()


def test_cli_verify_exits_3_on_a_tampered_file(tmp_path, capsys):
    from probe import fwadapter as cli
    _, doc = proven_caps()
    bad = copy.deepcopy(doc)
    bad["tier"] = "ANALYSIS_ONLY"
    f = tmp_path / "c.json"
    f.write_text(json.dumps(bad))
    assert cli.main(["capabilities", "--verify", str(f)]) == 3
    assert "self-hash mismatch" in capsys.readouterr().out


def test_cli_signal_reports_and_exits_3_when_the_contract_fails(capsys):
    from probe import fwadapter as cli
    assert cli.main(["signal", str(FW / "rt02cr-25hz.bin"), "--base", str(FW / "rt02cr-25hz.bin"),
                     "--part", "STK8321"]) == 0
    assert cli.main(["signal", str(FW / "rt02cr-33hz.bin"), "--base", str(FW / "rt02cr-25hz.bin"),
                     "--part", "STK8321"]) == 3
    assert "C1" in capsys.readouterr().out
