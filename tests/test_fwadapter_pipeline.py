"""Pipeline P0..P14: proofs, tiers, determinism and emit rules (design 6.8, 10).

Emulated proofs belong to engineer C. Where a runner is needed here it is either
the REAL default runner (``whip.fwadapter.emu.run_required``) or a TEST-ONLY
fake that returns the required ids; the pipeline caps any build that used a
non-default runner at ANALYSIS_ONLY, and emit() refuses any manifest whose
emulated proofs did not come from the default runner. The OFFLINE_PROVEN path
below uses the real runner, a test-only ledger row and simulated attestation
evidence, and writes only to tmp_path.
"""
from __future__ import annotations

import dataclasses
import hashlib
import importlib
import os
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse, ignored files too)
from whip.fwadapter import fingerprint as fp_mod
from whip.fwadapter import manifest as manifest_mod
from whip.fwadapter import registry
from whip.fwadapter.contracts import (
    REQUIRED_EMU_PROOFS, ProofResult, ReadResult, Refusal, RefusalCode, RingIdentity,
)
from whip.fwadapter.registry import Ledger

pipeline = importlib.import_module("whip.fwadapter.pipeline")
ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
NONE = fa.VersionStamp.none()
DATED = fa.VersionStamp(date="261216", wrapper=True)


def fake_runner(ctx):
    """TEST-ONLY: claims the required emulated ids; never evidence."""
    return tuple(ProofResult(i, True, {"fake": True}, "test-only fake runner") for i in (ctx.required or REQUIRED_EMU_PROOFS[ctx.recipe]))


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


@lru_cache(maxsize=None)
def x48_result():
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", placement="x48-branch",
                assume_chip_id=0x23, stamp=NONE)
    return fa.build(p, emu=fake_runner)          # includes the fresh-process determinism check


def reviewed_ledger(base: bytes, **extra) -> Ledger:
    """Test-only registration of the 25 Hz row as reviewed (never written to ledger.json)."""
    ident = fa.identify(base)
    row = dict(Ledger.load_default().row("rt02cr/25hz"))
    row.update(reviewed_by="test", approved_placements=["x48-branch"], sitemap_digest=fa.locate(base).digest)
    row.update(extra)
    return Ledger.load_default().without(ident.file_sha256, ident.payload_sha256).with_rows(row)


@lru_cache(maxsize=None)
def proven():
    """OFFLINE_PROVEN in memory: reviewed row with digest, simulated attestation
    evidence (untagged as a DEVICE STAND-IN so emit itself can be exercised),
    a date stamp, and the REAL default emulation runner (this is also the
    layout-A x48-branch build under real emulation, test-quality-r1)."""
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base)
    att, evidence = fr.attested(base, device_stand_in=True)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    return fa.build(p, ledger=led, determinism=False), led


def test_build_runs_every_static_proof_and_is_deterministic():
    r = x48_result()
    ids = [p.id for p in r.proofs]
    for pid in ("P-CONTAINER", "P-DIFF", "P-PROTECT", "P-DFU", "P-SVC-STATIC", "P-BL-TARGETS", "P-CLOSURE",
                "P-LITERALS", "P-TYPED-IMM", "P-RAM-NEUTRAL", "P-RELOCATE", "P-FP-COVER", "P-DENY", "P-ROLLBACK"):
        assert pid in ids
    assert all(p.passed for p in r.proofs)
    assert r.tier == "ANALYSIS_ONLY"                         # fake runner, assumed chip, unreviewed base
    assert any("non-default runner" in x for x in r.manifest["tier_reasons"])
    again = fa.build(r.plan, emu=fake_runner, determinism=False)
    assert again.image == r.image and again.manifest["manifest_sha256"] == r.manifest["manifest_sha256"]


def test_layout_a_x48_build_passes_every_real_emulated_proof():
    """test-quality-r1-layoutA: the 25 Hz x48-branch forward build under the
    DEFAULT emulation runner (not a fake), every E-* proof passing."""
    r, _ = proven()
    emu = {p.id: p for p in r.proofs if p.id.startswith("E-")}
    assert set(emu) == set(r.plan.facts["required_emu"]) and all(p.passed for p in emu.values())
    assert set(emu) == set(REQUIRED_EMU_PROOFS["stk_core"]) | {"E-IDLE-HOLD"}     # + STK8321 driver proof (E2)
    assert r.manifest["proofs"]["emu_runner"] == pipeline.DEFAULT_RUNNER
    handoff = emu["E-HOOK-EQUIV"].detail["handoff"]
    assert len(handoff) == 2 and all(h["killed"] for h in handoff)


def test_proof_missing_without_runner(monkeypatch):
    monkeypatch.setattr(pipeline, "_default_runner", lambda: None)
    p = fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="rate25", assume_chip_id=0x23, stamp=NONE)
    with pytest.raises(Refusal) as exc:
        fa.build(p)
    assert exc.value.code is RefusalCode.PROOF_MISSING


def test_emulated_failures_refuse():
    p = fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="rate25", assume_chip_id=0x23, stamp=NONE)

    def missing(ctx):
        return fake_runner(ctx)[1:]

    def failing(ctx):
        out = list(fake_runner(ctx))
        out[0] = ProofResult(out[0].id, False, {}, "x")
        return tuple(out)

    def crashing(ctx):
        raise RuntimeError("unicorn fault")
    for runner, code in ((missing, RefusalCode.PROOF_MISSING), (failing, RefusalCode.PROOF_FAILED),
                         (crashing, RefusalCode.EMU_FAULT)):
        with pytest.raises(Refusal) as exc:
            fa.build(p, emu=runner, determinism=False)
        assert exc.value.code is code


def test_static_proof_failure_refuses():
    p = x48_result().plan
    facts = dict(p.facts)
    table = dict(facts["bl_targets"])
    off = next(o for o, (_, sym, kind) in table.items() if kind == "bl")
    target, sym, kind = table[off]
    table[off] = (target + 2, sym, kind)
    facts["bl_targets"] = table
    with pytest.raises(Refusal) as exc:
        fa.build(dataclasses.replace(p, facts=facts), emu=fake_runner, determinism=False)
    assert exc.value.code is RefusalCode.PROOF_FAILED and "P-BL-TARGETS" in exc.value.detail["failed"]


def test_tier_agreement_for_oracle_rows():
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", placement="fee7-db", assume_chip_id=0x23, stamp=NONE)
    r = fa.build(p, emu=fake_runner, determinism=False)
    assert r.tier == "REPRODUCTION_ONLY"
    agree = r.manifest["proofs"]["tier_agreement"]
    assert agree["row"] == "rt02cr/compact-fee7" and agree["equal"]
    assert hashlib.sha256(r.image).hexdigest() == agree["pinned"]
    # boot-services-r1-01: the manifest names the 4-of-5 hazards.
    findings = " ".join(r.manifest["known_static_findings"])
    assert "server_init(5)" in findings and "renumbered" in findings and "still advertised" in findings


def test_fee7_db_build_refuses_under_the_real_emulated_startup_proof():
    """boot-services-r1-01: with the default runner the pinned compact shape
    (7e2b3e2e...) fails E-STARTUP (declares 5, registers 4, HID renumbered) and
    the build refuses; materialise() still reproduces the pinned bytes."""
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", placement="fee7-db", assume_chip_id=0x23, stamp=NONE)
    assert hashlib.sha256(fa.materialise(p)).hexdigest().startswith("7e2b3e2e")
    with pytest.raises(Refusal) as exc:
        fa.build(p, determinism=False)
    assert exc.value.code is RefusalCode.PROOF_FAILED and exc.value.detail["failed"] == ["E-STARTUP"]


def test_digest_drift_refuses(monkeypatch):
    """test-quality-r1-tier: an oracle row whose pinned digest disagrees refuses DIGEST_DRIFT."""
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", placement="fee7-db", assume_chip_id=0x23, stamp=NONE)
    monkeypatch.setattr(pipeline.oracle, "pinned_sha256", lambda row: "0" * 64)
    with pytest.raises(Refusal) as exc:
        fa.build(p, emu=fake_runner, determinism=False)
    assert exc.value.code is RefusalCode.DIGEST_DRIFT


def test_fresh_process_disagreement_refuses(monkeypatch):
    """test-quality-r1-tier: a fresh-process digest that differs refuses NONDETERMINISTIC."""
    monkeypatch.setattr(pipeline, "_fresh_process_digest", lambda plan_: {"image_sha256": "0" * 64,
                                                                         "plan_digest": "1" * 64})
    with pytest.raises(Refusal) as exc:
        fa.build(x48_result().plan, emu=fake_runner, determinism=True)
    assert exc.value.code is RefusalCode.NONDETERMINISTIC


def test_fake_runner_caps_a_reviewed_attested_plan_at_analysis_only():
    """test-quality-r1-tier: the non-default-runner cap is load-bearing."""
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base)
    att, evidence = fr.attested(base)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    assert p.tier_ceiling == "OFFLINE_PROVEN"
    r = fa.build(p, emu=fake_runner, ledger=led, determinism=False)
    assert r.tier == "ANALYSIS_ONLY" and any("non-default runner" in x for x in r.manifest["tier_reasons"])


def test_attestation_for_other_hardware_refuses():
    base = image("rt02cr-25hz.bin")
    att, evidence = fr.attested(base)
    other = dataclasses.replace(att, ring=dataclasses.replace(att.ring, dis_hardware="RT12COL_V1.0"))
    with pytest.raises(Refusal) as exc:
        fa.plan(base, attestation=other, attestation_evidence=evidence, stamp=DATED)
    assert exc.value.code is RefusalCode.ATTESTATION_MISMATCH


def test_emit_refuses_a_build_attested_by_a_simulated_session(tmp_path):
    """acquisition-safety-r2-03: the default fake-ring attestation is session-
    bound but tagged simulated; such a build can reach OFFLINE_PROVEN in memory
    and is never written."""
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base)
    att, evidence = fr.attested(base)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    assert p.facts["attestation_session"] == "simulated"
    r = fa.build(p, ledger=led, determinism=False)
    assert r.tier == "OFFLINE_PROVEN" and r.manifest["facts"]["attestation_session"] == "simulated"
    with pytest.raises(Refusal) as exc:
        fa.emit(r, tmp_path / "simulated")
    assert exc.value.code is RefusalCode.IMAGE_UNREGISTERED and not (tmp_path / "simulated").exists()
    assert "chip ID attested by a simulated session" in exc.value.detail["manifest"]


def test_offline_proven_in_memory_then_emit_to_tmp(tmp_path):
    r, _ = proven()
    assert r.tier == "OFFLINE_PROVEN" and r.manifest["physically_validated"] is False
    assert r.manifest["expected_post_flash_dis"] == "RT02CR_3.12.07_261216"
    out = fa.emit(r, tmp_path / "proven")
    assert out.read_bytes() == r.image
    assert (tmp_path / "proven" / "manifest.json").exists() and (tmp_path / "proven" / "fingerprint.json").exists()
    with pytest.raises(Refusal) as exc:
        fa.emit(r, tmp_path / "proven")
    assert exc.value.code is RefusalCode.OUT_EXISTS


def test_emit_refuses_non_proven_tiers_and_paths(tmp_path):
    r = x48_result()
    with pytest.raises(Refusal) as exc:
        fa.emit(r, tmp_path / "out")
    assert exc.value.code is RefusalCode.IMAGE_UNREGISTERED
    assert not (tmp_path / "out").exists()
    good, _ = proven()
    for forbidden in (ROOT / "firmware" / "adapter-test", ROOT / "data" / "adapter-test", ROOT / "ios" / "x"):
        with pytest.raises(Refusal) as exc:
            fa.emit(good, forbidden)
        assert exc.value.code is RefusalCode.OUT_FORBIDDEN_PATH
        assert not forbidden.exists()
    (tmp_path / "exists").mkdir()
    with pytest.raises(Refusal) as exc:
        fa.emit(good, tmp_path / "exists")
    assert exc.value.code is RefusalCode.OUT_EXISTS
    tampered = dataclasses.replace(good, image=good.image[:-1] + b"\x00")
    with pytest.raises(Refusal):
        fa.emit(tampered, tmp_path / "tampered")
    assert not (tmp_path / "tampered").exists()


def _case_insensitive() -> bool:
    return (ROOT / "FIRMWARE").exists() and os.path.samefile(ROOT / "FIRMWARE", ROOT / "firmware")


@pytest.mark.skipif(not _case_insensitive(), reason="needs a case-insensitive volume")
def test_emit_refuses_case_variants_of_protected_roots():
    """safety-gates-r1-02: on this case-insensitive volume FIRMWARE/x IS firmware/x."""
    good, _ = proven()
    lower_repo = ROOT.parent / ROOT.name.lower()
    for forbidden in (ROOT / "Firmware" / "adapter-test", ROOT / "DATA" / "adapter-test", ROOT / "IOS" / "x",
                      lower_repo / "firmware" / "adapter-test", ROOT / "build" / ".." / "Firmware" / "y"):
        with pytest.raises(Refusal) as exc:
            fa.emit(good, forbidden)
        assert exc.value.code is RefusalCode.OUT_FORBIDDEN_PATH, forbidden
        assert not forbidden.exists()


def test_emit_decides_from_the_manifest_not_the_mutable_tier(tmp_path, monkeypatch):
    """safety-gates-r1-08: a result relabelled OFFLINE_PROVEN, or proven only by
    a fake runner, is refused and nothing is written."""
    relabelled = dataclasses.replace(x48_result(), tier="OFFLINE_PROVEN")
    with pytest.raises(Refusal) as exc:
        fa.emit(relabelled, tmp_path / "relabelled")
    assert exc.value.code is RefusalCode.IMAGE_UNREGISTERED and not (tmp_path / "relabelled").exists()
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base)
    att, evidence = fr.attested(base)
    monkeypatch.setattr(pipeline, "_default_runner", lambda: fake_runner)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    r = fa.build(p, ledger=led, determinism=False)
    assert r.tier == "OFFLINE_PROVEN"                             # the monkeypatched default runner
    with pytest.raises(Refusal) as exc:
        fa.emit(r, tmp_path / "fake")
    assert exc.value.code is RefusalCode.IMAGE_UNREGISTERED and not (tmp_path / "fake").exists()
    assert any("emulated proofs from" in x for x in exc.value.detail["manifest"])


def test_emit_refuses_denied_and_do_not_flash_outputs(tmp_path, monkeypatch):
    """test-quality-r1-tier: OUTPUT_DENIED for a denied output hash or payload
    hash, and for an output in DO_NOT_FLASH; nothing is written."""
    good, _ = proven()
    sha = hashlib.sha256(good.image).hexdigest()
    payload = hashlib.sha256(good.image[0x450:]).hexdigest()
    real = Ledger.load_default
    for denied in (sha, payload):
        monkeypatch.setattr(Ledger, "load_default", classmethod(lambda cls, d=denied: real().with_denied(d)))
        with pytest.raises(Refusal) as exc:
            fa.emit(good, tmp_path / f"denied-{denied[:6]}")
        assert exc.value.code is RefusalCode.OUTPUT_DENIED and not (tmp_path / f"denied-{denied[:6]}").exists()
    monkeypatch.setattr(Ledger, "load_default", real)
    monkeypatch.setattr(pipeline, "DO_NOT_FLASH", registry.DO_NOT_FLASH | {sha})
    with pytest.raises(Refusal) as exc:
        fa.emit(good, tmp_path / "dnf")
    assert exc.value.code is RefusalCode.OUTPUT_DENIED and not (tmp_path / "dnf").exists()


def test_version_identity_must_differ_and_never_impersonate():
    """safety-gates-r1-04: stamp none keeps the base's DIS identity (a flashed ring
    could not be told apart): capped at ANALYSIS_ONLY. A stamp equal to another
    ledger build's version (here vendor stock 3.12.02) refuses."""
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base)
    att, evidence = fr.attested(base)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=NONE, ledger=led)
    assert p.tier_ceiling == "ANALYSIS_ONLY" and any("equals the base" in r for r in p.tier_reasons)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, attestation=att, attestation_evidence=evidence, ledger=led,
                stamp=fa.VersionStamp(date="260824", release="3.12.02_"))
    assert exc.value.code is RefusalCode.STAMP_UNDECIDED and exc.value.detail["ledger_row"] == "rt02cr/stock-3.12.02"


def test_fingerprint_is_bound_to_the_post_flash_identity_and_needs_a_disconnect():
    """safety-gates-r1-11: the fingerprint ReadPlan's ring carries the DIS string
    the INSTALLED build reports; classify() says unknown without a confirmed
    disconnect."""
    r, _ = proven()
    fp = r.fingerprint
    assert fp.ring.dis_firmware == r.manifest["expected_post_flash_dis"] == "RT02CR_3.12.07_261216"
    ok = fr.verified_result(fp, fr.partition_memory(r.image[0x50:]))
    assert fp_mod.classify(fp, ok) == "target"
    assert fp_mod.classify(fp, dataclasses.replace(ok, disconnect_confirmed=False)) == "unknown"
    unconfirmed = fr.verified_result(fp, fr.partition_memory(r.image[0x50:]), disconnect_confirmed=False)
    assert fp_mod.classify(fp, unconfirmed) == "unknown"
    replies = tuple(bytes.fromhex(e) for e in fp.expect_target)
    forged = ReadResult(plan_sha256=fp.sha256(), replies=replies, transcript_sha256="1" * 64,
                        disconnect_confirmed=True)
    assert fp_mod.classify(fp, forged) == "unknown"          # not bound to a session (acquisition-safety-r2-03)
    ring = RingIdentity("AA:BB", "COLMI R02_TEST", "RT02CR_V3.1", "RT02CR_3.12.07_260514")
    bound = fa.fingerprint_plan(r, ring)
    assert bound.ring.address == "AA:BB"


def test_manifest_pins_the_rollback_p_rollback_checked():
    """safety-gates-r1-07: for an unknown-version base the manifest used to drop the
    rollback reference P-ROLLBACK passed against."""
    base = image("rt02cr-25hz.bin")
    ident = fa.identify(base)
    led = Ledger.load_default().without(ident.file_sha256, ident.payload_sha256)
    p = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=DATED, ledger=led)
    assert p.identity.ledger_status == "unknown-version"
    from whip.fwadapter import onboard
    installed, normalised = onboard.rollback_from_container(base)
    r = fa.build(p, emu=fake_runner, ledger=led, rollback=normalised, determinism=False)
    pr = next(x for x in r.proofs if x.id == "P-ROLLBACK")
    assert pr.passed and r.manifest["rollback"] == pr.detail["rollback"]
    assert r.manifest["rollback"]["sha256"] == normalised.sha256 and r.manifest["rollback"]["install_approved"] is False


def test_unknown_version_cannot_exceed_analysis_only():
    base = image("rt02cr-25hz.bin")
    ident = fa.identify(base)
    led = Ledger.load_default().without(ident.file_sha256, ident.payload_sha256)
    p = fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=DATED, ledger=led)
    assert p.identity.ledger_status == "unknown-version" and p.tier_ceiling == "ANALYSIS_ONLY"


def test_locate_regression_against_ledger_digest():
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base, sitemap_digest="0" * 64)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=DATED, ledger=led)
    assert exc.value.code is RefusalCode.LOCATE_REGRESSION


def test_reviewed_row_without_a_sitemap_digest_fails_closed():
    """signature-soundness-r1-locate-regression: a reviewed base-eligible row
    with no recorded digest used to skip LOCATE_REGRESSION and still allow
    OFFLINE_PROVEN; it is now capped at ANALYSIS_ONLY with a reason."""
    base = image("rt02cr-25hz.bin")
    led = reviewed_ledger(base, sitemap_digest=None)
    att, evidence = fr.attested(base)
    p = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    assert p.tier_ceiling == "ANALYSIS_ONLY"
    assert any("no sitemap_digest" in r for r in p.tier_reasons)


def test_every_base_eligible_ledger_row_pins_its_located_digest():
    """The seeded digests reproduce: LOCATE_REGRESSION is armed for every
    base-eligible ledger row whose image is archived."""
    files = {"rt02cr/stock-3.12.02": "rt02cr-stock-3.12.02.bin", "rt02cr/25hz": "rt02cr-25hz.bin",
             "rt02cr/33hz": "rt02cr-33hz.bin", "rt02cr/low-latency": "rt02cr-low-latency.bin",
             "rt12col/stock-1.00.00": "rt12col-stock-1.00.00.bin"}
    led = Ledger.load_default()
    for row_id, name in files.items():
        row = led.row(row_id)
        assert row["base_eligible"] and row["sitemap_digest"] == fa.locate(image(name)).digest, row_id


def test_prove_reruns_static_proofs():
    r = x48_result()
    results = fa.prove(r.base, r.image, r.manifest)
    assert results and all(x.passed for x in results)
    with pytest.raises(Refusal):
        fa.prove(r.base, r.image[:-1] + b"\x01", r.manifest)


def test_revoked_input_refused_at_p0():
    path = FW / "rt02cr-25hz-health-default-gesture-v1-experimental.bin"
    if not path.exists():
        pytest.skip("revoked artifact absent")
    with pytest.raises(Refusal) as exc:
        fa.plan(path.read_bytes(), assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RefusalCode.DENY_REVOKED


def test_manifest_lists_physical_gates_and_blockers():
    m = x48_result().manifest
    assert manifest_mod.verify(m) == []
    assert m["flash_blockers"][0] == "never booted on hardware"
    assert m["open_physical_gates"] and m["runtime_contract"]["enter"] == "A1 04"
    assert m["runtime_contract"]["exit"] == ["A1 05", "A1 02"]
