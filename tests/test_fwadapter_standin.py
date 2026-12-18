"""Stand-in build (engineer C; design 8.7): stock 3.12.02 treated as an unknown version.

Since the vendor-digest change (UNIFIED_ADAPTER_PHASE2.md 7.1) stock 3.12.02
authenticates from ONE simulated session (header-sha256, vendor-3region); the
dual-read path is covered by a neither-scheme fake-ring fixture.

The whole path runs against the SIMULATED ring of tests/fwadapter_fake_ring.py
(a model of the CD01 handler, not a ring). No hash is pinned for the output;
invariants are asserted. Step 9 passes every proof in memory only, with a
test-only ledger row and a test-only admitted COPY of the template in tmp_path;
its tier is capped at ANALYSIS_ONLY by exactly one reason, the simulated
(fake-ring) acquisition session (acquisition-safety-r3-02). emit() is never
called and the shipped template stays unadmitted. This proves
the pipeline is coherent on a second code map; it proves nothing about
RT02CR_3.12.92_260428.
"""
from __future__ import annotations

import dataclasses

import hashlib
import json
import shutil
from pathlib import Path

import pytest

import whip.fwadapter as fa
from probe import fwadapter_onboard as cli
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import helpers, onboard
from whip.fwadapter.plan import VersionStamp
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = json.loads((ROOT / "tests" / "data" / "fwadapter_golden.json").read_text())["images"]["stock"]
STOCK = (FW / "rt02cr-stock-3.12.02.bin").read_bytes()
FIVE = ["UART", "DFU", "DIS", "FEE7", "HID"]


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture(scope="module")
def run():
    return cli.standin(None)


def _proof(result, pid):
    return next(p for p in result.proofs if p.id == pid)


def test_steps_1_to_4_masked_ledger_single_session_vendor_digest_rollback_identity(run):
    session = run["session"]
    # Vendor three-region stored SHA (PHASE2 7.1): one simulated session authenticates.
    assert run["single_read"] == "authenticated" and run["single_read_scheme"] == "vendor-3region"
    rec = session.record
    assert rec.auth == "header-sha256" and rec.state == "ATTESTED"
    installed, normalised = session.rollback
    assert installed.data == STOCK and installed.sha256 == _sha(STOCK)  # V-STOCK, byte for byte
    assert normalised.data[0x450:] == STOCK[0x450:]
    assert rec.identity.ledger_status == "unknown-version" and rec.identity.family == "rt02cr"
    assert session.sitemap.layout == "B"
    assert Ledger.load_default().lookup(file_sha256=_sha(STOCK), payload_sha256=_sha(STOCK[0x450:])) is not None


def test_step_5_located_roles_and_the_25hz_offsets_are_not_reused(run):
    sm = run["session"].sitemap
    assert dict(sm.symbols) == {k: int(v, 16) for k, v in GOLDEN["symbols"].items()}
    fee7 = next(s for s in sm.services if s.kind == "FEE7")
    assert fee7.call_site != 0x74B6 and sm.symbols["dfu_timer_imm"] != 0x7ED4 and sm.symbols["raw_timer_imm"] != 0x2248
    assert any(lo <= 0x80F8 < hi for lo, hi, _ in sm.protected)
    assert not any(lo <= 0x7ED4 < hi for lo, hi, _ in sm.protected)
    assert {0x7ED4 + 6, 0x7ED4 + 10} <= set(sm.queue_retry_limits)    # 0x7ED4 starts retry block B here


def test_steps_6_7_alignment_and_attestation(run):
    rec = run["session"].record
    assert rec.alignment.passed and rec.alignment.unmatched_roles == ()
    att = run["attestation"]
    assert att.chip_id == 0x23 and att.chip_id_addr == 0x20BD98 and att.reads_equal
    assert rec.attestation == att
    # Two passes, then the executor's trailing sentinel re-read (acquisition-safety-r1-02).
    assert run["attestation_writes"] == [(0x826000, 14), (0x20BD98, 1)] * 2 + [(0x826000, 14)]


def test_step_8_forward_build_is_analysis_only_with_every_proof(run):
    b = run["build"]
    assert (b.plan.recipe, b.plan.placement, b.plan.template) == ("stk_core", "x48-branch", "stk_gesture_b")
    assert b.plan.facts["chip_id_source"] == "attested"
    assert b.tier == "ANALYSIS_ONLY" and all(p.passed for p in b.proofs)
    assert set(fa.contracts.REQUIRED_EMU_PROOFS["stk_core"]) <= {p.id for p in b.proofs}
    assert all(row["killed"] is not False for row in b.manifest["proofs"]["mutation"])
    reasons = " ".join(b.manifest["tier_reasons"])
    # stk_gesture_b was admitted 2026-12-17; the stand-in base itself is still unreviewed and unapproved
    assert "not admitted" not in reasons and "not a human-reviewed" in reasons and "not approved" in reasons
    assert "chip ID assumed" not in reasons
    sm = b.plan.sitemap
    # BLE setup function, all five databases and add calls byte-identical; E-STARTUP sees all five.
    for s in sm.services:
        assert b.image[s.call_site:s.call_site + 4] == b.base[s.call_site:s.call_site + 4]
        assert b.image[s.database:s.database + s.size] == b.base[s.database:s.database + s.size]
    assert [k for k, *_ in _proof(b, "E-STARTUP").detail["output"]] == FIVE
    assert _proof(b, "P-SVC-STATIC").detail["setup_identical"] is True
    assert onboard.helper_targets_ok(onboard.helper_targets(b))


def test_fee7_db_variant_is_refused_by_the_emulated_startup_proof(run):
    """boot-services-r1-01: server_init(5) with four registrations (the revoked
    image's defect class) used to PASS E-STARTUP here; the build now refuses."""
    r = run["fee7_db"]
    assert isinstance(r, fa.Refusal)
    assert r.code is fa.RefusalCode.PROOF_FAILED and r.detail["failed"] == ["E-STARTUP"]


def test_step_9_offline_proven_in_memory_with_test_only_registration(run, tmp_path, monkeypatch):
    session = run["session"]
    for name in ("stk_gesture_b", "stk_compact_a"):
        doc = json.loads((helpers.TEMPLATE_DIR / f"{name}.json").read_text())
        if name == "stk_gesture_b":
            doc["admitted"] = True    # admitted by the user 2026-12-17; the copy keeps the test independent
        (tmp_path / f"{name}.json").write_text(json.dumps(doc))
    monkeypatch.setattr(helpers, "TEMPLATE_DIR", tmp_path)
    row = dict(session.record.proposed_ledger_row, reviewed_by="test", approved_placements=["x48-branch"])
    assert row["sitemap_digest"] == session.sitemap.digest
    ledger = Ledger.load_default().without(_sha(STOCK), _sha(STOCK[0x450:])).with_rows(row)
    evidence = (run["attestation_plan"], run["attestation_result"])
    # stamp none keeps the base's DIS identity: capped (safety-gates-r1-04).
    capped = onboard.build_candidate(session, stamp=VersionStamp.none(), attestation=run["attestation"],
                                     attestation_evidence=evidence, ledger=ledger, determinism=False)
    assert capped.tier == "ANALYSIS_ONLY" and any("equals the base" in x for x in capped.manifest["tier_reasons"])
    # phase-2 review d507-candidate-02: rate25 never ran on stock 3.12.02 code, so
    # the plan names that until physical provenance is recorded; register it here
    # test-only (like the ledger row above; never written to the repository).
    assert any(x.startswith(f"edits never physically ran on this base's code ({row['id']})")
               for x in capped.manifest["tier_reasons"])
    from whip.fwadapter import features
    r25 = features.get("rate25")
    monkeypatch.setitem(features._FEATURES, "rate25", dataclasses.replace(
        r25, ran_on={k: v | {row["id"]} for k, v in r25.ran_on.items()}))
    b = onboard.build_candidate(session, stamp=VersionStamp(date="261216"), attestation=run["attestation"],
                                attestation_evidence=evidence, ledger=ledger)
    # acquisition-safety-r3-02: the stand-in's partition sessions ran against
    # the FAKE ring, so the onboarded base is flagged simulated and the build
    # is capped at ANALYSIS_ONLY by exactly that one reason (every proof and
    # every other gate passes; emit would refuse).
    assert session.record.simulated_session is True
    assert b.tier == "ANALYSIS_ONLY" and b.manifest["tier"] == "ANALYSIS_ONLY"
    assert b.manifest["tier_reasons"] == ["base and rollback acquired by a simulated session (not device evidence)"]
    assert b.manifest["expected_post_flash_dis"] == "RT02CR_3.12.02_261216"
    same = [i for i in range(len(b.image)) if b.image[i] != run["build"].image[i]]
    records = {o for pair in b.plan.sitemap.version_records for o in pair}
    assert all(i < 0x450 or any(r <= i < r + 8 for r in records) for i in same)   # only version fields differ
    assert b.manifest["physically_validated"] is False
    assert b.manifest["flash_blockers"]                               # never empty offline
    # the stand-in's own ledger row and provenance stay test-only: nothing is written to the repository
    assert not any(r.get("id") == row["id"] for r in json.loads(
        (ROOT / "whip" / "fwadapter" / "ledger.json").read_text())["rows"])


def test_step_10_fingerprint_classifies_target_base_and_mutant(run):
    assert run["fingerprint_verdicts"] == {"target": "target", "base": "base", "mutant": "unknown"}
    fp = run["build"].fingerprint
    assert fp.purpose == "post-flash-fingerprint" and fp.ring.name == "COLMI R02_STANDIN"
    assert _proof(run["build"], "E-CD").detail["reads"] == len(fp.reads)


def test_step_11_compact_template_refuses_on_layout_b(run):
    assert run["compact_on_layout_b"] == "R-TEMPLATE-LAYOUT"


def test_cli_standin_writes_a_complete_bundle_outside_the_repo(tmp_path):
    out = tmp_path / "standin"
    assert cli.main(["standin", "--out", str(out)]) == 0
    names = sorted(p.name for p in out.iterdir())
    # No candidate image bytes for a non-proven build (safety-gates-r1-03): its hash only.
    assert not [n for n in names if "candidate" in n and n.endswith(".bin")]
    for n in ("manifest.json", "fingerprint.json", "proof-report.json", "onboarding-record.json",
              "proposed-ledger-row.json", "attestation-plan.json", "candidate.sha256"):
        assert n in names
    # header-sha256 (vendor three-region digest, one session): both variants
    # written, neither named content-unauthenticated.
    assert any(n.startswith("rollback-as-installed-") for n in names)
    assert any(n.startswith("rollback-normalised-") for n in names)
    assert not any("DUAL-READ" in n for n in names)
    # acquisition-safety-r2-02: the manifest pins a rollback the bundle WROTE.
    manifest = json.loads((out / "manifest.json").read_text())
    written = {hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.name.startswith("rollback-")}
    assert manifest["rollback"]["sha256"] in written
    assert manifest["rollback"]["variant"] == "normalised" and manifest["rollback"]["auth"] == "header-sha256"
    assert manifest["rollback"]["content_authenticated"] is True
    assert not any("content-unauthenticated" in b for b in manifest["flash_blockers"])
    report = json.loads((out / "proof-report.json").read_text())
    assert report["standin"]["fingerprint_verdicts"]["mutant"] == "unknown"
    assert report["standin"]["fee7_db_variant"]["failed"] == ["E-STARTUP"]
    assert report["standin"]["single_read_auth"] == "authenticated"
    assert report["standin"]["single_read_scheme"] == "vendor-3region"
    assert report["onboarding"]["sha_scheme"] == "vendor-3region"
    assert report["onboarding"]["authentication_limits"] == []
    assert cli.main(["standin", "--out", str(ROOT / "firmware" / "c-standin-must-not-exist")]) == 2
    assert not (ROOT / "firmware" / "c-standin-must-not-exist").exists()


def test_dual_read_bundle_on_a_neither_scheme_fixture_pins_only_the_content_unauthenticated_rollback(run, tmp_path):
    """The dual-read path the stand-in used to exercise, now driven by a
    fake-ring fixture whose stored SHA verifies under neither scheme
    (fwadapter_fake_ring.neither_scheme_partition). acquisition-safety-r2-02:
    the manifest pins the as-installed container the bundle WROTE, recorded as
    content-unauthenticated with a flash blocker; no normalised file."""
    from tests import fwadapter_fake_ring as fr
    bad = fr.neither_scheme_partition(STOCK)
    chip_addr = run["session"].sitemap.symbols["accel_driver_base_ram"]

    def fake():
        return fr.FakeRing(fr.partition_memory(bad, {chip_addr: bytes([0x23])}), dis=cli.STANDIN_RING)

    dumps = [fr.partition_session(fake()).result, fr.partition_session(fake(), batch_size=8).result]
    masked = Ledger.load_default().without(_sha(STOCK), _sha(STOCK[0x450:]))
    session = onboard.onboard_dumps(dumps, ring=cli.STANDIN_RING, ledger=masked, backend="rt02cr")
    assert session.refusal is None and session.record.auth == "dual-read"
    assert session.container == run["session"].container             # same normalised base
    b = onboard.build_candidate(session, stamp=VersionStamp.none(), attestation=run["attestation"],
                                attestation_evidence=(run["attestation_plan"], run["attestation_result"]),
                                ledger=masked, determinism=False)
    assert b.image == run["build"].image
    paths = onboard.write_bundle(tmp_path / "dual", session, b)
    names = sorted(p.name for p in (tmp_path / "dual").iterdir())
    assert any(n.startswith("rollback-as-installed-DUAL-READ-CONTENT-UNAUTHENTICATED-") for n in names)
    assert not any(n.startswith("rollback-normalised") for n in names)
    manifest = json.loads(paths["manifest"].read_text())
    written = {_sha(p.read_bytes()) for p in (tmp_path / "dual").iterdir() if p.name.startswith("rollback-")}
    assert manifest["rollback"]["sha256"] in written
    assert manifest["rollback"]["variant"] == "as-installed" and manifest["rollback"]["auth"] == "dual-read"
    assert manifest["rollback"]["content_authenticated"] is False
    assert any("content-unauthenticated" in x for x in manifest["flash_blockers"])
    report = json.loads(paths["proof_report"].read_text())
    assert report["onboarding"]["authentication_limits"] and report["onboarding"]["sha_scheme"] is None
