"""Onboarding state machine (engineer C; design 8.3, 8.6, K13).

The unknown-version path is exercised on firmware/rt02cr-stock-3.12.02.bin with
its ledger row MASKED (Ledger.without), so the registry has never seen it.
Every corrupted image is built in memory (refreshed so container checks pass)
and must refuse naming the exact failed signature. Nothing touches a ring; the
only files written are under pytest's tmp_path (outside the repository).
"""
from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import align, container, onboard, partition, sigdsl, thumb
from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import RefusalCode, RingIdentity, SensorAttestation
from whip.fwadapter.emu.harness import code_map
from whip.fwadapter.plan import VersionStamp
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = json.loads((ROOT / "tests" / "data" / "fwadapter_golden.json").read_text())["images"]
STANDIN = RingIdentity("FAKE-STANDIN-0000", "COLMI R02_STANDIN", "RT02CR_V3.1", "RT02CR_3.12.02_260824")
D507 = RingIdentity("FAKE-D507-0000", "COLMI R02_D507", "RT02CR_V3.1", "RT02CR_3.12.92_260428")
RT12 = RingIdentity("FAKE-RT12-0000", "R02_RT12", "RT12COL_V1.0", "RT12COL_1.00.00_260520")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture(scope="module")
def stock() -> bytes:
    return (FW / "rt02cr-stock-3.12.02.bin").read_bytes()


@pytest.fixture(scope="module")
def masked(stock) -> Ledger:
    led = Ledger.load_default().without(_sha(stock), _sha(stock[0x450:]))
    assert led.lookup(file_sha256=_sha(stock), payload_sha256=_sha(stock[0x450:])) is None
    return led


@pytest.fixture(scope="module")
def refs() -> dict:
    return onboard.default_references(exclude=[(FW / "rt02cr-stock-3.12.02.bin").read_bytes()])


@pytest.fixture(scope="module")
def session(stock, masked, refs):
    return onboard.onboard_container(stock, ring=STANDIN, ledger=masked, references=refs, backend="rt02cr")


# ------------------------------------------------------------ happy path --
def test_masked_stock_container_reaches_proposed_pipeline_coherence_only(session, stock):
    """Stand-in coherence only (test-quality-r1-standin-not-held-out): stock 3.12.02
    with its ledger row hidden. The signature catalogue, margins and golden
    table were built on this same image, so this CANNOT show that signatures
    generalise to an unseen build such as RT02CR_3.12.92_260428."""
    rec = session.record
    assert session.refusal is None and rec.state == "PROPOSED" and rec.refusals == ()
    assert rec.identity.ledger_status == "unknown-version" and rec.identity.family == "rt02cr"
    assert rec.auth == "input-container" and session.sitemap.layout == "B"
    installed, normalised = session.rollback
    assert installed.data == stock and installed.install_approved is False and normalised.install_approved is False
    assert partition.verify_container(normalised.data, require_ready=True) == []
    assert normalised.data[0x450:] == stock[0x450:] and session.container == normalised.data
    assert rec.rollback_sha256 == {"as-installed": _sha(stock), "normalised": _sha(normalised.data)}
    want = {k: int(v, 16) for k, v in GOLDEN["stock"]["symbols"].items()}
    assert dict(session.sitemap.symbols) == want
    assert rec.alignment.passed and set(rec.alignment.reference_sha256s) == {
        "f13e63d3fdef3b10aa20fd4e0672077b66f60bb19c689ef64053840e4d35d3d9",
        "b180b27a3fddd24db8a49de7c6b0041b94621062187300ceeb79af3d7908c639"}
    assert [p.id for p in session.vendor_proofs] == ["E-STARTUP", "E-A1"] and all(p.passed for p in session.vendor_proofs)
    assert session.checks["rom_imports_known_to_references"] is True


def test_proposed_row_is_never_reviewed_or_applied(session):
    row = session.record.proposed_ledger_row
    assert row["reviewed_by"] is None and row["approved_placements"] == []
    assert row["payload_sha256"] == session.record.identity.payload_sha256
    assert row["sitemap_digest"] == session.sitemap.digest
    before = (ROOT / "whip" / "fwadapter" / "ledger.json").read_bytes()
    assert onboard.propose_ledger_row(session.record, container_sha256=row["file_sha256"], kind="vendor") == row
    assert (ROOT / "whip" / "fwadapter" / "ledger.json").read_bytes() == before


def test_candidate_build_is_analysis_only_and_helpers_resolve_on_this_image(session, masked):
    r = onboard.build_candidate(session, stamp=VersionStamp.none(), assume_chip_id=0x23, ledger=masked,
                                determinism=False)
    assert r.tier == "ANALYSIS_ONLY" and all(p.passed for p in r.proofs)
    assert r.manifest["physically_validated"] is False
    rows = onboard.helper_targets(r)
    assert onboard.helper_targets_ok(rows)
    lit = {x["symbol"]: int(x["value"], 16) for x in rows if "slot" in x}
    assert lit["disc_cleanup"] == 0x726A and lit["timer_stop_delete"] == 0x3E30      # stock, not 25 Hz values
    assert lit["mode_byte_ram"] == 0x209CB1 and lit["state_base_ram"] == 0x209CB0


def test_attestation_is_applied_only_for_this_ring_and_payload(session):
    att = SensorAttestation(ring=STANDIN, base_payload_sha256=session.record.identity.payload_sha256,
                            chip_id_addr=0x20BD98, chip_id=0x23, reads_equal=True, plan_sha256="a" * 64,
                            transcript_sha256="b" * 64)
    rec = onboard.apply_attestation(session.record, att)
    assert rec.state == "ATTESTED" and rec.attestation == att
    for bad in (SensorAttestation(**{**att.__dict__, "ring": D507}),
                SensorAttestation(**{**att.__dict__, "base_payload_sha256": "c" * 64})):
        with pytest.raises(fa.Refusal) as exc:
            onboard.apply_attestation(session.record, bad)
        assert exc.value.code is RefusalCode.ATTEST_CHIP
    with pytest.raises(fa.Refusal):
        onboard.apply_attestation(rec, att)                                   # not PROPOSED any more


# ------------------------------------------------------- family / backend --
def test_rt12col_image_through_the_rt02cr_backend_refuses(masked, refs):
    rt12 = (FW / "rt12col-stock-1.00.00.bin").read_bytes()
    for ring, backend in ((D507, "rt02cr"), (D507, None), (RT12, "rt02cr")):
        s = onboard.onboard_container(rt12, ring=ring, ledger=masked, references=refs, backend=backend)
        assert s.record.state == "ROLLBACK_BUILT" and s.sitemap is None
        assert s.refusal.code is RefusalCode.ONBOARD_STATE and s.refusal.stage == "LOCATED.family-gate"
        assert any("rt12col" in p for p in s.refusal.detail["problems"])
        with pytest.raises(fa.Refusal) as exc:
            onboard.build_candidate(s, stamp=VersionStamp.none(), assume_chip_id=0x23)
        assert exc.value.code is RefusalCode.ONBOARD_STATE
    # The same image through its own backend is accepted.
    ok = onboard.onboard_container(rt12, ring=RT12, references=onboard.default_references(exclude=[rt12]),
                                   backend="rt12col")
    assert ok.refusal is None and ok.record.state == "PROPOSED"


def test_an_rt02cr_image_offered_as_d507_is_not_assumed_to_be_3_12_92(stock, masked, refs):
    s = onboard.onboard_container(stock, ring=D507, ledger=masked, references=refs, backend="rt02cr")
    assert s.refusal.code is RefusalCode.ONBOARD_STATE
    assert any("RT02CR_3.12.92_260428" in p for p in s.refusal.detail["problems"])


def test_revoked_input_is_refused_before_parsing(stock, masked, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("parsed a denied image")
    monkeypatch.setattr(container, "check_magic", boom)
    s = onboard.onboard_container(stock, ring=STANDIN, ledger=masked.with_denied(_sha(stock)))
    assert s.record.state == "ACQUIRED" and s.refusal.code is RefusalCode.DENY_REVOKED


def test_foreign_and_broken_containers_refuse(masked):
    foreign = bytes.fromhex("78563412") + bytes(0x600)
    s = onboard.onboard_container(foreign, ring=STANDIN, ledger=masked)
    assert s.refusal.code is RefusalCode.CONTAINER_FOREIGN and s.rollback is None


# ------------------------------------------- every signature region in turn --
def _anchor_byte(data: bytes, role: str) -> int:
    a = S.ANCHORS[role]
    sig = sigdsl.compile(a.text, align=a.align)
    hits = sigdsl.search(data, sig)
    assert len(hits) == 1
    return hits[0] + next(i for i, m in enumerate(sig.mask) if m == 0xFF)


ANCHOR_GROUPS = {
    "service_setup": "services", "dfu_timer": "dfu", "rx_prelude": "dfu", "cd_handler": "cd",
    "legacy_gate": "cd", "a1_handler": "a1", "producer": "a1", "optical_arm": "optical",
    "chip_control": "chip", "idle": "accel", "accel_wake": "accel", "chip_selector": "accel",
    "disc_hook": "disconnect", "queue_retry_b": "rate", "conn_param": "rate", "maintenance": "rate",
    "lease": "rate", "hid_mouse_sender": "hid", "hid_consumer_press": "hid", "hid_consumer_release": "hid",
    "dfu_init_handler": "dfu",
}
PROTECT = {"services", "boot", "dfu", "cd"}


def test_the_anchor_table_is_complete():
    assert set(ANCHOR_GROUPS) == set(S.ANCHORS)


def _regions(data: bytes) -> list[tuple[str, int, str, object]]:
    sm = fa.locate(data)
    s, svc = sm.symbols, {x.kind: x for x in sm.services}
    out = [(f"anchor:{r}", _anchor_byte(data, r), g, r) for r, g in ANCHOR_GROUPS.items()]
    qa = sm.queue_retry_limits[0] - 6
    out += [
        ("database:DIS 0x180A row", svc["DIS"].database + 4, "services", "DIS"),
        ("database:UART 128-bit row", svc["UART"].database + 2, "services", "UART"),
        ("crc16_table", s["crc16_table"] + 2, "services", "crc16_table"),
        ("shape:raw_timer", s["raw_timer_imm"] + 2, "a1", "raw_timer_imm"),
        ("shape:arm04 form", s["arm04"] + 6, "a1", "arm04"),
        ("shape:arm05 stop", s["raw_stop_call"] - 2, "a1", "raw_stop_call"),
        ("callee:timer_stop_delete", s["timer_stop_delete"] + 2, "a1", "raw_stop_call"),
        ("shape:sensor_enable entry", s["sensor_enable"] + 2, "optical", "sensor_enable"),
        ("shape:optical return tail", s["optical_return_tail"], "optical", "optical_return_tail"),
        ("callee:disc_cleanup", s["disc_cleanup"] + 4, "disconnect", "disc_hook"),
        ("shape:queue_retry_a", qa + 4, "rate", "queue_retry_a"),
        ("x48 terminator", s["x48_start"] - 1, "accel", "constraint 8"),
        ("notify slot", sm.notify_calls[0][0] - 2, "notify", "notify_slots"),
    ]
    return out


REGIONS = _regions((FW / "rt02cr-stock-3.12.02.bin").read_bytes())


@pytest.mark.parametrize("name,offset,group,signature", REGIONS, ids=[r[0] for r in REGIONS])
def test_each_corrupted_signature_region_refuses_naming_it(stock, masked, refs, name, offset, group, signature):
    mut = bytearray(stock)
    mut[offset] ^= 0x01
    s = onboard.onboard_container(container.refresh(bytes(mut)), ring=STANDIN, ledger=masked, references=refs)
    assert s.record.state == "ROLLBACK_BUILT" and s.sitemap is None and s.refusal is not None
    got = s.record.refusals[0]
    assert got["group"] == group and got["signature"] == signature, got
    if group in PROTECT:
        assert got["code"] == "R-PROTECT-UNLOCATED"
    assert got["not_done"]


def test_rom_entry_no_reference_calls_is_novel_code(stock, masked, refs):
    sm = fa.locate(stock)
    cm = code_map(stock)
    windows = [(x.offset - 0x40, x.offset + x.length + 0x40) for x in sm.sites.values()]
    known = set().union(*(code_map(r).rom_imports for r in refs.values()))
    for o, ins in sorted(cm.insns.items()):
        if ins.kind != "bl" or ins.target + sm.bias >= sm.bias or any(a <= o < b for a, b in windows):
            continue
        new = ins.target + 0x40
        if new + sm.bias in known:
            continue
        mut = bytearray(stock)
        mut[o:o + 4] = thumb.encode_bl(o, new)
        s = onboard.onboard_container(container.refresh(bytes(mut)), ring=STANDIN, ledger=masked, references=refs)
        if s.refusal is not None and s.refusal.code is RefusalCode.NOVEL_CODE:
            assert hex(new + sm.bias) in s.refusal.detail["rom"]
            return
    pytest.fail("no ROM BL could be retargeted to an unknown ROM entry")


def test_low_alignment_is_novel_code(stock, masked, refs, monkeypatch):
    monkeypatch.setattr(align, "witness", functools.partial(align.witness, floor=0.99))
    s = onboard.onboard_container(stock, ring=STANDIN, ledger=masked, references=refs)
    assert s.record.state == "LOCATED" and s.refusal.code is RefusalCode.NOVEL_CODE
    assert s.record.alignment is not None and not s.record.alignment.passed


# ----------------------------------------------------------- output rules --
def test_bundle_is_written_only_outside_the_repo_and_never_over_existing(session, masked, stock, tmp_path):
    r = onboard.build_candidate(session, stamp=VersionStamp.none(), assume_chip_id=0x23, ledger=masked,
                                determinism=False)
    for bad, code in ((ROOT / "build" / "adapter" / "c-test-must-not-exist", RefusalCode.OUT_FORBIDDEN_PATH),
                      (ROOT / "firmware" / "c-test-must-not-exist", RefusalCode.OUT_FORBIDDEN_PATH)):
        with pytest.raises(fa.Refusal) as exc:
            onboard.write_bundle(bad, session, r)
        assert exc.value.code is code and not bad.exists()
    paths = onboard.write_bundle(tmp_path / "bundle", session, r)
    # safety-gates-r1-03 / test-quality-r1: an ANALYSIS_ONLY candidate's image
    # bytes are never written (design 1.2); only its SHA-256 is recorded.
    assert "image" not in paths and not list((tmp_path / "bundle").glob("*candidate*.bin"))
    assert paths["candidate_sha256"].read_text().split()[0] == _sha(r.image)
    assert all(p.read_bytes() != r.image for p in (tmp_path / "bundle").iterdir())
    assert paths["rollback-as-installed"].read_bytes() == stock
    report = json.loads(paths["proof_report"].read_text())
    assert report["physically_validated"] is False and report["helper_targets_ok"] is True
    assert {p["id"] for p in report["proofs"]} >= {"E-STARTUP", "E-A1", "E-HOOK-EQUIV", "E-GESTURE",
                                                   "E-DISCONNECT", "E-CD", "P-SVC-STATIC", "P-BL-TARGETS"}
    assert any("3.12.92" in x for x in report["not_proven"])
    with pytest.raises(fa.Refusal) as exc:
        onboard.write_bundle(tmp_path / "bundle", session, r)
    assert exc.value.code is RefusalCode.OUT_EXISTS


def test_onboarding_artifacts_refuse_forbidden_roots(session, tmp_path):
    with pytest.raises(fa.Refusal) as exc:
        onboard.write_onboarding(ROOT / "data" / "c-test-must-not-exist", session)
    assert exc.value.code is RefusalCode.OUT_FORBIDDEN_PATH
    paths = onboard.write_onboarding(tmp_path / "onb", session)
    rec = json.loads(paths["record"].read_text())
    assert rec["state"] == "PROPOSED" and rec["physically_validated"] is False


def test_bundle_refuses_a_revoked_payload_and_records_do_not_flash(session, masked, tmp_path, monkeypatch):
    r = onboard.build_candidate(session, stamp=VersionStamp.none(), assume_chip_id=0x23, ledger=masked,
                                determinism=False)
    real = Ledger.load_default
    monkeypatch.setattr(Ledger, "load_default", classmethod(lambda cls: real().with_denied(_sha(r.image[0x450:]))))
    with pytest.raises(fa.Refusal) as exc:
        onboard.write_bundle(tmp_path / "denied", session, r)
    assert exc.value.code is RefusalCode.OUTPUT_DENIED and not (tmp_path / "denied").exists()


def test_wrong_build_at_the_partition_writes_no_rollback(tmp_path):
    """acquisition-safety-r1-05: a ring reporting 3.12.92 whose 0x826000 held the
    25 Hz build authenticated as header-sha256 and rollback containers labelled
    3.12.92 were WRITTEN although the session was refused. The version gate now
    runs before reconstruct and a refused session writes no container."""
    archived = (FW / "rt02cr-25hz.bin").read_bytes()
    ring = fr.FakeRing(fr.container_memory(archived), dis=D507)
    dump = fr.partition_session(ring).result
    session = onboard.onboard_dumps([dump], ring=D507)
    assert session.refusal is not None and session.record.state == "AUTHENTICATED"
    assert session.refusal.code is RefusalCode.ONBOARD_STATE and session.rollback is None
    assert "3.12.07" in str(session.refusal.detail)
    paths = onboard.write_onboarding(tmp_path / "onb", session)
    assert not any(k.startswith("rollback") for k in paths)
    assert not list((tmp_path / "onb").glob("rollback-*"))


def test_as_installed_rollback_uses_the_dis_string_not_the_vendor_wrapper(tmp_path):
    """test-quality-r1-rollback: onboarding wraps with the ring's DIS string. For
    the 25 Hz lineage the vendor wrapper said 3.12.00_251205 while DIS says
    3.12.07_260514, so 'as-installed' differs from the archived OTA file in
    exactly the wrapper firmware-string field (whether installers read it is
    unknown offline)."""
    archived = (FW / "rt02cr-25hz.bin").read_bytes()
    ring_id = dataclasses.replace(D507, dis_firmware="RT02CR_3.12.07_260514")
    ring = fr.FakeRing(fr.container_memory(archived), dis=ring_id)
    dump = fr.partition_session(ring).result
    session = onboard.onboard_dumps([dump], ring=ring_id)
    installed, _ = session.rollback
    diff = [i for i in range(len(archived)) if installed.data[i] != archived[i]]
    assert installed.data[0x50:] == archived[0x50:] and diff and all(0x10 <= i < 0x30 for i in diff)
    assert installed.data[0x10:0x30].rstrip(b"\0") == b"RT02CR_3.12.07_260514"
    assert archived[0x10:0x30].rstrip(b"\0") == b"RT02CR_3.12.00_251205"


# ------------------------------------------- vendor digest (PHASE2 7.1, E3) ----
def test_vendor_digest_dump_onboards_from_one_session_with_both_rollbacks(stock, masked, refs, tmp_path):
    """Stock 3.12.02's stored SHA is the vendor three-region digest: one
    simulated session authenticates it (header-sha256) and both rollback
    variants are written; the record names the scheme."""
    dump = fr.partition_session(fr.FakeRing(fr.container_memory(stock), dis=STANDIN)).result
    session = onboard.onboard_dumps([dump], ring=STANDIN, ledger=masked, references=refs, backend="rt02cr")
    assert session.refusal is None and session.record.auth == "header-sha256"
    assert onboard.session_sha_scheme(session) == "vendor-3region"
    installed, normalised = session.rollback
    assert installed.data == stock and normalised.data == container.refresh(stock)
    assert onboard.pinned_rollback(session).variant == "normalised"
    paths = onboard.write_onboarding(tmp_path / "onb", session)
    assert {"rollback-as-installed", "rollback-normalised"} <= set(paths)
    assert not list((tmp_path / "onb").glob("*DUAL-READ*"))
    rec = json.loads(paths["record"].read_text())
    assert rec["sha_scheme"] == "vendor-3region" and rec["authentication_limits"] == []


def test_neither_scheme_dumps_still_onboard_only_by_dual_read(stock, masked, refs, tmp_path):
    bad = fr.neither_scheme_partition(stock)
    one = fr.partition_session(fr.FakeRing(fr.partition_memory(bad), dis=STANDIN)).result
    refused = onboard.onboard_dumps([one], ring=STANDIN, ledger=masked, references=refs, backend="rt02cr")
    assert refused.refusal is not None and refused.refusal.code is RefusalCode.ACQ_UNAUTH
    assert refused.rollback is None
    two = fr.partition_session(fr.FakeRing(fr.partition_memory(bad), dis=STANDIN), batch_size=8).result
    session = onboard.onboard_dumps([one, two], ring=STANDIN, ledger=masked, references=refs, backend="rt02cr")
    assert session.refusal is None and session.record.auth == "dual-read"
    assert onboard.session_sha_scheme(session) is None
    assert onboard.pinned_rollback(session).variant == "as-installed"
    paths = onboard.write_onboarding(tmp_path / "onb", session)
    assert "rollback-normalised" not in paths
    assert paths["rollback-as-installed"].name.startswith("rollback-as-installed-DUAL-READ-CONTENT-UNAUTHENTICATED-")
    rec = json.loads(paths["record"].read_text())
    assert rec["sha_scheme"] is None and rec["authentication_limits"]
