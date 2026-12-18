"""Phase-2 CLI gaps V-1..V-6 and the stamp release field (docs/UNIFIED_ADAPTER_PHASE2.md, E5).

Offline only. Builds run in memory with a TEST-ONLY emulation runner (capped at
ANALYSIS_ONLY by the pipeline, never evidence) and without the fresh-process
determinism check; device steps run against the SIMULATED ring of
tests/fwadapter_fake_ring.py through the real acquisition CLI. No image bytes
are written anywhere: the CLI's file reader is served from memory where a
candidate image would otherwise need a file. Nothing here is physical
validation.
"""
from __future__ import annotations

import dataclasses
import functools
import hashlib
import importlib
import json
import re
from pathlib import Path

import pytest

import whip.fwadapter as fa
from probe import fwadapter as cli
from probe import fwadapter_acquire as acq_cli
from probe import fwadapter_onboard as onboard_cli
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import acquire, container, helpers, onboard, partition
from whip.fwadapter import fingerprint as fp
from whip.fwadapter import manifest as manifest_mod
from whip.fwadapter.contracts import ProofResult, REQUIRED_EMU_PROOFS, Refusal, RefusalCode, RingIdentity
from whip.fwadapter.registry import Ledger

pipeline = importlib.import_module("whip.fwadapter.pipeline")
ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
D507_BASE = "rt02cr-d507-stock-3.12.01-restore.bin"
D507_INSTALLED = "rt02cr-d507-25hz-accel-3.12.92-experimental.bin"
D507 = fr.D507                                   # reports RT02CR_3.12.92_260428 (what the ring runs)
STAMP = fa.VersionStamp(date="261216", wrapper=True, release="3.12.93_")
POST_DIS = "RT02CR_3.12.93_261216"
STANDIN = RingIdentity("FAKE-STANDIN-0000", "COLMI R02_STANDIN", "RT02CR_V3.1", "RT02CR_3.12.02_260824")


def fake_runner(ctx):
    """TEST-ONLY: claims the required emulated ids; never evidence (caps the tier)."""
    return tuple(ProofResult(i, True, {"fake": True}, "test-only fake runner")
                 for i in (ctx.required or REQUIRED_EMU_PROOFS[ctx.recipe]))


fast_build = functools.partial(pipeline.build, emu=fake_runner, determinism=False)


@functools.lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@functools.lru_cache(maxsize=None)
def d507_build(bound: bool = True):
    """stk_core x48 on the 3.12.01 restore container, in memory (ANALYSIS_ONLY)."""
    p = fa.plan(image(D507_BASE), recipe="stk_core", assume_chip_id=0x23, stamp=STAMP)
    return fast_build(p, ring=D507 if bound else None)


def _gates(plan) -> list[str]:
    fw_string = plan.ring.dis_firmware
    return ["--address", plan.ring.address, "--expected-name-suffix", "R02_D507",
            "--expected-hardware", plan.ring.dis_hardware, "--expected-firmware", fw_string,
            "--accept-unread-cd-handler", fw_string, "--confirmed-idle-clients",
            "--reply-timeout", "2", "--spacing", "0"]


def _execute(plan, tmp_path: Path, memory_image: bytes, tag: str):
    """Run ``plan`` through the REAL read-plan CLI against a simulated ring holding ``memory_image``."""
    path = tmp_path / f"{tag}.json"
    path.write_text(json.dumps(acquire.read_plan_to_json(plan)))
    ring = fr.FakeRing(fr.partition_memory(memory_image[0x50:]), dis=plan.ring)
    out = tmp_path / f"acq-{tag}"
    code = acq_cli.main(["read-plan", *_gates(plan), "--out", str(out), "--plan", str(path),
                         "--confirm-plan-sha256", plan.sha256()], connector=fr.fake_connector(ring))
    return code, ring, out


def _json_out(text: str) -> dict:
    return json.loads(text[text.index("{"):text.rindex("}") + 1])


@pytest.fixture
def mem_files(monkeypatch):
    """Serve named in-memory images through the CLI's guarded reader (no image file is written)."""
    served: dict[str, bytes] = {}
    real = cli._read

    def read(path: str) -> bytes:
        return served[path] if path in served else real(path)

    monkeypatch.setattr(cli, "_read", read)
    return served


# ===================================================================== V-1 --
def test_v1_build_with_ring_binds_the_manifest_plan_and_post_equals_it():
    r = d507_build()
    assert r.tier == "ANALYSIS_ONLY"
    assert r.fingerprint.ring.address == D507.address and r.fingerprint.ring.name == D507.name
    assert r.fingerprint.ring.dis_firmware == POST_DIS == r.manifest["expected_post_flash_dis"]
    assert r.manifest["fingerprint"]["plan"]["ring"]["address"] == D507.address
    # Without --installed, the bound post-flash plan IS the manifest's plan;
    # the pre-flash plan needs a ring reporting the base's own DIS.
    ring01 = dataclasses.replace(D507, dis_firmware="RT02CR_3.12.01_260428")
    pre, post = pipeline.bind_fingerprints(r.plan, r.image, ring01)
    assert post.sha256() == r.fingerprint.sha256()
    assert pre.purpose == "base-fingerprint" and post.purpose == "post-flash-fingerprint"
    assert pre.reads == post.reads and pre.expect_base == post.expect_base


def test_v1_unbound_manifest_plan_is_refused_by_read_plan_before_connecting(tmp_path):
    """The defect V-1 describes: a build without a ring names the ring UNBOUND."""
    r = d507_build(bound=False)
    plan = r.fingerprint
    assert plan.ring.address == pipeline.UNBOUND_RING
    path = tmp_path / "unbound.json"
    path.write_text(json.dumps(acquire.read_plan_to_json(plan)))
    calls: list = []
    ring = fr.FakeRing(fr.partition_memory(r.image[0x50:]), dis=D507)
    gates = _gates(dataclasses.replace(plan, ring=dataclasses.replace(D507, dis_firmware=POST_DIS)))
    code = acq_cli.main(["read-plan", *gates, "--out", str(tmp_path / "acq"), "--plan", str(path),
                         "--confirm-plan-sha256", plan.sha256()],
                        connector=fr.fake_connector(ring, calls=calls))
    assert code == acq_cli.EXIT_REFUSED and calls == [] and ring.cd_reads == []
    assert not (tmp_path / "acq").exists()


def test_v1_bound_plans_pass_the_read_plan_gate_and_classify_on_the_simulated_ring(tmp_path):
    """D507: base 3.12.01, ring runs 3.12.92 (installed=). Pre classifies the
    installed image as base, the plain 3.12.01 restore bytes as unknown, and the
    post plan classifies the build as target. Request counts match the shared helper."""
    r = d507_build()
    pre, post = pipeline.bind_fingerprints(r.plan, r.image, D507, installed=image(D507_INSTALLED))
    assert pre.ring == D507 and post.ring == dataclasses.replace(D507, dis_firmware=POST_DIS)
    seen = {}
    for plan, mem, tag in ((pre, image(D507_INSTALLED), "pre-installed"), (pre, image(D507_BASE), "pre-restore"),
                           (post, r.image, "post-target"), (post, image(D507_INSTALLED), "post-installed")):
        code, ring, out = _execute(plan, tmp_path, mem, tag)
        assert code == acq_cli.EXIT_OK, tag
        assert len(ring.cd_reads) == fp.request_count(plan) == len(plan.reads) + 1
        seen[tag] = fp.classify(plan, acquire.load_read_result(out, plan))
    assert seen == {"pre-installed": "base", "pre-restore": "unknown",
                    "post-target": "target", "post-installed": "base"}


def test_v1_installed_reads_cover_every_byte_where_installed_differs_from_base():
    r = d507_build()
    base, inst = image(D507_BASE), image(D507_INSTALLED)
    pre, _ = pipeline.bind_fingerprints(r.plan, r.image, D507, installed=inst)
    bias = r.plan.sitemap.bias
    read = {a - bias + i for a, n in pre.reads for i in range(n)}
    assert set(fp.changed_payload(base, inst)) <= read
    assert fp.covers(pre, base, r.image, r.plan.sitemap, host=tuple(r.plan.facts["host"]), installed=inst)[0]
    # The same plan checked against the base as expectation does NOT cover: expect_base is the installed bytes.
    assert not fp.covers(pre, base, r.image, r.plan.sitemap, host=tuple(r.plan.facts["host"]))[0]


def test_v1_default_fingerprint_is_unchanged_without_installed():
    r = d507_build()
    host = tuple(r.plan.facts["host"])
    again = fp.build_plan(r.base, r.image, r.plan.sitemap, r.fingerprint.ring, host=host)
    assert again == r.fingerprint
    assert fp.plan_reads(r.base, r.image, r.plan.sitemap, host=host) == [
        (a - r.plan.sitemap.bias, n) for a, n in r.fingerprint.reads]


@pytest.mark.parametrize("case", ["no-installed", "unbound", "hardware", "wrong-installed-dis"])
def test_v1_binding_refuses_a_ring_the_plans_cannot_describe(case):
    r = d507_build()
    ring, installed = D507, None
    if case == "unbound":
        ring = dataclasses.replace(D507, address=pipeline.UNBOUND_RING)
        installed = image(D507_INSTALLED)
    elif case == "hardware":
        ring = dataclasses.replace(D507, dis_hardware="RT12COL_V1.0")
        installed = image(D507_INSTALLED)
    elif case == "wrong-installed-dis":
        installed = image("rt02cr-d507-25hz-3.12.91-experimental.bin")      # reports 3.12.91, ring says .92
    with pytest.raises(Refusal) as exc:
        pipeline.bind_fingerprints(r.plan, r.image, ring, installed=installed)
    assert exc.value.code is RefusalCode.ACQ_IDENTITY and exc.value.stage == "fingerprint.bind"


def test_v1_installed_with_other_offsets_or_equal_to_the_target_refuses():
    r = d507_build()
    other = image("rt02cr-25hz.bin")                                          # different size and layout
    ring = dataclasses.replace(D507, dis_firmware=fa.identify(other).dis_firmware)
    with pytest.raises(Refusal) as exc:
        pipeline.bind_fingerprints(r.plan, r.image, ring, installed=other)
    assert exc.value.code is RefusalCode.CONSTRAINT
    # An "installed" image equal to the build: no read can tell target from base.
    with pytest.raises(Refusal) as exc:
        pipeline.bind_fingerprints(r.plan, r.image, dataclasses.replace(D507, dis_firmware=POST_DIS),
                                   installed=r.image)
    assert exc.value.code is RefusalCode.CONSTRAINT and "no read tells" in exc.value.detail["reason"]


def _write_manifest(tmp_path: Path, r) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(manifest_mod.dumps(r.manifest))
    return path


def test_v1_fingerprint_bind_cli_writes_both_plans_exclusively(tmp_path, mem_files, capsys):
    r = d507_build(bound=False)                         # the CLI binds an UNBOUND manifest's build
    man = _write_manifest(tmp_path, r)
    ring_json = tmp_path / "ring.json"
    ring_json.write_text(json.dumps(dataclasses.asdict(D507)))
    mem_files["MEM:image"] = r.image
    out = tmp_path / "bound"
    argv = ["fingerprint", "--manifest", str(man), "--bind", str(ring_json), "--base", str(FW / D507_BASE),
            "--image", "MEM:image", "--installed", str(FW / D507_INSTALLED), "--out", str(out)]
    assert cli.main(argv) == 0
    doc = _json_out(capsys.readouterr().out)
    pre, post = pipeline.bind_fingerprints(r.plan, r.image, D507, installed=image(D507_INSTALLED))
    for tag, plan in (("pre", pre), ("post", post)):
        written = acquire.read_plan_from_json(json.loads((out / f"fingerprint-bound-{tag}.json").read_text()))
        assert written == plan and doc["bound_fingerprints"][tag]["sha256"] == plan.sha256()
        assert doc["bound_fingerprints"][tag]["requests_incl_sentinel"] == len(plan.reads) + 1
    before = {p.name: p.read_bytes() for p in out.iterdir()}
    assert cli.main(argv) == 2                          # exclusive create: second run writes nothing
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before


def test_v1_fingerprint_bind_cli_refuses_a_foreign_image_and_forbidden_out(tmp_path, mem_files, capsys):
    r = d507_build(bound=False)
    man = _write_manifest(tmp_path, r)
    ring_json = tmp_path / "ring.json"
    ring_json.write_text(json.dumps(dataclasses.asdict(D507)))
    mem_files["MEM:image"] = r.image
    common = ["fingerprint", "--manifest", str(man), "--bind", str(ring_json), "--base", str(FW / D507_BASE),
              "--installed", str(FW / D507_INSTALLED)]
    assert cli.main([*common, "--image", str(FW / D507_INSTALLED), "--out", str(tmp_path / "x")]) == 2
    assert "R-PROOF-FAILED" in capsys.readouterr().err and not (tmp_path / "x").exists()
    assert cli.main([*common, "--image", "MEM:image", "--out", str(FW / "e5-should-not-exist")]) == 2
    assert "R-OUT-FORBIDDEN-PATH" in capsys.readouterr().err and not (FW / "e5-should-not-exist").exists()


def test_v1_write_bound_checks_both_files_before_writing_either(tmp_path):
    r = d507_build()
    pre, post = pipeline.bind_fingerprints(r.plan, r.image, D507, installed=image(D507_INSTALLED))
    (tmp_path / "fingerprint-bound-post.json").write_text("{}")
    with pytest.raises(Refusal) as exc:
        pipeline.write_bound_fingerprints(tmp_path, pre, post)
    assert exc.value.code is RefusalCode.OUT_EXISTS
    assert not (tmp_path / "fingerprint-bound-pre.json").exists()


def test_v1_build_cli_binds_before_building_and_emit_refusal_writes_nothing(tmp_path, monkeypatch, capsys):
    built = []

    def build(p, **kw):
        built.append(kw)
        return fast_build(p, **kw)

    monkeypatch.setattr(fa, "build", build)
    ring_json = tmp_path / "ring.json"
    ring_json.write_text(json.dumps(dataclasses.asdict(D507)))
    args = ["build", str(FW / D507_BASE), "--recipe", "stk_core", "--assume-chip-id", "0x23",
            "--stamp", "release:3.12.93_,date:261216", "--ring", str(ring_json)]
    # The ring runs 3.12.92: without --installed the binding refuses BEFORE any build.
    assert cli.main(args) == 2 and built == []
    assert "R-ACQ-IDENTITY" in capsys.readouterr().err
    assert cli.main([*args, "--installed", str(FW / D507_INSTALLED)]) == 0
    doc = _json_out(capsys.readouterr().out)
    assert built[-1]["ring"] == D507 and doc["fingerprint_ring"] == D507.address
    assert doc["bound_fingerprints"]["pre"]["dis_firmware"] == D507.dis_firmware
    assert doc["bound_fingerprints"]["post"]["dis_firmware"] == POST_DIS
    # --out with an ANALYSIS_ONLY result: emit refuses and neither bound plan is written.
    out = tmp_path / "emit"
    assert cli.main([*args, "--installed", str(FW / D507_INSTALLED), "--out", str(out)]) == 2
    assert "R-IMAGE-UNREGISTERED" in capsys.readouterr().err and not out.exists()


def test_v1_installed_needs_ring():
    with pytest.raises(SystemExit):
        cli.main(["build", str(FW / D507_BASE), "--assume-chip-id", "0x23", "--stamp", "none",
                  "--installed", str(FW / D507_INSTALLED)])


# ===================================================================== V-2 --
def _ledger_with(row_id: str, **extra) -> Ledger:
    led = Ledger.load_default()
    row = dict(led.row(row_id))
    row.update(extra)
    return led.without(row["file_sha256"], row["payload_sha256"]).with_rows(row)


@pytest.mark.parametrize("acq,authenticated", [("header-sha256", True), ("dual-read", False), (None, True)])
def test_v2_archived_base_rollback_carries_the_rows_acquisition_auth(acq, authenticated):
    led = _ledger_with("rt02cr/d507-stock-3.12.01", acquisition_auth=acq)
    p = fa.plan(image(D507_BASE), recipe="stk_core", assume_chip_id=0x23, stamp=STAMP, ledger=led)
    r = fast_build(p, ledger=led)
    rb = r.manifest["rollback"]
    assert rb["variant"] == "archived-base" and rb["auth"] == "ledger"
    assert rb["content_authenticated"] is authenticated
    assert rb.get("acquisition_auth") == acq
    blocked = pipeline.DUAL_READ_ROLLBACK_BLOCKER in r.manifest["flash_blockers"]
    assert blocked is (not authenticated)
    assert manifest_mod.verify(r.manifest) == []


def _neither_container(name: str) -> bytes:
    data = image(name)
    body = fr.neither_scheme_partition(data)
    fw_string = container._ascii(data, container.WRAPPER_FIRMWARE_OFFSET)
    return partition.wrapper(body, fw_string, container.hardware_string(data)) + body


def test_v2_rollback_from_file_labels_and_refusals():
    rb = pipeline.rollback_from_file(image("rt02cr-25hz.bin"), "input-container")
    assert rb.variant == "normalised" and rb.data == image("rt02cr-25hz.bin")
    vendor = pipeline.rollback_from_file(image("rt02cr-stock-3.12.02.bin"), "header-sha256")
    assert vendor.variant == "as-installed"                                   # vendor three-region form kept
    neither = _neither_container("rt02cr-25hz.bin")
    assert container.sha_scheme(neither) is None
    for auth in ("header-sha256", "input-container"):
        with pytest.raises(Refusal) as exc:
            pipeline.rollback_from_file(neither, auth)                        # cannot claim authentication
        assert exc.value.code is RefusalCode.CONTAINER
    assert pipeline.rollback_from_file(neither, "dual-read").variant == "as-installed"
    with pytest.raises(Refusal) as exc:                                       # normalised is withheld for dual-read
        pipeline.rollback_from_file(image("rt02cr-25hz.bin"), "dual-read")
    assert exc.value.code is RefusalCode.CONTAINER
    with pytest.raises(Refusal):
        pipeline.rollback_from_file(image("rt02cr-25hz.bin"), "ledger")


def test_v2_build_cli_records_a_dual_read_rollback_and_its_blocker(tmp_path, monkeypatch, mem_files, capsys):
    monkeypatch.setattr(fa, "build", lambda p, **kw: fast_build(p, **kw))
    mem_files["MEM:neither"] = _neither_container("rt02cr-25hz.bin")
    args = ["build", str(FW / "rt02cr-25hz.bin"), "--recipe", "stk_core", "--assume-chip-id", "0x23",
            "--stamp", "date:261216"]
    assert cli.main([*args, "--rollback", "MEM:neither", "--rollback-auth", "dual-read"]) == 0
    rb = _json_out(capsys.readouterr().out)["rollback"]
    assert rb["auth"] == "dual-read" and rb["content_authenticated"] is False and rb["variant"] == "as-installed"
    assert rb["sha256"] == _sha(mem_files["MEM:neither"])
    # The same file cannot be claimed as authenticated.
    assert cli.main([*args, "--rollback", "MEM:neither", "--rollback-auth", "input-container"]) == 2
    assert "R-CONTAINER" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main([*args, "--rollback", "MEM:neither"])


def test_v2_explicit_dual_read_rollback_adds_the_blocker_in_the_manifest():
    neither = _neither_container("rt02cr-25hz.bin")
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", assume_chip_id=0x23, stamp=STAMP_25)
    r = fast_build(p, rollback=pipeline.rollback_from_file(neither, "dual-read"), rollback_auth="dual-read")
    assert pipeline.DUAL_READ_ROLLBACK_BLOCKER in r.manifest["flash_blockers"]
    assert r.manifest["rollback"]["content_authenticated"] is False


STAMP_25 = fa.VersionStamp(date="261216", wrapper=True)


# ===================================================================== V-3 --
@pytest.fixture(scope="module")
def masked_stock_ledger() -> Ledger:
    stock = image("rt02cr-stock-3.12.02.bin")
    return Ledger.load_default().without(_sha(stock), _sha(stock[0x450:]))


@pytest.fixture(scope="module")
def neither_session(masked_stock_ledger):
    return onboard.onboard_container(_neither_container("rt02cr-stock-3.12.02.bin"), ring=STANDIN,
                                     ledger=masked_stock_ledger, backend="rt02cr")


def test_v3_container_auth_follows_the_stored_sha_scheme():
    assert onboard.container_auth(image("rt02cr-stock-3.12.02.bin")) == "input-container"   # vendor-3region
    assert onboard.container_auth(image("rt02cr-25hz.bin")) == "input-container"            # payload
    assert onboard.container_auth(_neither_container("rt02cr-stock-3.12.02.bin")) == "dual-read"


def test_v3_neither_scheme_container_is_labelled_dual_read_and_never_normalised(neither_session, tmp_path):
    s = neither_session
    assert s.refusal is None and s.record.state == "PROPOSED"
    assert s.record.auth == "dual-read" and onboard.record_json(s.record)["authentication_limits"]
    assert onboard.pinned_rollback(s).variant == "as-installed"
    paths = onboard.write_onboarding(tmp_path / "rec", s)
    names = sorted(p.name for p in (tmp_path / "rec").iterdir())
    assert not [n for n in names if "normalised" in n]
    assert [n for n in names if n.startswith("rollback-")] == [
        f"rollback-as-installed-DUAL-READ-CONTENT-UNAUTHENTICATED-{_sha(s.installed)[:16]}.bin"]
    assert "rollback-as-installed" in paths


def test_v3_container_cli_prints_the_dual_read_label(tmp_path, monkeypatch, capsys):
    neither = _neither_container("rt02cr-stock-3.12.02.bin")
    monkeypatch.setattr(onboard_cli, "_read_guarded", lambda path: neither)
    ring_json = tmp_path / "ring.json"
    ring_json.write_text(json.dumps(dataclasses.asdict(STANDIN)))
    code = onboard_cli.main(["container", "MEM:neither", "--ring", str(ring_json), "--backend", "rt02cr"])
    doc = _json_out(capsys.readouterr().out)
    # The archived stock row is still in the default ledger here, so the
    # neither-scheme bytes may refuse at identify; either way the label stands.
    assert doc["auth"] == "dual-read" and code in (0, 2)


# ===================================================================== V-4 --
def test_v4_attest_plan_prints_the_executed_request_count(tmp_path, capsys):
    ring_json = tmp_path / "ring.json"
    ring_json.write_text(json.dumps(dataclasses.asdict(STANDIN)))
    out = tmp_path / "attest.json"
    stock = FW / "rt02cr-stock-3.12.02.bin"
    assert onboard_cli.main(["attest-plan", str(stock), "--ring", str(ring_json), "--out", str(out)]) == 0
    printed = _json_out(capsys.readouterr().out)
    plan = acquire.read_plan_from_json(json.loads(out.read_text()))
    assert printed["requests"] == 5 == fp.request_count(plan) == len(plan.reads) * plan.repeats + 1
    chip_addr = plan.reads[1][0]
    ring = fr.FakeRing(fr.container_memory(image("rt02cr-stock-3.12.02.bin"), {chip_addr: b"\x23"}), dis=STANDIN)
    res = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    assert res.error is None and len(ring.cd_reads) == printed["requests"]


def test_v4_request_count_follows_repeats():
    r = d507_build()
    plan = r.fingerprint
    assert fp.request_count(plan) == len(plan.reads) + 1
    assert fp.request_count(dataclasses.replace(plan, repeats=2)) == 2 * len(plan.reads) + 1


# =============================================================== V-5 / V-6 --
def test_v5_explain_tier_names_a_decision_for_every_reason_and_admits_nothing(capsys):
    argv = ["plan", str(FW / D507_BASE), "--recipe", "stk_core", "--assume-chip-id", "0x23",
            "--stamp", "release:3.12.93_,date:261216"]
    assert cli.main(argv) == 0
    plain = _json_out(capsys.readouterr().out)
    assert cli.main([*argv, "--explain-tier"]) == 0
    doc = _json_out(capsys.readouterr().out)
    assert {k: v for k, v in doc.items() if k != "explain_tier"} == plain
    assert [e["reason"] for e in doc["explain_tier"]] == doc["tier_reasons"]
    assert all(e["who"] != "unknown" for e in doc["explain_tier"])
    # stk_gesture_b was admitted 2026-12-17, so its reason is gone; the decision text stays mapped
    assert not any(e["reason"].startswith("template stk_gesture_b") for e in doc["explain_tier"])
    assert helpers.load("stk_gesture_b")[1].get("admitted") is True
    tpl = pipeline.explain_reason("template stk_gesture_b not admitted")
    assert tpl["who"] == "human" and "12.5" in tpl["decision"] and "V-5" in tpl["decision"]


def test_v5_every_tier_reason_the_pipeline_can_record_has_a_decision():
    source = (ROOT / "whip" / "fwadapter" / "pipeline.py").read_text()
    literals = re.findall(r'reasons\.append\(\s*(f?"(?:[^"\\]|\\.)*")', source)
    assert len(literals) >= 13
    for lit in literals:
        text = re.sub(r"\{[^}]*\}", "X", lit[1:-1] if lit[0] == '"' else lit[2:-1])
        assert pipeline.explain_reason(text)["who"] != "unknown", text
    assert pipeline.explain_reason("something new")["who"] == "unknown"


def test_v6_rt12col_forward_plan_is_explained(capsys):
    code = cli.main(["plan", str(FW / "rt12col-stock-1.00.00.bin"), "--assume-chip-id", "0x44",
                     "--stamp", "none", "--explain-tier"])
    doc = _json_out(capsys.readouterr().out)["explain_tier"]
    if code == 2:            # today: lis2dw12_v6 not ported
        assert doc["refused"] == "R-RECIPE-NONE" and "V-6" in doc["decision"]
    else:                    # after E4's profile: every reason explained, LIS template names V-6
        assert code == 0 and all(e["who"] != "unknown" for e in doc)
        assert any("V-6" in e["decision"] for e in doc if e["reason"].startswith("template lis2dw12"))


# ============================================================ stamp field --
@pytest.mark.parametrize("text,want", [
    ("none", fa.VersionStamp.none()),
    ("date:261216", fa.VersionStamp(date="261216", wrapper=True)),
    ("release:3.12.93_", fa.VersionStamp(date=None, wrapper=True, release="3.12.93_")),
    ("release:3.12.93_,date:261216", STAMP),
    ("date:261216,release:3.12.93_", STAMP),
    ("date:261216,nowrapper", fa.VersionStamp(date="261216", wrapper=False)),
])
def test_stamp_grammar(text, want):
    assert cli.parse_stamp(text) == want and onboard_cli._stamp(text) == want


@pytest.mark.parametrize("text", ["", "nowrapper", "date:2612", "date:261216,date:261217", "release:3.12.93",
                                  "release:3.12.93_,none", "none,date:261216", "Date:261216", "date:261216,",
                                  "nowrapper:1,date:261216", "release:31.2.93_"])
def test_stamp_grammar_refuses(text):
    with pytest.raises(SystemExit):
        cli.parse_stamp(text)


def test_stamp_nowrapper_is_capped_and_explained(capsys):
    assert cli.main(["plan", str(FW / "rt02cr-25hz.bin"), "--recipe", "stk_core", "--assume-chip-id", "0x23",
                     "--stamp", "date:261216,nowrapper", "--explain-tier"]) == 0
    doc = _json_out(capsys.readouterr().out)
    hit = [e for e in doc["explain_tier"] if e["reason"].startswith("version stamp without wrapper")]
    assert hit and hit[0]["who"] == "operator"
