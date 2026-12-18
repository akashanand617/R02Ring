"""Regressions for the 2026-12 review findings on acquisition, onboarding and output paths.

Device subcommands run only through the injected fake connector of
tests/fwadapter_fake_ring.py (a model of the CD01 handler, not a ring). No BLE
stack is imported, no ring is touched, nothing is flashed, and every artifact
goes to tmp_path. Each test feeds the reviewer's failing input and asserts the
refusal the fix adds; before the fixes each of these sessions reported success.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from probe import fwadapter_acquire as cli
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import FakeRing, FaultPlan, protected_trees_unchanged  # noqa: F401
from whip.fwadapter import acquire, onboard, paths
from whip.fwadapter import contracts as c
from whip.fwadapter.contracts import ReadPlan, Refusal, RefusalCode

ROOT = Path(__file__).resolve().parents[1]
UNREAD = "RT02CR_3.12.92_260428"
BASE_GATES = ["--address", fr.D507.address, "--expected-name-suffix", "R02_D507",
              "--expected-hardware", "RT02CR_V3.1", "--expected-firmware", UNREAD]
OPT_IN = ["--accept-unread-cd-handler", UNREAD]
CONFIRM = ["--confirmed-idle-clients"]
VALID = fr.synthetic_partition(bytes((i * 7 + 3) & 0xFF for i in range(300)))


def _files(directory: Path) -> set[str]:
    return {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}


def _rows(path: Path) -> list[dict]:
    lines = path.read_text().splitlines()
    acquire.verify_transcript(lines)
    return [json.loads(x) for x in lines]


def _run(argv, ring=None):
    calls: list = []
    if ring is None:
        def connector(args):
            calls.append(args)
            raise AssertionError("the connector must not be reached")
    else:
        connector = fr.fake_connector(ring, calls=calls)
    return cli.main(argv, connector=connector), calls


def _plan_file(tmp_path: Path, reads, purpose="post-flash-fingerprint") -> tuple[Path, ReadPlan]:
    plan = ReadPlan(purpose=purpose, ring=fr.D507, reads=tuple(reads), repeats=1,
                    expect_target=(None,) * len(reads), expect_base=(None,) * len(reads))
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(acquire.read_plan_to_json(plan)))
    return path, plan


class SlowUnsubscribeRing(FakeRing):
    """CoreBluetooth-like: notifications keep arriving until the CCCD write completes."""

    def __init__(self, *args, stop_delay: float = 0.3, during_stop: bytes | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.stop_delay, self.during_stop = stop_delay, during_stop

    async def stop_notify(self, uuid) -> None:
        if self.during_stop is not None:
            self._send(self.during_stop)
        await asyncio.sleep(self.stop_delay)
        await super().stop_notify(uuid)


class LatentRing(FakeRing):
    """Every notification is delivered after a fixed link latency."""

    def _send(self, packet: bytes, delay: float = 0.0) -> None:
        super()._send(packet, delay + 0.02)


class LateCopyOnStopRing(SlowUnsubscribeRing):
    """Re-sends a copy of its LAST CD reply from inside ``stop_notify``: the late
    copy arrives after the final spacing window by construction, not by a
    wall-clock timer racing the reader (test-quality-r3: the timer version was
    flaky under CPU load)."""

    def _deliver(self, packet: bytes) -> None:
        if packet and packet[0] == 0xCD:
            self.during_stop = bytes(packet)
        super()._deliver(packet)


# --------------------------------------------------- acquisition-safety-r1-01 ----
def test_late_reply_after_the_final_spacing_window_aborts_the_session(tmp_path):
    reads = [(c.APP_PAYLOAD_ADDRESS, 14), (c.APP_PAYLOAD_ADDRESS + 14, 14)]
    path, plan = _plan_file(tmp_path, reads)
    ring = LateCopyOnStopRing(fr.partition_memory(VALID))
    out = tmp_path / "acq"
    code, _ = _run(["read-plan", *BASE_GATES, *OPT_IN, *CONFIRM, "--out", str(out), "--reply-timeout", "0.5",
                    "--spacing", "0.05", "--plan", str(path), "--confirm-plan-sha256", plan.sha256()], ring)
    assert code == cli.EXIT_REFUSED
    assert _files(out) == {"transcript.jsonl"}                 # no result.json, no report.json
    rows = _rows(out / "transcript.jsonl")
    kinds = [r["kind"] for r in rows]
    assert "unsolicited_reply" in kinds and "completed" not in kinds
    refused = [r for r in rows if r["kind"] == "refused_after_session"]
    assert len(refused) == 1 and refused[0]["code"] == "R-ACQ-POISON"


def test_notification_during_unsubscribe_aborts_an_observation(tmp_path):
    ring = SlowUnsubscribeRing({}, during_stop=fr.status_packet(0x0C))
    out = tmp_path / "obs"
    code, _ = _run(["observe", *BASE_GATES, *CONFIRM, "--out", str(out), "--seconds", "0.05"], ring)
    assert code == cli.EXIT_REFUSED and _files(out) == {"transcript.jsonl"}
    kinds = [r["kind"] for r in _rows(out / "transcript.jsonl")]
    assert "late_notification" in kinds and "completed" not in kinds


# --------------------------------------------------- acquisition-safety-r1-02 ----
def test_a_late_duplicate_cannot_shift_a_read_plan_into_a_clean_result(tmp_path):
    reads = [(c.APP_PAYLOAD_ADDRESS + 14 * i, 14) for i in range(6)]
    path, plan = _plan_file(tmp_path, reads)
    ring = LatentRing(fr.partition_memory(VALID), faults=FaultPlan(late_copy={0: 0.01}))
    out = tmp_path / "acq"
    code, _ = _run(["read-plan", *BASE_GATES, *OPT_IN, *CONFIRM, "--out", str(out), "--reply-timeout", "0.5",
                    "--spacing", "0", "--plan", str(path), "--confirm-plan-sha256", plan.sha256()], ring)
    assert code == cli.EXIT_REFUSED and not (out / "result.json").exists()
    aborted = [r for r in _rows(out / "transcript.jsonl") if r["kind"] in ("aborted", "refused_after_session")]
    assert aborted and aborted[0]["code"] in ("R-ACQ-DISAGREE", "R-ACQ-POISON")


# --------------------------------------------------- acquisition-safety-r1-06 ----
@pytest.mark.parametrize("command", ["header", "partition", "battery"])
def test_unread_build_needs_an_opt_in_naming_its_exact_dis_string(tmp_path, command):
    # Phase 2 (E2): RT02CR_3.12.92_260428 is now ledger row rt02cr/d507-accel-3.12.92
    # (this repository's build, every site located), so it is a read build; the
    # gate is exercised with a release that has no ledger row.
    assert UNREAD in cli.known_cd_builds("RT02CR_V3.1")
    unread = "RT02CR_3.12.94_260428"
    assert unread not in cli.known_cd_builds("RT02CR_V3.1")
    gates = [unread if g == UNREAD else g for g in BASE_GATES]
    for extra in ([], ["--accept-unread-cd-handler", "RT02CR_3.12.93_260428"]):
        out = tmp_path / f"{command}-{len(extra)}"
        code, calls = _run([command, *gates, *extra, *CONFIRM, "--out", str(out)])
        assert code == cli.EXIT_REFUSED and calls == [] and not out.exists()


@pytest.mark.parametrize("firmware", ["RT02CR_", "RT02CR_9.99.99", "RT02CR_3.12.92_26042"])
def test_malformed_firmware_strings_refuse_before_connecting(tmp_path, firmware):
    gates = list(BASE_GATES)
    gates[gates.index(UNREAD)] = firmware
    code, calls = _run(["header", *gates, "--accept-unread-cd-handler", firmware, *CONFIRM,
                        "--out", str(tmp_path / "x")])
    assert code == cli.EXIT_REFUSED and calls == []


def test_a_reviewed_build_needs_no_opt_in_and_observe_sends_nothing(tmp_path):
    archived = (ROOT / "firmware" / "rt02cr-stock-3.12.02.bin").read_bytes()
    stock = c.RingIdentity(fr.D507.address, fr.D507.name, "RT02CR_V3.1", "RT02CR_3.12.02_260824")
    gates = list(BASE_GATES)
    gates[gates.index(UNREAD)] = stock.dis_firmware
    ring = FakeRing(fr.container_memory(archived), dis=stock)
    code, calls = _run(["header", *gates, *CONFIRM, "--out", str(tmp_path / "h"), "--reply-timeout", "2",
                        "--spacing", "0"], ring)
    assert code == cli.EXIT_OK and len(calls) == 1
    ring = FakeRing({})
    code, calls = _run(["observe", *BASE_GATES, *CONFIRM, "--out", str(tmp_path / "o"), "--seconds", "0.05"], ring)
    assert code == cli.EXIT_OK and ring.writes == []


# --------------------------------------------------- acquisition-safety-r1-08 ----
def test_a_witness_needs_the_earlier_header_hash_too(tmp_path):
    code, calls = _run(["partition", *BASE_GATES, *OPT_IN, *CONFIRM, "--out", str(tmp_path / "p"),
                        "--expected-payload-sha256", "0" * 64])
    assert code == cli.EXIT_REFUSED and calls == [] and not (tmp_path / "p").exists()


# ---------------------------------- acquisition-safety-r1-09 / safety-gates-r1-02/10 ----
def _case_insensitive() -> bool:
    return (ROOT / "FIRMWARE").exists() and os.path.samefile(ROOT / "FIRMWARE", ROOT / "firmware")


@pytest.mark.skipif(not _case_insensitive(), reason="needs a case-insensitive volume")
def test_every_writer_refuses_case_variants_of_protected_roots(tmp_path):
    lower = ROOT.parent / ROOT.name.lower()
    variants = [ROOT / "FIRMWARE" / "zz-not-created", ROOT / "Data" / "zz-not-created",
                ROOT / "Ios" / "zz-not-created", lower / "firmware" / "zz-not-created"]
    for v in variants:
        assert paths.forbidden_root(v) is not None, v
        with pytest.raises(Refusal) as exc:
            cli.output_directory(v, "header")
        assert exc.value.code is RefusalCode.OUT_FORBIDDEN_PATH and not v.exists()
        with pytest.raises(Refusal) as exc:
            onboard._safe_new_dir(v, outside_repo=False)
        assert exc.value.code is RefusalCode.OUT_FORBIDDEN_PATH and not v.exists()
    # The lower-cased repo root is still INSIDE the repository for the outside-repo rule.
    with pytest.raises(Refusal) as exc:
        onboard._safe_new_dir(lower / "build" / "zz-not-created", outside_repo=True)
    assert exc.value.code is RefusalCode.OUT_FORBIDDEN_PATH
    assert not (ROOT / "build" / "zz-not-created").exists()


def test_path_guard_is_by_identity_and_allows_tmp(tmp_path):
    assert paths.forbidden_root(tmp_path / "x") is None and not paths.inside_repo(tmp_path / "x")
    assert paths.forbidden_root(ROOT / "build" / ".." / "data" / "x") == "data"
    link = tmp_path / "link"
    link.symlink_to(ROOT / "ios")
    assert paths.forbidden_root(link / "x") == "ios"


def test_cli_writers_without_a_guard_now_refuse_protected_roots(tmp_path):
    from probe import fwadapter as adapter_cli
    target = ROOT / "firmware" / "zz-sitemap-must-not-exist.json"
    code = adapter_cli.main(["locate", str(ROOT / "firmware" / "rt02cr-25hz.bin"), "--json", str(target)])
    assert code == 2 and not target.exists()


def test_attest_plan_writer_refuses_protected_roots(tmp_path, capsys):
    """safety-gates-r1-10: ``attest-plan --out`` opened any path with no root check."""
    from probe import fwadapter_onboard as onboard_cli
    ring = tmp_path / "ring.json"
    ring.write_text(json.dumps({"address": "FAKE-STANDIN-0000", "name": "COLMI R02_STANDIN",
                                "dis_hardware": "RT02CR_V3.1", "dis_firmware": "RT02CR_3.12.02_260824"}))
    target = ROOT / "data" / "zz-attest-plan-must-not-exist.json"
    code = onboard_cli.main(["attest-plan", str(ROOT / "firmware" / "rt02cr-stock-3.12.02.bin"),
                             "--ring", str(ring), "--out", str(target)])
    assert code == 2 and not target.exists()
    assert "R-OUT-FORBIDDEN-PATH" in capsys.readouterr().err


def test_protected_tree_guard_sees_git_ignored_data_files(tmp_path):
    """test-quality-r1-protected-tree: ``data/*`` is git-ignored, so the old
    git-status guard could never see a test write there. The snapshot can."""
    for tree in fr.PROTECTED_TREES:
        (tmp_path / tree).mkdir()
    (tmp_path / "data" / "existing.bin").write_bytes(b"x")
    before = fr.protected_snapshot(tmp_path)
    (tmp_path / "data" / "c-test-must-not-exist").mkdir()
    (tmp_path / "data" / "c-test-must-not-exist" / "x.bin").write_bytes(b"y")
    assert fr.protected_snapshot(tmp_path) != before
    after_new = fr.protected_snapshot(tmp_path)
    (tmp_path / "data" / "existing.bin").write_bytes(b"xz")
    assert fr.protected_snapshot(tmp_path) != after_new
