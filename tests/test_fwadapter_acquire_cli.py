"""Acquisition CLI gates, outputs and command surface (engineer B).

Offline only. Device subcommands run through an injected fake connector backed
by tests/fwadapter_fake_ring.py; no BLE stack is imported in-process, and the
offline ``plan`` subcommand is checked in a fresh interpreter for bleak.
"""

from __future__ import annotations

import dataclasses

import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from probe import fwadapter_acquire as cli
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import FakeRing, FaultPlan, protected_trees_unchanged  # noqa: F401
from whip import protocol
from whip.fwadapter import acquire
from whip.fwadapter import contracts as c
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import ReadPlan, RingIdentity

ROOT = Path(__file__).resolve().parents[1]
CLI_SOURCE = ROOT / "probe" / "fwadapter_acquire.py"
ACQUIRE_SOURCE = ROOT / "whip" / "fwadapter" / "acquire.py"
PARTITION_SOURCE = ROOT / "whip" / "fwadapter" / "partition.py"
FAKE_SOURCE = ROOT / "tests" / "fwadapter_fake_ring.py"
GATES = ["--address", fr.D507.address, "--expected-name-suffix", "R02_D507",
         "--expected-hardware", "RT02CR_V3.1", "--expected-firmware", "RT02CR_3.12.92_260428",
         # 3.12.92 is a build whose command handlers were never read: the explicit
         # opt-in naming the exact DIS string (acquisition-safety-r1-06).
         "--accept-unread-cd-handler", "RT02CR_3.12.92_260428"]
# Success paths get a generous per-reply deadline (test-quality-r2-flaky-50ms:
# 50 ms against the asyncio fake ring failed nondeterministically under load);
# only the tests that EXPECT a deadline to pass add SHORT after it.
FAST = ["--reply-timeout", "2", "--spacing", "0"]
SHORT = ["--reply-timeout", "0.05"]
BATCH8 = ["--batch-size", "8", "--accept-untested-batching"]
CONFIRM = ["--confirmed-idle-clients"]
PAYLOAD = bytes((i * 11 + 5) & 0xFF for i in range(300))
VALID = fr.synthetic_partition(PAYLOAD)
STALE = fr.synthetic_partition(PAYLOAD, flags=0x0981, sha_valid=False)


def _never_connect(args):
    raise AssertionError("the connector must not be reached")


def _files(directory: Path) -> set[str]:
    return {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()}


def _rows(path: Path) -> list[dict]:
    lines = path.read_text().splitlines()
    acquire.verify_transcript(lines)
    return [json.loads(line) for line in lines]


def _run(argv, ring: FakeRing | None = None, observed=None):
    """Run the CLI; ``calls`` records every connector use (must stay empty without a ring)."""
    calls: list = []
    if ring is not None:
        connector = fr.fake_connector(ring, observed=observed, calls=calls)
    else:
        def connector(args):
            calls.append(args)
            return _never_connect(args)
    return cli.main(argv, connector=connector), calls


def _assert_aborted_without_artifact(out: Path, ring: FakeRing | None, code: str | None = None):
    assert _files(out) == {"transcript.jsonl"}
    rows = _rows(out / "transcript.jsonl")
    aborted = [r for r in rows if r["kind"] in ("aborted", "refused_after_session")]
    assert len(aborted) == 1 and aborted[0]["retry"] is False
    if code is not None:
        assert aborted[0]["code"] == code
    assert not any(r["kind"] == "completed" for r in rows)
    if ring is not None:
        assert ring.only_cd01_and_battery() and ring.violations == []
    return rows


# -- offline plan and import hygiene -------------------------------------------------------
def test_plan_subcommand_runs_without_importing_bleak():
    code = ("import sys, probe.fwadapter_acquire as m\n"
            "rc = m.main(['plan', '--payload-length', '136912'])\n"
            "bad = sorted(k for k in sys.modules if k == 'bleak' or k.startswith('bleak.') "
            "or k == 'whip.capture')\n"
            "assert rc == 0 and not bad, (rc, bad)\n")
    result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    plan = json.loads(result.stdout[:result.stdout.rindex("}") + 1])
    assert plan["budget"] == 10002 and plan["first_request"]["packet"] == "cd010e008260000000000000000000be"
    assert plan["retry"] is False and plan["dfu"] is False and plan["flashing"] is False
    assert "No BLE connection, no flash performed." in result.stdout


@pytest.mark.parametrize("length", ["15", str(c.MAX_PAYLOAD_LENGTH + 1), "-1"])
def test_plan_subcommand_refuses_lengths_outside_the_partition(length, capsys):
    assert cli.main(["plan", "--payload-length", length]) == cli.EXIT_REFUSED
    assert "R-ACQ-TEMPLATE" in capsys.readouterr().err


def _module_imports(tree: ast.Module) -> list[str]:
    names = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names += [f"{node.module}.{alias.name}" for alias in node.names] + [node.module]
    return names


FORBIDDEN_NAMES = {
    "DFU_SERVICE_UUID", "DFU_WRITE_CHAR_UUID", "DFU_NOTIFY_CHAR_UUID", "ENABLE_RAW_SENSOR",
    "STOP_RAW_SENSOR", "DISABLE_RAW_SENSOR", "raw_sensor_packet", "QUIET_SENSOR_PACKETS",
    "DISABLE_LOGGING_PACKETS", "MOTION_HOLD_ENABLE", "MOTION_HOLD_DISABLE", "STOP_RAW_SENSOR_PACKETS",
    "read_battery", "adopt_system_connected",
}
FORBIDDEN_MODULES = ("bleak", "whip.capture", "whip.dfu", "whip.flashing", "whip.fwbuild",
                     "probe.flash", "whip.fwoptical", "whip.fwrt12col_unified")


@pytest.mark.parametrize("source", [CLI_SOURCE, ACQUIRE_SOURCE, PARTITION_SOURCE, FAKE_SOURCE])
def test_no_dfu_flash_sensor_or_settings_command_can_be_built(source):
    tree = ast.parse(source.read_text())
    for name in _module_imports(tree):
        assert not any(name == m or name.startswith(m + ".") for m in FORBIDDEN_MODULES), name
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    used |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not (used & FORBIDDEN_NAMES), used & FORBIDDEN_NAMES
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
        if func == "make_packet" and source in (CLI_SOURCE, ACQUIRE_SOURCE):
            assert ast.unparse(node.args[0]) == "CD_COMMAND", ast.unparse(node)
        if func == "write_gatt_char":
            assert ast.unparse(node.args[0]) == "protocol.UART_RX_CHAR_UUID", ast.unparse(node)
            assert ast.unparse(node.args[1]) in ("packet", "bytes(protocol.BATTERY_PACKET)")


def test_bleak_is_reached_only_inside_the_device_connector():
    tree = ast.parse(CLI_SOURCE.read_text())
    lazy = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == "whip"
            and any(alias.name == "capture" for alias in node.names)]
    assert len(lazy) == 1
    owner = [fn for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef)
             and lazy[0] in ast.walk(fn)]
    assert [fn.name for fn in owner] == ["ble_connector"]
    assert "whip.capture" not in _module_imports(tree)
    used = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name) and node.value.id == "capture"}
    assert used == {"find_ring", "connected", "read_device_info"}


# -- gates before any connection ---------------------------------------------------------
@pytest.mark.parametrize("command", cli.DEVICE_COMMANDS)
def test_every_device_subcommand_requires_the_idle_confirmation(command, tmp_path):
    out = tmp_path / "acq"
    extra = ["--plan", str(tmp_path / "p.json"), "--confirm-plan-sha256", "0" * 64] if command == "read-plan" else []
    code, calls = _run([command, *GATES, "--out", str(out), *extra])
    assert code == cli.EXIT_REFUSED and calls == [] and not out.exists()


@pytest.mark.parametrize("hardware", ["RT12COL_V1.0", "RT02CR_V3.0", "RT02R_V3.1", "rt02cr_v3.1"])
def test_expected_hardware_must_be_exactly_rt02cr_v3_1(hardware, tmp_path):
    argv = ["partition", *GATES, "--out", str(tmp_path / "acq"), *CONFIRM]
    argv[argv.index("RT02CR_V3.1")] = hardware
    with pytest.raises(SystemExit) as stopped:
        cli.main(argv, connector=_never_connect)
    assert stopped.value.code == 2 and not (tmp_path / "acq").exists()


@pytest.mark.parametrize("flag,value", [
    ("--expected-firmware", "RT12COL_1.00.00_260520"), ("--expected-firmware", " RT02CR_3.12.92_260428"),
    ("--expected-name-suffix", ""), ("--address", ""), ("--reply-timeout", "0"),
    ("--session-timeout", "99999"), ("--batch-size", "9"), ("--batch-size", "0"),
    ("--expected-payload-sha256", "ABC"), ("--expected-header-sha256", "0" * 63),
])
def test_static_gates_refuse_before_connecting(flag, value, tmp_path):
    argv = ["partition", *GATES, "--out", str(tmp_path / "acq"), *CONFIRM]
    if flag in argv:
        argv[argv.index(flag) + 1] = value
    else:
        argv += [flag, value]
    code, calls = _run(argv)
    assert code == cli.EXIT_REFUSED and calls == [] and not (tmp_path / "acq").exists()


def test_existing_output_directory_is_refused(tmp_path):
    out = tmp_path / "acq"
    out.mkdir()
    (out / "keep.txt").write_text("existing")
    code, calls = _run(["partition", *GATES, "--out", str(out), *CONFIRM])
    assert code == cli.EXIT_REFUSED and calls == [] and _files(out) == {"keep.txt"}
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "elsewhere")
    code, calls = _run(["partition", *GATES, "--out", str(link), *CONFIRM])
    assert code == cli.EXIT_REFUSED and calls == [] and not (tmp_path / "elsewhere").exists()


FORBIDDEN_TARGETS = ["firmware/acq", "data/acq", "ios/acq", "build/../firmware/acq", "firmware"]


@pytest.mark.parametrize("target", FORBIDDEN_TARGETS)
def test_output_directory_guard_refuses_the_real_protected_trees_without_creating_anything(target):
    out = ROOT / target
    existed = out.exists()
    with pytest.raises(c.Refusal) as refused:
        cli.output_directory(out, "partition")
    assert refused.value.code in (c.RefusalCode.OUT_FORBIDDEN_PATH, c.RefusalCode.OUT_EXISTS)
    assert out.exists() == existed


@pytest.mark.parametrize("target", FORBIDDEN_TARGETS)
def test_cli_refuses_output_under_firmware_data_or_ios(target, tmp_path, monkeypatch):
    # The CLI-level check runs against a stand-in repository root so that even a
    # regression could never create anything inside the real protected trees.
    fake_root = tmp_path / "repo"
    for name in ("firmware", "data", "ios", "build"):
        (fake_root / name).mkdir(parents=True)
    monkeypatch.setattr(cli, "REPO_ROOT", fake_root)
    out = fake_root / target
    existed = out.exists()
    code, calls = _run(["partition", *GATES, "--out", str(out), *CONFIRM])
    assert code == cli.EXIT_REFUSED and calls == []
    assert out.exists() == existed
    assert sorted(p.name for p in (fake_root / "firmware").iterdir()) == []


# -- identity gate after connecting, before any write ----------------------------------------
@pytest.mark.parametrize("override", [
    {"address": "FAKE-OTHER"}, {"name": "COLMI R02_CC07"}, {"name": None},
    {"hardware": "RT12COL_V1.0"}, {"hardware": None}, {"firmware": "RT02CR_3.12.07_260514"},
    {"firmware": None},
])
@pytest.mark.parametrize("command", ["header", "partition", "battery", "observe"])
def test_identity_mismatch_refuses_before_any_write_or_subscription(override, command, tmp_path):
    ring = FakeRing(fr.partition_memory(VALID))
    out = tmp_path / "acq"
    code, calls = _run([command, *GATES, "--out", str(out), *CONFIRM, *FAST], ring,
                       observed=ring.device_info(**override))
    assert code == cli.EXIT_REFUSED and len(calls) == 1
    assert ring.writes == [] and ring.start_notify_calls == []
    _assert_aborted_without_artifact(out, ring, "R-ACQ-IDENTITY")


# -- partition sessions ----------------------------------------------------------------------
def test_self_authenticating_partition_session_writes_a_consistent_dump(tmp_path):
    # The ring reports the 25 Hz build's EMBEDDED version over DIS
    # (acquisition-safety-r3-01: reconstruct now checks it for header-sha256).
    archived = (ROOT / "firmware" / "rt02cr-25hz.bin").read_bytes()
    ring_id = dataclasses.replace(fr.D507, dis_firmware="RT02CR_3.12.07_260514")
    ring = FakeRing(fr.container_memory(archived), dis=ring_id)
    out = tmp_path / "acq"
    gates = [ring_id.dis_firmware if g == "RT02CR_3.12.92_260428" else g for g in GATES]
    code, _ = _run(["partition", *gates, "--out", str(out), *CONFIRM, *FAST, *BATCH8, ring_id.dis_firmware],
                   ring)
    assert code == cli.EXIT_OK
    assert _files(out) == {"transcript.jsonl", "partition.bin", "dump.json", "payload.sha256.json",
                           "report.json"}
    dump = part.load_dump(out)
    assert dump.partition == archived[0x50:] and dump.ring == ring_id
    assert len(ring.cd_reads) == dump.requests == part.partition_budget(len(archived) - 0x450)
    assert ring.only_cd01_and_battery() and ring.battery_queries == 0 and not ring.is_connected
    rows = _rows(out / "transcript.jsonl")
    heads = acquire.verify_transcript((out / "transcript.jsonl").read_text().splitlines())
    assert dump.transcript_sha256 in heads
    assert [r["kind"] for r in rows][-2:] == ["disconnected", "completed"]
    assert rows[0]["kind"] == "header" and rows[0]["dfu"] is False and rows[0]["automatic_retry"] is False
    report = json.loads((out / "report.json").read_text())
    assert report["install_approved"] is False and report["physically_validated"] is False
    assert report["partition"]["status"] == "header-sha256-valid"
    assert report["partition"]["rollback_container_written"] is False
    installed, _ = part.reconstruct(part.authenticate(dump), firmware_string="RT02CR_3.12.00_251205",
                                    hardware_string="RT02CR_V3.1")
    assert installed.data == archived


def test_vendor_digest_header_authenticates_in_one_session_and_reconstructs_the_vendor_file(tmp_path):
    archived = (ROOT / "firmware" / "rt02cr-stock-3.12.02.bin").read_bytes()
    stock = RingIdentity(fr.D507.address, fr.D507.name, "RT02CR_V3.1", "RT02CR_3.12.02_260824")
    gates = list(GATES)
    gates[gates.index("RT02CR_3.12.92_260428")] = "RT02CR_3.12.02_260824"
    out = tmp_path / "only"
    code, _ = _run(["partition", *gates, "--out", str(out), *CONFIRM, *FAST, *BATCH8, "RT02CR_3.12.02_260824"],
                   FakeRing(fr.container_memory(archived), dis=stock))
    assert code == cli.EXIT_OK
    assert not (out / "UNAUTHENTICATED").exists()
    report = json.loads((out / "report.json").read_text())
    assert report["partition"]["status"] == "header-sha256-valid"
    assert report["partition"]["sha_scheme"] == "vendor-3region"
    assert "vendor-3region" in report["partition"]["authentication"]
    rows = [json.loads(x) for x in (out / "transcript.jsonl").read_text().splitlines() if x.strip()]
    assert [r["sha_scheme"] for r in rows if r.get("kind") == "partition_complete"] == ["vendor-3region"]
    auth = part.authenticate(part.load_dump(out))
    assert auth.auth == "header-sha256" and part.auth_scheme(auth) == "vendor-3region"
    installed, normalised = part.reconstruct(auth, firmware_string="RT02CR_3.12.02_260824",
                                             hardware_string="RT02CR_V3.1")
    assert installed.data == archived
    assert part.verify_container(normalised.data, require_ready=True) == []


def test_neither_scheme_header_needs_a_second_session_and_both_reconstruct_the_installed_bytes(tmp_path):
    archived = (ROOT / "firmware" / "rt02cr-stock-3.12.02.bin").read_bytes()
    installed_partition = fr.neither_scheme_partition(archived)
    stock = RingIdentity(fr.D507.address, fr.D507.name, "RT02CR_V3.1", "RT02CR_3.12.02_260824")
    gates = list(GATES)
    gates[gates.index("RT02CR_3.12.92_260428")] = "RT02CR_3.12.02_260824"
    first_ring = FakeRing(fr.partition_memory(installed_partition), dis=stock)
    first = tmp_path / "first"
    code, _ = _run(["partition", *gates, "--out", str(first), *CONFIRM, *FAST, *BATCH8, "RT02CR_3.12.02_260824"],
                   first_ring)
    assert code == cli.EXIT_UNAUTHENTICATED
    assert _files(first) == {f"UNAUTHENTICATED/{n}" for n in
                             ("transcript.jsonl", "partition.bin", "dump.json", "payload.sha256.json",
                              "report.json")}
    report = json.loads((first / "UNAUTHENTICATED" / "report.json").read_text())
    assert report["partition"]["status"] == "unauthenticated" and report["partition"]["sha_scheme"] is None
    first_dump = part.load_dump(first)
    with pytest.raises(c.Refusal) as unauth:
        part.authenticate(first_dump)
    assert unauth.value.code is c.RefusalCode.ACQ_UNAUTH

    second_ring = FakeRing(fr.partition_memory(installed_partition), dis=stock)
    second = tmp_path / "second"
    code, _ = _run(["partition", *gates, "--out", str(second), *CONFIRM, *FAST,
                    "--expected-payload-sha256", first_dump.payload_sha256,
                    "--expected-header-sha256", hashlib.sha256(installed_partition[:0x400]).hexdigest()],
                   second_ring)
    assert code == cli.EXIT_OK
    report = json.loads((second / "report.json").read_text())
    assert report["partition"]["status"] == "second-session-witness-matched"
    auth = part.authenticate(first_dump, part.load_dump(second))
    assert auth.auth == "dual-read"
    installed, normalised = part.reconstruct(auth, firmware_string="RT02CR_3.12.02_260824",
                                             hardware_string="RT02CR_V3.1")
    assert installed.data[0x50:] == installed_partition
    assert part.verify_container(normalised.data, require_ready=True) == []
    assert normalised.data[0x450:] == archived[0x450:]


@pytest.mark.parametrize("faults,extra,code", [
    (FaultPlan(status_73=((160, 0x0C),)), [], "R-ACQ-POISON"),
    (FaultPlan(foreign=((160, bytes(protocol.make_packet(0xA1, b"\x03\x00\x01"))),)), [], "R-ACQ-POISON"),
    (FaultPlan(drop=frozenset({160})), SHORT, "R-ACQ-POISON"),
    (FaultPlan(delay={160: 0.5}), SHORT, "R-ACQ-POISON"),
    (FaultPlan(header_change_pass=2), [], "R-ACQ-DISAGREE"),
    (FaultPlan(header_change_pass=3), [], "R-ACQ-DISAGREE"),
    (FaultPlan(), ["--expected-payload-sha256", "0" * 64,
                   "--expected-header-sha256", hashlib.sha256(VALID[:0x400]).hexdigest()], "R-ACQ-DISAGREE"),
    (FaultPlan(all_zero=frozenset({0})), [], "R-ACQ-TEMPLATE"),
    (FaultPlan(status_73=((160, 0x12),)), ["--quarantine-73", "0x0C", "--quarantine-evidence", "{obs}"],
     "R-ACQ-POISON"),
])
def test_partition_faults_abort_with_only_the_transcript(faults, extra, code, tmp_path):
    if "{obs}" in extra:
        extra = [str(_observe_evidence(tmp_path, 0x0C)) if x == "{obs}" else x for x in extra]
    ring = FakeRing(fr.partition_memory(VALID), faults=faults)
    out = tmp_path / "acq"
    rc, _ = _run(["partition", *GATES, "--out", str(out), *CONFIRM, *FAST, *extra], ring)
    assert rc == cli.EXIT_REFUSED
    _assert_aborted_without_artifact(out, ring, code)
    assert ring.start_notify_calls == [fr.UART_TX] and ring.battery_queries == 0


def test_oversized_declared_length_stops_after_the_first_request(tmp_path):
    partition = fr.synthetic_partition(PAYLOAD, declared_length=c.MAX_PAYLOAD_LENGTH + 1)
    ring = FakeRing({c.APP_PARTITION_ADDRESS: partition})
    out = tmp_path / "acq"
    rc, _ = _run(["partition", *GATES, "--out", str(out), *CONFIRM, *FAST], ring)
    assert rc == cli.EXIT_REFUSED and ring.cd_reads == [acquire.FIRST_REQUEST]
    _assert_aborted_without_artifact(out, ring, "R-ACQ-TEMPLATE")


def _observe_evidence(tmp_path: Path, *subtypes: int, ring_identity=fr.D507) -> Path:
    """Run the observe subcommand against a fake ring that emits the given statuses."""
    ring = FakeRing({}, dis=ring_identity,
                    faults=FaultPlan(on_subscribe=tuple(fr.status_packet(s) for s in subtypes)))
    out = tmp_path / f"observe-{ring_identity.address}-{'-'.join(map(str, subtypes))}"
    gates = list(GATES)
    gates[gates.index(fr.D507.address)] = ring_identity.address
    rc, _ = _run(["observe", *gates, "--out", str(out), *CONFIRM, "--seconds", "0.05"], ring)
    assert rc == cli.EXIT_OK and ring.writes == []
    return out


def test_explicit_quarantine_tolerates_only_the_named_status_and_logs_no_payload(tmp_path):
    evidence = _observe_evidence(tmp_path, 0x0C)
    ring = FakeRing(fr.partition_memory(VALID), faults=FaultPlan(status_73=((160, 0x0C), (170, 0x0C))))
    out = tmp_path / "acq"
    rc, _ = _run(["partition", *GATES, "--out", str(out), *CONFIRM, *FAST, "--quarantine-73", "0x0C",
                  "--quarantine-evidence", str(evidence)], ring)
    assert rc == cli.EXIT_OK
    dump = part.load_dump(out)
    assert dump.quarantined == 2 and dump.partition == VALID
    assert "414243" not in (out / "transcript.jsonl").read_text()


def test_quarantine_requires_observe_evidence_of_each_subtype_on_this_ring(tmp_path):
    def attempt(*extra):
        out = tmp_path / f"acq-{len(list(tmp_path.iterdir()))}"
        code, calls = _run(["partition", *GATES, "--out", str(out), *CONFIRM, *FAST,
                            "--quarantine-73", "0x0C", *extra])
        assert code == cli.EXIT_REFUSED and calls == [] and not out.exists()

    attempt()
    attempt("--quarantine-evidence", str(tmp_path / "missing"))
    attempt("--quarantine-evidence", str(_observe_evidence(tmp_path, 0x12)))
    other = RingIdentity("FAKE-OTHER", fr.D507.name, "RT02CR_V3.1", "RT02CR_3.12.92_260428")
    attempt("--quarantine-evidence", str(_observe_evidence(tmp_path, 0x0C, ring_identity=other)))
    tampered = _observe_evidence(tmp_path, 0x0C, 0x05)
    lines = (tampered / "transcript.jsonl").read_text().splitlines()
    (tampered / "transcript.jsonl").write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    attempt("--quarantine-evidence", str(tampered))


def test_unconfirmed_disconnect_reports_no_success(tmp_path):
    ring = FakeRing(fr.partition_memory(VALID), disconnect_confirms=False)
    out = tmp_path / "acq"
    rc, _ = _run(["partition", *GATES, "--out", str(out), *CONFIRM, *FAST], ring)
    assert rc == cli.EXIT_REFUSED
    rows = _assert_aborted_without_artifact(out, ring, "R-ACQ-POISON")
    assert rows[-1]["disconnect_confirmed"] is False


# -- header, battery, observe -----------------------------------------------------------------
def test_header_subcommand_reads_two_passes_and_records_the_budget(tmp_path):
    ring = FakeRing(fr.partition_memory(STALE))
    out = tmp_path / "acq"
    rc, _ = _run(["header", *GATES, "--out", str(out), *CONFIRM, *FAST], ring)
    assert rc == cli.EXIT_OK and ring.cd_reads == list(acquire.HEADER_CHUNKS) * 2
    assert (out / "header.bin").read_bytes() == STALE[:0x400]
    report = json.loads((out / "report.json").read_text())["header"]
    assert report["payload_length"] == len(PAYLOAD) and report["flags"] == 0x0981
    assert report["not_ready"] is True and report["partition_budget"] == part.partition_budget(len(PAYLOAD))


@pytest.mark.parametrize("charging,expected", [(False, cli.EXIT_OK), (True, cli.EXIT_REFUSED)])
def test_battery_subcommand_sends_one_query_and_refuses_when_charging(charging, expected, tmp_path):
    ring = FakeRing({}, battery=(77, charging))
    out = tmp_path / "acq"
    rc, _ = _run(["battery", *GATES, "--out", str(out), *CONFIRM, *FAST], ring)
    assert rc == expected
    assert ring.writes == [(fr.UART_RX, bytes(protocol.BATTERY_PACKET))] and ring.cd_reads == []
    if charging:
        _assert_aborted_without_artifact(out, ring)
    else:
        assert json.loads((out / "report.json").read_text())["battery"] == {"percent": 77, "charging": False}


def test_observe_subcommand_sends_nothing(tmp_path):
    ring = FakeRing({}, faults=FaultPlan(on_subscribe=(fr.status_packet(0x0C),)))
    out = tmp_path / "acq"
    rc, _ = _run(["observe", *GATES, "--out", str(out), *CONFIRM, "--seconds", "0.05"], ring)
    assert rc == cli.EXIT_OK and ring.writes == []
    observation = json.loads((out / "report.json").read_text())["observation"]
    assert observation["families"] == {"73/0c": 1} and observation["idle_proven"] is False
    noisy = FakeRing({}, faults=FaultPlan(on_subscribe=(bytes(protocol.make_packet(0xCD, b"\x00")),)))
    rc, _ = _run(["observe", *GATES, "--out", str(tmp_path / "noisy"), *CONFIRM, "--seconds", "0.05"], noisy)
    assert rc == cli.EXIT_REFUSED and noisy.writes == []
    _assert_aborted_without_artifact(tmp_path / "noisy", noisy)


# -- read plans ---------------------------------------------------------------------------------
def _write_plan(tmp_path: Path, ring=fr.D507) -> tuple[Path, ReadPlan]:
    plan = ReadPlan(purpose="chip-id-attestation", ring=ring,
                    reads=((0x20BD98, 1), (c.APP_PAYLOAD_ADDRESS, 14)), repeats=2,
                    expect_target=("23", None), expect_base=("23", None))
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(acquire.read_plan_to_json(plan)))
    return path, plan


def test_read_plan_subcommand_requires_the_exact_plan_hash(tmp_path):
    path, plan = _write_plan(tmp_path)
    out = tmp_path / "acq"
    code, calls = _run(["read-plan", *GATES, "--out", str(out), *CONFIRM, "--plan", str(path),
                    "--confirm-plan-sha256", "f" * 64])
    assert code == cli.EXIT_REFUSED and calls == [] and not out.exists()


def test_read_plan_gates_must_equal_the_plan_ring(tmp_path):
    path, plan = _write_plan(tmp_path, ring=RingIdentity("FAKE-OTHER", fr.D507.name,
                                                         "RT02CR_V3.1", "RT02CR_3.12.92_260428"))
    out = tmp_path / "acq"
    code, calls = _run(["read-plan", *GATES, "--out", str(out), *CONFIRM, "--plan", str(path),
                    "--confirm-plan-sha256", plan.sha256()])
    assert code == cli.EXIT_REFUSED and calls == [] and not out.exists()


def test_read_plan_subcommand_refuses_a_ring_whose_full_name_differs_from_the_plan(tmp_path):
    path, plan = _write_plan(tmp_path)
    ring = FakeRing(fr.partition_memory(VALID, {0x20BD98: b"\x23"}))
    out = tmp_path / "acq"
    code, _ = _run(["read-plan", *GATES, "--out", str(out), *CONFIRM, *FAST, "--plan", str(path),
                    "--confirm-plan-sha256", plan.sha256()], ring,
                   observed=ring.device_info(name="OTHER R02_D507"))
    assert code == cli.EXIT_REFUSED and ring.writes == [] and ring.start_notify_calls == []
    _assert_aborted_without_artifact(out, ring, "R-ACQ-IDENTITY")


def test_read_plan_subcommand_returns_replies_in_plan_order_after_disconnect(tmp_path):
    path, plan = _write_plan(tmp_path)
    ring = FakeRing(fr.partition_memory(VALID, {0x20BD98: b"\x23"}))
    out = tmp_path / "acq"
    code, _ = _run(["read-plan", *GATES, "--out", str(out), *CONFIRM, *FAST, "--plan", str(path),
                    "--confirm-plan-sha256", plan.sha256()], ring)
    assert code == cli.EXIT_OK
    result = json.loads((out / "result.json").read_text())
    assert result["plan_sha256"] == plan.sha256() and result["disconnect_confirmed"] is True
    assert result["replies"] == ["23", VALID[0x400:0x40E].hex(), "23", VALID[0x400:0x40E].hex()]
    # Both passes, then the executor's trailing sentinel re-read of read 0.
    assert ring.cd_reads == list(plan.reads) * 2 + [plan.reads[0]] and ring.only_cd01_and_battery()
    assert not ring.is_connected
