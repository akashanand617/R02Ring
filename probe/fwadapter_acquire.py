"""Fixed-plan RT02CR acquisition over CD01 (docs/UNIFIED_ADAPTER.md 7.6); never flashes.

Subcommands::

    plan       --payload-length L          offline; prints the fixed plan; never imports bleak
    observe    GATES --out NEW_DIR         passive: subscribe, send nothing
    battery    GATES --out NEW_DIR         exactly one 03 battery query; refuses if charging
    header     GATES --out NEW_DIR         the 0x400-byte nested header, read twice
    partition  GATES --out NEW_DIR [--batch-size N --accept-untested-batching F]
               [--expected-payload-sha256 SHA]
               [--expected-header-sha256 SHA]
               [--quarantine-73 0xNN ... --quarantine-evidence OBSERVE_DIR]
    read-plan  GATES --plan PLAN.json --confirm-plan-sha256 SHA --out NEW_DIR

GATES = --address A --expected-name-suffix S --expected-hardware RT02CR_V3.1
        --expected-firmware F --confirmed-idle-clients
        [--accept-unread-cd-handler F]   required when F is not a build whose
                                         command handlers were read offline
                                         (every ledger build); sends nothing
                                         to unread code without it

Safety limits, stated plainly:

* The only packets this tool can send are ``CD 01 <len> <addr BE32>`` (memory
  read) and, in ``battery`` only, one ``03`` query. No other CD operation, no
  ``BF``/``CE``, no sensor, settings, flash-write or DFU command exists here, and
  the DFU service is never touched.
* ``whip.capture`` (and so bleak) is imported only inside device subcommands.
  These are run only by the orchestrator with the user's explicit confirmation;
  nothing in the adapter or its tests runs them against a device.
* Every device subcommand requires ``--confirmed-idle-clients`` (QRing, the
  iPhone app and every other client closed) and refuses before connecting
  without it. The identity gate (exact address, exact name suffix, exact DIS
  hardware ``RT02CR_V3.1`` and exact DIS firmware) runs before any UART write or
  notification subscription; a missing DIS field fails closed.
* CD01 is not side-effect free: on the known builds every command first runs a
  stateful receive prelude, and on an unseen build the first packet reaches
  unread code. Nothing here makes that safe.
* One CD01 request at a time by default. ``--batch-size`` > 1 (up to 8 in
  flight) needs ``--accept-untested-batching`` naming the exact DIS firmware:
  RT02CR batching was never exercised on a ring.
* A partition whose payload is a revoked image's payload is not written
  (transcript and a report naming it only; exit 2).
* Any timeout, malformed, late, unsolicited or foreign packet aborts the session:
  no retry, no reconnect, no resume, and no artifact beyond the hash-chained
  transcript. Traffic that arrives after the last batch (while unsubscribing)
  is checked after disconnect and also aborts, before any artifact is written.
  Every read-plan ends with a sentinel re-read of its first read (CD replies
  carry no address). Success is reported only after a confirmed disconnect.
* ``--out`` must not exist and must not lie under ``firmware/``, ``data/`` or
  ``ios/``. Rollback containers are not written here (see
  ``whip.fwadapter.partition.reconstruct``); nothing here approves installation.

Exit codes: 0 success, 2 refusal or abort, 4 partition read whose stored header
SHA verifies under neither the payload nor the vendor three-region scheme and
which has no second-session witness (written under UNAUTHENTICATED/).
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import re
import sys
import time

from whip import protocol
from whip.fwadapter import acquire
from whip.fwadapter import contracts as c
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import Refusal, RefusalCode

SUPPORTED_HARDWARE = ("RT02CR_V3.1",)
REPO_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_OUTPUT_ROOTS = ("firmware", "data", "ios")
DEFAULT_OUTPUT_ROOT = REPO_ROOT / "build" / "adapter" / "acquisitions"
EXIT_OK, EXIT_REFUSED, EXIT_UNAUTHENTICATED = 0, 2, 4
DEVICE_COMMANDS = ("observe", "battery", "header", "partition", "read-plan")
MAX_OBSERVE_SECONDS = 300.0
MAX_SESSION_SECONDS = 7200.0
REPORT_SCHEMA = "whip.fwadapter.acquisition-report.v1"
PLAN_IDS = {
    "observe": "fwadapter-observe-v1",
    "battery": "fwadapter-battery-v1",
    "header": "fwadapter-header-v1",
    "partition": "fwadapter-partition-v1",
    "read-plan": "fwadapter-read-plan-v1",
}
NO_COMMANDS = {"dfu": False, "flashing": False, "sensor_commands": False,
               "settings_commands": False, "memory_writes": False,
               "automatic_retry": False, "resume": False}
_HEX64 = re.compile(r"[0-9a-f]{64}")
_FIRMWARE_FORM = re.compile(r"\d\.\d\d\.\d\d_\d{6}")


def _refuse(problem: str, **detail) -> Refusal:
    return Refusal(RefusalCode.ACQ_PLAN, "fwadapter_acquire", {"problem": problem, **detail},
                   not_done="no connection was made and no packet was sent")


# -- offline plan -------------------------------------------------------------
def fixed_plan(payload_length: int) -> dict:
    """The fixed partition plan for a declared payload length (no BLE)."""
    budget = acquire.partition_budget(payload_length)
    payload_reads = acquire.chunks(c.APP_PAYLOAD_ADDRESS, payload_length)
    return {
        "schema": "whip.fwadapter.partition-plan.v1",
        "operation": "CD 01 <len 1..14> <address BE32>, zero padding, checksum",
        "first_request": {"address": acquire.FIRST_REQUEST[0], "length": acquire.FIRST_REQUEST[1],
                          "batch_size": 1,
                          "packet": acquire.read_packet(*acquire.FIRST_REQUEST).hex(),
                          "accept_only": "one checksum-valid CD reply: 0c 00 ?? ?? 93 27 00 00 "
                                         "<L LE32> f9 4c, L in 16..0x23c00"},
        "header": {"address": c.APP_PARTITION_ADDRESS, "bytes": c.NESTED_HEADER_SIZE,
                   "reads_per_pass": acquire.HEADER_PASS_REQUESTS, "passes": 3,
                   "passes_1_2_batch_size": 1},
        "payload": {"address": c.APP_PAYLOAD_ADDRESS, "bytes": payload_length,
                    "reads": len(payload_reads),
                    "last_read": list(payload_reads[-1])},
        "budget": budget,
        "maximum_budget": acquire.MAX_PARTITION_BUDGET,
        "allowlist": "header chunks of [0x826000, 0x826400); payload chunks of "
                     "[0x826400, 0x826400 + L); fixed before the first write",
        "abort_on": ["timeout", "bad length or checksum", "nonzero padding",
                     "CD reply with nothing pending", "any foreign packet",
                     "0x73 status unless its subtype is explicitly quarantined",
                     "quarantine overflow", "header change between passes",
                     "budget + 1", "expected SHA mismatch"],
        "retry": False, "resume": False, **NO_COMMANDS,
    }


def run_plan(args) -> int:
    print(json.dumps(fixed_plan(args.payload_length), indent=2, sort_keys=True))
    print("No BLE connection, no flash performed.")
    return EXIT_OK


# -- argument and path validation ------------------------------------------------
def _parse_byte(text: str) -> int:
    try:
        value = int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{text!r} is not an integer") from exc
    if not 0 <= value <= 0xFF:
        raise argparse.ArgumentTypeError(f"{text!r} is not a byte")
    return value


def _sha_or_none(value: str | None, what: str) -> str | None:
    if value is None:
        return None
    if not _HEX64.fullmatch(value):
        raise _refuse(f"{what} must be 64 lowercase hex digits")
    return value


def check_quarantine_evidence(args, quarantine: frozenset[int]) -> None:
    """A 0x73 subtype may be quarantined only if an earlier ``observe`` of this ring saw it.

    The evidence directory must hold an intact observe transcript and report for
    the same address, hardware and firmware, listing every named subtype.
    """
    if not quarantine:
        return
    if args.quarantine_evidence is None:
        raise _refuse("--quarantine-73 needs --quarantine-evidence: the observe output directory "
                      "that showed each named subtype on this ring")
    directory = Path(args.quarantine_evidence)
    try:
        report = json.loads((directory / "report.json").read_text())
        heads = acquire.verify_transcript((directory / "transcript.jsonl").read_text().splitlines())
    except (OSError, ValueError) as exc:
        raise _refuse(f"quarantine evidence is unreadable or its transcript is broken: "
                      f"{type(exc).__name__}") from exc
    ring = report.get("ring") if isinstance(report, dict) else None
    if (report.get("schema") != REPORT_SCHEMA or report.get("plan") != PLAN_IDS["observe"]
            or not isinstance(ring, dict) or report.get("transcript_sha256_at_result") not in heads):
        raise _refuse("quarantine evidence is not an intact observe report")
    if (ring.get("address") != args.address or ring.get("dis_hardware") != args.expected_hardware
            or ring.get("dis_firmware") != args.expected_firmware
            or not str(ring.get("name", "")).endswith(args.expected_name_suffix)):
        raise _refuse("quarantine evidence was observed on a different ring identity")
    # The subtypes come from the hash-chained transcript's notification rows,
    # never from report.json's summary, which is outside the chain
    # (acquisition-safety-r3-03). The observe session must also have ended
    # with a confirmed disconnect and completion and recorded no poison.
    rows = []
    try:
        rows = [json.loads(x) for x in (directory / "transcript.jsonl").read_text().splitlines() if x.strip()]
    except (OSError, ValueError) as exc:
        raise _refuse(f"quarantine evidence transcript is unreadable: {type(exc).__name__}") from exc
    kinds = [r.get("kind") for r in rows]
    if sorted({k for k in kinds if k in part.POISON_ROWS}) or kinds[-1:] != ["completed"] \
            or not any(r.get("kind") == "disconnected" and r.get("confirmed") is True for r in rows):
        raise _refuse("quarantine evidence transcript does not end with a confirmed disconnect and "
                      "completion, or records poison")
    seen = {r.get("status_subtype") for r in rows
            if r.get("kind") == "notification_metadata" and r.get("command") == 0x73
            and r.get("checksum_valid") is True and isinstance(r.get("status_subtype"), int)}
    missing = [f"0x{s:02x}" for s in sorted(quarantine) if s not in seen]
    if missing:
        raise _refuse("quarantined subtypes were not seen by the observe session's transcript",
                      missing=missing)


def known_cd_builds(hardware: str) -> frozenset[str]:
    """DIS firmware strings of builds whose CD/UART handlers were read offline.

    Derived from the adapter ledger rows of the hardware's family (the CD
    handler anchor was matched on each); nothing else counts as reviewed for
    sending a command.
    """
    from whip.fwadapter.registry import Ledger, family_for_hardware
    fam = family_for_hardware(hardware)
    if fam is None:
        return frozenset()
    return frozenset(f"{fam.dis_prefix}{r['embedded_version']}" for r in Ledger.load_default().rows
                     if r.get("family") == fam.name and r.get("embedded_version"))


def check_gates(args) -> None:
    """Static gate checks, before any connection or file write."""
    if args.confirmed_idle_clients is not True:
        raise _refuse("explicit idle/exclusive-session confirmation (--confirmed-idle-clients) "
                      "is required: close QRing, the iPhone app and every other client")
    if args.expected_hardware not in SUPPORTED_HARDWARE:
        raise _refuse("expected hardware must be exactly RT02CR_V3.1",
                      expected_hardware=args.expected_hardware)
    for name in ("address", "expected_name_suffix", "expected_firmware"):
        value = getattr(args, name)
        if not isinstance(value, str) or not value or value != value.strip():
            raise _refuse(f"--{name.replace('_', '-')} must be a non-empty exact string")
    prefix = part.family_prefix(args.expected_hardware)
    if not args.expected_firmware.startswith(prefix):
        raise _refuse("expected firmware does not carry the hardware family prefix",
                      expected_firmware=args.expected_firmware, prefix=prefix)
    if not _FIRMWARE_FORM.fullmatch(args.expected_firmware[len(prefix):]):
        raise _refuse("expected firmware is not FAMILY_N.NN.NN_YYMMDD",
                      expected_firmware=args.expected_firmware)
    sends = args.command in ("battery", "header", "partition", "read-plan")
    if sends and args.expected_firmware not in known_cd_builds(args.expected_hardware):
        # On an unread build the first command reaches code nobody has read
        # (a CD 01 naming the boot-critical header, or 03). Only an explicit
        # opt-in naming this exact DIS string sends it.
        if getattr(args, "accept_unread_cd_handler", None) != args.expected_firmware:
            raise _refuse("the ring's firmware is not a build whose command handlers were read offline; "
                          "pass --accept-unread-cd-handler with the exact DIS firmware string to send "
                          "commands to unread code", expected_firmware=args.expected_firmware)
    if not 0 < args.reply_timeout <= 30 or not 0 <= args.spacing <= 5:
        raise _refuse("reply timeout must be in (0, 30] s and spacing in [0, 5] s")
    if not 0 < args.session_timeout <= MAX_SESSION_SECONDS:
        raise _refuse(f"session timeout must be in (0, {MAX_SESSION_SECONDS:.0f}] s")


def output_directory(path: Path | None, command: str) -> Path:
    """Resolve the evidence directory; it must not exist or be under firmware/data/ios.

    The protected-root test is by filesystem identity (``whip.fwadapter.paths``):
    this volume is case-insensitive, so ``FIRMWARE/x`` is ``firmware/x``.
    """
    from whip.fwadapter import paths
    if path is None:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        path = DEFAULT_OUTPUT_ROOT / f"{command}-{stamp}"
    path = Path(path).expanduser()
    if path.is_symlink() or path.exists():
        raise Refusal(RefusalCode.OUT_EXISTS, "output_directory", {"path": str(path)},
                      not_done="no connection was made and nothing was written")
    resolved = path.resolve()
    root = paths.forbidden_root(resolved, repo_root=REPO_ROOT, roots=FORBIDDEN_OUTPUT_ROOTS)
    if root is not None:
        raise Refusal(RefusalCode.OUT_FORBIDDEN_PATH, "output_directory",
                      {"path": str(resolved), "forbidden_root": root},
                      not_done="no connection was made and nothing was written")
    return resolved


def _write_json(path: Path, obj) -> None:
    with path.open("x") as handle:
        json.dump(obj, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _write_bytes(path: Path, data: bytes) -> None:
    with path.open("xb") as handle:
        handle.write(data)


# -- device sessions ------------------------------------------------------------
@asynccontextmanager
async def ble_connector(args):
    """The real connector: imported lazily so offline paths never load bleak."""
    from whip import capture  # device subcommands only

    device = await capture.find_ring(address=args.address, timeout=args.scan_timeout)
    async with capture.connected(device) as client:
        # The ONLY place a client becomes device evidence (acquisition-safety-r3-02).
        acquire.register_device_client(client)
        info = await capture.read_device_info(client, device)
        yield client, info


def _observed_dict(observed) -> dict:
    return {key: getattr(observed, key, None) for key in ("address", "name", "hardware", "firmware")}


async def _stop_notify(client, transcript: acquire.Transcript) -> None:
    try:
        await client.stop_notify(protocol.UART_TX_CHAR_UUID)
    except Exception as exc:  # noqa: BLE001 - disconnect confirmation is the gate
        transcript.append({"kind": "stop_notify_error", "error": type(exc).__name__})


async def _device_session(args, connector, transcript: acquire.Transcript, body):
    """Connect, gate identity, run ``body(client, ring)``, confirm disconnect."""
    client = None
    try:
        async with asyncio.timeout(args.session_timeout):
            async with connector(args) as (client, observed):
                # Device evidence is opt-in: recorded True only for a client the
                # real BLE connector registered; load_read_result/load_dump
                # re-tag every other session as simulated.
                transcript.append({"kind": "device", **_observed_dict(observed),
                                   "device_evidence": acquire.is_device_client(client)})
                ring = acquire.check_identity(
                    address=args.address, name_suffix=args.expected_name_suffix,
                    hardware=args.expected_hardware, firmware=args.expected_firmware,
                    observed=observed)
                transcript.append({"kind": "identity_gate", "passed": True})
                result = await body(client, ring)
                final = await acquire.finish_session(
                    client, result if isinstance(result, acquire.ReadResult) else None)
                if final is not None:
                    result = final              # bound (and simulated-tagged) in this process
        transcript.append({"kind": "disconnected", "confirmed": True})
        return ring, result
    except BaseException as exc:
        confirmed = None
        if client is not None:
            try:
                confirmed = not client.is_connected
            except Exception:  # noqa: BLE001 - recorded as unknown
                confirmed = None
        transcript.append({"kind": "aborted", "error": type(exc).__name__,
                           "code": getattr(getattr(exc, "code", None), "value", None),
                           "detail": str(exc)[:500], "retry": False,
                           "disconnect_confirmed": confirmed})
        raise


async def _observe(args, client, ring, transcript, holder):
    observer = holder["reader"] = acquire.PassiveObserver(transcript, max_notifications=args.max_notifications)
    await client.start_notify(protocol.UART_TX_CHAR_UUID, observer.notify)
    try:
        return await observer.wait(args.seconds)
    finally:
        await _stop_notify(client, transcript)


async def _battery(args, client, ring, transcript, holder):
    reader = holder["reader"] = acquire.BatteryReader(client, transcript, timeout=args.reply_timeout,
                                                      spacing=args.spacing)
    await client.start_notify(protocol.UART_TX_CHAR_UUID, reader.notify)
    try:
        return await reader.read()
    finally:
        await _stop_notify(client, transcript)


def _reader(args, client, transcript, *, batch_size: int = 1, quarantine=frozenset()):
    return acquire.Cd01Reader(client, transcript, timeout=args.reply_timeout,
                              spacing=args.spacing, batch_size=batch_size,
                              quarantine=quarantine)


async def _with_reader(client, reader, transcript, coroutine_factory):
    await client.start_notify(protocol.UART_TX_CHAR_UUID, reader.notify)
    try:
        return await coroutine_factory()
    finally:
        reader.close()
        await _stop_notify(client, transcript)


def _header_row(args, command: str) -> dict:
    return {"kind": "header", "plan": PLAN_IDS[command], "wall": time.time(),
            "gates": {"address": args.address, "name_suffix": args.expected_name_suffix,
                      "hardware": args.expected_hardware, "firmware": args.expected_firmware,
                      "confirmed_idle_clients": True},
            "warning": "CD01 runs a stateful receive prelude on known builds; the first "
                       "request reaches unread code on an unseen build",
            **NO_COMMANDS}


async def run_device(args, connector) -> int:
    command = args.command
    check_gates(args)
    quarantine = frozenset()
    plan = None
    if command == "partition":
        if type(args.batch_size) is not int or not 1 <= args.batch_size <= acquire.MAX_BATCH:
            raise _refuse(f"batch size must be 1..{acquire.MAX_BATCH}")
        if args.batch_size > 1 and getattr(args, "accept_untested_batching", None) != args.expected_firmware:
            # RT02CR CD01 pipelining was never exercised on any ring and the
            # earlier reviewed reader requires one request at a time
            # (acquisition-safety-r2-04): batching needs its own explicit opt-in
            # naming the exact DIS firmware, on every build.
            raise _refuse("--batch-size > 1 sends several CD01 requests before the first reply is checked; "
                          "RT02CR batching is untested: pass --accept-untested-batching with the exact DIS "
                          "firmware string, or use --batch-size 1", batch_size=args.batch_size)
        _sha_or_none(args.expected_payload_sha256, "--expected-payload-sha256")
        _sha_or_none(args.expected_header_sha256, "--expected-header-sha256")
        if args.expected_payload_sha256 is not None and args.expected_header_sha256 is None:
            # A second-session witness compares the WHOLE partition: header bytes too.
            raise _refuse("--expected-payload-sha256 needs --expected-header-sha256 from the same "
                          "earlier session (a witness covers header and payload)")
        quarantine = frozenset(args.quarantine_73 or ())
        check_quarantine_evidence(args, quarantine)
    if command == "observe" and (not 0 < args.seconds <= MAX_OBSERVE_SECONDS
                                 or not 1 <= args.max_notifications <= 1000):
        raise _refuse(f"observation must last (0, {MAX_OBSERVE_SECONDS:.0f}] s "
                      "and allow 1..1000 notifications")
    if command == "read-plan":
        _sha_or_none(args.confirm_plan_sha256, "--confirm-plan-sha256")
        try:
            plan = acquire.read_plan_from_json(json.loads(Path(args.plan).read_text()))
        except (OSError, json.JSONDecodeError) as exc:
            raise _refuse(f"cannot read the plan file: {type(exc).__name__}") from exc
        if args.confirm_plan_sha256 != plan.sha256():
            raise _refuse("--confirm-plan-sha256 does not equal the plan's SHA-256",
                          plan_sha256=plan.sha256())
        if (plan.ring.address != args.address or plan.ring.dis_hardware != args.expected_hardware
                or plan.ring.dis_firmware != args.expected_firmware
                or not plan.ring.name.endswith(args.expected_name_suffix)):
            raise Refusal(RefusalCode.ACQ_IDENTITY, "fwadapter_acquire",
                          {"problem": "the identity gates differ from the plan's ring"},
                          not_done="no connection was made and no packet was sent")
        from whip.fwadapter.fingerprint import request_count
        print(f"read-plan {plan.sha256()}: {request_count(plan)} CD01 requests "
              f"({len(plan.reads)} reads x {plan.repeats} + sentinel)")
    out = output_directory(args.out, command)
    out.mkdir(parents=True, exist_ok=False)

    transcript_path = out / "transcript.jsonl"
    with transcript_path.open("x") as stream:
        def sink(row):
            stream.write(acquire.canonical_line(row) + "\n")
            stream.flush()

        transcript = acquire.Transcript(sink)
        transcript.append(_header_row(args, command))

        holder: dict = {}
        if command == "observe":
            async def body(client, ring):
                return await _observe(args, client, ring, transcript, holder)
        elif command == "battery":
            async def body(client, ring):
                return await _battery(args, client, ring, transcript, holder)
        elif command == "header":
            async def body(client, ring):
                reader = holder["reader"] = _reader(args, client, transcript)
                return await _with_reader(client, reader, transcript,
                                          lambda: acquire.collect_header(reader))
        elif command == "partition":
            async def body(client, ring):
                reader = holder["reader"] = _reader(args, client, transcript, batch_size=args.batch_size,
                                                    quarantine=quarantine)
                return await _with_reader(client, reader, transcript, lambda: acquire.collect_partition(
                    reader, ring=ring, expected_header_sha256=args.expected_header_sha256,
                    expected_payload_sha256=args.expected_payload_sha256))
        else:
            async def body(client, ring):
                if ring != plan.ring:
                    raise Refusal(RefusalCode.ACQ_IDENTITY, "read-plan",
                                  {"problem": "connected ring differs from the plan's ring"},
                                  not_done="no UART command was sent")
                reader = holder["reader"] = _reader(args, client, transcript)
                return await _with_reader(client, reader, transcript,
                                          lambda: acquire.execute_read_plan(reader, plan))

        ring, result = await _device_session(args, connector, transcript, body)
        try:
            # Late, unsolicited or foreign traffic that arrived after the last
            # batch's spacing window (e.g. while unsubscribing) poisons the
            # session here, before any artifact is written.
            late = acquire.post_session_problem(holder.get("reader"))
            if late is not None:
                raise Refusal(RefusalCode.ACQ_POISON, "post-session", {"reason": late},
                              not_done="no artifact beyond the transcript was written; no retry")
            status, written = _write_outputs(args, command, out, ring, result, transcript)
        except BaseException as exc:
            transcript.append({"kind": "refused_after_session", "error": type(exc).__name__,
                               "code": getattr(getattr(exc, "code", None), "value", None),
                               "detail": str(exc)[:500], "retry": False})
            raise
        transcript.append({"kind": "completed", "status": status, "files": sorted(written),
                           **NO_COMMANDS})

    if status == "unauthenticated":
        transcript_path.rename(out / "UNAUTHENTICATED" / "transcript.jsonl")
        print(f"Partition read is UNAUTHENTICATED (stored header SHA verifies under neither the payload "
              f"nor the vendor three-region scheme, no witness): "
              f"{out / 'UNAUTHENTICATED'}. No rollback container was produced.")
        return EXIT_UNAUTHENTICATED
    print(f"{command} completed: {out} ({status}). Disconnect confirmed.")
    return EXIT_OK


def _write_outputs(args, command, out, ring, result, transcript) -> tuple[str, list[str]]:
    written: list[str] = []
    report = {"schema": REPORT_SCHEMA, "plan": PLAN_IDS[command], "ring": dict(vars(ring)),
              "transcript_sha256_at_result": transcript.head, "install_approved": False,
              "physically_validated": False, **NO_COMMANDS}
    status = "completed"
    if command == "observe":
        report["observation"] = result
    elif command == "battery":
        percent, charging = result
        report["battery"] = {"percent": percent, "charging": charging}
        if charging:
            raise Refusal(RefusalCode.ACQ_PLAN, "battery", {"problem": "ring is charging"},
                          not_done="no further session may start from this result")
    elif command == "header":
        header = result
        _write_bytes(out / "header.bin", header)
        written.append("header.bin")
        flags = int.from_bytes(header[part.HEADER_FLAGS_OFFSET:part.HEADER_FLAGS_OFFSET + 2], "little")
        length = acquire.check_header(header)
        report["header"] = {
            "file": "header.bin", "sha256": hashlib.sha256(header).hexdigest(),
            "payload_length": length, "flags": flags, "not_ready": bool(flags & c.NOT_READY_BIT),
            "stored_payload_sha256": header[part.HEADER_SHA_OFFSET:
                                            part.HEADER_SHA_OFFSET + part.SHA_LENGTH].hex(),
            "partition_budget": acquire.partition_budget(length)}
    elif command == "partition":
        dump = result
        denied = revoked_payload(dump)
        if denied is not None:
            # A ring that holds a revoked image (safety-gates-r2): write the
            # transcript (already on disk) and a report naming the payload, NOT
            # partition.bin, and exit non-zero.
            report["partition"] = {"status": "revoked-payload", "payload_sha256": dump.payload_sha256,
                                   "partition_written": False, "reason": denied}
            _write_json(out / "report.json", report)
            raise Refusal(RefusalCode.DENY_REVOKED, "partition", {"payload_sha256": dump.payload_sha256,
                                                                   "reason": denied},
                          not_done="partition.bin and dump.json were not written; only the transcript and "
                                   "report.json name the revoked payload")
        if dump.header_sha_valid:
            status, target = "header-sha256-valid", out
        elif args.expected_payload_sha256 is not None and args.expected_header_sha256 is not None:
            # Matches the hashes the operator passed; NOT authentication: only
            # partition.authenticate over both verified transcripts decides.
            status, target = "second-session-witness-matched", out
        else:
            status, target = "unauthenticated", out / "UNAUTHENTICATED"
            target.mkdir(exist_ok=False)
        prefix = "" if target == out else "UNAUTHENTICATED/"
        _write_bytes(target / "partition.bin", dump.partition)
        _write_json(target / "dump.json", part.dump_to_json(dump))
        _write_json(target / "payload.sha256.json", {"payload_sha256": dump.payload_sha256,
                                                      "stored_header_sha256": dump.stored_header_sha256})
        written += [prefix + "partition.bin", prefix + "dump.json", prefix + "payload.sha256.json"]
        report["partition"] = {"status": status, "payload_length": dump.payload_length,
                               "payload_sha256": dump.payload_sha256,
                               "header_sha_valid": dump.header_sha_valid,
                               "sha_scheme": part.parse_partition(dump.partition).sha_scheme,
                               "requests": dump.requests, "batch_size": dump.batch_size,
                               "quarantined": dump.quarantined,
                               "rollback_container_written": False,
                               "authentication": (f"header SHA-256 valid ({part.parse_partition(dump.partition).sha_scheme} scheme)"
                                                  if dump.header_sha_valid else
                                                  "none here: matching operator-supplied hashes is not "
                                                  "authentication; partition.authenticate decides from "
                                                  "two transcript-verified sessions")}
        _write_json(target / "report.json", report)
        written.append(prefix + "report.json")
        return status, written
    else:
        final = acquire.ReadResult(plan_sha256=result.plan_sha256, replies=result.replies,
                                   transcript_sha256=result.transcript_sha256,
                                   disconnect_confirmed=True)
        _write_json(out / "result.json", acquire.read_result_to_json(final))
        written.append("result.json")
    _write_json(out / "report.json", report)
    written.append("report.json")
    return status, written


def revoked_payload(dump) -> str | None:
    """Why a dump's payload is denied (revoked file or payload hash), else None."""
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    sha = dump.payload_sha256
    if sha in REVOKED_PAYLOAD_SHA256 or sha in c.REVOKED_SHA256:
        return "the acquired payload is a revoked image's payload"
    return None


# -- entry point --------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m probe.fwadapter_acquire",
                                     description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan", help="offline: print the fixed partition plan")
    plan.add_argument("--payload-length", type=lambda s: int(s, 0), required=True)

    def gates(p):
        p.add_argument("--address", required=True, help="exact platform address / CoreBluetooth UUID")
        p.add_argument("--expected-name-suffix", required=True, help="e.g. R02_D507")
        p.add_argument("--expected-hardware", required=True, choices=SUPPORTED_HARDWARE)
        p.add_argument("--expected-firmware", required=True, help="exact DIS firmware string")
        p.add_argument("--confirmed-idle-clients", action="store_true",
                       help="QRing, the iPhone app and every other client are closed")
        p.add_argument("--accept-unread-cd-handler", default=None, metavar="DIS_FIRMWARE",
                       help="required for a build whose command handlers were never read offline: "
                            "repeat the exact --expected-firmware string to send commands to unread code")
        p.add_argument("--out", type=Path, default=None,
                       help="new evidence directory (default build/adapter/acquisitions/...)")
        p.add_argument("--scan-timeout", type=float, default=20.0)
        p.add_argument("--reply-timeout", type=float, default=3.0)
        p.add_argument("--spacing", type=float, default=0.05)
        p.add_argument("--session-timeout", type=float, default=3600.0)

    observe = sub.add_parser("observe", help="passive notification metadata; sends nothing")
    gates(observe)
    observe.add_argument("--seconds", type=float, default=60.0)
    observe.add_argument("--max-notifications", type=int, default=120)
    gates(sub.add_parser("battery", help="one 03 battery query; refuses if charging"))
    gates(sub.add_parser("header", help="nested header twice, batch 1"))
    partition = sub.add_parser("partition", help="one complete fixed partition session")
    gates(partition)
    partition.add_argument("--batch-size", type=int, default=1)
    partition.add_argument("--accept-untested-batching", default=None, metavar="DIS_FIRMWARE",
                           help="required for --batch-size > 1 (RT02CR batching is untested): repeat the exact "
                                "--expected-firmware string")
    partition.add_argument("--expected-payload-sha256")
    partition.add_argument("--expected-header-sha256")
    partition.add_argument("--quarantine-73", type=_parse_byte, action="append",
                           help="0x73 status subtype seen by observe; repeatable")
    partition.add_argument("--quarantine-evidence", type=Path, default=None,
                           help="observe output directory that showed every --quarantine-73 subtype")
    read_plan = sub.add_parser("read-plan", help="execute a validated ReadPlan")
    gates(read_plan)
    read_plan.add_argument("--plan", type=Path, required=True)
    read_plan.add_argument("--confirm-plan-sha256", required=True)
    return parser


def main(argv=None, *, connector=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "plan":
        try:
            return run_plan(args)
        except Refusal as exc:
            print(f"Refused: {exc.code.value} at {exc.stage}: {exc.detail}", file=sys.stderr)
            print("No BLE connection, no flash performed.")
            return EXIT_REFUSED
    try:
        return asyncio.run(run_device(args, connector or ble_connector))
    except Refusal as exc:
        print(f"Refused: {exc.code.value} at {exc.stage}: {exc.detail}; {exc.not_done}",
              file=sys.stderr)
        return EXIT_REFUSED
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 - every abort is final
        print(f"Acquisition stopped without retry: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    finally:
        print("No DFU, flash, sensor or settings command was sent; no retry.")


if __name__ == "__main__":
    raise SystemExit(main())
