"""Offline onboarding CLI for an unknown-version ring image (docs/UNIFIED_ADAPTER.md 8.8).

    python -m probe.fwadapter_onboard locate     CONTAINER
    python -m probe.fwadapter_onboard compare    CONTAINER [--references a.bin,b.bin]
    python -m probe.fwadapter_onboard onboard    ACQ_DIR [ACQ_DIR2] --ring RING.json --out NEW_DIR
    python -m probe.fwadapter_onboard container  CONTAINER --ring RING.json [--backend rt02cr]
                                                 [--build (--assume-chip-id 0x23 |
                                                           --attestation PLAN.json RESULT.json)
                                                  --stamp STAMP --out NEW_DIR_OUTSIDE_REPO]
    python -m probe.fwadapter_onboard attest-plan  CONTAINER --ring RING.json --out PLAN.json
        (CONTAINER may be a ledgered base while RING.json reports a ledgered derived build of it)
    python -m probe.fwadapter_onboard attest-check PLAN.json RESULT.json --container CONTAINER
    python -m probe.fwadapter_onboard propose    RECORD.json
    python -m probe.fwadapter_onboard standin    [--out NEW_DIR_OUTSIDE_REPO]

No subcommand imports a BLE stack, connects to a ring or flashes anything:
device steps (acquisition, the attestation read plan, a fingerprint read)
are executed by the orchestrator with B's ``probe.fwadapter_acquire`` and the
user's explicit confirmation. ``standin`` rehearses the whole path on
``firmware/rt02cr-stock-3.12.02.bin`` treated as unknown, against the
SIMULATED ring of ``tests/fwadapter_fake_ring.py``; its vendor three-region
stored SHA authenticates from one simulated session. Analysis bundles for
candidates that are not ``OFFLINE_PROVEN`` are written only outside the
repository and never contain the candidate image bytes (its SHA-256 only).
``container`` labels its input from the file's own stored SHA: ``input-container``
when it verifies under either scheme, ``dual-read`` (content-unauthenticated;
no normalised container is written) when it verifies under neither. STAMP uses
the ``probe.fwadapter`` grammar. ``attest-plan`` prints the CD01 request count
including the executor's sentinel re-read.
Exit codes: 0 success, 2 refusal, 3 proof failure.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import tempfile
from pathlib import Path

from whip.fwadapter import attest, onboard, partition
from whip.fwadapter.contracts import ReadResult, Refusal, RefusalCode, RingIdentity, SensorAttestation  # noqa: F401
from whip.fwadapter.plan import VersionStamp
from whip.fwadapter.registry import Ledger

NOTICE = "No BLE connection, no flash performed."
REPO = Path(__file__).resolve().parents[1]
STANDIN_IMAGE = REPO / "firmware" / "rt02cr-stock-3.12.02.bin"
STANDIN_RING = RingIdentity(address="FAKE-STANDIN-0000", name="COLMI R02_STANDIN",
                            dis_hardware="RT02CR_V3.1", dis_firmware="RT02CR_3.12.02_260824")
STK8321 = 0x23


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _ring(path: str) -> RingIdentity:
    return RingIdentity(**json.loads(Path(path).read_text()))


def _stamp(text: str) -> VersionStamp:
    """The shared ``--stamp`` grammar of ``probe.fwadapter`` (none, release, date, nowrapper)."""
    from probe.fwadapter import parse_stamp
    return parse_stamp(text)


def _print(obj) -> None:
    print(json.dumps(obj, indent=1, sort_keys=True, default=str))


# ------------------------------------------------------------------ standin --
def standin(out_dir: Path | None = None) -> dict:
    """Design 8.7 rehearsal on stock 3.12.02 treated as unknown, against the simulated ring.

    Returns a dict of every intermediate result; writes an analysis bundle
    only when ``out_dir`` is given (outside the repository, new directory).
    """
    sys.path.insert(0, str(REPO))
    from tests import fwadapter_fake_ring as fr
    from whip.fwadapter import acquire
    from whip.fwadapter.locate import locate

    stock = STANDIN_IMAGE.read_bytes()
    ledger = Ledger.load_default()
    row = ledger.lookup(file_sha256=_sha(stock), payload_sha256=_sha(stock[0x450:]))
    masked = ledger.without(row["file_sha256"], row["payload_sha256"])       # step 1
    chip_addr = locate(stock).symbols["accel_driver_base_ram"]

    def fake(image_partition: bytes, chip: int = STK8321):
        return fr.FakeRing(fr.partition_memory(image_partition, {chip_addr: bytes([chip])}), dis=STANDIN_RING)

    out: dict = {}
    # Steps 2-3 through the REAL acquisition CLI (fake connector): the same
    # gates, transcripts and output layout a device session produces, then
    # load_dump replays each transcript.
    from probe import fwadapter_acquire as acq_cli
    gates = ["--address", STANDIN_RING.address, "--expected-name-suffix", "R02_STANDIN",
             "--expected-hardware", STANDIN_RING.dis_hardware, "--expected-firmware", STANDIN_RING.dis_firmware,
             "--confirmed-idle-clients", "--reply-timeout", "0.25", "--spacing", "0"]
    with tempfile.TemporaryDirectory(prefix="fwadapter-standin-") as tmp:
        # The vendor image's stored SHA is the three-region digest
        # (docs/UNIFIED_ADAPTER_PHASE2.md 7.1): ONE session authenticates it
        # (header-sha256, scheme vendor-3region) and both rollback variants
        # are written. The dual-read path is covered in the tests by a fake-ring
        # fixture whose stored SHA verifies under neither scheme.
        first = Path(tmp) / "acq0"
        code = acq_cli.main(["partition", *gates, "--out", str(first), "--batch-size", "1"],
                            connector=fr.fake_connector(fake(stock[0x50:])))
        if code != acq_cli.EXIT_OK:
            raise RuntimeError(f"stand-in acquisition exited {code}")
        d0 = partition.load_dump(first)
        try:
            out["single_read_scheme"] = partition.auth_scheme(partition.authenticate(d0))
            out["single_read"] = "authenticated"
        except Refusal as exc:
            out["single_read"] = exc.code.value
        loaded = [d0]
    session = onboard.onboard_dumps(loaded, ring=STANDIN_RING, ledger=masked, backend="rt02cr")
    out["session"] = session
    if session.refusal is not None:
        return out
    plan = onboard.attestation_plan(session, STANDIN_RING)                      # step 7
    ring = fake(stock[0x50:])
    res = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    if res.error is not None:
        raise res.error
    result = asyncio.run(acquire.finish_session(ring, res.result))
    att = attest.parse_chip_id(plan, result, identity=session.record.identity)
    record = onboard.apply_attestation(session.record, att)
    session = onboard.Session(**{**session.__dict__, "record": record})
    out.update(session=session, attestation_plan=plan, attestation=att, attestation_result=result,
               attestation_writes=list(ring.cd_reads))
    build = onboard.build_candidate(session, stamp=VersionStamp.none(), attestation=att, ledger=masked,
                                    attestation_evidence=(plan, result))                        # step 8
    out["build"] = build
    fp = build.fingerprint                                                      # step 10
    verdicts = {}
    mutant = bytearray(build.image)
    first = fp.reads[0][0] - build.plan.sitemap.bias
    mutant[first] ^= 0x01
    for label, image in (("target", build.image), ("base", stock), ("mutant", bytes(mutant))):
        ring = fake(image[0x50:])
        res = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, fp))
        if res.error is not None:
            raise res.error
        verdicts[label] = onboard_classify(fp, asyncio.run(acquire.finish_session(ring, res.result)))
    out["fingerprint_verdicts"] = verdicts
    # The reproduction-only fee7-db shape declares server_init(5) and adds four
    # services: E-STARTUP fails it and the adapter refuses to build it.
    try:
        out["fee7_db"] = onboard.build_candidate(session, stamp=VersionStamp.none(), attestation=att,
                                                 ledger=masked, placement="fee7-db", template="stk_gesture_b",
                                                 recipe="stk_core", determinism=False,
                                                 attestation_evidence=(plan, result))
    except Refusal as exc:
        out["fee7_db"] = exc
    retire = out["fee7_db"]
    try:                                                                         # step 11
        import whip.fwadapter as fa
        fa.plan(session.container, recipe="stk_core", placement="fee7-db", template="stk_compact_a",
                assume_chip_id=STK8321, stamp=VersionStamp.none(), ledger=masked)
        out["compact_on_layout_b"] = "planned (UNEXPECTED)"
    except Refusal as exc:
        out["compact_on_layout_b"] = exc.code.value
    if out_dir is not None:
        extra = {"standin": {
            "image": str(STANDIN_IMAGE.relative_to(REPO)), "masked_ledger_rows": [row["id"]],
            "single_read_auth": out["single_read"], "single_read_scheme": out.get("single_read_scheme"),
            "fingerprint_verdicts": verdicts,
            "compact_on_layout_b": out["compact_on_layout_b"],
            "fee7_db_variant": ({"refused": retire.code.value, "stage": retire.stage,
                                 "failed": retire.detail.get("failed")} if isinstance(retire, Refusal)
                                else {"tier": retire.tier, "sha256": _sha(retire.image)}),
            "simulated_ring": "tests/fwadapter_fake_ring.py (a model of the CD01 handler, not a ring)",
            "proves_nothing_about": "RT02CR_3.12.92_260428 (COLMI R02_D507)"}}
        out["paths"] = onboard.write_bundle(out_dir, session, build, extra=extra,
                                            attestation_plan_json=acquire.read_plan_to_json(plan))
    return out


def onboard_classify(plan, result: ReadResult) -> str:
    import whip.fwadapter as fa
    return fa.classify_fingerprint(plan, result)


# ---------------------------------------------------------------- commands --
def _load_result(path: str, plan):
    """A read-plan result bound to its session transcript (``acquire.load_read_result``)."""
    from whip.fwadapter import acquire
    p = Path(path)
    return acquire.load_read_result(p if p.is_dir() else p.parent, plan)


def _read_guarded(path: str) -> bytes:
    """Read an image and refuse a revoked file or payload hash before any parse
    (safety-gates-r2-onboard-cli-reads-denied-images; design 9.2)."""
    from whip.fwadapter.contracts import PAYLOAD_START, REVOKED_SHA256
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    data = Path(path).read_bytes()
    if _sha(data) in REVOKED_SHA256 or _sha(data[PAYLOAD_START:]) in (REVOKED_PAYLOAD_SHA256 | REVOKED_SHA256):
        raise Refusal(RefusalCode.DENY_REVOKED, "cli", {"path": str(path)},
                      not_done="the file was hashed only; nothing was parsed")
    return data


def cmd_locate(args) -> int:
    from whip.fwadapter.locate import locate, locate_report
    data = _read_guarded(args.container)
    try:
        sm = locate(data)
    except Refusal as exc:
        rep = locate_report(data)
        _print({"refused": onboard.failed_signature(exc),
                "failed_groups": {k[6:]: onboard.failed_signature(v) for k, v in rep.items()
                                  if k.startswith("group:")}})
        return 2
    _print({"layout": sm.layout, "digest": sm.digest, "sites": {k: hex(v.offset) for k, v in sm.sites.items()}})
    return 0


def cmd_compare(args) -> int:
    from whip.fwadapter import align
    from whip.fwadapter.locate import locate
    data = _read_guarded(args.container)
    refs = ({p: _read_guarded(p) for p in args.references.split(",")} if args.references
            else onboard.default_references(exclude=[data]))
    rep = align.witness(data, locate(data), refs)
    _print(align.report_json(rep))
    return 0 if rep.passed else 2


def cmd_onboard(args) -> int:
    rec = onboard.run_offline([Path(p) for p in args.acq], ring=_ring(args.ring), out_dir=Path(args.out))
    _print(onboard.record_json(rec))
    return 2 if rec.refusals else 0


def cmd_container(args) -> int:
    data = _read_guarded(args.container)
    session = onboard.onboard_container(data, ring=_ring(args.ring), backend=args.backend)
    _print(onboard.record_json(session.record))
    if session.refusal is not None or not args.build:
        return 2 if session.refusal is not None else 0
    att, evidence = None, None
    if args.attestation:
        from whip.fwadapter import acquire
        plan = acquire.read_plan_from_json(json.loads(Path(args.attestation[0]).read_text()))
        result = _load_result(args.attestation[1], plan)
        att = attest.parse_chip_id(plan, result, identity=session.record.identity)
        evidence = (plan, result)
    result = onboard.build_candidate(session, stamp=_stamp(args.stamp), attestation=att,
                                     attestation_evidence=evidence,
                                     assume_chip_id=None if att else int(args.assume_chip_id, 0))
    paths = onboard.write_bundle(Path(args.out), session, result)
    _print({"tier": result.tier, "sha256": _sha(result.image), "paths": {k: str(v) for k, v in paths.items()}})
    return 0


def cmd_attest_plan(args) -> int:
    from whip.fwadapter import acquire
    import whip.fwadapter as fa
    data = _read_guarded(args.container)
    ring = _ring(args.ring)
    from whip.fwadapter import paths
    out = paths.resolved(args.out)
    if paths.forbidden_root(out) is not None:
        raise Refusal(RefusalCode.OUT_FORBIDDEN_PATH, "attest-plan", {"path": str(out)},
                      not_done="nothing was written")
    if fa.identify(data).dis_firmware != ring.dis_firmware:
        # The ring runs another build than CONTAINER: admitted only when CONTAINER is a
        # ledgered base and the ring's DIS is a ledgered derived build declaring it
        # (attest.installed_derived_build); otherwise this refuses R-ATTEST-CHIP.
        plan = onboard.derived_attestation_plan(data, ring)
    else:
        session = onboard.onboard_container(data, ring=ring)
        if session.refusal is not None:
            _print(onboard.record_json(session.record))
            return 2
        plan = onboard.attestation_plan(session, ring)
    doc = acquire.read_plan_to_json(plan)
    with open(out, "x") as f:
        f.write(json.dumps(doc, indent=1, sort_keys=True))
    from whip.fwadapter.fingerprint import request_count
    # V-4: reads x repeats plus the executor's sentinel re-read (5 for the chip-ID plan).
    _print({"plan_sha256": plan.sha256(), "reads": [[hex(a), n] for a, n in plan.reads],
            "requests": request_count(plan), "expect_header_prefix": plan.expect_base[0],
            "installed_build": None if plan.installed_build is None else list(plan.installed_build)})
    return 0


def cmd_attest_check(args) -> int:
    from whip.fwadapter import acquire
    import whip.fwadapter as fa
    plan = acquire.read_plan_from_json(json.loads(Path(args.plan).read_text()))
    result = _load_result(args.result, plan)
    data = _read_guarded(args.container)
    ident = fa.identify(data)
    att = attest.parse_chip_id(plan, result, identity=ident)
    installed = attest.check_installed(plan, ident, fa.locate(data, identity=ident), data=data)
    _print({**att.__dict__, "ring": att.ring.__dict__,
            "attested_on": {"dis_firmware": att.ring.dis_firmware,
                            "installed_build": None if installed is None else installed.row}})
    return 0


def cmd_propose(args) -> int:
    doc = json.loads(Path(args.record).read_text())
    _print(doc.get("proposed_ledger_row"))
    return 0 if doc.get("proposed_ledger_row") else 2


def cmd_standin(args) -> int:
    out = standin(Path(args.out) if args.out else None)
    session = out["session"]
    if session.refusal is not None:
        _print(onboard.record_json(session.record))
        return 2
    b = out["build"]
    _print({"state": session.record.state, "auth": session.record.auth, "single_read": out["single_read"],
            "single_read_scheme": out.get("single_read_scheme"), "chip_id": hex(out["attestation"].chip_id), "tier": b.tier, "sha256": _sha(b.image),
            "proofs_failed": [p.id for p in b.proofs if not p.passed],
            "fingerprint": out["fingerprint_verdicts"], "compact_on_layout_b": out["compact_on_layout_b"],
            "fee7_db_variant": (out["fee7_db"].code.value if isinstance(out["fee7_db"], Refusal)
                                else out["fee7_db"].tier),
            "paths": {k: str(v) for k, v in out.get("paths", {}).items()}})
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="probe.fwadapter_onboard", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("locate"); p.add_argument("container"); p.set_defaults(fn=cmd_locate)
    p = sub.add_parser("compare"); p.add_argument("container"); p.add_argument("--references")
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("onboard"); p.add_argument("acq", nargs="+"); p.add_argument("--ring", required=True)
    p.add_argument("--out", required=True); p.set_defaults(fn=cmd_onboard)
    p = sub.add_parser("container"); p.add_argument("container"); p.add_argument("--ring", required=True)
    p.add_argument("--backend", choices=("rt02cr", "rt12col")); p.add_argument("--build", action="store_true")
    p.add_argument("--assume-chip-id")
    p.add_argument("--attestation", nargs=2, metavar=("PLAN.json", "RESULT.json"),
                   help="the executed chip-ID read plan and its read-plan result.json")
    p.add_argument("--stamp", default=None)
    p.add_argument("--out"); p.set_defaults(fn=cmd_container)
    p = sub.add_parser("attest-plan"); p.add_argument("container"); p.add_argument("--ring", required=True)
    p.add_argument("--out", required=True); p.set_defaults(fn=cmd_attest_plan)
    p = sub.add_parser("attest-check"); p.add_argument("plan"); p.add_argument("result")
    p.add_argument("--container", required=True); p.set_defaults(fn=cmd_attest_check)
    p = sub.add_parser("propose"); p.add_argument("record"); p.set_defaults(fn=cmd_propose)
    p = sub.add_parser("standin"); p.add_argument("--out"); p.set_defaults(fn=cmd_standin)
    args = ap.parse_args(argv)
    if args.cmd == "container" and args.build:
        if args.stamp is None or args.out is None or not (args.assume_chip_id or args.attestation):
            ap.error("--build needs --stamp, --out and --assume-chip-id or --attestation")
    print(NOTICE)
    try:
        return args.fn(args)
    except Refusal as exc:
        print(json.dumps(onboard.failed_signature(exc), default=str), file=sys.stderr)
        return 3 if exc.code in (RefusalCode.PROOF_FAILED, RefusalCode.PROOF_WEAK, RefusalCode.EMU_FAULT) else 2


if __name__ == "__main__":
    raise SystemExit(main())
