"""Offline CLI for the unified firmware adapter (docs/UNIFIED_ADAPTER.md 6.11).

    python -m probe.fwadapter identify IMAGE
    python -m probe.fwadapter locate IMAGE [--explain] [--json OUT]
    python -m probe.fwadapter plan IMAGE --recipe auto|NAME [--placement x48-branch|fee7-db]
                                     (--attestation PLAN.json RESULT.json | --assume-chip-id 0x23|0x44)
                                     --stamp STAMP [--explain-tier]
    python -m probe.fwadapter build IMAGE ... [--ring RING.json [--installed IMAGE]]
                                     [--rollback C.bin --rollback-auth header-sha256|dual-read|input-container]
                                     [--out NEW_DIR]                # writes only OFFLINE_PROVEN
    python -m probe.fwadapter fingerprint --bind RING.json --manifest M.json --base B.bin --image I.bin
                                     [--installed X.bin] --out DIR  # fingerprint-bound-pre/-post.json
    python -m probe.fwadapter prove IMAGE --base BASE --manifest M.json
    python -m probe.fwadapter reproduce --all                      # in memory; pinned vs computed
    python -m probe.fwadapter reproduce --features                 # feature-path reproductions, in memory
    python -m probe.fwadapter matrix [--json]                      # feature x family, evaluated by planning
    python -m probe.fwadapter signal IMAGE --base BASE --part STK8321|LIS2DW12   # signal contract C1..C4
    python -m probe.fwadapter capabilities --verify FILE [--manifest M.json]
    python -m probe.fwadapter capabilities --reproduction ROW_ID --out NEW_DIR   # writes capabilities.json only
    python -m probe.fwadapter fingerprint --manifest M.json [--classify RESULT.json --base B.bin --image I.bin]
    python -m probe.fwadapter selftest                             # catalogue census over ledger images

STAMP is ``none`` or comma-separated ``release:N.NN.NN_``, ``date:DDDDDD`` and
``nowrapper`` (e.g. ``date:261216`` or ``release:3.12.93_,date:261216``); the
wrapper string is written unless ``nowrapper`` is given.

Exit codes: 0 success, 2 refusal (code and stage on stderr), 3 proof failure.
This CLI never imports a BLE stack, never connects to a ring and never flashes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

NOTICE = "No BLE connection, no flash performed."
REPO = Path(__file__).resolve().parents[1]


def _read(path: str) -> bytes:
    data = Path(path).read_bytes()
    from whip.fwadapter.contracts import PAYLOAD_START, REVOKED_SHA256
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    if (hashlib.sha256(data).hexdigest() in REVOKED_SHA256
            or hashlib.sha256(data[PAYLOAD_START:]).hexdigest() in REVOKED_PAYLOAD_SHA256):
        from whip.fwadapter.contracts import Refusal, RefusalCode
        raise Refusal(RefusalCode.DENY_REVOKED, "cli", {"path": path},
                      not_done="the file was hashed only; nothing was parsed")
    return data


STAMP_USAGE = "--stamp must be none or release:N.NN.NN_[,date:DDDDDD][,nowrapper] or date:DDDDDD[,nowrapper]"


def parse_stamp(text: str):
    """``--stamp`` into a ``VersionStamp`` (shared by every adapter CLI).

    ``none`` keeps every byte. Otherwise comma-separated tokens, each at most
    once: ``release:N.NN.NN_`` (replaces the release copies), ``date:DDDDDD``
    (replaces the date copies) and ``nowrapper`` (leave the wrapper string;
    the pipeline caps such a forward build at ANALYSIS_ONLY). At least one of
    release and date is required.
    """
    import re
    from whip.fwadapter.plan import VersionStamp
    if text == "none":
        return VersionStamp.none()
    fields: dict = {}
    for token in text.split(","):
        key, sep, value = token.partition(":")
        if key in fields:
            raise SystemExit(f"{STAMP_USAGE} (repeated {key})")
        if key == "release" and sep and re.fullmatch(r"\d\.\d\d\.\d\d_", value):
            fields[key] = value
        elif key == "date" and sep and re.fullmatch(r"\d{6}", value):
            fields[key] = value
        elif key == "nowrapper" and not sep:
            fields[key] = True
        else:
            raise SystemExit(f"{STAMP_USAGE} (bad token {token!r})")
    if "release" not in fields and "date" not in fields:
        raise SystemExit(f"{STAMP_USAGE} (no release or date)")
    return VersionStamp(date=fields.get("date"), wrapper="nowrapper" not in fields, release=fields.get("release"))


_stamp = parse_stamp


def _attestation(paths: list[str] | None, data: bytes):
    """(SensorAttestation, (ReadPlan, ReadResult)) from the EXECUTED chip-ID read
    plan and its result files; a hand-written attestation JSON is not accepted."""
    if not paths:
        return None, None
    from whip.fwadapter import acquire, attest
    from whip.fwadapter.identify import identify
    plan = acquire.read_plan_from_json(json.loads(Path(paths[0]).read_text()))
    result = load_result(paths[1], plan)
    att = attest.parse_chip_id(plan, result, identity=identify(data))
    return att, (plan, result)


def load_result(path: str, plan):
    """A read-plan result bound to its session: RESULT.json's directory must hold
    the session's transcript.jsonl (``acquire.load_read_result`` replays it)."""
    from whip.fwadapter import acquire
    p = Path(path)
    return acquire.load_read_result(p if p.is_dir() else p.parent, plan)


def _plan(args):
    import whip.fwadapter as fa
    chip = None if args.assume_chip_id is None else int(args.assume_chip_id, 0)
    data = _read(args.image)
    att, evidence = _attestation(args.attestation, data)
    return fa.plan(data, recipe=args.recipe, placement=args.placement,
                   attestation=att, attestation_evidence=evidence, assume_chip_id=chip,
                   stamp=_stamp(args.stamp))


def cmd_identify(args) -> int:
    from whip.fwadapter.identify import identify
    ident = identify(_read(args.image))
    print(json.dumps({k: getattr(ident, k) for k in ident.__dataclass_fields__}, indent=1))
    return 0


def cmd_locate(args) -> int:
    from whip.fwadapter.locate import locate, locate_report, sitemap_json
    from whip.fwadapter.contracts import Refusal
    data = _read(args.image)
    if args.explain:
        rep = locate_report(data)
        for k, v in rep.items():
            if isinstance(v, Refusal):
                print(f"{k}: {v.code.value} {v.detail}")
            elif not k.startswith("_"):
                print(f"{k}: {v.offset:#x} len {v.length} form {v.form} routes {v.routes} margin {v.margin}")
    sm = locate(data)
    doc = sitemap_json(sm)
    if args.json:
        from whip.fwadapter import paths
        out = paths.resolved(args.json)           # check and write the SAME resolved path
        if out.exists():
            raise SystemExit(f"{out} exists; refusing to overwrite")
        if paths.forbidden_root(out) is not None:
            from whip.fwadapter.contracts import Refusal, RefusalCode
            raise Refusal(RefusalCode.OUT_FORBIDDEN_PATH, "cli.locate", {"path": str(out)},
                          not_done="nothing was written")
        with open(out, "x") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
    print(json.dumps({"layout": sm.layout, "digest": sm.digest,
                      "symbols": {k: hex(v) for k, v in sm.symbols.items()}}, indent=1))
    return 0


def cmd_plan(args) -> int:
    from whip.fwadapter import pipeline
    from whip.fwadapter.contracts import Refusal
    try:
        p = _plan(args)
    except Refusal as exc:
        if getattr(args, "explain_tier", False):
            print(json.dumps({"explain_tier": pipeline.explain_refusal(exc)}, indent=1, default=str))
        raise
    doc = {"recipe": p.recipe, "placement": p.placement, "template": p.template,
           "tier_ceiling": p.tier_ceiling, "tier_reasons": list(p.tier_reasons),
           "edits": [e.as_json() for e in p.edits]}
    if getattr(args, "explain_tier", False):
        # Nothing here admits, approves or reviews anything (decision 12.5).
        doc["explain_tier"] = pipeline.explain_tier(p.tier_reasons)
    print(json.dumps(doc, indent=1))
    return 0


def _ring_json(path: str):
    from whip.fwadapter.contracts import RingIdentity
    return RingIdentity(**json.loads(Path(path).read_text()))


def _bound_summary(pre, post) -> dict:
    from whip.fwadapter import fingerprint as fp
    return {tag: {"sha256": plan.sha256(), "purpose": plan.purpose, "dis_firmware": plan.ring.dis_firmware,
                  "reads": len(plan.reads), "requests_incl_sentinel": fp.request_count(plan)}
            for tag, plan in (("pre", pre), ("post", post))}


def cmd_build(args) -> int:
    import whip.fwadapter as fa
    from whip.fwadapter import pipeline
    if args.installed and not args.ring:
        raise SystemExit("--installed needs --ring")
    if bool(args.rollback) != bool(args.rollback_auth):
        raise SystemExit("--rollback and --rollback-auth go together")
    p = _plan(args)
    ring = _ring_json(args.ring) if args.ring else None
    installed = _read(args.installed) if args.installed else None
    if ring is not None:
        pipeline.binding_checks(p, ring, installed=installed)     # before the (slow) build
    rollback = pipeline.rollback_from_file(_read(args.rollback), args.rollback_auth) if args.rollback else None
    result = fa.build(p, ring=ring, rollback=rollback, rollback_auth=args.rollback_auth)
    doc = {"tier": result.tier, "sha256": hashlib.sha256(result.image).hexdigest(),
           "rollback": result.manifest.get("rollback"), "fingerprint_ring": result.fingerprint.ring.address}
    bound = None
    if ring is not None:
        bound = pipeline.bind_fingerprints(result.plan, result.image, ring, installed=installed)
        doc["bound_fingerprints"] = _bound_summary(*bound)
    print(json.dumps(doc, indent=1))
    if not args.out:
        print("in memory only: no --out given")
        return 0
    path = fa.emit(result, Path(args.out))
    print(f"wrote {path}")
    if bound is not None:
        for tag, written in pipeline.write_bound_fingerprints(path.parent, *bound).items():
            print(f"wrote {written}")
    return 0


def cmd_prove(args) -> int:
    import whip.fwadapter as fa
    results = fa.prove(_read(args.base), _read(args.image), json.loads(Path(args.manifest).read_text()))
    for r in results:
        print(f"{r.id}: {'pass' if r.passed else 'FAIL'}")
    return 0 if all(r.passed for r in results) else 3


def cmd_reproduce(args) -> int:
    if args.features:
        return _reproduce_features()
    from whip.fwadapter.recipes import oracle
    sums = {}
    for line in (REPO / "firmware" / "SHA256SUMS").read_text().splitlines():
        if line.strip():
            digest, name = line.split()
            sums[name] = digest
    bases = {"rt02cr/25hz": "rt02cr-25hz.bin", "rt12col/stock-1.00.00": "rt12col-stock-1.00.00.bin"}
    ok = True
    for row in oracle.ROWS:
        base = (REPO / "firmware" / bases[row.base_row]).read_bytes()
        got = oracle.reproduce_digest(row.row_id, base)
        pin = oracle.pinned_sha256(row)
        listed = sums.get(row.archive) if row.archive else None
        good = got == pin and (listed is None or listed == got)
        ok &= good
        print(f"{row.row_id:24} pinned {pin[:16]} computed {got[:16]} sums {(listed or '-')[:16]} "
              f"{'OK' if good else 'MISMATCH'}")
    return 0 if ok else 3


def _reproduce_features() -> int:
    """Every feature-path reproduction (``recipes.reproductions()``), in memory only."""
    from whip.fwadapter import recipes
    from whip.fwadapter.contracts import Refusal
    ok = True
    for rep in recipes.reproductions():
        try:
            got, equal = recipes.reproduce_feature(rep.row_id)
        except Refusal as exc:
            print(f"{rep.row_id:28} profile {rep.profile:20} REFUSED {exc.code.value} at {exc.stage}")
            ok = False
            continue
        ok &= equal
        oracle = f"oracle {rep.oracle_builder} equal" if rep.oracle_builder else "no oracle"
        print(f"{rep.row_id:28} profile {rep.profile:20} pinned {rep.pin[:16]} computed {got[:16]} "
              f"({rep.pin_source}; {oracle}) {'OK' if equal else 'MISMATCH'}")
    return 0 if ok else 3


def cmd_matrix(args) -> int:
    """Feature x family matrix evaluated by planning (no build, no proof, no image)."""
    from whip.fwadapter import matrix
    cells = matrix.compute()
    if args.json:
        print(json.dumps(matrix.to_json(cells), indent=1, sort_keys=True))
    else:
        print(matrix.render(cells))
        print("PLANNED/REPRODUCES: located sites accept the feature's edits on archived bases (plan only). "
              "Nothing is built, emulated, booted or physically validated.")
    return 0


def cmd_signal(args) -> int:
    """C1..C4 of the gesture signal contract for one image against its locatable base."""
    from whip.fwadapter import signal_contract
    rep = signal_contract.check(_read(args.image), reference_base=_read(args.base), part=args.part)
    print(json.dumps(rep.as_json(), indent=1, sort_keys=True))
    return 0 if rep.ok else 3


def cmd_capabilities(args) -> int:
    """Verify a capabilities.json, or write the one of an archived feature-path reproduction."""
    from whip.fwadapter import capabilities, pipeline, paths, recipes, signal_contract
    from whip.fwadapter.contracts import Refusal, RefusalCode
    if args.verify:
        doc = json.loads(Path(args.verify).read_text())
        man = json.loads(Path(args.manifest).read_text()) if args.manifest else None
        problems = capabilities.verify(doc, manifest=man)
        for p in problems:
            print(f"PROBLEM {p}")
        print("capabilities OK" if not problems else f"{len(problems)} problem(s)")
        return 0 if not problems else 3
    rep = {r.row_id: r for r in recipes.reproductions()}.get(args.reproduction)
    if rep is None:
        raise Refusal(RefusalCode.RECIPE_NONE, "capabilities", {"row": args.reproduction,
                                                                 "reason": "unknown feature reproduction"})
    out_dir = paths.resolved(Path(args.out))
    if pipeline._forbidden(out_dir):
        raise Refusal(RefusalCode.OUT_FORBIDDEN_PATH, "capabilities", {"path": str(out_dir)},
                      not_done="nothing was written")
    if out_dir.exists():
        raise Refusal(RefusalCode.OUT_EXISTS, "capabilities", {"path": str(out_dir)}, not_done="nothing was written")
    import whip.fwadapter as fa
    base = (REPO / rep.base_file).read_bytes()
    prof = recipes.RECIPES[rep.profile]
    image = fa.materialise(fa.plan(base, recipe=rep.profile, placement=rep.placement, assume_chip_id=rep.chip_id,
                                   stamp=prof.stamp))
    if hashlib.sha256(image).hexdigest() != rep.pin:
        raise Refusal(RefusalCode.DIGEST_DRIFT, "capabilities", {"row": rep.row_id, "reason": "output differs from pin"},
                      not_done="nothing was written")
    from whip.fwadapter import drivers
    sig = signal_contract.check(image, reference_base=base, part=drivers.for_chip(rep.chip_id).part)
    doc = capabilities.from_reproduction(rep, image, signal=sig, base=base)
    problems = capabilities.verify(doc)
    if problems:
        raise Refusal(RefusalCode.PROOF_FAILED, "capabilities", {"problems": problems}, not_done="nothing was written")
    out_dir.mkdir(parents=True, exist_ok=False)
    with open(out_dir / "capabilities.json", "xb") as f:
        f.write(capabilities.dumps(doc).encode())
    print(f"wrote {out_dir / 'capabilities.json'} (no image was written)")
    return 0


def cmd_fingerprint(args) -> int:
    """Print or classify with a manifest's fingerprint plan (safety-gates-r3-03).

    The manifest must verify (self-hash, schema, blockers) and the embedded
    plan's SHA-256 must equal the manifest's recorded fingerprint SHA-256.
    ``--classify`` additionally needs ``--base`` and ``--image``: their hashes
    must be the manifest's input and output, and the plan must still cover
    every changed payload byte (``fingerprint.covers``) before any reply is
    classified. Offline only: RESULT.json comes from a separate session.
    """
    from whip.fwadapter import fingerprint as fp
    from whip.fwadapter import manifest as manifest_mod
    from whip.fwadapter.contracts import Refusal, RefusalCode
    doc = json.loads(Path(args.manifest).read_text())
    problems = manifest_mod.verify(doc)
    if problems:
        raise Refusal(RefusalCode.PROOF_FAILED, "fingerprint", {"manifest": problems},
                      not_done="nothing was printed or classified")
    if args.bind:
        return _fingerprint_bind(args, doc)
    if args.installed:
        raise SystemExit("--installed is used with --bind")
    plan = fp.from_json(doc["fingerprint"]["plan"])
    if plan.sha256() != doc["fingerprint"].get("sha256"):
        raise Refusal(RefusalCode.PROOF_FAILED, "fingerprint",
                      {"reason": "embedded plan differs from the manifest's fingerprint sha256"},
                      not_done="nothing was printed or classified")
    if not args.classify:
        print(fp.dumps(plan))
        return 0
    if not args.base or not args.image:
        raise Refusal(RefusalCode.PROOF_FAILED, "fingerprint",
                      {"reason": "--classify needs --base and --image to re-derive coverage"},
                      not_done="nothing was classified")
    import whip.fwadapter as fa
    base, image = _read(args.base), _read(args.image)
    if hashlib.sha256(image).hexdigest() != doc["output"]["sha256"] \
            or hashlib.sha256(base).hexdigest() != doc["input"]["identity"]["file_sha256"]:
        raise Refusal(RefusalCode.PROOF_FAILED, "fingerprint",
                      {"reason": "--base/--image are not the manifest's input and output"},
                      not_done="nothing was classified")
    ok, detail = fp.covers(plan, base, image, fa.locate(base))
    if not ok:
        raise Refusal(RefusalCode.PROOF_FAILED, "fingerprint", {"reason": "plan does not cover the build",
                                                                 **detail},
                      not_done="nothing was classified")
    print(fp.classify(plan, load_result(args.classify, plan)))
    return 0


def _fingerprint_bind(args, doc) -> int:
    """``fingerprint --bind``: re-plan the manifest's build from ``--base``,
    require ``materialise == --image``, then write the pre- and post-flash plans
    bound to the ring of RING.json (phase 2 V-1). Offline; nothing is read
    from any ring."""
    from whip.fwadapter import pipeline
    from whip.fwadapter.contracts import Refusal, RefusalCode
    if args.classify:
        raise SystemExit("--bind and --classify are separate steps")
    if not (args.base and args.image and args.out):
        raise SystemExit("--bind needs --base, --image and --out")
    base, image = _read(args.base), _read(args.image)
    if hashlib.sha256(image).hexdigest() != doc["output"]["sha256"] \
            or hashlib.sha256(base).hexdigest() != doc["input"]["identity"]["file_sha256"]:
        raise Refusal(RefusalCode.PROOF_FAILED, "fingerprint.bind",
                      {"reason": "--base/--image are not the manifest's input and output"},
                      not_done="nothing was bound or written")
    plan_ = pipeline.replan(base, image, doc, stage="fingerprint.bind")
    installed = _read(args.installed) if args.installed else None
    pre, post = pipeline.bind_fingerprints(plan_, image, _ring_json(args.bind), installed=installed)
    written = pipeline.write_bound_fingerprints(Path(args.out), pre, post)
    print(json.dumps({"bound_fingerprints": _bound_summary(pre, post),
                      "files": {k: str(v) for k, v in written.items()},
                      "image_sha256": doc["output"]["sha256"]}, indent=1))
    return 0


def cmd_selftest(args) -> int:
    from whip.fwadapter import sigdsl, signatures
    from whip.fwadapter.contracts import REVOKED_SHA256, Refusal
    from whip.fwadapter.locate import locate
    for path in sorted((REPO / "firmware").glob("*.bin")):
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() in REVOKED_SHA256:
            print(f"{path.name}: revoked (hashed only)")
            continue
        census = []
        for name, a in signatures.ANCHORS.items():
            sig = sigdsl.compile(a.text, align=a.align)
            hits = sigdsl.search(data, sig)
            m = sigdsl.margin(data, sig, hits[0]) if len(hits) == 1 else None
            census.append(f"{name}={len(hits)}/{m}")
        try:
            locate(data)
            status = "located"
        except Refusal as exc:
            status = exc.code.value
        print(f"{path.name}: {status}\n  " + " ".join(census))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="probe.fwadapter", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("identify"); s.add_argument("image"); s.set_defaults(fn=cmd_identify)
    s = sub.add_parser("locate"); s.add_argument("image"); s.add_argument("--explain", action="store_true")
    s.add_argument("--json"); s.set_defaults(fn=cmd_locate)
    for name, fn in (("plan", cmd_plan), ("build", cmd_build)):
        s = sub.add_parser(name)
        s.add_argument("image")
        s.add_argument("--recipe", default="auto")
        s.add_argument("--placement", default="x48-branch", choices=("x48-branch", "fee7-db"))
        g = s.add_mutually_exclusive_group(required=True)
        g.add_argument("--attestation", nargs=2, metavar=("PLAN.json", "RESULT.json"),
                       help="the executed chip-ID read plan and its read-plan result.json")
        g.add_argument("--assume-chip-id")
        s.add_argument("--stamp", required=True,
                       help="none | release:N.NN.NN_[,date:DDDDDD][,nowrapper] | date:DDDDDD[,nowrapper]")
        if name == "plan":
            s.add_argument("--explain-tier", action="store_true",
                           help="each tier reason (or the refusal) with the human decision that would clear it")
        if name == "build":
            s.add_argument("--out")
            s.add_argument("--ring", help="RING.json: bind the manifest and both fingerprint plans to this ring")
            s.add_argument("--installed", help="the image the ring runs now (pre-flash expectations; needs --ring)")
            s.add_argument("--rollback", help="rollback container file pinned by the manifest")
            s.add_argument("--rollback-auth", choices=("header-sha256", "dual-read", "input-container"))
        s.set_defaults(fn=fn)
    s = sub.add_parser("prove"); s.add_argument("image"); s.add_argument("--base", required=True)
    s.add_argument("--manifest", required=True); s.set_defaults(fn=cmd_prove)
    s = sub.add_parser("reproduce")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--all", action="store_true", help="every oracle row (unchanged: 12 rows)")
    g.add_argument("--features", action="store_true", help="every feature-path reproduction")
    s.set_defaults(fn=cmd_reproduce)
    s = sub.add_parser("matrix"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_matrix)
    s = sub.add_parser("signal"); s.add_argument("image"); s.add_argument("--base", required=True)
    s.add_argument("--part", required=True, choices=("STK8321", "LIS2DW12")); s.set_defaults(fn=cmd_signal)
    s = sub.add_parser("capabilities")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--verify", metavar="CAPABILITIES.json")
    g.add_argument("--reproduction", metavar="ROW_ID", help="write capabilities.json of a feature-path reproduction")
    s.add_argument("--manifest", help="with --verify: cross-check against this build manifest")
    s.add_argument("--out", help="with --reproduction: NEW directory (exclusive create; never firmware/data/ios)")
    s.set_defaults(fn=cmd_capabilities)
    s = sub.add_parser("fingerprint"); s.add_argument("--manifest", required=True); s.add_argument("--classify")
    s.add_argument("--base"); s.add_argument("--image")
    s.add_argument("--bind", metavar="RING.json", help="write fingerprint-bound-pre/-post.json for this ring")
    s.add_argument("--installed", help="with --bind: the image the ring runs now")
    s.add_argument("--out", help="with --bind: directory for the two bound plans (exclusive create)")
    s.set_defaults(fn=cmd_fingerprint)
    s = sub.add_parser("selftest"); s.set_defaults(fn=cmd_selftest)
    args = ap.parse_args(argv)
    from whip.fwadapter.contracts import Refusal
    try:
        code = args.fn(args)
    except Refusal as exc:
        print(f"REFUSED {exc.code.value} at {exc.stage}: {exc.detail}; not done: {exc.not_done}", file=sys.stderr)
        code = 2
    print(NOTICE)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
