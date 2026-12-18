"""Capability manifest for the iOS app (docs/UNIFIED_ADAPTER_PHASE2.md 4.9, section 9).

One self-hashed JSON document per image the adapter built or reproduced,
validated by ``schemas/capabilities.v1.json``. It says what the image CLAIMS
(25 Hz Gesture stream, sensor range, whether the host must send the 3B hold,
lease, rollback, fingerprint) and what it does NOT (HID is not ported;
``physically_validated`` is always false; ``flash_blockers`` is never empty).
Every statement is derived from the build manifest, the plan or the
signal-contract report; nothing is read from a ring.

``gesture_stream.supported`` means the A1 04 raw stream still carries the
subtype-3 accelerometer frame. ``health_default`` means the unified
Health-default / temporary-Gesture design is present in the image (a gesture
feature was selected). Neither is a measurement. ``rate_hz_claim`` is 25 only when the raw period immediate is 4:
the 25 Hz delivered rate is a measurement on the RT02CR 3.12.00/07 lineage
(imm * 10 ms), not derived from the instruction. No offsets, no I/O, no BLE.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping

from whip.fwadapter import container, manifest as manifest_mod, thumb
from whip.fwadapter.contracts import canonical_sha256
from whip.fwadapter.signal_contract import COUNTS_PER_G_CONTRACT, HOLD_FREE_MEASURED, HOLD_PROOFS, SignalReport

SCHEMA = "whip.fwadapter.capabilities.v1"
SCHEMA_FILE = Path(__file__).resolve().parent / "schemas" / "capabilities.v1.json"
RATE_BASIS = ("imm*10 ms measured on the RT02CR 3.12.00/07 lineage (and 25.1 Hz on D507 3.12.91 with the host "
              "3B hold); not derived from the instruction")
GESTURE_FEATURES = frozenset({"gesture_core", "stk_core", "lis_gesture_session", "lis_gesture_session_odr100"})
UNBOUND_RING = "UNBOUND"
NOT_VALIDATED_REPRODUCTION = "archived image reproduced offline; this adapter issues no flash approval"
AXIS_MAP = {"rt02cr": "rt02cr", "rt12col": "rt12col"}


def _streamed(sitemap, image: bytes) -> list[int]:
    """A1 subtypes whose notify call is still a BL in ``image`` (a NOP stops that stream)."""
    out = []
    for slot, sub, _ in sitemap.notify_calls:
        if sub is not None and thumb.is_32bit(thumb.hw(image, slot)) and thumb.bl_target(image, slot) is not None:
            out.append(sub)
    return sorted(out)


def _hold_basis(part: str, hold: bool, proofs_passed=(), image_sha256: str | None = None) -> str:
    if not hold:
        return (f"E-IDLE-HOLD and E-GESTURE passed on this image (emulated) and a hardware measurement "
                f"without the hold is recorded: {HOLD_FREE_MEASURED.get(image_sha256, '?')}")
    if part == "STK8321":
        if HOLD_PROOFS <= set(proofs_passed):
            # d507-candidate-01: emulation alone never drops the hold.
            return ("E-IDLE-HOLD and E-GESTURE passed in emulation only; no hardware measurement of a still "
                    "ring without the 3B hold is recorded for this image (D507 3.12.91 froze without it), "
                    "so the host keeps sending the volatile 3B hold")
        return ("no passed E-IDLE-HOLD and E-GESTURE proofs for this image: the idle guard is absent or "
                "unproven, so the host sends the volatile 3B hold (D507 3.12.91/92 froze without it)")
    return "the sensor driver's runtime keeps the host 3B hold"


def _common(*, image: bytes, base: bytes, ident, base_ident, tier, blockers, manifest_sha, features, part,
            chip_id, chip_source, runtime, sitemap, signal: SignalReport, proofs_passed, fingerprint,
            rollback, gates, expected_dis) -> dict:
    dry = container.dfu_dry_run(image)
    unified = bool(GESTURE_FEATURES & set(features))
    streamed = _streamed(sitemap, image)
    rate = 25 if signal.raw_period_immediate == 4 else None
    hold = signal.host_hold_required
    rr = signal.range_register
    doc = {
        "schema": SCHEMA,
        "physically_validated": False,
        "tier": tier,
        "flash_blockers": list(blockers),
        "manifest_sha256": manifest_sha,
        "image": {"sha256": ident.file_sha256, "payload_sha256": ident.payload_sha256, "size": len(image),
                  "dfu_init_type": dry["init_type"], "family": ident.family, "hardware": ident.hardware,
                  "wrapper_firmware": ident.wrapper_firmware, "expected_post_flash_dis": expected_dis,
                  "chunks": dry["chunks"]},
        "base": {"sha256": base_ident.file_sha256, "dis_firmware": base_ident.dis_firmware,
                 "ledger_row": base_ident.ledger_row, "sha_scheme": container.sha_scheme(base)},
        "features": list(features),
        "driver": {"part": part, "chip_id": chip_id, "chip_id_source": chip_source},
        "gesture_stream": {"supported": 3 in streamed, "enter": "A1 04", "exit": ["A1 05", "A1 02"],
                           "charging_refusal": "A1 FF", "raw_period_immediate": signal.raw_period_immediate,
                           "rate_hz_claim": rate, "rate_basis": RATE_BASIS,
                           "a1_subtypes_streamed": streamed},
        "signal": {"axis_map": AXIS_MAP[ident.family], "counts_per_g": COUNTS_PER_G_CONTRACT,
                   "full_scale_g": signal.full_scale_g,
                   "range_register": None if rr is None else {"register": hex(rr[0]), "value": hex(rr[1])},
                   "frame_builder_unchanged": bool(signal.frame_unchanged and signal.sample_getter_unchanged),
                   "problems": list(signal.problems)},
        "motion_hold": {"host_3b_hold_required": hold, "basis": _hold_basis(part, hold, proofs_passed, ident.file_sha256)},
        "lease": {"seconds": int(runtime.get("lease_s", 0)), "renewal": runtime.get("lease_renewal")},
        "health_default": unified,
        "hid": {"status": "not ported", "version": 0},
        "fingerprint": fingerprint,
        "rollback": rollback,
        "proofs_passed": sorted(proofs_passed),
        "open_physical_gates": list(gates),
    }
    return _seal(doc)


def _seal(doc: dict) -> dict:
    doc = json.loads(json.dumps(doc, sort_keys=True))
    doc.pop("capabilities_sha256", None)
    doc["capabilities_sha256"] = canonical_sha256(doc)
    return doc


def from_result(result, *, signal: SignalReport) -> dict:
    """The capability document of a ``BuildResult`` (any tier; the tier is recorded, not raised)."""
    from whip.fwadapter.identify import identify
    man, plan = result.manifest, result.plan
    facts = plan.facts
    passed = [p["id"] for p in man["proofs"]["results"] if p.get("passed") is True]
    fp = man["fingerprint"]
    ring = ((fp.get("plan") or {}).get("ring") or {}).get("address")
    rb = man.get("rollback") or {}
    return _common(
        image=result.image, base=result.base, ident=identify(result.image), base_ident=plan.identity,
        tier=man["tier"], blockers=man["flash_blockers"], manifest_sha=man["manifest_sha256"],
        features=facts["features"], part=facts["driver_part"], chip_id=facts["chip_id"],
        chip_source=facts["chip_id_source"], runtime=facts.get("runtime_contract") or {},
        sitemap=plan.sitemap, signal=signal, proofs_passed=passed,
        fingerprint={"reads": fp["reads"], "bytes": fp["bytes"], "plan_sha256": fp["sha256"],
                     "ring_bound": ring not in (None, UNBOUND_RING)},
        rollback={"sha256": rb.get("sha256"), "auth": rb.get("auth"),
                  "content_authenticated": bool(rb.get("content_authenticated", False))},
        gates=man["open_physical_gates"], expected_dis=man["expected_post_flash_dis"])


def from_reproduction(rep, image: bytes, *, signal: SignalReport, base: bytes | None = None) -> dict:
    """The capability document of an archived image a ``FeatureReproduction`` reproduces.

    Tier is REPRODUCTION_ONLY, ``manifest_sha256`` is null (no build manifest)
    and no emulated proof is claimed. The base is read from the row's archived
    file unless given.
    """
    from whip.fwadapter import drivers, recipes
    from whip.fwadapter.identify import identify
    from whip.fwadapter.locate import locate
    from whip.fwadapter.registry import Ledger
    if base is None:
        base = (recipes.REPO_ROOT / rep.base_file).read_bytes()
    prof = recipes.RECIPES[rep.profile]
    base_ident = identify(base)
    ident = identify(image)
    row = Ledger.load_default().lookup(file_sha256=base_ident.file_sha256, payload_sha256=base_ident.payload_sha256)
    acq = (row or {}).get("acquisition_auth")
    rollback = {"sha256": base_ident.file_sha256, "auth": "ledger", "content_authenticated": acq != "dual-read"}
    driver = drivers.for_chip(rep.chip_id)
    return _common(
        image=image, base=base, ident=ident, base_ident=base_ident, tier="REPRODUCTION_ONLY",
        blockers=[NOT_VALIDATED_REPRODUCTION], manifest_sha=None, features=list(prof.features or prof.stages),
        part=driver.part, chip_id=rep.chip_id, chip_source="assumed", runtime=prof.runtime_contract,
        sitemap=locate(base, identity=base_ident), signal=signal, proofs_passed=[],
        fingerprint={"reads": 0, "bytes": 0, "plan_sha256": None, "ring_bound": False}, rollback=rollback,
        gates=manifest_mod.OPEN_PHYSICAL_GATES, expected_dis=ident.dis_firmware)


def schema() -> dict:
    return json.loads(SCHEMA_FILE.read_text())


def verify(doc: Mapping, *, manifest: Mapping | None = None) -> list[str]:
    """Schema, self-hash and invariants; ``manifest`` (the build manifest) adds cross-checks."""
    problems: list[str] = []
    try:
        import jsonschema
    except ImportError:                                       # pragma: no cover - dev dependency
        return ["jsonschema is not installed: the schema cannot be checked"]
    validator = jsonschema.Draft202012Validator(schema())
    problems += [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                 for e in sorted(validator.iter_errors(dict(doc)), key=lambda e: list(map(str, e.absolute_path)))]
    body = dict(doc)
    claimed = body.pop("capabilities_sha256", None)
    if claimed != canonical_sha256(body):
        problems.append("capabilities self-hash mismatch")
    if problems:
        return problems
    if doc["physically_validated"] is not False:
        problems.append("physically_validated must be false")
    if not doc["flash_blockers"]:
        problems.append("flash_blockers must not be empty")
    gs = doc["gesture_stream"]
    if gs["rate_hz_claim"] == 25 and gs["raw_period_immediate"] != 4:
        problems.append("rate_hz_claim is 25 but the raw period immediate is not 4")
    if gs["rate_hz_claim"] is None and gs["raw_period_immediate"] == 4:
        problems.append("raw period immediate is 4 but no rate claim is made")
    if not doc["motion_hold"]["host_3b_hold_required"] and not HOLD_PROOFS <= set(doc["proofs_passed"]):
        problems.append("host_3b_hold_required is false without passed E-IDLE-HOLD and E-GESTURE")
    if not doc["motion_hold"]["host_3b_hold_required"] and doc["image"]["sha256"] not in HOLD_FREE_MEASURED:
        problems.append("host_3b_hold_required is false without a recorded hardware measurement (HOLD_FREE_MEASURED)")
    if doc["lease"]["seconds"] not in (0, 10):
        problems.append("lease.seconds must be 0 or 10")
    if doc["tier"] == "OFFLINE_PROVEN" and doc["manifest_sha256"] is None:
        problems.append("OFFLINE_PROVEN needs a build manifest")
    if doc["gesture_stream"]["supported"] != (3 in doc["gesture_stream"]["a1_subtypes_streamed"]):
        problems.append("gesture_stream.supported must mean the subtype-3 (accelerometer) frame is streamed")
    if manifest is not None:
        if manifest_mod.verify(manifest):
            problems.append("the given manifest does not verify")
        if doc["manifest_sha256"] != manifest.get("manifest_sha256"):
            problems.append("manifest_sha256 differs from the manifest")
        if doc["tier"] != manifest.get("tier"):
            problems.append("tier differs from the manifest")
        if doc["image"]["sha256"] != manifest["output"]["sha256"]:
            problems.append("image sha256 differs from the manifest output")
        if list(doc["flash_blockers"]) != list(manifest["flash_blockers"]):
            problems.append("flash_blockers differ from the manifest")
        listed = {p["id"] for p in manifest["proofs"]["results"] if p.get("passed") is True}
        if set(doc["proofs_passed"]) != listed:
            problems.append("proofs_passed differs from the manifest")
    return problems


def dumps(doc: Mapping) -> str:
    return json.dumps(doc, sort_keys=True, indent=1) + "\n"

