"""Adapter pipeline P0..P14 (design 6.8).

``plan`` (P0..P7) and ``build`` (P8..P13) run entirely in memory; ``emit`` (P14)
is the only function that writes, and only an ``OFFLINE_PROVEN`` result, with
exclusive create, outside ``firmware/``, ``data/`` and ``ios/``. Nothing here
imports a BLE stack, opens a connection or flashes anything.

Tiers (ceiling decided at plan time, final tier after every proof):

* ``REPRODUCTION_ONLY``: ``fee7-db`` placement or a reproduction recipe.
* ``ANALYSIS_ONLY``: base not a reviewed ledger row, or a reviewed row with no
  ``sitemap_digest`` (LOCATE_REGRESSION fails closed); chip ID assumed (an
  attestation counts only with its executed read plan and result); template
  not admitted; RT02CR ``x48-branch`` without the row's recorded placement
  approval (decision 12.1); the post-flash DIS identity equal to the base's
  (``VersionStamp.none()``); emulated proofs from a non-default runner; output
  in ``DO_NOT_FLASH``. A stamp equal to another ledger build's version refuses.
* ``OFFLINE_PROVEN``: none of the above, every static and emulated proof passed,
  every mutant killed and every applicable static proof shown to kill one,
  deterministic in a fresh process. ``emit`` re-checks the self-hashed
  manifest (tier, default runner, attested chip from a non-simulated session,
  no tier reasons) and writes only a result ``build`` issued in this process.

``physically_validated`` is always false. Proofs show what application code
asks for on three known code maps, not what a ring does.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import weakref
from pathlib import Path
from typing import Mapping

from whip.fwadapter import (
    container, drivers, features, fingerprint as fp_mod, helpers, manifest as manifest_mod, mutation, paths,
    proofs_static, recipes, signatures,
)
from whip.fwadapter.identify import identify as _identify
from whip.fwadapter.locate import _Ctx as _LocateCtx
from whip.fwadapter.locate import locate as _locate
from whip.fwadapter.locate import locate_report as _locate_report
from whip.fwadapter.locate import sitemap_json as _sitemap_json
from whip.fwadapter.contracts import (
    NESTED_HEADER_SIZE, NOT_READY_BIT, PAYLOAD_START, REQUIRED_EMU_PROOFS, EmuContext, ProofResult, ReadPlan, Refusal, RefusalCode,
    RingIdentity, SensorAttestation, canonical_sha256,
)
from whip.fwadapter.plan import BuildPlan, BuildResult, VersionStamp, apply, check_edits, stamp_edits, stamped_version
from whip.fwadapter.recipes import oracle
from whip.fwadapter.registry import DO_NOT_FLASH, RESERVED_DIS, Ledger, family_for_hardware

R = RefusalCode
ADAPTER_VERSION = "0.1.0"
TIER_ORDER = ("REPRODUCTION_ONLY", "ANALYSIS_ONLY", "OFFLINE_PROVEN")
FORBIDDEN_ROOTS = ("firmware", "data", "ios")
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT_ROOT = REPO_ROOT / "build" / "adapter"
DEFAULT_RUNNER = "whip.fwadapter.emu:run_required"
UNBOUND_RING = "UNBOUND"


def _min_tier(a: str, b: str) -> str:
    return a if TIER_ORDER.index(a) < TIER_ORDER.index(b) else b


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------- plan --
def plan(data: bytes, *, recipe: str = "auto", placement: str = "x48-branch",
         attestation: SensorAttestation | None = None, assume_chip_id: int | None = None,
         stamp: VersionStamp | None = None, ledger: Ledger | None = None,
         template: str | None = None, attestation_evidence=None) -> BuildPlan:
    """P0..P7: identify, locate, protect, bind facts, select recipe, emit edits.

    ``attestation`` must come with ``attestation_evidence=(ReadPlan, ReadResult)``:
    the executed chip-ID read plan and its result. P4 re-derives the
    attestation from them (plan hash, both passes, confirmed disconnect, chip
    ID in the accepted set) and recomputes the chip-ID address from THIS
    image's code; a hand-written ``SensorAttestation`` alone is refused.
    """
    if stamp is None:
        raise Refusal(R.STAMP_UNDECIDED, "P5", {"reason": "every forward build needs an explicit VersionStamp"})
    ledger = ledger or Ledger.load_default()
    file_sha = _sha(data)
    payload_sha = _sha(data[PAYLOAD_START:])
    if ledger.is_denied(file_sha) or ledger.is_denied(payload_sha):                  # P0
        raise Refusal(R.DENY_REVOKED, "P0", {"file_sha256": file_sha, "payload_sha256": payload_sha},
                      not_done="the image was hashed only; nothing was parsed, built or written")
    ident = _identify(data, ledger=ledger)                              # P1
    sm = _locate(data, identity=ident)                                    # P2
    row = ledger.lookup(file_sha256=ident.file_sha256, payload_sha256=ident.payload_sha256)
    if row and row.get("kind") == "derived" and not row.get("base_eligible"):
        # regression-and-safety-04: an archived derived image (e.g. D507 3.12.91 /
        # 3.12.92, whose rate-only / upstream-notify edits locate like an accepted
        # base form) is refused as a base, not merely capped. Plan on its base.
        raise Refusal(R.ALREADY_PATCHED, "P2", {"row": row.get("id"), "kind": "derived",
                                                 "reason": "the image is a derived (already patched), "
                                                           "non-base-eligible ledger row; plan on its base"})
    if row and row.get("sitemap_digest") and row["sitemap_digest"] != sm.digest:
        raise Refusal(R.LOCATE_REGRESSION, "P2", {"row": row.get("id"), "ledger": row["sitemap_digest"],
                                                   "located": sm.digest})
    # P3: the protected set is part of the SiteMap (PROTECT_UNLOCATED refuses in locate).
    facts: dict = {"layout": sm.layout}                                             # P4
    if attestation is not None:
        _check_attestation(data, ident, sm, attestation, attestation_evidence, ledger)
        from whip.fwadapter import acquire
        facts.update(chip_id=attestation.chip_id, chip_id_source="attested",
                     attestation_plan_sha256=attestation.plan_sha256,
                     # which build the ring ran when the chip ID was read (the base itself, or
                     # a ledgered derived build of it: attest.installed_derived_build)
                     attested_on={"dis_firmware": attestation.ring.dis_firmware,
                                  "installed_build": None if attestation.installed_build is None
                                  else list(attestation.installed_build)},
                     attestation_session="simulated" if acquire.result_simulated(attestation_evidence[1])
                     else "device-or-replayed-transcript")
    elif assume_chip_id is not None:
        facts.update(chip_id=int(assume_chip_id), chip_id_source="assumed")
    else:
        raise Refusal(R.ATTESTATION_MISSING, "P4", {"reason": "no SensorAttestation and no assume_chip_id"})
    driver = drivers.for_chip(facts["chip_id"])                                     # P5
    rec = recipes.select(recipe, sm.layout, facts["chip_id"])
    if rec.stages and placement not in ("x48-branch", "fee7-db"):
        raise Refusal(R.RECIPE_NONE, "P5", {"placement": placement})
    if rec.stamp is not None and stamp != rec.stamp:
        raise Refusal(R.STAMP_UNDECIDED, "P5", {"reason": f"profile {rec.name} is fixed to one stamp",
                                                "profile_stamp": rec.stamp.as_json(), "given": stamp.as_json()})
    tname = template or recipes.default_template(rec, sm.layout, driver)
    tpl, meta = (helpers.load(tname) if tname else (None, {}))
    c = _LocateCtx(data)      # CodeMap/RAM range for boundary and slot checks (same bytes)
    driver_sites = drivers.locate_driver(driver, data, sm, c.cm)
    # regression-and-safety-02: the driver's located symbols get the same
    # regression pin as the SiteMap. A ledger ``driver_sites_digest`` (part ->
    # digest) that disagrees refuses; a reviewed base-eligible row without one
    # is capped below (fails closed).
    pinned_driver = ((row or {}).get("driver_sites_digest") or {}).get(driver.part)
    if driver_sites is not None and pinned_driver and pinned_driver != driver_sites.digest:
        raise Refusal(R.LOCATE_REGRESSION, "P5", {"row": (row or {}).get("id"), "part": driver.part,
                                                   "ledger": pinned_driver, "located": driver_sites.digest})
    ctx = recipes.RecipeContext(data=data, sitemap=sm, identity=ident, facts=facts, placement=placement,
                                template=tpl, cm=c.cm, ram_range=c.ram_range, driver=driver,
                                driver_sites=driver_sites)
    feature_names = tuple(rec.features or rec.stages)
    # regression-and-safety-03: a driver is chosen by chip ID, but a profile that
    # USES it (driver hooks, a required part, or a helper template) plans only on
    # a hardware family whose documented accelerometer parts include that part --
    # the rule the feature x family matrix states. Part-neutral profiles (rate25)
    # do not consult the driver and are unaffected.
    uses_driver = rec.needs_template or tname is not None or any(
        features.get(n).uses_driver_hooks or features.get(n).requires_parts for n in feature_names)
    if uses_driver:
        from whip.fwadapter import families as _families
        fam_row = _families.row(ident.hardware)
        if fam_row is None or driver.part not in fam_row.accel_parts:
            raise Refusal(R.RECIPE_NONE, "P5", {"part": driver.part, "chip_id": hex(facts["chip_id"]),
                                                "hardware": ident.hardware, "profile": rec.name,
                                                "documented_parts": list(fam_row.accel_parts) if fam_row else [],
                                                "reason": "the image's hardware family does not document "
                                                          "this sensor part"})
    out = features.run(feature_names, ctx)                                          # P6
    edits, exports, bl_targets = list(out.edits), dict(out.exports), dict(out.bl_targets)
    carve_kinds, notes = set(out.carve_kinds), list(out.notes)
    required_emu = features.required_emu_proofs(feature_names, driver, rec.emu_key)
    unrun = features.unrun_roles(feature_names, edits, (row or {}).get("id"))     # d507-candidate-02
    edits += list(stamp_edits(data, sm, stamp))
    check_edits(data, sm, edits, cm=c.cm, carve_kinds=frozenset(carve_kinds))       # P7
    host = None
    if rec.needs_template:
        from whip.fwadapter.recipes import stk_core
        lo, hi, _ = stk_core.host_region(ctx)
        host = (lo, hi)
    # Tier ceiling.
    ceiling, reasons = "OFFLINE_PROVEN", []
    if placement == "fee7-db" and rec.needs_template:
        ceiling = _min_tier(ceiling, "REPRODUCTION_ONLY")
        reasons.append("fee7-db placement is reproduction-only")
    if rec.reproduction_only:
        ceiling = _min_tier(ceiling, "REPRODUCTION_ONLY")
        reasons.append(f"recipe {rec.name} is reproduction-only")
    if not set(required_emu) & UNIFIED_BEHAVIOUR_PROOFS:
        # safety-gates-r3-01: a recipe whose required emulation carries no
        # freshness/gesture proof (e.g. bare ``rate25``: no optical gate, idle
        # guard, wake hold or disconnect cleanup) is not the unified runtime
        # its contract names; it can never be OFFLINE_PROVEN.
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append(f"recipe {rec.name} carries no freshness/gesture proof "
                       f"({'/'.join(sorted(UNIFIED_BEHAVIOUR_PROOFS))})")
    if not stamp.is_none() and not stamp.wrapper:
        # safety-gates-r3-02: a forward stamp without the wrapper leaves the
        # file's wrapper firmware string naming the BASE before flashing.
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append("version stamp without wrapper=True: the file's wrapper string names the base")
    # A reviewed row may record a human decision to run named never-ran edits as a
    # device trial (``accepted_unmeasured_roles``: role -> decision). They stop
    # capping the tier, and the decision is carried into the manifest notes.
    accepted = ((row or {}).get("accepted_unmeasured_roles") or {}) if Ledger.is_reviewed(row) else {}
    for role in [r for r in unrun if r in accepted]:
        notes.append(f"edit {role} never physically ran on this base's code; run as a device trial: "
                     f"{accepted[role]}")
    unrun = tuple(r for r in unrun if r not in accepted)
    if unrun:
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append(f"edits never physically ran on this base's code ({(row or {}).get('id') or 'unledgered'}): "
                       f"{', '.join(unrun)}")
    if facts["chip_id_source"] != "attested":
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append("chip ID assumed, not attested")
    if not Ledger.is_reviewed(row) or not (row or {}).get("base_eligible"):
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append("base is not a human-reviewed, base-eligible ledger row")
    elif not row.get("sitemap_digest"):
        # LOCATE_REGRESSION cannot be checked without a recorded digest: a
        # reviewed row that lacks one fails CLOSED (tier), never open.
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append("reviewed ledger row has no sitemap_digest; LOCATE_REGRESSION cannot be checked")
    elif driver_sites is not None and not pinned_driver:
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append(f"reviewed ledger row has no driver_sites_digest for {driver.part}; "
                       f"driver LOCATE_REGRESSION cannot be checked")
    fam = family_for_hardware(ident.hardware)
    post_dis = expected_post_flash_dis(ident, stamp, fam.dis_prefix)
    known = {f"{fam.dis_prefix}{r.get('embedded_version')}": r.get("id") for r in ledger.rows
             if r.get("family") == ident.family and r.get("embedded_version")}
    # Revoked and otherwise reserved identities can never be ledger rows
    # (safety-gates-r2-stamp): a forward build must not take their DIS string.
    reserved = RESERVED_DIS.get(ident.family, {})
    if post_dis in reserved and post_dis != ident.dis_firmware:
        raise Refusal(R.STAMP_UNDECIDED, "P5", {"reason": "the stamp takes a reserved (revoked or app-recognised) "
                                                          "DIS identity", "stamped": post_dis,
                                                "reserved_for": reserved[post_dis]})
    if post_dis == ident.dis_firmware:
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append(f"version identity {post_dis} equals the base: a flashed ring could not be told apart")
    if post_dis in known and post_dis != ident.dis_firmware:
        if not rec.reproduction_only:
            raise Refusal(R.STAMP_UNDECIDED, "P5", {"reason": "the stamp impersonates a known image",
                                                    "stamped": post_dis, "ledger_row": known[post_dis]})
        notes.append(f"reproduction carries the version identity of ledger row {known[post_dis]}")
    if tpl is not None and not meta.get("admitted"):
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append(f"template {tpl.name} not admitted")
    if (rec.needs_template and placement == "x48-branch" and ident.family == "rt02cr"
            and "x48-branch" not in ((row or {}).get("approved_placements") or [])):
        ceiling = _min_tier(ceiling, "ANALYSIS_ONLY")
        reasons.append("x48-branch placement on RT02CR not approved for this row (decision 12.1)")
    if placement == "fee7-db" and "fee7_call" in {e.role for e in edits}:
        notes.extend(FEE7_DB_HAZARDS)
    on = facts.get("attested_on") or {}
    if on.get("installed_build"):
        notes.append(f"chip ID attested on a ring running {on['dis_firmware']} (ledgered derived build "
                     f"{on['installed_build'][0]} of this base), not on the base itself")
    facts.update(recipe=rec.name, stages=list(rec.stages), emu_key=rec.emu_key, notes=notes,
                 bl_targets=bl_targets, host=host, template_admitted=bool(meta.get("admitted")),
                 runtime_contract=dict(rec.runtime_contract), ledger_row=(row or {}).get("id"),
                 expected_post_flash_dis=post_dis, driver_part=driver.part,
                 driver_sites_digest=None if driver_sites is None else driver_sites.digest,
                 driver_symbols=dict(driver_sites.symbols) if driver_sites is not None else {},
                 features=list(feature_names), required_emu=list(required_emu))
    return BuildPlan(identity=ident, sitemap=sm, recipe=rec.name, placement=placement,
                     template=tname, edits=tuple(edits), facts=facts, tier_ceiling=ceiling,
                     stamp=stamp, helper_exports=dict(exports), carve_kinds=frozenset(carve_kinds),
                     tier_reasons=tuple(reasons), base=data)


# Emulated proofs that exercise the unified behaviour (fresh motion, optical
# gate, idle guard/wake hold, LIS2DW12 lease) rather than only startup, A1 and
# CD (safety-gates-r3-01).
UNIFIED_BEHAVIOUR_PROOFS = frozenset({"E-GESTURE", "E-HOOK-EQUIV", "E-LIS"})


# Known hazards of the reproduction-only fee7-db shape (boot-services-r1-01):
# the same 4-of-5 registration shape as the revoked image's defect class.
FEE7_DB_HAZARDS = (
    "fee7-db: service setup still declares server_init(5) but only four services are added; "
    "the upper stack's tolerance of that is unproven",
    "fee7-db: services registered after FEE7 are renumbered (HID's assigned service ID shifts)",
    "fee7-db: FEE7 is still advertised in the 16-bit service UUID list",
)


def expected_post_flash_dis(ident, stamp: VersionStamp, prefix: str) -> str:
    """The DIS firmware string a ring reports after this build is installed.

    The DIS string comes from the embedded version record; a stamp replaces
    its release and/or date, ``VersionStamp.none()`` keeps the base's.
    """
    release = stamp.release if stamp.release is not None else ident.embedded_release
    date = stamp.date if stamp.date is not None else ident.embedded_date
    return f"{prefix}{release}{date}"


def _check_attestation(data: bytes, ident, sm, attestation: SensorAttestation, evidence, ledger=None) -> None:
    """P4: the attestation must be re-derivable from an executed read plan and result."""
    from whip.fwadapter import attest

    def refuse(reason: str, **extra):
        raise Refusal(R.ATTESTATION_MISMATCH, "P4", {"reason": reason, **extra})

    if evidence is None:
        refuse("attestation without its executed chip-ID ReadPlan and ReadResult")
    plan_, result = evidence
    from whip.fwadapter import acquire
    if not acquire.result_verified(result):
        # acquisition-safety-r2-03: the result must come from a session this
        # process ran (execute_read_plan + finish_session) or whose transcript
        # it replayed (acquire.load_read_result), never from bare JSON fields.
        refuse("the read result is not bound to a verified session transcript")
    if attestation.base_payload_sha256 != ident.payload_sha256:
        refuse("attestation is for another payload")
    if attestation.ring.dis_hardware != ident.hardware:
        refuse("ring hardware differs")
    if plan_.ring != attestation.ring:
        refuse("the read plan is for another ring")
    if attestation.installed_build != plan_.installed_build:
        refuse("the attestation's installed build differs from its plan's")
    if attestation.ring.dis_firmware != ident.dis_firmware and plan_.installed_build is None:
        refuse("ring DIS firmware differs from the image's version record",
               ring=attestation.ring.dis_firmware, image=ident.dis_firmware)
    try:
        # A ring running a ledgered derived build of this base: re-derive that claim
        # (ledger row, hash-verified file, header prefix, untouched address derivation).
        attest.check_installed(plan_, ident, sm, data=data, ledger=ledger)
    except Refusal as exc:
        refuse("the ring's installed build is not proven attestable for this base",
               cause=exc.code.value, cause_detail=dict(exc.detail))
    try:
        address = attest.chip_id_address(data, sm)
        derived = attest.parse_chip_id(plan_, result, identity=ident)
    except Refusal as exc:
        refuse("the read plan and result do not attest this image", cause=exc.code.value,
               cause_detail=dict(exc.detail))
    if plan_.reads[1][0] != address or attestation.chip_id_addr != address:
        refuse("chip-ID address differs from the one derived from this image's code",
               attested=hex(attestation.chip_id_addr), derived=hex(address))
    prefix = bytes.fromhex(plan_.expect_base[0] or "")
    if len(prefix) != attest.HEADER_PREFIX or int.from_bytes(prefix[8:12], "little") != ident.size - PAYLOAD_START \
            or prefix[4:8] != data[PAYLOAD_START - NESTED_HEADER_SIZE + 4:PAYLOAD_START - NESTED_HEADER_SIZE + 8]:
        refuse("the plan's header prefix does not describe this image")
    if derived != attestation:
        refuse("the attestation differs from the one its plan and result give")


def _denied(sha256s, ledger: Ledger | None = None) -> list[str]:
    from whip.fwadapter.contracts import REVOKED_SHA256
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    led = ledger or Ledger.load_default()
    return [h for h in sha256s if h in REVOKED_SHA256 or h in REVOKED_PAYLOAD_SHA256 or led.is_denied(h)]


def check_plan(plan_: BuildPlan, *, ledger: Ledger | None = None):
    """Re-derive what a plan may do from its BASE BYTES (safety-gates-r2-materialise-ungated).

    A ``BuildPlan`` is a plain dataclass: edits, SiteMap and carve kinds can be
    replaced after ``plan()``. This refuses a denied base, a SiteMap that is
    not ``locate(base)`` and any edit that fails P7 against it. Returns the
    base's locator context.
    """
    base = plan_.base
    bad = _denied((_sha(base), _sha(base[PAYLOAD_START:])), ledger)
    if bad:
        raise Refusal(R.DENY_REVOKED, "P8", {"denied": bad},
                      not_done="the base was hashed only; nothing was materialised")
    sm = _locate(base)
    if sm.digest != plan_.sitemap.digest:
        raise Refusal(R.LOCATE_REGRESSION, "P8", {"reason": "the plan's SiteMap is not locate(base)",
                                                   "plan": plan_.sitemap.digest, "located": sm.digest},
                      not_done="nothing was materialised")
    ctx = _LocateCtx(base)
    check_edits(base, sm, plan_.edits, cm=ctx.cm, carve_kinds=frozenset(plan_.carve_kinds))
    return ctx


def _apply_plan(plan_: BuildPlan) -> bytes:
    fam = family_for_hardware(plan_.identity.hardware)
    wrapper = stamped_version(plan_.identity, plan_.stamp, fam.dis_prefix)
    return apply(plan_.base, plan_.edits, wrapper_firmware=wrapper)


def materialise(plan_: BuildPlan, *, ledger: Ledger | None = None) -> bytes:
    """P8 only: the planned bytes in memory. Carries no proof and no tier.

    Gated (safety-gates-r2): the plan is re-checked against its base
    (``check_plan``: deny-list, SiteMap identity, every P7 rule) and the
    output's file and payload hashes must not be denied (``DENY_REVOKED``).
    """
    check_plan(plan_, ledger=ledger)
    image = _apply_plan(plan_)
    bad = _denied((_sha(image), _sha(image[PAYLOAD_START:])), ledger)
    if bad:
        raise Refusal(R.DENY_REVOKED, "P8", {"denied": bad, "reason": "the materialised output is denied"},
                      not_done="the bytes were hashed in memory and discarded")
    return image


# ------------------------------------------------------------------ build --
def _default_runner():
    try:
        from whip.fwadapter.emu import run_required   # C's module
    except ImportError:
        return None
    return run_required


def _runner_name(runner) -> str:
    return f"{getattr(runner, '__module__', '?')}:{getattr(runner, '__qualname__', '?')}"


ROLLBACK_AUTH = ("header-sha256", "dual-read", "input-container", None)
DUAL_READ_ROLLBACK_BLOCKER = ("rollback container is the as-installed bytes of a dual-read session: "
                              "content-unauthenticated (two equal reads cannot detect a deterministic misread)")


def _rollback_ref(plan_: BuildPlan, rollback, rollback_auth: str | None = None,
                  rollback_simulated: bool = False, ledger: Ledger | None = None) -> dict | None:
    """The manifest's rollback reference.

    An explicit ``rollback`` records ``rollback_auth``. An archived ledger base
    records auth ``ledger`` and, when its row carries one, the row's
    ``acquisition_auth`` (phase 2 V-2): a ``dual-read`` row is recorded as
    content-unauthenticated and ``build`` adds the dual-read flash blocker.
    """
    if rollback is not None:
        ref = {"variant": rollback.variant, "sha256": rollback.sha256,
               "payload_sha256": rollback.payload_sha256, "install_approved": False,
               "auth": rollback_auth,
               "content_authenticated": rollback_auth in ("header-sha256", "input-container")}
        if rollback_simulated:
            ref["simulated_session"] = True
        return ref
    if plan_.identity.ledger_status == "known-base":
        led = ledger or Ledger.load_default()
        row = led.lookup(file_sha256=plan_.identity.file_sha256, payload_sha256=plan_.identity.payload_sha256)
        acq = (row or {}).get("acquisition_auth")
        ref = {"variant": "archived-base", "sha256": plan_.identity.file_sha256,
               "payload_sha256": plan_.identity.payload_sha256, "install_approved": False,
               "auth": "ledger", "content_authenticated": acq != "dual-read"}
        if acq is not None:
            ref["acquisition_auth"] = acq
        return ref
    return None


def rollback_dual_read(ref: Mapping | None) -> bool:
    """True when a manifest rollback reference is content-unauthenticated dual-read bytes."""
    ref = ref or {}
    return ref.get("auth") == "dual-read" or ref.get("acquisition_auth") == "dual-read"


ROLLBACK_FILE_AUTH = ("header-sha256", "dual-read", "input-container")


def rollback_from_file(data: bytes, auth: str, *, ledger: Ledger | None = None):
    """A ``RollbackContainer`` for an explicit rollback file (``build --rollback C``).

    ``auth`` is how the operator's bytes were authenticated. A claim of
    ``header-sha256`` or ``input-container`` needs a stored SHA that verifies
    (either scheme, ``container.sha_scheme``); a ``dual-read`` file is pinned
    only as its as-installed bytes (the normalised variant is withheld).
    Denied files refuse before any parse.
    """
    from whip.fwadapter import onboard
    from whip.fwadapter.registry import rollback_withheld
    if auth not in ROLLBACK_FILE_AUTH:
        raise Refusal(R.PROOF_FAILED, "rollback", {"reason": f"--rollback-auth must be one of {ROLLBACK_FILE_AUTH}",
                                                   "given": auth})
    bad = _denied((_sha(data), _sha(data[PAYLOAD_START:])), ledger)
    if bad:
        raise Refusal(R.DENY_REVOKED, "rollback", {"denied": bad},
                      not_done="the rollback file was hashed only; nothing was parsed")
    scheme = container.sha_scheme(data)
    if auth != "dual-read" and scheme is None:
        raise Refusal(R.CONTAINER, "rollback", {"reason": f"auth {auth} claimed but the stored SHA verifies under "
                                                          "neither the payload nor the vendor three-region scheme",
                                                "hint": "use --rollback-auth dual-read for as-installed dual-read bytes"},
                      not_done="no rollback was recorded")
    installed, normalised = onboard.rollback_from_container(data)
    chosen = normalised if bytes(data) == normalised.data else installed
    if rollback_withheld(chosen.variant, auth):
        raise Refusal(R.CONTAINER, "rollback", {"reason": f"a {chosen.variant} container is withheld for {auth} "
                                                          "authentication; pass the as-installed bytes"},
                      not_done="no rollback was recorded")
    return chosen


def _proof_input(plan_, image, *, ledger, rollback, ring, rollback_auth=None,
                 rollback_simulated: bool = False) -> proofs_static.ProofInput:
    c = _LocateCtx(plan_.base)
    tpl = helpers.load(plan_.template)[0] if plan_.template else None
    host = plan_.facts.get("host")
    # The fingerprint runs on the ring AFTER the flash: bind it to the DIS
    # string the installed build reports, not to the pre-flash identity.
    post_dis = plan_.facts.get("expected_post_flash_dis") or UNBOUND_RING
    ring = ring or RingIdentity(address=UNBOUND_RING, name=UNBOUND_RING,
                                dis_hardware=plan_.identity.hardware, dis_firmware=post_dis)
    ring = dataclasses.replace(ring, dis_firmware=post_dis)
    fp = fp_mod.build_plan(plan_.base, image, plan_.sitemap, ring, host=tuple(host) if host else None)
    return proofs_static.ProofInput(
        base=plan_.base, image=image, plan=plan_, base_cm=c.cm, fingerprint=fp, ledger=ledger,
        rollback=_rollback_ref(plan_, rollback, rollback_auth, rollback_simulated, ledger), template=tpl,
        host=tuple(host) if host else None,
        wrapper_stamped=bool(plan_.stamp.wrapper and not plan_.stamp.is_none()),
        cache={"ram_range": c.ram_range, "base_report": _locate_report(plan_.base)})


def _fresh_process_digest(plan_: BuildPlan) -> dict:
    args = {"recipe": plan_.recipe, "placement": plan_.placement,
            "chip_id": plan_.facts["chip_id"], "template": plan_.template,
            "stamp": plan_.stamp.as_json()}
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    proc = subprocess.run([sys.executable, "-m", "whip.fwadapter.pipeline", "--rebuild-digest",
                           json.dumps(args)], input=plan_.base, capture_output=True, env=env,
                          cwd=str(REPO_ROOT), timeout=300)
    if proc.returncode != 0:
        raise Refusal(R.NONDETERMINISTIC, "P12", {"stderr": proc.stderr.decode(errors="replace")[-400:]})
    return json.loads(proc.stdout)


def plan_digest(plan_: BuildPlan) -> str:
    return canonical_sha256({"sitemap": plan_.sitemap.digest, "recipe": plan_.recipe,
                             "placement": plan_.placement, "template": plan_.template,
                             "edits": [e.as_json() for e in plan_.edits],
                             "stamp": plan_.stamp.as_json()})


def build(plan_: BuildPlan, *, emu=None, ledger: Ledger | None = None, rollback=None,
          ring: RingIdentity | None = None, determinism: bool = True,
          rollback_auth: str | None = None, rollback_simulated: bool = False) -> BuildResult:
    """P8..P13 in memory. Refuses rather than return a weaker result.

    ``rollback_auth`` names how the rollback container's bytes were
    authenticated (``header-sha256``, ``dual-read``, ``input-container``); a
    dual-read rollback is recorded as content-unauthenticated and adds a
    flash blocker. ``rollback_simulated`` (the onboarded base and rollback
    came from a simulated session, acquisition-safety-r3-02) caps the tier at
    ANALYSIS_ONLY, so ``emit`` refuses.
    """
    ledger = ledger or Ledger.load_default()
    if rollback_auth not in ROLLBACK_AUTH:
        raise Refusal(R.PROOF_FAILED, "P8", {"rollback_auth": rollback_auth})
    image = materialise(plan_, ledger=ledger)                                        # P8
    pi = _proof_input(plan_, image, ledger=ledger, rollback=rollback, ring=ring, rollback_auth=rollback_auth,
                      rollback_simulated=rollback_simulated)
    static = proofs_static.run(pi)                                                   # P9
    failed = [p.id for p in static if not p.passed]
    if failed:
        raise Refusal(R.PROOF_FAILED, "P9", {"failed": failed,
                                             "detail": {p.id: p.detail for p in static if not p.passed}})
    runner = emu if emu is not None else _default_runner()                          # P10
    if runner is None:
        raise Refusal(R.PROOF_MISSING, "P10", {"required": list(required_emu(plan_.facts)),
                                               "reason": "no emulation runner (whip.fwadapter.emu absent)"},
                      not_done="static proofs ran in memory; no image was emitted")
    expected = tuple(s.kind for s in plan_.sitemap.services
                     if not (s.kind == "FEE7" and "fee7_call" in {e.role for e in plan_.edits}))
    ctx = EmuContext(recipe=plan_.facts["emu_key"], layout=plan_.sitemap.layout, base=plan_.base,
                     output=image, base_sitemap=plan_.sitemap, helper_exports=dict(plan_.helper_exports),
                     expected_services_out=expected, fingerprint=pi.fingerprint,
                     required=required_emu(plan_.facts),
                     driver_symbols=dict(plan_.facts.get("driver_symbols") or {}),
                     adv_changes=tuple(plan_.facts.get("adv_changes") or ()))
    try:
        emu_results = tuple(runner(ctx))
    except Refusal:
        raise
    except Exception as exc:  # noqa: BLE001
        raise Refusal(R.EMU_FAULT, "P10", {"error": f"{type(exc).__name__}: {exc}"}) from exc
    need = required_emu(plan_.facts)
    got = {p.id: p for p in emu_results}
    if set(need) - set(got):
        raise Refusal(R.PROOF_MISSING, "P10", {"missing": sorted(set(need) - set(got))})
    if any(not got[i].passed for i in need):
        raise Refusal(R.PROOF_FAILED, "P10", {"failed": [i for i in need if not got[i].passed]})
    default = _default_runner()
    real_runner = default is not None and runner is default
    rows, all_killed = mutation.run(pi, emu_available=real_runner)                   # P11
    if not all_killed:
        raise Refusal(R.PROOF_WEAK, "P11", {"surviving": [r for r in rows if r["killed"] is False]})
    vacuous = mutation.not_applicable(pi)
    uncovered = [i for i in proofs_static.STATIC_PROOFS if i not in mutation.covered(rows) and i not in vacuous]
    if uncovered:
        raise Refusal(R.PROOF_WEAK, "P11", {"no_killed_mutant": uncovered})
    clause_gaps = mutation.clause_gaps(pi, rows)
    if clause_gaps:
        raise Refusal(R.PROOF_WEAK, "P11", {"no_killed_clause_mutant": clause_gaps})
    agreement = None                                                                 # P12
    if determinism:
        fresh = _fresh_process_digest(plan_)
        if fresh["image_sha256"] != _sha(image) or fresh["plan_digest"] != plan_digest(plan_):
            raise Refusal(R.NONDETERMINISTIC, "P12", {"fresh": fresh, "here": _sha(image)})
    row = oracle.for_recipe(plan_.facts.get("ledger_row"), plan_.recipe, plan_.placement)
    if row is not None and plan_.stamp == _ORACLE_STAMPS.get(row.row_id, VersionStamp.none()):
        pinned = oracle.pinned_sha256(row)
        agreement = {"row": row.row_id, "pinned": pinned, "equal": pinned == _sha(image)}
        if not agreement["equal"]:
            raise Refusal(R.DIGEST_DRIFT, "P12", agreement)
    tier = plan_.tier_ceiling                                                        # P13
    reasons = list(plan_.tier_reasons)
    if not real_runner:
        tier = _min_tier(tier, "ANALYSIS_ONLY")
        reasons.append(f"emulated proofs from non-default runner {_runner_name(runner)}")
    if _sha(image) in DO_NOT_FLASH:
        tier = _min_tier(tier, "ANALYSIS_ONLY")
        reasons.append("output hash is in DO_NOT_FLASH")
    if rollback_simulated:
        tier = _min_tier(tier, "ANALYSIS_ONLY")
        reasons.append("base and rollback acquired by a simulated session (not device evidence)")
    proofs = static + emu_results
    blockers = [DUAL_READ_ROLLBACK_BLOCKER] if rollback_auth == "dual-read" or rollback_dual_read(pi.rollback) \
        else []
    man = _manifest(plan_, image, pi, proofs, rows, tier, reasons, ledger, runner, agreement, blockers)
    result = BuildResult(plan=plan_, base=plan_.base, image=image, manifest=man,
                         fingerprint=pi.fingerprint, proofs=proofs, tier=tier)
    _ISSUED[id(result)] = (weakref.ref(result), man["manifest_sha256"], _sha(image))
    return result


# Results built by ``build`` in this process (test-quality-r2-emit): emit
# writes only these, with their manifest and image unchanged since build.
_ISSUED: dict[int, tuple] = {}


def _issued(result: BuildResult) -> bool:
    entry = _ISSUED.get(id(result))
    return (entry is not None and entry[0]() is result
            and result.manifest.get("manifest_sha256") == entry[1] and _sha(result.image) == entry[2])


_ORACLE_STAMPS = {"rt12col/v1": VersionStamp(date="260927", wrapper=True, release="1.00.01_")}


def _manifest(plan_, image, pi, proofs, rows, tier, reasons, ledger, runner, agreement, blockers=()) -> dict:
    ident, sm = plan_.identity, plan_.sitemap
    dry = container.dfu_dry_run(image)
    fpj = fp_mod.to_json(pi.fingerprint)
    tpl = pi.template
    body = {
        "adapter": {"version": ADAPTER_VERSION,
                    "catalogue_sha256": canonical_sha256(signatures.catalogue_items()),
                    "ledger_sha256": ledger.source_sha256},
        "input": {"identity": {k: getattr(ident, k) for k in ident.__dataclass_fields__},
                  "header_state": "ready" if ident.header_sha_valid and not ident.flags & NOT_READY_BIT else "vendor",
                  "ledger_status": ident.ledger_status, "provenance": plan_.facts.get("ledger_row")},
        "addressing": {"bias": sm.bias, "derivation": "entry vector word - 1 - entry file offset"},
        "facts": {"layout": sm.layout, "chip_id": plan_.facts["chip_id"],
                  "chip_id_source": plan_.facts["chip_id_source"],
                  "attestation_plan_sha256": plan_.facts.get("attestation_plan_sha256"),
                  "attestation_session": plan_.facts.get("attestation_session"),
                  "attested_on": plan_.facts.get("attested_on"),
                  "driver_part": plan_.facts.get("driver_part"),
                  "driver_sites_digest": plan_.facts.get("driver_sites_digest"),
                  "features": list(plan_.facts.get("features") or []),
                  "required_emu": list(required_emu(plan_.facts))},
        "sitemap": _sitemap_json(sm),
        "protected": {"ranges": [[lo, hi, r, _sha(plan_.base[lo:hi])] for lo, hi, r in sm.protected],
                      "carve_outs": [list(c) for c in sm.carve_outs],
                      "carve_kinds_used": sorted(plan_.carve_kinds)},
        "recipe": {"name": plan_.recipe, "stages": plan_.facts["stages"], "placement": plan_.placement,
                   "template": plan_.template, "template_sha256": None if tpl is None else _sha(tpl.code),
                   "template_admitted": plan_.facts["template_admitted"],
                   "helper_exports": dict(plan_.helper_exports),
                   "slot_values": None if tpl is None else helpers.slot_values(
                       tpl, image[pi.host[0]:pi.host[0] + len(tpl.code)], host=pi.host[0], bias=sm.bias),
                   "stamp": plan_.stamp.as_json(), "notes": plan_.facts["notes"]},
        "edits": [e.as_json() for e in plan_.edits],
        "header_flags": {"base": proofs_static.flags_pair(pi)[0], "output": proofs_static.flags_pair(pi)[1],
                         "rule": "output == base & ~not_ready"},
        "output": {"sha256": _sha(image), "payload_sha256": _sha(image[PAYLOAD_START:]), "size": len(image),
                   "dfu_init_type": dry["init_type"], "crc16": dry["crc16"], "sum16": dry["sum16"],
                   "chunks": dry["chunks"]},
        "fingerprint": {"file_name": "fingerprint.json", "sha256": pi.fingerprint.sha256(),
                        "reads": len(pi.fingerprint.reads), "bytes": sum(n for _, n in pi.fingerprint.reads),
                        "coverage": True, "plan": fpj},
        "proofs": {"results": [{"id": p.id, "passed": p.passed, "limits": p.limits,
                                "detail": json.loads(json.dumps(p.detail, default=str))} for p in proofs],
                   "mutation": rows, "emu_runner": _runner_name(runner), "tier_agreement": agreement},
        "rollback": pi.rollback or {"variant": None, "install_approved": False},
        "expected_post_flash_dis": plan_.facts.get("expected_post_flash_dis"),
        "runtime_contract": plan_.facts["runtime_contract"],
        "known_static_findings": list(plan_.facts["notes"]),
        "open_physical_gates": list(manifest_mod.OPEN_PHYSICAL_GATES),
        "flash_blockers": [manifest_mod.ALWAYS_BLOCKED] + reasons + list(blockers),
        "tier": tier,
        "tier_reasons": reasons,
    }
    return manifest_mod.finalise(body)


# ------------------------------------------------------------------- emit --
def _forbidden(path: Path) -> bool:
    """True under firmware/, data/ or ios/ by FILESYSTEM IDENTITY (case and links included)."""
    return paths.forbidden_root(Path(path), repo_root=REPO_ROOT, roots=FORBIDDEN_ROOTS) is not None


def emit(result: BuildResult, out_dir: Path) -> Path:
    """P14: write manifest, fingerprint, image, then capabilities.json into a NEW directory.

    The decision is taken from the self-hashed MANIFEST, never only from the
    mutable ``BuildResult.tier``: its tier must be OFFLINE_PROVEN, its
    emulated proofs from the default runner, its chip ID attested and its tier
    reasons empty.
    """
    out_dir = Path(out_dir)
    if result.tier != "OFFLINE_PROVEN":
        raise Refusal(R.IMAGE_UNREGISTERED, "P14", {"tier": result.tier},
                      not_done="nothing was written")
    sha = _sha(result.image)
    led = Ledger.load_default()
    if led.is_denied(sha) or led.is_denied(_sha(result.image[PAYLOAD_START:])) or sha in DO_NOT_FLASH:
        raise Refusal(R.OUTPUT_DENIED, "P14", {"sha256": sha}, not_done="nothing was written")
    if manifest_mod.verify(result.manifest) or result.manifest["output"]["sha256"] != sha:
        raise Refusal(R.PROOF_FAILED, "P14", {"reason": "manifest does not describe the image"},
                      not_done="nothing was written")
    man = result.manifest
    problems = []
    if not _issued(result):
        # A re-finalised manifest, a replaced result or one not built by
        # ``build`` in this process: its self-declared fields prove nothing.
        problems.append("result was not issued by build() in this process with this manifest and image")
    emu = {p.get("id"): p for p in (man.get("proofs") or {}).get("results", [])}
    for pid in required_emu(result.plan.facts):
        row = emu.get(pid)
        if row is None or row.get("passed") is not True or (row.get("detail") or {}).get("fake"):
            problems.append(f"emulated proof {pid} missing, failed or synthetic in the manifest")
    if man.get("tier") != "OFFLINE_PROVEN":
        problems.append(f"manifest tier is {man.get('tier')}")
    if man["proofs"].get("emu_runner") != DEFAULT_RUNNER:
        problems.append(f"emulated proofs from {man['proofs'].get('emu_runner')}")
    if man["facts"].get("chip_id_source") != "attested":
        problems.append("chip ID not attested")
    if man["facts"].get("attestation_session") == "simulated":
        # acquisition-safety-r2-03: a simulated (fake-ring) session is
        # session-bound but is not device evidence; emit never writes it.
        problems.append("chip ID attested by a simulated session")
    if man.get("tier_reasons"):
        problems.append("manifest lists tier reasons")
    if problems:
        raise Refusal(R.IMAGE_UNREGISTERED, "P14", {"manifest": problems}, not_done="nothing was written")
    out_dir = paths.resolved(out_dir)          # check and write the SAME resolved path
    if _forbidden(out_dir):
        raise Refusal(R.OUT_FORBIDDEN_PATH, "P14", {"path": str(out_dir)}, not_done="nothing was written")
    if out_dir.exists():
        raise Refusal(R.OUT_EXISTS, "P14", {"path": str(out_dir)}, not_done="nothing was written")
    caps_text = _capabilities_text(result)     # computed BEFORE anything is written
    out_dir.mkdir(parents=True, exist_ok=False)
    with open(out_dir / "manifest.json", "xb") as f:
        f.write(manifest_mod.dumps(result.manifest).encode())
    with open(out_dir / "fingerprint.json", "xb") as f:
        f.write(fp_mod.dumps(result.fingerprint).encode())
    image_path = out_dir / f"{result.plan.identity.family}-adapter-{sha[:16]}.bin"
    with open(image_path, "xb") as f:
        f.write(result.image)
    with open(out_dir / "capabilities.json", "xb") as f:      # after the image; offline claims only
        f.write(caps_text.encode())
    return image_path


def _capabilities_text(result: BuildResult) -> str:
    """The capability document for ``result`` (signal contract run on the built image)."""
    from whip.fwadapter import capabilities, signal_contract
    sig = signal_contract.check(result.image, reference_base=result.base, part=result.plan.facts["driver_part"],
                                emu_results=result.proofs)
    doc = capabilities.from_result(result, signal=sig)
    problems = capabilities.verify(doc, manifest=result.manifest)
    if problems:
        raise Refusal(R.PROOF_FAILED, "P14", {"capabilities": problems}, not_done="nothing was written")
    return capabilities.dumps(doc)


def plan_emu_key(result: BuildResult) -> str:
    return result.plan.facts.get("emu_key")


def required_emu(facts: Mapping) -> tuple[str, ...]:
    """The emulated proofs a plan requires: ``facts["required_emu"]`` (phase 2), else the
    profile's ``REQUIRED_EMU_PROOFS[emu_key]`` for a plan made before that fact existed."""
    req = facts.get("required_emu")
    if req:
        return tuple(req)
    # regression-and-safety-01: fail CLOSED. An empty recorded set, or a plan
    # whose emu_key names no declared proof set, never means "nothing required".
    key = facts.get("emu_key")
    if req is None and key in REQUIRED_EMU_PROOFS and REQUIRED_EMU_PROOFS[key]:
        return tuple(REQUIRED_EMU_PROOFS[key])
    raise Refusal(R.PROOF_MISSING, "P10", {"emu_key": key, "required_emu": req,
                                           "reason": "the plan names no emulated proof set"})


# ------------------------------------------------------------------ prove --
def prove(base: bytes, image: bytes, manifest: Mapping, *, emu=None) -> tuple[ProofResult, ...]:
    """Re-run the static proofs for an existing (base, image, manifest) triple."""
    if manifest_mod.verify(manifest):
        raise Refusal(R.PROOF_FAILED, "prove", {"manifest": manifest_mod.verify(manifest)})
    if manifest["output"]["sha256"] != _sha(image):
        raise Refusal(R.PROOF_FAILED, "prove", {"reason": "image hash differs from the manifest"})
    p = replan(base, image, manifest, stage="prove")
    pi = _proof_input(p, image, ledger=Ledger.load_default(), rollback=None, ring=None)
    return proofs_static.run(pi)


# -------------------------------------------------------------- reproduce --
def reproduce(row_id: str, base: bytes) -> bytes:
    """Oracle tier, in memory (REPRODUCTION_ONLY)."""
    return oracle.reproduce(row_id, base)


def replan(base: bytes, image: bytes, manifest: Mapping, *, stage: str = "replan") -> BuildPlan:
    """Re-plan a manifest's build from its base and require ``materialise == image``.

    The manifest's chip ID is re-used as an assumed fact (as ``prove`` does);
    edits do not depend on how the chip ID was established.
    """
    rec, st = manifest["recipe"], manifest["recipe"]["stamp"]
    p = plan(base, recipe=rec["name"], placement=rec["placement"],
             assume_chip_id=manifest["facts"]["chip_id"], template=rec["template"],
             stamp=VersionStamp(date=st["date"], wrapper=st["wrapper"], release=st["release"]))
    if materialise(p) != image:
        raise Refusal(R.DIGEST_DRIFT, stage, {"reason": "re-planned bytes differ from the image"})
    return p


def binding_checks(plan_: BuildPlan, ring: RingIdentity, *, installed: bytes | None = None,
                   ledger: Ledger | None = None) -> str:
    """Refuse a ring or installed image a bound fingerprint cannot describe.

    Returns the DIS firmware the ring must report BEFORE the flash: the
    installed image's when given (D507 runs 3.12.92 while builds start from
    3.12.01), else the base's. Nothing is read from any ring here.
    """
    stage = "fingerprint.bind"
    problems = []
    for field in ("address", "name", "dis_hardware", "dis_firmware"):
        value = getattr(ring, field, None)
        if not isinstance(value, str) or not value or value == UNBOUND_RING:
            problems.append(f"ring {field} is missing or {UNBOUND_RING}")
    if problems:
        raise Refusal(R.ACQ_IDENTITY, stage, {"problems": problems}, not_done="no plan was bound or written")
    if ring.dis_hardware != plan_.identity.hardware:
        raise Refusal(R.ACQ_IDENTITY, stage, {"reason": "ring hardware differs from the base's",
                                              "ring": ring.dis_hardware, "base": plan_.identity.hardware},
                      not_done="no plan was bound or written")
    pre_dis = plan_.identity.dis_firmware
    if installed is not None:
        bad = _denied((_sha(installed), _sha(installed[PAYLOAD_START:])), ledger)
        if bad:
            raise Refusal(R.DENY_REVOKED, stage, {"denied": bad},
                          not_done="the installed image was hashed only; nothing was parsed or bound")
        inst = _identify(installed, ledger=ledger or Ledger.load_default())
        if inst.hardware != plan_.identity.hardware or inst.family != plan_.identity.family:
            raise Refusal(R.ACQ_IDENTITY, stage, {"reason": "installed image is for other hardware",
                                                  "installed": inst.hardware, "base": plan_.identity.hardware},
                          not_done="no plan was bound or written")
        pre_dis = inst.dis_firmware
    if ring.dis_firmware != pre_dis:
        raise Refusal(R.ACQ_IDENTITY, stage, {
            "reason": "the ring's DIS firmware is not the image the pre-flash plan expects"
                      + ("" if installed is not None else "; pass --installed with the image the ring runs"),
            "ring": ring.dis_firmware, "expected": pre_dis}, not_done="no plan was bound or written")
    return pre_dis


def bind_fingerprints(plan_: BuildPlan, image: bytes, ring: RingIdentity, *, installed: bytes | None = None,
                      ledger: Ledger | None = None) -> tuple[ReadPlan, ReadPlan]:
    """(pre, post) fingerprint plans bound to ``ring`` (phase 2 V-1).

    ``pre`` (purpose ``base-fingerprint``) names the ring as it reports now;
    ``post`` (``post-flash-fingerprint``) names it with the build's expected
    post-flash DIS. Both share reads; ``expect_base`` is the installed image
    when given, else the base. Each must cover the build (P-FP-COVER rules).
    """
    binding_checks(plan_, ring, installed=installed, ledger=ledger)
    host = plan_.facts.get("host")
    host = tuple(host) if host else None
    post_dis = plan_.facts.get("expected_post_flash_dis")
    out = []
    for purpose, dis in ((fp_mod.BASE_PURPOSE, ring.dis_firmware), (fp_mod.PURPOSE, post_dis)):
        try:
            fp = fp_mod.build_plan(plan_.base, image, plan_.sitemap, dataclasses.replace(ring, dis_firmware=dis),
                                   host=host, installed=installed, purpose=purpose)
            ok, detail = fp_mod.covers(fp, plan_.base, image, plan_.sitemap, host=host, installed=installed)
        except ValueError as exc:
            raise Refusal(R.CONSTRAINT, "fingerprint.bind", {"reason": str(exc)},
                          not_done="no plan was bound or written") from exc
        if not ok:
            raise Refusal(R.PROOF_FAILED, "fingerprint.bind", {"reason": "bound plan does not cover the build",
                                                               **detail}, not_done="no plan was bound or written")
        out.append(fp)
    if out[0].reads != out[1].reads:
        raise Refusal(R.CONSTRAINT, "fingerprint.bind", {"reason": "pre and post plans read different bytes"})
    return out[0], out[1]


BOUND_FILES = ("fingerprint-bound-pre.json", "fingerprint-bound-post.json")


def write_bound_fingerprints(out_dir: Path, pre: ReadPlan, post: ReadPlan) -> dict[str, Path]:
    """Write both bound plans with exclusive create, never under firmware/data/ios.

    ``out_dir`` may exist (e.g. the ``emit`` directory); neither file may.
    Both are checked before either is written.
    """
    from whip.fwadapter import acquire
    out = paths.resolved(Path(out_dir))
    if _forbidden(out):
        raise Refusal(R.OUT_FORBIDDEN_PATH, "fingerprint.bind", {"path": str(out)}, not_done="nothing was written")
    targets = {"pre": out / BOUND_FILES[0], "post": out / BOUND_FILES[1]}
    existing = [str(t) for t in targets.values() if t.exists()]
    if existing:
        raise Refusal(R.OUT_EXISTS, "fingerprint.bind", {"paths": existing}, not_done="nothing was written")
    out.mkdir(parents=True, exist_ok=True)
    for tag, plan_ in (("pre", pre), ("post", post)):
        with open(targets[tag], "x") as f:
            json.dump(acquire.read_plan_to_json(plan_), f, indent=1, sort_keys=True)
    return targets


# --------------------------------------------------------- tier decisions --
# Every tier reason the pipeline can record, with who/what would clear it
# (phase 2 V-5/V-6). Nothing here clears anything: admission, review and
# approval stay human decisions (docs/UNIFIED_ADAPTER.md section 12).
TIER_DECISIONS: tuple[tuple[str, str, str], ...] = (
    (r"fee7-db placement is reproduction-only", "none",
     "not clearable: fee7-db is reproduction-only by design (boot-services-r1-01); plan with x48-branch"),
    (r"recipe \S+ is reproduction-only", "none",
     "not clearable: a reproduction profile never becomes a forward build; choose a forward profile"),
    (r"recipe \S+ carries no freshness/gesture proof", "none",
     "not clearable for this profile: choose a profile whose features carry E-GESTURE, E-HOOK-EQUIV or E-LIS"),
    (r"version stamp without wrapper=True", "operator",
     "drop ',nowrapper' from --stamp so the wrapper string names the new build"),
    (r"chip ID assumed, not attested", "human + device",
     "authorize and run the chip-ID attestation on the ring (runbook R8-R10), then pass "
     "--attestation PLAN.json RESULT.json from a device session"),
    (r"base is not a human-reviewed, base-eligible ledger row", "human",
     "review the onboarding record and add the base's row to whip/fwadapter/ledger.json with reviewed_by set "
     "and base_eligible true (runbook R11)"),
    (r"reviewed ledger row has no sitemap_digest", "human",
     "record the base's locate() sitemap_digest in its reviewed ledger row"),
    (r"edits never physically ran on this base's code", "human + device",
     "measure the named edits on a ring of this code lineage (raw stream rate/loss, UART and DFU-service "
     "notification queues, connection parameters, maintenance period) and record the base row in the "
     "feature's ran_on provenance; until then the plan stays ANALYSIS_ONLY"),
    (r"reviewed ledger row has no driver_sites_digest", "human",
     "record the base's sensor-driver DriverSites digest (driver_sites_digest {part: digest}) in its reviewed "
     "ledger row"),
    (r"version identity \S+ equals the base", "human",
     "choose a version stamp (decision 12.2): --stamp date:DDDDDD or release:N.NN.NN_[,date:DDDDDD]"),
    (r"template stk_gesture_b not admitted", "human",
     "review and admit helper template stk_gesture_b (decision 12.5; V-5); the adapter never admits a "
     "template automatically"),
    (r"template lis2dw12\S* not admitted", "human",
     "review and admit the LIS2DW12 helper template (decision 12.5; V-6: the RT12COL forward profile)"),
    (r"template \S+ not admitted", "human",
     "review and admit the helper template (decision 12.5); the adapter never admits a template automatically"),
    (r"x48-branch placement on RT02CR not approved for this row", "human",
     "approve x48-branch for this ledger row: approved_placements [\"x48-branch\"] (decision 12.1)"),
    (r"emulated proofs from non-default runner", "operator",
     "rebuild with the default emulation runner (whip.fwadapter.emu:run_required)"),
    (r"output hash is in DO_NOT_FLASH", "none", "not clearable: the output hash is deny-listed"),
    (r"base and rollback acquired by a simulated session", "device",
     "acquire the base from the ring itself; a simulated session is not device evidence"),
)
UNKNOWN_DECISION = ("unknown", "no recorded decision for this reason; read it and stop")


def explain_reason(reason: str) -> dict:
    import re
    for pattern, who, decision in TIER_DECISIONS:
        if re.match(pattern, reason):
            return {"reason": reason, "who": who, "decision": decision}
    return {"reason": reason, "who": UNKNOWN_DECISION[0], "decision": UNKNOWN_DECISION[1]}


def explain_tier(reasons) -> list[dict]:
    """Each tier reason with the decision that would clear it (``plan --explain-tier``)."""
    return [explain_reason(r) for r in reasons]


def explain_refusal(exc: Refusal) -> dict:
    """Why a plan refused, and what (if anything) clears it. A refusal is never
    cleared by a flag: it needs a port, a reviewed catalogue change or a
    different input."""
    detail = dict(exc.detail)
    out = {"refused": exc.code.value, "stage": exc.stage, "detail": detail}
    if exc.code is R.RECIPE_NONE and detail.get("status") == "not-ported":
        feature = str(detail.get("feature"))
        text = (f"feature {feature} is not ported ({detail.get('reason')}). No flag or human decision clears "
                "this: it needs a reviewed port with golden tests, then template admission (decision 12.5)")
        if feature.startswith("lis2dw12"):
            text += "; for RT12COL forward builds this is V-6 (the lis2dw12_core profile, engineer E4)"
        out.update(who="engineering + human", decision=text)
    else:
        out.update(who="none", decision="a refusal is not a tier reason: change the input or the reviewed "
                                        "catalogue, never loosen a check")
    return out


def fingerprint_plan(result: BuildResult, ring: RingIdentity) -> ReadPlan:
    host = result.plan.facts.get("host")
    return fp_mod.build_plan(result.base, result.image, result.plan.sitemap, ring,
                             host=tuple(host) if host else None)


def classify_fingerprint(plan_: ReadPlan, result) -> str:
    return fp_mod.classify(plan_, result)


# ---------------------------------------------------- fresh-process entry --
def _rebuild_digest_main(argv) -> int:
    args = json.loads(argv[0])
    data = sys.stdin.buffer.read()
    st = args["stamp"]
    p = plan(data, recipe=args["recipe"], placement=args["placement"], assume_chip_id=args["chip_id"],
             template=args["template"],
             stamp=VersionStamp(date=st["date"], wrapper=st["wrapper"], release=st["release"]))
    sys.stdout.write(json.dumps({"image_sha256": _sha(materialise(p)), "plan_digest": plan_digest(p)}))
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--rebuild-digest":
        raise SystemExit(_rebuild_digest_main(sys.argv[2:]))
    raise SystemExit("usage: python -m whip.fwadapter.pipeline --rebuild-digest JSON < base.bin")
