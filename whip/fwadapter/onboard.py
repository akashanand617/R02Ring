"""Onboarding of an image whose version the registry has never seen (design 8.3, 8.6).

States, in order; a refusal stops the machine at the last state reached and is
recorded (code, stage, failed group and signature) in ``OnboardingRecord.refusals``:

==============  =========================================================================
ACQUIRED        partition dumps loaded (B's ``load_dump``) or an OTA container given
AUTHENTICATED   B's ``partition.authenticate`` (``header-sha256`` when the stored
                SHA verifies under the payload or vendor three-region scheme, one
                session; ``dual-read`` only when it verifies under neither);
                a container input is recorded as ``input-container`` (no ring read)
ROLLBACK_BUILT  B's ``partition.reconstruct``: ``as-installed`` and ``normalised``
LOCATED         ``identify`` (expected ``unknown-version``), the family gate, A's
                ``locate`` on the normalised container, and dump acceptance
COMPARED        alignment witness against reference images, vendor E-STARTUP and E-A1
PROPOSED        a ledger row with ``reviewed_by: None`` (never applied automatically)
ATTESTED        ``apply_attestation`` with a ``SensorAttestation`` (chip ID read on a device)
==============  =========================================================================

Family gate ("backend"): the ring's DIS hardware selects the family; the image
hardware must equal it, its family must equal the backend's, and its embedded
version record must equal the ring's DIS firmware string. An RT12COL image
offered to the RT02CR backend refuses here.

``build_candidate`` then runs A's ``plan``/``build`` (recipe ``auto``, explicit
version stamp, ``pinned_rollback`` as the P-ROLLBACK reference: the normalised
container, or for a ``dual-read`` session the as-installed container, the only
one its bundle writes, recorded as content-unauthenticated).
An unregistered base stays ``ANALYSIS_ONLY``; ``write_bundle`` writes such a
bundle (manifest, hashes and proof report; NEVER the candidate image bytes)
ONLY outside the repository, and refuses an existing directory.
``OFFLINE_PROVEN`` images are written only by A's ``emit``.

Nothing here opens a connection, reads a ring, flashes or edits ``ledger.json``;
nothing here is physical validation.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Mapping, Sequence

from whip.fwadapter import container, partition, sigdsl, thumb
from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import (
    NESTED_HEADER_SIZE, NOT_READY_BIT, PAYLOAD_START, WRAPPER_SIZE, AlignmentReport, Identity, OnboardingRecord, PartitionDump,
    ProofResult, Refusal, RefusalCode, RingIdentity, RollbackContainer, SensorAttestation, SiteMap,
)
from whip.fwadapter.registry import Ledger, family_for_hardware

R = RefusalCode
REPO_ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_ROOTS = ("firmware", "data", "ios")
REFERENCE_FILES = ("rt02cr-25hz.bin", "rt02cr-stock-3.12.02.bin", "rt12col-stock-1.00.00.bin")
STATES = ("ACQUIRED", "AUTHENTICATED", "ROLLBACK_BUILT", "LOCATED", "COMPARED", "PROPOSED", "ATTESTED")
NOT_PROVEN = (
    "boot, advertising and GATT acceptance on a ring",
    "the delivered 25 Hz rate and fresh (non-frozen) motion",
    "return to Health after A1 05 + A1 02, optical restart, steps and sleep continuity, LEDs, battery",
    "UART/DFU/DIS/HID availability on the ring (only application-side registration was emulated)",
    "safety of reusing the dead 0x48 branch against register-indirect, computed, ROM or upper-stack references",
    "helper stack headroom and interrupt interaction",
    "installer acceptance of either rollback container and restore success",
    "DFU START/INIT/DATA/CHECK/END handling of the output (protected statically, never emulated)",
    "anything about RT02CR_3.12.92_260428 (COLMI R02_D507): its image has not been acquired",
)


# ----------------------------------------------------------------- helpers --
_DETAIL_NOISE = frozenset({"group", "cause", "hits", "reason", "E3", "offset", "margin", "required", "form",
                           "value", "bytes", "dependency", "target", "callee", "entry", "callers", "in_handler",
                           "near_tail", "arm", "slot", "kind", "subtype", "problems", "not_done"})


def failed_signature(refusal: Refusal) -> dict:
    """The exact failed signature of a refusal: code, stage, locator group and signature name."""
    d = refusal.detail
    group = d.get("group") or (refusal.stage.split(".", 1)[1] if refusal.stage.startswith("locate.") else None)
    signature = next((d[k] for k in ("role", "service", "symbols") if k in d), None)
    if signature is None and "constraint" in d:
        signature = f"constraint {d['constraint']}"
    if signature is None:
        signature = next((k for k in d if k not in _DETAIL_NOISE), group)
    return {"code": refusal.code.value, "stage": refusal.stage, "group": group, "signature": signature,
            "detail": json.loads(json.dumps(d, default=str)), "not_done": refusal.not_done}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def default_references(exclude: Sequence[bytes] = ()) -> dict[str, bytes]:
    """Reference images from ``firmware/`` (read only), excluding any whose payload equals an excluded one."""
    payloads = {_sha(x[PAYLOAD_START:]) for x in exclude}
    out = {}
    for name in REFERENCE_FILES:
        data = (REPO_ROOT / "firmware" / name).read_bytes()
        if _sha(data[PAYLOAD_START:]) not in payloads:
            out[name] = data
    return out


@dataclass(frozen=True)
class Session:
    """Everything offline onboarding produced, in memory."""
    record: OnboardingRecord
    container: bytes | None = None                 # normalised container: the build base
    installed: bytes | None = None                 # as-installed container
    rollback: tuple[RollbackContainer, RollbackContainer] | None = None
    header: bytes | None = None                    # nested header as the ring holds it
    sitemap: SiteMap | None = None
    checks: Mapping = field(default_factory=dict)  # dump acceptance
    vendor_proofs: tuple[ProofResult, ...] = ()
    refusal: Refusal | None = None
    references: tuple[str, ...] = ()


def _record(state, ring, **kw) -> OnboardingRecord:
    base = dict(identity=None, auth=None, rollback_sha256={}, sitemap_digest=None, alignment=None,
                attestation=None, proposed_ledger_row=None, refusals=())
    base.update(kw)
    return OnboardingRecord(state=state, ring=ring, **base)


def _stop(session_kw: dict, state: str, ring: RingIdentity, refusal: Refusal, record_kw: dict) -> Session:
    rec = _record(state, ring, refusals=(failed_signature(refusal),), **record_kw)
    return Session(record=rec, refusal=refusal, **session_kw)


def _family_gate(identity: Identity, ring: RingIdentity, backend: str | None) -> None:
    fam = family_for_hardware(ring.dis_hardware)
    problems = []
    if fam is None:
        problems.append(f"ring hardware {ring.dis_hardware!r} is not a known family")
    elif fam.name != identity.family:
        problems.append(f"image family {identity.family} differs from the ring's family {fam.name}")
    if backend is not None and identity.family != backend:
        problems.append(f"image family {identity.family} is not handled by the {backend} backend")
    if identity.hardware != ring.dis_hardware:
        problems.append(f"image hardware {identity.hardware!r} differs from ring DIS {ring.dis_hardware!r}")
    if identity.dis_firmware != ring.dis_firmware:
        problems.append(f"image version record {identity.dis_firmware!r} differs from ring DIS "
                        f"{ring.dis_firmware!r}")
    if problems:
        raise Refusal(R.ONBOARD_STATE, "LOCATED.family-gate", {"problems": problems},
                      not_done="nothing was located, planned or built for this ring")


def dump_acceptance(data: bytes, sitemap: SiteMap, references: Mapping[str, bytes]) -> dict:
    """Design 8.3 checks beyond ``locate``; refuses NOVEL_CODE / TAIL_CHAIN."""
    from whip.fwadapter.emu.harness import code_map

    cont = container.parse(data)
    if cont.tail.overlay_load + container.OVERLAY_SIZE != len(data):
        raise Refusal(R.TAIL_CHAIN, "LOCATED.acceptance", {"reason": "overlay does not end at the image end"})
    cm = code_map(data)
    known = set()
    for ref in references.values():
        known |= set(code_map(ref).rom_imports)
    novel = sorted(set(cm.rom_imports) - known)
    if novel:
        raise Refusal(R.NOVEL_CODE, "LOCATED.acceptance",
                      {"reason": "ROM entry points no reference image calls", "rom": [hex(x) for x in novel[:16]]})
    once = {role: sitemap.sites[role].hits for role in ("cd_handler", "legacy_gate", "rx_prelude",
                                                        "dfu_timer_imm") if role in sitemap.sites}
    return {"overlay_ends_at_image_end": True, "rom_imports": len(cm.rom_imports),
            "rom_imports_known_to_references": True, "located_once": once,
            "cd_op1_form": "anchor cd_handler matched (op-1 dispatch is the known form)"}


# ------------------------------------------------------------ main stages --
def _locate_and_compare(normalised: bytes, *, ring: RingIdentity, references, ledger, backend,
                        session_kw: dict, record_kw: dict) -> Session:
    import whip.fwadapter as fa
    from whip.fwadapter import align
    from whip.fwadapter.emu import a1, startup

    try:
        ident = fa.identify(normalised, ledger=ledger)
        record_kw["identity"] = ident
        _family_gate(ident, ring, backend)
        sm = fa.locate(normalised, identity=ident)
        record_kw["sitemap_digest"] = sm.digest
        refs = dict(references if references is not None else default_references(exclude=[normalised]))
        checks = dump_acceptance(normalised, sm, refs)
    except Refusal as exc:
        return _stop(session_kw, "ROLLBACK_BUILT", ring, exc, record_kw)
    except Exception as exc:  # noqa: BLE001 - an unseen image must stop with a typed refusal
        return _stop(session_kw, "ROLLBACK_BUILT", ring, Refusal(
            R.ONBOARD_STATE, "LOCATED", {"unexpected": f"{type(exc).__name__}: {exc}"[:300]}), record_kw)
    session_kw.update(sitemap=sm, checks=checks, references=tuple(sorted(_sha(r) for r in refs.values())))
    try:
        rep = align.witness(normalised, sm, refs)
        record_kw["alignment"] = rep
        if not rep.passed:
            raise Refusal(R.NOVEL_CODE, "COMPARED.align",
                          {"coverage": dict(rep.coverage), "unmatched_roles": list(rep.unmatched_roles),
                           "floor": rep.floor})
        vendor = (startup.prove_vendor(normalised, sm), a1.prove_vendor(normalised, sm))
        session_kw["vendor_proofs"] = vendor
        bad = [p.id for p in vendor if not p.passed]
        if bad:
            raise Refusal(R.PROOF_FAILED, "COMPARED.vendor-emulation",
                          {"failed": bad, "detail": {p.id: p.detail for p in vendor if not p.passed}})
    except Refusal as exc:
        return _stop(session_kw, "LOCATED", ring, exc, record_kw)
    rec = _record("COMPARED", ring, **record_kw)
    row = propose_ledger_row(rec, container_sha256=_sha(normalised),
                             kind="vendor-installed" if record_kw.get("auth") in ("header-sha256", "dual-read")
                             else "vendor")
    record_kw["proposed_ledger_row"] = row
    return Session(record=_record("PROPOSED", ring, **record_kw), **session_kw)


def onboard_dumps(dumps: Sequence[PartitionDump], *, ring: RingIdentity,
                  references: Mapping[str, bytes] | None = None, ledger: Ledger | None = None,
                  backend: str | None = None) -> Session:
    """ACQUIRED .. PROPOSED from one or two acquired partition dumps (B's output)."""
    record_kw: dict = {}
    session_kw: dict = {}
    if not 1 <= len(dumps) <= 2:
        return _stop(session_kw, "ACQUIRED", ring, Refusal(R.ONBOARD_STATE, "ACQUIRED",
                                                          {"dumps": len(dumps)}), record_kw)
    for d in dumps:
        if d.ring != ring:
            return _stop(session_kw, "ACQUIRED", ring, Refusal(
                R.ACQ_IDENTITY, "ACQUIRED", {"dump_ring": asdict(d.ring), "ring": asdict(ring)}), record_kw)
    try:
        auth = partition.authenticate(dumps[0], dumps[1] if len(dumps) == 2 else None)
    except Refusal as exc:
        return _stop(session_kw, "ACQUIRED", ring, exc, record_kw)
    record_kw["auth"] = auth.auth
    # acquisition-safety-r3-02: a dump bound to a fake-ring (or any
    # unregistered-client) session is flagged; builds on it are capped at
    # ANALYSIS_ONLY and emit refuses them.
    record_kw["simulated_session"] = any(partition.session_simulated(d) for d in dumps)
    try:
        # Before any rollback container exists: the acquired payload must BE the
        # firmware the ring reports (its embedded version record equals the
        # ring's DIS string, its hardware equals the ring's). An image read from
        # 0x826000 that is another, self-consistent build refuses here.
        _acquired_is_reported_build(auth.dump.partition, ring)
        installed, normalised = partition.reconstruct(auth, firmware_string=ring.dis_firmware,
                                                      hardware_string=ring.dis_hardware)
    except Refusal as exc:
        return _stop(session_kw, "AUTHENTICATED", ring, exc, record_kw)
    record_kw["rollback_sha256"] = {installed.variant: installed.sha256, normalised.variant: normalised.sha256}
    session_kw.update(container=normalised.data, installed=installed.data, rollback=(installed, normalised),
                      header=bytes(auth.dump.partition[:NESTED_HEADER_SIZE]))
    return _locate_and_compare(normalised.data, ring=ring, references=references, ledger=ledger,
                               backend=backend, session_kw=session_kw, record_kw=record_kw)


def _acquired_is_reported_build(part_bytes: bytes, ring: RingIdentity) -> None:
    """Refuse ONBOARD_STATE unless the partition's payload carries the ring's DIS identity."""
    fam = family_for_hardware(ring.dis_hardware)
    problems = []
    try:
        records, release, date = container.version_records(bytes(WRAPPER_SIZE) + bytes(part_bytes),
                                                           ring.dis_hardware)
    except Refusal as exc:
        problems.append(f"no valid version record for hardware {ring.dis_hardware!r}: {exc.code.value}")
    else:
        embedded = f"{fam.dis_prefix if fam else ''}{release}{date}"
        if fam is None:
            problems.append(f"ring hardware {ring.dis_hardware!r} is not a known family")
        if embedded != ring.dis_firmware:
            problems.append(f"image version record {embedded!r} differs from ring DIS {ring.dis_firmware!r}")
    if problems:
        raise Refusal(R.ONBOARD_STATE, "AUTHENTICATED.version-gate", {"problems": problems},
                      not_done="no rollback container was built or written")


def rollback_from_container(data: bytes) -> tuple[RollbackContainer, RollbackContainer]:
    """(as-installed, normalised) for an OTA container input, via B's wrapper and verifier.

    ``as-installed`` is the input byte for byte; ``normalised`` sets the nested
    SHA, clears ``not_ready`` and re-wraps with the input's own strings.
    """
    fw = container._ascii(data, container.WRAPPER_FIRMWARE_OFFSET)
    hw = container.hardware_string(data)
    problems = partition.verify_container(data, require_ready=False)
    if problems:
        raise Refusal(R.CONTAINER, "ROLLBACK_BUILT", {"problems": problems})
    body = bytearray(data[WRAPPER_SIZE:])
    sha_off = container.SHA256_OFFSET - WRAPPER_SIZE
    flags_off = container.FLAGS_OFFSET - WRAPPER_SIZE
    body[sha_off:sha_off + 32] = hashlib.sha256(data[PAYLOAD_START:]).digest()
    flags = int.from_bytes(body[flags_off:flags_off + 2], "little") & ~NOT_READY_BIT
    body[flags_off:flags_off + 2] = flags.to_bytes(2, "little")
    normalised = partition.wrapper(bytes(body), fw, hw) + bytes(body)
    if wrapped := partition.verify_container(normalised, require_ready=True):
        raise Refusal(R.CONTAINER, "ROLLBACK_BUILT", {"problems": wrapped})
    if normalised != container.refresh(data):
        raise Refusal(R.CONTAINER, "ROLLBACK_BUILT", {"problems": ["normalised container differs from refresh()"]})
    payload = _sha(data[PAYLOAD_START:])
    return (RollbackContainer("as-installed", bytes(data), _sha(data), payload, fw, hw, False),
            RollbackContainer("normalised", normalised, _sha(normalised), payload, fw, hw, False))


def container_auth(data: bytes) -> str:
    """``input-container`` when a container's stored SHA verifies under either
    scheme (``container.sha_scheme``), else ``dual-read`` (content-unauthenticated)."""
    return "input-container" if container.sha_scheme(bytes(data)) is not None else "dual-read"


def onboard_container(data: bytes, *, ring: RingIdentity, references: Mapping[str, bytes] | None = None,
                      ledger: Ledger | None = None, backend: str | None = None) -> Session:
    """ACQUIRED .. PROPOSED for an OTA container file (no ring read).

    The auth label comes from the file's own stored SHA (phase 2 V-3):
    ``input-container`` when it verifies under the payload or vendor
    three-region scheme; ``dual-read`` when it verifies under neither (e.g. the
    as-installed file a dual-read onboarding wrote). A ``dual-read`` container
    keeps that label: its bundle writes only the as-installed bytes, named
    CONTENT-UNAUTHENTICATED, never a normalised container, and a build pins it
    with the dual-read flash blocker.
    """
    ledger = ledger or Ledger.load_default()
    record_kw: dict = {"auth": "input-container"}
    session_kw: dict = {}
    if ledger.is_denied(_sha(data)) or ledger.is_denied(_sha(data[PAYLOAD_START:])):
        return _stop(session_kw, "ACQUIRED", ring, Refusal(
            R.DENY_REVOKED, "ACQUIRED", {"file_sha256": _sha(data), "payload_sha256": _sha(data[PAYLOAD_START:])},
            not_done="the image was hashed only; nothing was parsed, built or written"), record_kw)
    record_kw["auth"] = container_auth(data)
    try:
        container.check_magic(data)
        container.check_structure(data)
        installed, normalised = rollback_from_container(data)
    except Refusal as exc:
        return _stop(session_kw, "AUTHENTICATED", ring, exc, record_kw)
    record_kw["rollback_sha256"] = {installed.variant: installed.sha256, normalised.variant: normalised.sha256}
    session_kw.update(container=normalised.data, installed=installed.data, rollback=(installed, normalised),
                      header=bytes(data[WRAPPER_SIZE:PAYLOAD_START]))
    return _locate_and_compare(normalised.data, ring=ring, references=references, ledger=ledger,
                               backend=backend, session_kw=session_kw, record_kw=record_kw)


def propose_ledger_row(record: OnboardingRecord, *, container_sha256: str | None = None,
                       kind: str = "vendor-installed") -> dict:
    """A ledger row for human review; ``reviewed_by`` is always None and nothing is written."""
    ident = record.identity
    if ident is None or record.sitemap_digest is None:
        raise Refusal(R.ONBOARD_STATE, "PROPOSED", {"reason": "record is not LOCATED"})
    fam = family_for_hardware(ident.hardware)
    return {
        "id": f"{ident.family}/{ident.embedded_release}{ident.embedded_date}-proposed",
        "label": f"{fam.dis_prefix if fam else ''}{ident.embedded_release}{ident.embedded_date} "
                 f"onboarded from {record.ring.name}",
        "family": ident.family,
        "embedded_version": f"{ident.embedded_release}{ident.embedded_date}",
        "kind": kind,
        "file_sha256": container_sha256 or ident.file_sha256,
        "payload_sha256": ident.payload_sha256,
        "base_eligible": True,
        "sitemap_digest": record.sitemap_digest,
        "provenance": {"ring": asdict(record.ring), "auth": record.auth,
                       "rollback_sha256": dict(record.rollback_sha256),
                       "alignment_coverage": dict(record.alignment.coverage) if record.alignment else None},
        "reviewed_by": None,
        "approved_placements": [],
        "static_findings": [],
        "proposed_by": "whip.fwadapter.onboard (never applied automatically)",
    }


def apply_attestation(record: OnboardingRecord, attestation: SensorAttestation) -> OnboardingRecord:
    """PROPOSED -> ATTESTED; refuses an attestation for another ring or payload."""
    if record.state != "PROPOSED" or record.identity is None:
        raise Refusal(R.ONBOARD_STATE, "ATTESTED", {"state": record.state})
    if attestation.ring != record.ring:
        raise Refusal(R.ATTEST_CHIP, "ATTESTED", {"reason": "attestation is for another ring"})
    if attestation.base_payload_sha256 != record.identity.payload_sha256:
        raise Refusal(R.ATTEST_CHIP, "ATTESTED", {"reason": "attestation is for another payload"})
    return replace(record, state="ATTESTED", attestation=attestation)


def attestation_plan(session: Session, ring: RingIdentity, *, ledger: Ledger | None = None):
    """C's chip-ID ReadPlan for this session (executed later by B's read-plan, on a device)."""
    from whip.fwadapter import attest
    if session.sitemap is None or session.record.identity is None or session.header is None:
        raise Refusal(R.ONBOARD_STATE, "ATTESTED", {"reason": "session is not LOCATED"})
    return attest.plan_chip_id(session.record.identity, session.sitemap, ring, header=session.header,
                               data=session.container, ledger=ledger)


def derived_attestation_plan(data: bytes, ring: RingIdentity, *, ledger: Ledger | None = None):
    """Chip-ID ReadPlan on a LEDGERED base container for a ring running a ledgered derived build of it.

    No onboarding session: the ring does not hold ``data`` (its rollback is the
    derived build, not this file), so this path admits only a base-eligible
    ledger row whose recorded ``sitemap_digest`` the locator reproduces;
    ``attest.plan_chip_id`` then requires the ring's DIS to be a derived row
    declaring this base (``attest.installed_derived_build``).
    """
    import whip.fwadapter as fa
    from whip.fwadapter import attest
    ledger = ledger or Ledger.load_default()
    ident = fa.identify(data, ledger=ledger)
    row = ledger.lookup(file_sha256=ident.file_sha256, payload_sha256=ident.payload_sha256)
    if row is None or not row.get("base_eligible") or row.get("id") != ident.ledger_row \
            or not row.get("sitemap_digest"):
        raise Refusal(R.ATTEST_CHIP, "attest.plan", {"reason": "the container is not a base-eligible ledger "
                                                               "row with a recorded sitemap_digest",
                                                     "row": (row or {}).get("id")},
                      not_done="no attestation plan was produced")
    sm = fa.locate(data, identity=ident)
    if sm.digest != row["sitemap_digest"]:
        raise Refusal(R.LOCATE_REGRESSION, "attest.plan", {"row": row["id"], "ledger": row["sitemap_digest"],
                                                          "located": sm.digest},
                      not_done="no attestation plan was produced")
    return attest.plan_chip_id(ident, sm, ring, header=bytes(data[WRAPPER_SIZE:PAYLOAD_START]), data=data,
                               ledger=ledger)


def run_offline(acquisition_dirs: Sequence[Path], *, ring: RingIdentity, out_dir: Path | None,
                references: Mapping[str, bytes] | None = None, ledger: Ledger | None = None) -> OnboardingRecord:
    """Design 8.1: load dumps from acquisition directories, onboard, optionally write artifacts."""
    try:
        dumps = [partition.load_dump(Path(d)) for d in acquisition_dirs]
    except Refusal as exc:
        return _stop({}, "ACQUIRED", ring, exc, {}).record
    session = onboard_dumps(dumps, ring=ring, references=references, ledger=ledger)
    if out_dir is not None:
        write_onboarding(out_dir, session)
    return session.record


# --------------------------------------------------------------- building --
def build_candidate(session: Session, *, stamp, attestation: SensorAttestation | None = None,
                    assume_chip_id: int | None = None, placement: str = "x48-branch",
                    recipe: str = "auto", ledger: Ledger | None = None, emu=None,
                    determinism: bool = True, template: str | None = None, attestation_evidence=None):
    """A's plan + build on the onboarded base; refuses unless the session reached PROPOSED or ATTESTED.

    An ``attestation`` needs its ``attestation_evidence`` (the executed chip-ID
    ReadPlan and ReadResult); P4 re-derives it.
    """
    import whip.fwadapter as fa
    if session.record.state not in ("PROPOSED", "ATTESTED") or session.container is None:
        raise Refusal(R.ONBOARD_STATE, "build", {"state": session.record.state,
                                                 "refusals": list(session.record.refusals)})
    p = fa.plan(session.container, recipe=recipe, placement=placement, attestation=attestation,
                assume_chip_id=assume_chip_id, stamp=stamp, ledger=ledger, template=template,
                attestation_evidence=attestation_evidence)
    rollback = pinned_rollback(session)
    return fa.build(p, emu=emu, ledger=ledger, rollback=rollback, ring=session.record.ring,
                    determinism=determinism, rollback_auth=session.record.auth,
                    rollback_simulated=session.record.simulated_session)


def pinned_rollback(session: Session) -> RollbackContainer:
    """The rollback container a build pins: one this session's bundle WRITES.

    ``header-sha256`` and ``input-container`` sessions pin the normalised
    container; a ``dual-read`` session pins the as-installed container (the
    only one written, named CONTENT-UNAUTHENTICATED), and the build records
    that authentication limit and a flash blocker (acquisition-safety-r2-02).
    """
    from whip.fwadapter.registry import rollback_withheld
    installed, normalised = session.rollback
    auth = session.record.auth
    for rb in (normalised, installed):
        if not rollback_withheld(rb.variant, auth):
            return rb
    raise Refusal(R.ONBOARD_STATE, "build", {"reason": "every rollback variant is withheld", "auth": auth})


def helper_targets(result) -> list[dict]:
    """Every helper literal and hook BL of a built image, resolved against THIS base.

    Each target is checked two ways: equal to the located SiteMap symbol, and
    equal to an independent derivation from the base's own displaced code.
    """
    from whip.fwadapter import helpers
    from whip.fwadapter.emu.harness import code_map
    plan, base, image = result.plan, result.base, result.image
    sm, s = plan.sitemap, plan.sitemap.symbols
    cm = code_map(base)
    rows = []
    if plan.template:
        tpl, _ = helpers.load(plan.template)
        host = plan.facts["host"][0]
        values = helpers.slot_values(tpl, image[host:host + len(tpl.code)], host=host, bias=sm.bias)
        derived = {
            "indicator_cancel": thumb.bl_target(base, s["sensor_enable"] + 4),
            "sensor_enable_resume": s["sensor_enable"] + 8 if cm.is_insn(s["sensor_enable"] + 8) else None,
            "chip_write": thumb.bl_target(base, s["chip_control"]
                                          + len(sigdsl.compile(S.ANCHORS["chip_control"].text)) - 6),
            "disc_cleanup": thumb.bl_target(base, s["disc_hook"]),
            "timer_stop_delete": thumb.bl_target(base, s["raw_stop_call"]),
        }
        for slot in tpl.slots:
            value = values[f"{slot.offset:#x}:{slot.symbol}"]
            row = {"slot": hex(host + slot.offset), "kind": slot.kind, "symbol": slot.symbol,
                   "value": hex(value), "located": hex(s[slot.symbol]), "equal_located": value == s[slot.symbol]}
            if slot.kind == "lit_thumb":
                row["is_function_entry_or_resume"] = (cm.is_evidenced_entry(value)
                                                      or slot.symbol in helpers.RESUME_SYMBOLS)
                d = derived.get(slot.symbol)
                row["derived_from_base_code"] = None if d is None else hex(d)
                row["equal_derived"] = d == value
            else:
                lo, hi = container.parse(base).tail.ram_data_range
                row["in_image_ram"] = lo <= value < hi
            rows.append(row)
    for off, (target, symbol, kind) in sorted(plan.facts.get("bl_targets", {}).items()):
        if kind not in ("bl", "bcc"):
            continue
        got = thumb.bl_target(image, off) if kind == "bl" else (thumb.bcc(image, off) or (None, None))[1]
        rows.append({"site": hex(off), "kind": kind, "symbol": symbol, "decoded": None if got is None else hex(got),
                     "planned": hex(target), "equal": got == target,
                     "target_is_entry_export_or_island": cm.is_evidenced_entry(target)
                     or target in plan.helper_exports.values()
                     or symbol == "x48_redirect_island"})
    return rows


def helper_targets_ok(rows: list[dict]) -> bool:
    for r in rows:
        if "slot" in r:
            if not r["equal_located"] or r.get("is_function_entry_or_resume") is False \
                    or r.get("equal_derived") is False or r.get("in_image_ram") is False:
                return False
        elif not (r["equal"] and r["target_is_entry_export_or_island"]):
            return False
    return True


# ---------------------------------------------------------------- writing --
def _safe_new_dir(out_dir: Path, *, outside_repo: bool) -> Path:
    """A NEW directory, never under firmware/data/ios, by FILESYSTEM IDENTITY
    (case-insensitive volume, symlinks) via ``whip.fwadapter.paths``."""
    from whip.fwadapter import paths
    out = Path(out_dir).resolve()
    if paths.forbidden_root(out, repo_root=REPO_ROOT, roots=FORBIDDEN_ROOTS) is not None:
        raise Refusal(R.OUT_FORBIDDEN_PATH, "write", {"path": str(out)}, not_done="nothing was written")
    if outside_repo and paths.inside_repo(out, repo_root=REPO_ROOT):
        raise Refusal(R.OUT_FORBIDDEN_PATH, "write",
                      {"path": str(out), "reason": "an unproven candidate is never written inside the repository"},
                      not_done="nothing was written")
    if out.exists():
        raise Refusal(R.OUT_EXISTS, "write", {"path": str(out)}, not_done="nothing was written")
    out.mkdir(parents=True, exist_ok=False)
    return out


def _write(path: Path, blob: bytes | str) -> None:
    with open(path, "xb") as f:
        f.write(blob.encode() if isinstance(blob, str) else blob)


DUAL_READ_LIMIT = ("dual-read authentication shows two complete sessions returned equal bytes; it cannot "
                   "detect a deterministic misread by the CD handler")


def _rollback_files(out: Path, session: Session) -> dict[str, Path]:
    """Write rollback containers ONLY for a session that was not refused.

    A refused session (wrong version, failed locate or comparison) writes no
    container: its bytes may not be the ring's firmware. A ``dual-read``
    session writes only ``as-installed``, named CONTENT-UNAUTHENTICATED, and
    never a normalised container whose fresh 'ready' SHA would make a
    possible misread look self-consistent.
    """
    from whip.fwadapter.registry import rollback_withheld
    if not session.rollback or session.refusal is not None:
        return {}
    written = {}
    dual = session.record.auth == "dual-read"
    for rb in session.rollback:
        if rollback_withheld(rb.variant, session.record.auth):
            continue
        tag = "-DUAL-READ-CONTENT-UNAUTHENTICATED" if dual else ""
        p = out / f"rollback-{rb.variant}{tag}-{rb.sha256[:16]}.bin"
        _write(p, rb.data)
        written[rb.variant] = p
    return written


def record_json(record: OnboardingRecord) -> dict:
    from whip.fwadapter import align
    return {
        "schema": "whip.fwadapter.onboarding.v1", "state": record.state, "ring": asdict(record.ring),
        "identity": None if record.identity is None else asdict(record.identity), "auth": record.auth,
        "rollback_sha256": dict(record.rollback_sha256), "sitemap_digest": record.sitemap_digest,
        "alignment": None if record.alignment is None else align.report_json(record.alignment),
        "attestation": None if record.attestation is None else asdict(record.attestation),
        "proposed_ledger_row": record.proposed_ledger_row, "refusals": list(record.refusals),
        "physically_validated": False,
        "authentication_limits": [DUAL_READ_LIMIT] if record.auth == "dual-read" else [],
        "simulated_session": record.simulated_session,
    }


def session_sha_scheme(session: Session) -> str | None:
    """Stored-SHA scheme of the as-installed bytes (``payload``, ``vendor-3region``
    or None when neither verifies); recomputed from the bytes, never stored."""
    return None if session.installed is None else container.sha_scheme(session.installed)


def session_record_json(session: Session) -> dict:
    """``record_json`` plus the as-installed stored-SHA scheme."""
    return {**record_json(session.record), "sha_scheme": session_sha_scheme(session)}


def write_onboarding(out_dir: Path, session: Session) -> dict[str, Path]:
    """Onboarding artifacts (record, rollback containers, sitemap, proposed row) into a NEW directory."""
    from whip.fwadapter.locate import sitemap_json
    out = _safe_new_dir(out_dir, outside_repo=False)
    paths = {"record": out / "onboarding-record.json"}
    _write(paths["record"], json.dumps(session_record_json(session), indent=1, sort_keys=True, default=str))
    for variant, p in _rollback_files(out, session).items():
        paths[f"rollback-{variant}"] = p
    if session.sitemap is not None:
        paths["sitemap"] = out / "sitemap.json"
        _write(paths["sitemap"], json.dumps(sitemap_json(session.sitemap), indent=1, sort_keys=True, default=str))
    if session.record.proposed_ledger_row:
        paths["row"] = out / "proposed-ledger-row.json"
        _write(paths["row"], json.dumps(session.record.proposed_ledger_row, indent=1, sort_keys=True))
    return paths


def proof_report(session: Session, result, *, extra: Mapping | None = None) -> dict:
    """Every proof, the helper-target table and the limits, as one JSON-able report."""
    rows = helper_targets(result)
    return {
        "schema": "whip.fwadapter.proof-report.v1",
        "tier": result.tier, "tier_reasons": result.manifest.get("tier_reasons"),
        "physically_validated": False,
        "image_sha256": _sha(result.image), "base_sha256": _sha(result.base),
        "recipe": result.plan.recipe, "placement": result.plan.placement, "template": result.plan.template,
        "onboarding": session_record_json(session), "dump_acceptance": dict(session.checks),
        "vendor_proofs": [{"id": p.id, "passed": p.passed, "detail": p.detail, "limits": p.limits}
                          for p in session.vendor_proofs],
        "proofs": [{"id": p.id, "passed": p.passed, "detail": p.detail, "limits": p.limits} for p in result.proofs],
        "mutation": result.manifest["proofs"]["mutation"],
        "helper_targets": rows, "helper_targets_ok": helper_targets_ok(rows),
        "not_proven": list(NOT_PROVEN),
        **(dict(extra) if extra else {}),
    }


def write_bundle(out_dir: Path, session: Session, result, *, extra: Mapping | None = None,
                 attestation_plan_json: Mapping | None = None) -> dict[str, Path]:
    """Analysis bundle for a NON-proven build, written only outside the repository.

    Files: A's manifest (which records the candidate's SHA-256), the
    fingerprint plan, the rollback containers of a non-refused session, the
    proof report, the onboarding record, the proposed ledger row and (if
    given) the chip-ID attestation plan. The candidate IMAGE BYTES are never
    written here (design 1.2: only OFFLINE_PROVEN images are written, and only
    by ``emit``); ``candidate.sha256`` names it. Denied or DO_NOT_FLASH outputs
    refuse.
    """
    from whip.fwadapter import fingerprint as fp_mod
    from whip.fwadapter import manifest as manifest_mod
    from whip.fwadapter.registry import DO_NOT_FLASH
    if result.tier == "OFFLINE_PROVEN":
        raise Refusal(R.OUTPUT_DENIED, "write_bundle", {"reason": "OFFLINE_PROVEN images are written by emit()"})
    if manifest_mod.verify(result.manifest) or result.manifest["output"]["sha256"] != _sha(result.image):
        raise Refusal(R.PROOF_FAILED, "write_bundle", {"reason": "manifest does not describe the image"})
    led = Ledger.load_default()
    if led.is_denied(_sha(result.image)) or led.is_denied(_sha(result.image[PAYLOAD_START:])):
        raise Refusal(R.OUTPUT_DENIED, "write_bundle", {"sha256": _sha(result.image)})
    out = _safe_new_dir(out_dir, outside_repo=True)
    sha = _sha(result.image)
    paths = {
        "proof_report": out / "proof-report.json", "manifest": out / "manifest.json",
        "fingerprint": out / "fingerprint.json", "record": out / "onboarding-record.json",
    }
    _write(paths["proof_report"], json.dumps(proof_report(session, result, extra=extra), indent=1,
                                             sort_keys=True, default=str))
    _write(paths["manifest"], manifest_mod.dumps(result.manifest))
    _write(paths["fingerprint"], fp_mod.dumps(result.fingerprint))
    _write(paths["record"], json.dumps(session_record_json(session), indent=1, sort_keys=True, default=str))
    if session.record.proposed_ledger_row:
        paths["row"] = out / "proposed-ledger-row.json"
        _write(paths["row"], json.dumps(session.record.proposed_ledger_row, indent=1, sort_keys=True))
    if attestation_plan_json is not None:
        paths["attestation_plan"] = out / "attestation-plan.json"
        _write(paths["attestation_plan"], json.dumps(attestation_plan_json, indent=1, sort_keys=True))
    for variant, p in _rollback_files(out, session).items():
        paths[f"rollback-{variant}"] = p
    paths["candidate_sha256"] = out / "candidate.sha256"
    _write(paths["candidate_sha256"],
           f"{sha}  {result.plan.identity.family}-candidate.{result.tier}-NOT-WRITTEN"
           f"{' (DO_NOT_FLASH)' if sha in DO_NOT_FLASH else ''}\n")
    return paths
