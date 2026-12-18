"""Chip-ID attestation ``ReadPlan`` and its parser (design 8.4, contracts K7/K10).

The accelerometer chip ID is a RAM byte the firmware sets at runtime; both the
STK8321 (``0x23``) and LIS2DW12 (``0x44``) driver paths exist in every known
image, so the chip cannot be decided statically. This module builds the one
fixed read plan an orchestrator may execute (through engineer B's
``read-plan`` subcommand, on a device, with the user's confirmation; nothing
here touches a ring) and parses its result.

The chip-ID address is DERIVED from this image's code, not assumed: walking
back from the located chip selector (``cmp r0,#0x23; beq ...``) the value
compared is ``ldrb r0,[rB,#k]`` with ``rB`` loaded by ``ldr rB,=X``; the
address ``X + k`` must equal the located ``accel_driver_base_ram`` (constraint
5: the same literal in three functions) with ``k == 0``. Anything else refuses
``ATTEST_CHIP`` before a plan exists.

Plan (``purpose="chip-id-attestation"``, ``repeats=2``, four requests):

1. 14 bytes at ``0x826000``: the nested header prefix the ring actually holds
   (``expect_base`` = the acquired, as-installed header). These bytes carry
   only the header magic, flags, type, declared payload LENGTH and two UUID
   bytes: they show the ring holds an image of the same length and header
   state, NOT that it holds the same payload content;
2. one byte at the chip-ID address.

The executor (``acquire.execute_read_plan``) adds one trailing sentinel
re-read of read 1; it is in the transcript, not in the result's replies.
``pipeline.plan`` P4 accepts an attestation only together with this plan and
its result, and re-derives it with ``parse_chip_id``.

``parse_chip_id`` requires the plan hash, both passes equal, the header equal
to the acquired one, a confirmed disconnect and a chip ID in ``{0x23, 0x44}``;
anything else refuses ``ATTEST_CHIP``. Limits: one sample of a runtime byte; it
says which driver path ran at that moment, not that the sensor works.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from whip.fwadapter import thumb
from whip.fwadapter.contracts import (
    APP_PARTITION_ADDRESS, CD01_MAX_READ, NESTED_HEADER_SIZE, PAYLOAD_START, RAM_WINDOW,
    Identity, ReadPlan, ReadResult, Refusal, RefusalCode, RingIdentity, SensorAttestation, SiteMap,
)
from whip.fwadapter.registry import Ledger
from whip.fwadapter.signatures import CHIP_ID_LIS2DW12, CHIP_ID_STK8321

PURPOSE = "chip-id-attestation"
ACCEPTED_CHIPS = frozenset({CHIP_ID_STK8321, CHIP_ID_LIS2DW12})
HEADER_PREFIX = CD01_MAX_READ                 # the first 14 header bytes (one CD01 read)
WALK_BACK = 12                                # instructions searched before the selector
R = RefusalCode
FIRMWARE_DIR = Path(__file__).resolve().parents[2] / "firmware"


def _refuse(stage: str, **detail) -> Refusal:
    return Refusal(R.ATTEST_CHIP, stage, detail, not_done="no attestation plan or attestation was produced")


def _derive_address(data: bytes, sitemap: SiteMap) -> tuple[int, tuple[tuple[int, int], ...]]:
    """(address, every file span the derivation read): selector, walked instructions, literal."""
    reads: list[tuple[int, int]] = []
    sel = sitemap.symbols["chip_selector"]
    reads.append((sel, 2))
    first = thumb.hw(data, sel)
    if first & 0xFF00 != 0x2800:                       # cmp r0,#imm (the selector anchor starts with it)
        raise _refuse("attest.address", reason="selector does not compare r0", at=hex(sel))
    o, load = sel - 2, None
    for _ in range(WALK_BACK):
        if o < PAYLOAD_START:
            break
        reads.append((o, 4))                           # a 32-bit form is decoded from up to 4 bytes
        h = thumb.hw(data, o)
        if 0 in thumb.writes_regs(data, o):
            if h & 0xF800 == 0x7800 and h & 7 == 0:   # ldrb r0,[rB,#imm5]
                load = (o, (h >> 3) & 7, (h >> 6) & 0x1F)
            break
        o -= 2
    if load is None:
        raise _refuse("attest.address", reason="no ldrb r0 feeding the selector")
    at, base_reg, imm = load
    o, lit = at - 2, None
    for _ in range(WALK_BACK):
        reads.append((o, 4))
        if base_reg in thumb.writes_regs(data, o):
            r = thumb.ldr_literal(data, o)
            if r is not None and r[0] == base_reg:
                lit = r[2]
                reads.append((r[1], 4))
            break
        o -= 2
    if lit is None:
        raise _refuse("attest.address", reason="selector base register not loaded from a literal")
    address = lit + imm
    if imm != 0 or address != sitemap.symbols["accel_driver_base_ram"] \
            or not RAM_WINDOW[0] <= address < RAM_WINDOW[1]:
        raise _refuse("attest.address", derived=hex(address), imm=imm,
                      located=hex(sitemap.symbols["accel_driver_base_ram"]))
    return address, tuple(reads)


def chip_id_address(data: bytes, sitemap: SiteMap) -> int:
    """RAM address the chip selector compares, derived from this image's code."""
    return _derive_address(data, sitemap)[0]


@dataclass(frozen=True)
class InstalledBuild:
    """A ledgered derived build of the planned base, proven attestable in its place."""
    row: str                         # derived ledger row id
    dis_firmware: str                # the DIS string the ring reports for it
    file_sha256: str
    payload_sha256: str
    path: str                        # repo-relative archived file the prefix came from
    header_prefix: bytes             # its nested header's first 14 bytes (as installed by DFU)
    chip_id_addr: int                # equal in base and derived (proven)
    derivation_spans: tuple[tuple[int, int], ...]   # base file spans the address derivation read
    differing_bytes: int             # base vs derived, whole file

    def as_tuple(self) -> tuple[str, str, str]:
        return (self.row, self.file_sha256, self.payload_sha256)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def installed_derived_build(identity: Identity, sitemap: SiteMap, ring: RingIdentity, *, data: bytes,
                            ledger: Ledger | None = None,
                            firmware_dir: Path | None = None) -> InstalledBuild:
    """Prove that ``ring`` (whose DIS differs from ``identity``'s) runs a ledgered derived build
    of the base ``data`` whose chip-ID byte lives at the same, code-derived address.

    Accepted only when: exactly one ``kind=derived`` ledger row of this family reports
    ``ring.dis_firmware``; its ``base_row`` is the ledger row ``data`` is (by hash); no
    declared reproduction of that row names another base; the archived file of that row is
    found by SHA-256 and its payload SHA-256, hardware, DIS and size match; the bytes the
    chip-ID address derivation reads are identical in both images; and the address,
    recomputed on the derived image (with the base's and its own located SiteMap), is
    equal. Anything else refuses ``ATTEST_CHIP``.
    """
    from whip.fwadapter.identify import identify as _identify
    from whip.fwadapter.locate import locate as _locate
    from whip.fwadapter.registry import Ledger as _Ledger, family_for_hardware
    stage = "attest.installed"
    ledger = ledger or _Ledger.load_default()
    firmware_dir = Path(firmware_dir) if firmware_dir is not None else FIRMWARE_DIR
    if data is None:
        raise _refuse(stage, reason="a derived installed build needs the base container bytes")
    fam = family_for_hardware(identity.hardware)
    if fam is None or not ring.dis_firmware.startswith(fam.dis_prefix):
        raise _refuse(stage, reason="ring DIS firmware is not of this hardware family", ring=ring.dis_firmware)
    if _sha(data) != identity.file_sha256 or _sha(data[PAYLOAD_START:]) != identity.payload_sha256:
        raise _refuse(stage, reason="container bytes are not the identified base")
    base_row = ledger.lookup(file_sha256=identity.file_sha256, payload_sha256=identity.payload_sha256)
    if base_row is None or base_row.get("id") != identity.ledger_row \
            or base_row.get("payload_sha256") != identity.payload_sha256 or not base_row.get("base_eligible"):
        raise _refuse(stage, reason="the planned image is not a base-eligible ledger row",
                      row=(base_row or {}).get("id"))
    rows = [r for r in ledger.rows if r.get("kind") == "derived" and r.get("family") == identity.family
            and f"{fam.dis_prefix}{r.get('embedded_version')}" == ring.dis_firmware]
    if not rows:
        raise _refuse(stage, reason="ring DIS firmware is neither the image's version record nor a "
                                    "ledgered derived build", ring=ring.dis_firmware,
                      image=identity.dis_firmware)
    if len(rows) != 1:
        raise _refuse(stage, reason="ring DIS firmware names more than one ledgered derived build",
                      rows=sorted(r.get("id") for r in rows))
    row = rows[0]
    if row.get("base_row") != base_row["id"]:
        raise _refuse(stage, reason="the derived row's declared base is not the planned image",
                      row=row.get("id"), declared_base=row.get("base_row"), planned=base_row["id"])
    from whip.fwadapter import recipes
    for rep in recipes.reproductions():
        if rep.row_id == row["id"] and rep.base_sha256 != base_row.get("file_sha256"):
            raise _refuse(stage, reason="a declared reproduction of the derived row names another base",
                          row=row["id"], reproduction_base=rep.base_sha256)
    path = None
    for candidate in sorted(firmware_dir.glob("*.bin")):
        if _sha(candidate.read_bytes()) == row.get("file_sha256"):
            path = candidate
            break
    if path is None:
        raise _refuse(stage, reason="no archived file matches the derived row's file SHA-256", row=row["id"])
    derived = path.read_bytes()
    if _sha(derived) != row.get("file_sha256") or _sha(derived[PAYLOAD_START:]) != row.get("payload_sha256"):
        raise _refuse(stage, reason="the archived derived file does not hash to its ledger row", row=row["id"])
    if len(derived) != len(data):
        raise _refuse(stage, reason="the derived file differs in size from the base", row=row["id"])
    address, spans = _derive_address(data, sitemap)
    differing = [i for i in range(len(data)) if data[i] != derived[i]]
    touched = sorted({i for i in differing for lo, n in spans if lo <= i < lo + n})
    if touched:
        raise _refuse(stage, reason="the derived build's edits touch the chip-ID address derivation",
                      offsets=[hex(i) for i in touched])
    try:
        d_ident = _identify(derived, ledger=ledger)
        d_sm = _locate(derived, identity=d_ident)
    except Refusal as exc:
        raise _refuse(stage, reason="the derived file does not identify/locate", cause=exc.code.value,
                      cause_detail=dict(exc.detail)) from exc
    if d_ident.hardware != identity.hardware or d_ident.dis_firmware != ring.dis_firmware \
            or d_ident.size != identity.size or d_ident.ledger_row != row["id"]:
        raise _refuse(stage, reason="the derived file's identity does not match the ring or the base",
                      hardware=d_ident.hardware, dis=d_ident.dis_firmware, size=d_ident.size)
    for key in ("chip_selector", "accel_driver_base_ram"):
        if d_sm.symbols.get(key) != sitemap.symbols.get(key):
            raise _refuse(stage, reason="derived image locates a different chip-ID symbol", symbol=key)
    for addr in (chip_id_address(derived, sitemap), chip_id_address(derived, d_sm)):
        if addr != address:
            raise _refuse(stage, reason="chip-ID address differs between base and derived build",
                          base=hex(address), derived=hex(addr))
    prefix = bytes(derived[PAYLOAD_START - NESTED_HEADER_SIZE:][:HEADER_PREFIX])
    rel = path.relative_to(firmware_dir.parent) if firmware_dir.parent in path.parents else path
    return InstalledBuild(row=row["id"], dis_firmware=ring.dis_firmware, file_sha256=row["file_sha256"],
                          payload_sha256=row["payload_sha256"], path=str(rel), header_prefix=prefix,
                          chip_id_addr=address, derivation_spans=spans, differing_bytes=len(differing))


def plan_chip_id(identity: Identity, sitemap: SiteMap, ring: RingIdentity, *, header: bytes,
                 data: bytes | None = None, ledger: Ledger | None = None,
                 firmware_dir: Path | None = None) -> ReadPlan:
    """The fixed four-request attestation plan for ``ring`` holding ``identity``.

    ``header`` is the acquired partition's nested header as the RING holds it
    (as-installed), at least 14 bytes. ``data`` (the container) enables the
    code-derived address check and is required whenever it is available.

    When the ring's DIS firmware is not ``identity``'s, the ring must run a
    ledgered DERIVED build of this base (``installed_derived_build``; ``data``
    required). The plan then expects that build's nested header prefix (from
    its hash-verified archived file; ``header`` is not used) and records it in
    ``ReadPlan.installed_build``.
    """
    if ring.dis_hardware != identity.hardware:
        raise _refuse("attest.plan", reason="ring hardware differs from the image",
                      ring=ring.dis_hardware, image=identity.hardware)
    installed = None
    if ring.dis_firmware != identity.dis_firmware:
        installed = installed_derived_build(identity, sitemap, ring, data=data, ledger=ledger,
                                            firmware_dir=firmware_dir)
        header = installed.header_prefix
    prefix = bytes(header[:HEADER_PREFIX])
    if len(prefix) != HEADER_PREFIX or prefix[:2] != bytes.fromhex("0c00") \
            or int.from_bytes(prefix[8:12], "little") != identity.size - PAYLOAD_START:
        raise _refuse("attest.plan", reason="header prefix does not describe this image")
    address = chip_id_address(data, sitemap) if data is not None else sitemap.symbols["accel_driver_base_ram"]
    if data is not None and data[PAYLOAD_START - NESTED_HEADER_SIZE + 4:PAYLOAD_START - NESTED_HEADER_SIZE + 12] \
            != prefix[4:12]:
        raise _refuse("attest.plan", reason="header prefix type/length differ from the container")
    return ReadPlan(purpose=PURPOSE, ring=ring,
                    reads=((APP_PARTITION_ADDRESS, HEADER_PREFIX), (address, 1)), repeats=2,
                    expect_target=(None, None), expect_base=(prefix.hex(), None),
                    installed_build=None if installed is None else installed.as_tuple())


def check_installed(plan: ReadPlan, identity: Identity, sitemap: SiteMap, *, data: bytes,
                    ledger: Ledger | None = None, firmware_dir: Path | None = None) -> InstalledBuild | None:
    """Re-derive the plan's installed-build claim (None when it was taken on the base itself)."""
    stage = "attest.installed"
    if plan.installed_build is None:
        if plan.ring.dis_firmware != identity.dis_firmware:
            raise _refuse(stage, reason="ring DIS firmware differs from the image's version record and "
                                        "the plan names no installed derived build",
                          ring=plan.ring.dis_firmware, image=identity.dis_firmware)
        return None
    installed = installed_derived_build(identity, sitemap, plan.ring, data=data, ledger=ledger,
                                        firmware_dir=firmware_dir)
    if installed.as_tuple() != tuple(plan.installed_build) \
            or plan.expect_base[0] != installed.header_prefix.hex() or plan.reads[1][0] != installed.chip_id_addr:
        raise _refuse(stage, reason="the plan's installed build, header prefix or address is not the "
                                    "re-derived one", plan=list(plan.installed_build))
    return installed


def parse_chip_id(plan: ReadPlan, result: ReadResult, *, identity: Identity) -> SensorAttestation:
    """``SensorAttestation`` from an executed plan, or ``Refusal(ATTEST_CHIP)``."""
    stage = "attest.parse"
    if plan.purpose != PURPOSE or plan.repeats != 2 or len(plan.reads) != 2:
        raise _refuse(stage, reason="not a chip-ID attestation plan")
    if result.plan_sha256 != plan.sha256():
        raise _refuse(stage, reason="result is for another plan")
    if (plan.installed_build is None) != (plan.ring.dis_firmware == identity.dis_firmware):
        raise _refuse(stage, reason="the plan's installed build does not agree with the ring's DIS firmware",
                      ring=plan.ring.dis_firmware, image=identity.dis_firmware)
    if not result.disconnect_confirmed:
        raise _refuse(stage, reason="disconnect not confirmed")
    if len(result.replies) != plan.max_requests():
        raise _refuse(stage, reason="reply count", replies=len(result.replies))
    first, second = result.replies[:2], result.replies[2:]
    equal = first == second
    if not equal:
        raise _refuse(stage, reason="the two passes differ")
    header, chip = first
    if len(header) != HEADER_PREFIX or header.hex() != plan.expect_base[0]:
        raise _refuse(stage, reason="header differs from the acquired image", got=header.hex())
    if len(chip) != 1 or chip[0] not in ACCEPTED_CHIPS:
        raise _refuse(stage, reason="chip ID is neither STK8321 (0x23) nor LIS2DW12 (0x44)",
                      chip_id=chip.hex())
    return SensorAttestation(ring=plan.ring, base_payload_sha256=identity.payload_sha256,
                             chip_id_addr=plan.reads[1][0], chip_id=chip[0], reads_equal=equal,
                             plan_sha256=plan.sha256(), transcript_sha256=result.transcript_sha256,
                             installed_build=plan.installed_build)
