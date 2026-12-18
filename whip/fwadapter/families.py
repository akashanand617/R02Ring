"""Family registry (docs/UNIFIED_ADAPTER_PHASE2.md 4.5, section 6): one row per documented family.

The family key is the hardware string the ring reports (DIS 0x2A27, OTA header
0x30). Only rows with ``status == "ported"`` have a port (container codec +
identify + locate) and appear in ``registry.FAMILIES``, which the pipeline
uses; every other row is documentation with an explicit reason and is used by
no build path. Nothing in an unported row is guessed: unknown values are None
or (), and every claim carries the evidence tag of its source
(``[S]`` stated by a public source, ``[O]`` observed in a public file, ``[I]``
inference, ``[J]`` checked by a command in this repository, ``[R]`` read from
a repository file), taken from ``build/adapter-work/notes/public-families.md``.
A family leaves ``NO_IMAGE`` only when an image is in the repository and passes
identify/locate with a reviewed signature change. No I/O except reading the
ledger's row ids; no BLE.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Sequence

from whip.fwadapter.contracts import APP_PAYLOAD_ADDRESS
from whip.fwadapter.registry import FAMILIES, Ledger

PORT_REALTEK = "realtek-qring-rtl8762e"
STATUSES = ("ported", "NO_IMAGE", "NO_PORT", "FOREIGN_CONTAINER", "OUT_OF_SCOPE")


@dataclass(frozen=True)
class FamilyRow:
    hardware: str                       # DIS 2A27 / OTA 0x30 string; the family key
    aliases: tuple[str, ...]            # e.g. ("RT02R12_V3.1",)
    firmware_pattern: str               # e.g. "RT02CR_3.12.xx_YYMMDD"
    known_versions: tuple[str, ...]     # only as documented
    soc: str | None
    container: Literal["e5c3bd81", "78563412", "other", "unknown"]
    app_base: int | None                # None = unknown (or known only as text in evidence)
    accel_parts: tuple[str, ...]        # documented parts; () = unknown
    optical: str | None
    retail: tuple[str, ...]
    status: Literal["ported", "NO_IMAGE", "NO_PORT", "FOREIGN_CONTAINER", "OUT_OF_SCOPE"]
    port: str | None                    # PORT_REALTEK for ported rows only
    images_in_repo: tuple[str, ...]     # ledger row ids
    evidence: tuple[str, ...]
    reason: str | None                  # required unless status == "ported"
    sha_scheme_written: str | None = None   # stored-SHA scheme the adapter writes; None = unknown


def _ledger_ids(hardware: str) -> tuple[str, ...]:
    fam = FAMILIES.get(hardware)
    if fam is None:
        return ()
    return tuple(r["id"] for r in Ledger.load_default().rows if r.get("family") == fam.name)


_NOTE = "build/adapter-work/notes/public-families.md"

FAMILY_ROWS: tuple[FamilyRow, ...] = (
    FamilyRow(
        hardware="RT02CR_V3.1", aliases=(), firmware_pattern="RT02CR_3.12.xx_YYMMDD",
        known_versions=("RT02CR_3.12.00_251205", "RT02CR_3.12.01_260428", "RT02CR_3.12.02_260824"),
        soc="RTL8762E", container="e5c3bd81", app_base=APP_PAYLOAD_ADDRESS,
        accel_parts=("STK8321",), optical="VC30F", retail=("R02",), status="ported", port=PORT_REALTEK,
        images_in_repo=_ledger_ids("RT02CR_V3.1"),
        evidence=("[R] CLAUDE.md 'The ring' and firmware handoff (RTL8762E, STK8321 I2C 0x1f, VC30F)",
                  "[J] identify + locate on every archived RT02CR image (tests/test_fwadapter_locate.py)",
                  "[R] 3.12.01_260428 is the D507 factory image read off the ring "
                  "(firmware/rt02cr-d507-stock-3.12.01-restore.bin)",
                  f"[S] public 3.12.00_251205; 3.12.07 is a Nosh118 marker, not a vendor release ({_NOTE} 2d)"),
        reason=None, sha_scheme_written="payload"),
    FamilyRow(
        hardware="RT12COL_V1.0", aliases=(), firmware_pattern="RT12COL_1.00.xx_YYMMDD",
        known_versions=("RT12COL_1.00.00",), soc="RTL8762E", container="e5c3bd81",
        app_base=APP_PAYLOAD_ADDRESS, accel_parts=("LIS2DW12",), optical=None, retail=("R02-like",),
        status="ported", port=PORT_REALTEK, images_in_repo=_ledger_ids("RT12COL_V1.0"),
        evidence=("[R] CLAUDE.md RT12COL sections and whip/fwrt12col_unified.py (LIS2DW12, chip ID 0x44)",
                  "[J] identify + locate on rt12col-stock-1.00.00.bin (reconstructed stock)",
                  f"[S] lachlanmcalpine: RT02CR image boots but loses the accelerometer ({_NOTE} 2e)"),
        reason=None, sha_scheme_written="payload"),
    FamilyRow(
        hardware="RT02R_V3.1", aliases=("RT02R12_V3.1",), firmware_pattern="RT02R_3.1x.xx_YYMMDD",
        known_versions=("RT02R_3.11.00_250611", "RT02R12_3.12.00_251125"), soc=None, container="e5c3bd81",
        app_base=None, accel_parts=(), optical=None, retail=("R02",), status="NO_IMAGE", port=None,
        images_in_repo=(),
        evidence=(f"[S Nosh118] same file size and patch offsets as RT02CR ({_NOTE} 2c)",
                  "[I] same body as RT02CR, therefore RTL8762E (not assumed here)"),
        reason="no image in repo; public notes say same body as RT02CR [S Nosh118], not assumed"),
    FamilyRow(
        hardware="RT09_V3.1", aliases=(), firmware_pattern="RT09_3.10.xx_YYMMDD",
        known_versions=("RT09_3.10.16", "RT09_3.10.21_251107", "RT09_3.10.22_260420"), soc=None,
        container="e5c3bd81", app_base=None, accel_parts=(), optical=None, retail=("R09",),
        status="NO_IMAGE", port=None, images_in_repo=(),
        evidence=(f"[S JohnnySn0w] wrapper, 0x50/0x450 layout and flags 0x0981 as RT02R ({_NOTE} 2f)",
                  "[S, weak] R09 manual lists 'ST LIS2DOCTR' accelerometer; part not verified"),
        reason="no image in repo"),
    FamilyRow(
        hardware="RT11CR_V1.0", aliases=(), firmware_pattern="RT11CR_1.00.xx_YYMMDD",
        known_versions=("RT11CR_1.00.08_250514",), soc=None, container="e5c3bd81", app_base=None,
        accel_parts=(), optical="VC30F", retail=("R12",), status="NO_IMAGE", port=None, images_in_repo=(),
        evidence=(f"[S luki34567780] RTL8762C ('Bee2') per the author, load 0x826400; E vs C unresolved ({_NOTE} 2g)",
                  "[S PulseLoop] 'ST LIS2DOC' accelerometer; LIS2DOC vs LIS2DW12 unverified",
                  "[S] ROM bootloader validates SHA-256 (strict)"),
        reason="no image in repo; public boot validation reported strict"),
    FamilyRow(
        hardware="RY02_V3.0", aliases=(), firmware_pattern="RY02_3.00.xx_YYMMDD",
        known_versions=("RY02_3.00.33_250117", "RY02_3.00.38_250403"), soc=None, container="e5c3bd81",
        app_base=None, accel_parts=(), optical=None, retail=("R02",), status="NO_IMAGE", port=None,
        images_in_repo=(),
        evidence=(f"[O] entry vector gives app base 0x824000, not the port's 0x826400 ({_NOTE} 2a)",
                  "[O] source path lis3dh_spi.c: LIS3DH-class part on SPI [I]"),
        reason="no image in repo; app base 0x824000 differs from the port's 0x826400"),
    FamilyRow(
        hardware="RY03CR_V1.0", aliases=(), firmware_pattern="RY03CR_1.00.xx_YYMMDD",
        known_versions=("RY03CR_1.00.06_241212",), soc=None, container="e5c3bd81", app_base=None,
        accel_parts=(), optical=None, retail=("R10",), status="NO_IMAGE", port=None, images_in_repo=(),
        evidence=(f"[S forgering] RTL8762E family by ROM-call match ({_NOTE} 2b)",
                  "[S marketing, not verified against the image] VC30F + STK8321",
                  "[S] a stale three-region SHA-256 was rejected (strict)"),
        reason="no image in repo; public reports strict SHA"),
    FamilyRow(
        hardware="R02_V1.0", aliases=(), firmware_pattern="R02_1.00.xx_YYMMDD",
        known_versions=("R02_1.00.05_211220",), soc=None, container="e5c3bd81", app_base=None,
        accel_parts=(), optical=None, retail=(), status="NO_IMAGE", port=None, images_in_repo=(),
        evidence=(f"[O] e5c3bd81 wrapper, Realtek header, strings lis3dh_spi.c and wristband paths ({_NOTE} 2h)",
                  "[I] wristband lineage; probably not the ring"),
        reason="no image in repo; wristband lineage, unclear product"),
    FamilyRow(
        hardware="RY10HCR", aliases=(), firmware_pattern="RY10HCR_*", known_versions=(), soc=None,
        container="unknown", app_base=None, accel_parts=(), optical=None, retail=("Ring 2 Pro",),
        status="NO_IMAGE", port=None, images_in_repo=(),
        evidence=(f"[S PulseLoop] 'Realtek Bee', LIS3DH + PPG ({_NOTE} 2i)",),
        reason="no public or repo image"),
    FamilyRow(
        hardware="R02_V3.0", aliases=(), firmware_pattern="R02_3.00.xx_YYMMDD",
        known_versions=("R02_3.00.02", "R02_3.00.06_240523", "R02_3.00.10", "R02_3.00.17_240903"),
        soc="BlueX RF03", container="78563412", app_base=None, accel_parts=(), optical="VC30F",
        retail=("R02", "R03?", "R06"), status="FOREIGN_CONTAINER", port=None, images_in_repo=(),
        evidence=(f"[S atc1441] BlueX RF03, STK8321, VC30F; 78563412 container with CRC32 ({_NOTE} 1a)",),
        reason="BlueX container; the port refuses R-CONTAINER-FOREIGN; no codec"),
    FamilyRow(
        hardware="R01_V1.0", aliases=(), firmware_pattern="R01_1.00.xx_YYMMDD",
        known_versions=("R01_1.00.01_231229",), soc=None, container="78563412", app_base=None,
        accel_parts=(), optical=None, retail=("R01",), status="FOREIGN_CONTAINER", port=None,
        images_in_repo=(),
        evidence=(f"[O] 78563412 container, BX-BLE-5.0 / SDK3 strings ({_NOTE} 1b)",),
        reason="BlueX container; the port refuses R-CONTAINER-FOREIGN; no codec"),
    FamilyRow(
        hardware="SmartHealth R99", aliases=(), firmware_pattern="(YCBT protocol)", known_versions=(),
        soc=None, container="other", app_base=None, accel_parts=(), optical=None, retail=("some R09/R10",),
        status="OUT_OF_SCOPE", port=None, images_in_repo=(),
        evidence=(f"[S PulseLoop] JieLi chip, Yucheng YCBT protocol ({_NOTE} 2f)",),
        reason="different protocol and platform (JieLi, YCBT), not a QRing image"),
)


def _check_rows() -> None:
    seen: set[str] = set()
    for r in FAMILY_ROWS:
        for key in (r.hardware,) + r.aliases:
            if key in seen:
                raise ValueError(f"duplicate family key {key}")
            seen.add(key)
        if r.status not in STATUSES:
            raise ValueError(f"{r.hardware}: unknown status {r.status}")
        if r.status == "ported":
            if r.port is None or r.reason is not None or r.hardware not in FAMILIES:
                raise ValueError(f"{r.hardware}: a ported row needs a port, no reason and a registry family")
        elif not r.reason or r.port is not None or r.images_in_repo:
            raise ValueError(f"{r.hardware}: an unported row needs a reason, no port and no images")


_check_rows()


def row(hardware: str) -> FamilyRow | None:
    """The row whose hardware string or alias is ``hardware``."""
    for r in FAMILY_ROWS:
        if hardware == r.hardware or hardware in r.aliases:
            return r
    return None


def ported() -> tuple[FamilyRow, ...]:
    return tuple(r for r in FAMILY_ROWS if r.status == "ported")


def _driver_hooks(r: FamilyRow) -> bool:
    from whip.fwadapter import drivers
    return any(d.part in r.accel_parts and d.status == "ported" and d.hooks is not None
               for d in drivers.all_drivers())


def static_matrix(features: Sequence) -> list[dict]:
    """Declared statuses only (no planning): one dict per feature x family.

    ``DECLARED`` for a ported family x ported feature whose required part (if
    any) is documented for the family; otherwise the family's status and
    reason, ``NOT_PORTED`` (the feature's reason, or no ported driver hooks for
    the family's part when the feature uses them), or ``PART_ABSENT``.
    ``DECLARED`` is NOT a planned or proven cell: E6's evaluated matrix
    replaces this skeleton.
    """
    out = []
    for f in features:
        for r in FAMILY_ROWS:
            if r.status != "ported":
                status, reason = r.status, r.reason
            elif f.status != "ported":
                status, reason = "NOT_PORTED", f.not_ported_reason
            elif f.requires_parts and not set(f.requires_parts) & set(r.accel_parts):
                status = "PART_ABSENT"
                reason = (f"feature needs {'/'.join(sorted(f.requires_parts))}; family documents "
                          f"{'/'.join(r.accel_parts) or 'no part'}")
            elif f.uses_driver_hooks and not _driver_hooks(r):
                status = "NOT_PORTED"
                reason = (f"feature needs sensor-driver hooks; no ported driver for "
                          f"{'/'.join(r.accel_parts) or 'an unknown part'} has them")
            else:
                status, reason = "DECLARED", None
            out.append({"feature": f.name, "family": r.hardware, "status": status, "reason": reason})
    return out
