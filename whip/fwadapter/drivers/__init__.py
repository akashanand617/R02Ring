"""Sensor drivers: one per accelerometer PART, never per ring (phase 2, 4.4).

A ``SensorDriver`` holds the part-specific half of a gesture profile: the
attested chip-ID value that selects it, the helper template per located
layout, the profile ``auto`` picks, the part-specific hook edits and any
part-specific symbols it locates itself (``DriverSites``). Driver symbols are
NEVER merged into the ``SiteMap`` (every ledger ``sitemap_digest`` stays
byte-stable); they carry their own digest.

Discovery imports every module of this package in sorted order; each may
define ``DRIVER`` (one ``SensorDriver``). Documented-only parts (no image, no
port) are declared here with ``status="documented"`` and are never returned by
``for_chip``. No I/O, no BLE, no emulator import.
"""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Callable, Literal, Mapping

from whip.fwadapter.contracts import Refusal, RefusalCode, Site, SiteMap, canonical_sha256

R = RefusalCode


@dataclass(frozen=True)
class DriverSites:
    part: str
    symbols: Mapping[str, int]          # FileOffset (code) or AbsAddr (*_ram)
    sites: Mapping[str, Site]           # contracts.Site, same meaning as in SiteMap
    digest: str                         # canonical_sha256 of the above


def make_sites(part: str, symbols: Mapping[str, int], sites: Mapping[str, Site]) -> DriverSites:
    """A ``DriverSites`` with its digest computed over part, symbols and sites."""
    body = {"part": part, "symbols": dict(sorted(symbols.items())),
            "sites": {k: [s.role, s.offset, s.length, s.form, [list(r) for r in s.routes], s.hits,
                          s.margin, s.evidence_sha256] for k, s in sorted(sites.items())}}
    return DriverSites(part=part, symbols=dict(symbols), sites=dict(sites), digest=canonical_sha256(body))


@dataclass(frozen=True)
class SensorDriver:
    part: str                           # "STK8321", "LIS2DW12", "LIS3DH", ...
    chip_id: int | None                 # value of the attested chip-ID byte; None = unknown
    bus: str | None                     # as documented, e.g. "I2C 0x1f"; None = unknown
    status: Literal["ported", "documented"]
    evidence: str                       # where the part/bus/chip-ID facts come from
    locate: Callable | None             # (data, sitemap, cm) -> DriverSites
    hooks: Callable | None              # (FeatureContext, exports) -> StageOut
    templates: Mapping[str, str]        # layout -> helper template name
    default_profile: str | None         # profile ``auto`` selects for this part
    emu_proofs: tuple[str, ...] = ()
    runtime: Mapping = field(default_factory=dict)
    dead_branch_role: str | None = None  # chip-selector branch that is dead when this part is fitted
    consumes: tuple[str, ...] = ()      # SiteMap symbols the hooks read (never added to the SiteMap)


# Documented parts with no image and no port in this repository. Nothing here
# is used by any build path; values marked None are unknown, not guessed.
DOCUMENTED = (
    SensorDriver(part="LIS3DH", chip_id=None, bus="SPI", status="documented",
                 evidence="[O] source path string lis3dh_spi.c in public RY02_V3.0 and R02_V1.0 images "
                          "(build/adapter-work/notes/public-families.md 2a, 2h); [S] PulseLoop for RY10HCR; "
                          "chip ID unknown",
                 locate=None, hooks=None, templates={}, default_profile=None),
    SensorDriver(part="LIS2DOC", chip_id=None, bus=None, status="documented",
                 evidence="[S, weak] RT09 manual and PulseLoop/Medium for RT11CR name 'LIS2DOC'; part identity "
                          "(LIS2DOC vs LIS2DW12) unverified; chip ID unknown",
                 locate=None, hooks=None, templates={}, default_profile=None),
)

DRIVERS: dict[str, SensorDriver] = {}
_STATE = {"done": False}


def _add(d: SensorDriver, origin: str) -> None:
    if d.part in DRIVERS:
        raise ValueError(f"duplicate sensor driver for part {d.part!r} ({origin})")
    if d.status not in ("ported", "documented"):
        raise ValueError(f"driver {d.part}: unknown status {d.status!r}")
    if d.status == "ported" and d.chip_id is None:
        raise ValueError(f"ported driver {d.part} needs an attested chip-ID value")
    if d.status == "documented" and (d.locate or d.hooks or d.default_profile):
        raise ValueError(f"documented driver {d.part} may not locate, hook or select a profile")
    if d.status == "ported" and d.chip_id in {x.chip_id for x in DRIVERS.values() if x.status == "ported"}:
        raise ValueError(f"two ported drivers claim chip ID {d.chip_id:#x}")
    DRIVERS[d.part] = d


def _discover() -> None:
    if _STATE["done"]:
        return
    DRIVERS.clear()
    try:
        names = sorted(m.name for m in pkgutil.iter_modules(__path__) if not m.name.startswith("_"))
        for n in names:
            mod = importlib.import_module(f"{__name__}.{n}")   # a failing import is NOT skipped
            d = getattr(mod, "DRIVER", None)
            if d is not None:
                _add(d, f"{__name__}.{n}")
        for d in DOCUMENTED:
            _add(d, __name__)
    except BaseException:
        DRIVERS.clear()
        raise
    _STATE["done"] = True


def all_drivers() -> tuple[SensorDriver, ...]:
    _discover()
    return tuple(DRIVERS.values())


def for_chip(chip_id: int) -> SensorDriver:
    """The PORTED driver whose attested chip-ID value is ``chip_id``.

    Refuses ``ATTESTATION_MISMATCH`` at P5 otherwise (same code, stage and
    detail as the pre-phase-2 chip check). A documented-only part is never
    returned.
    """
    _discover()
    if isinstance(chip_id, int):
        for d in DRIVERS.values():
            if d.status == "ported" and d.chip_id == chip_id:
                return d
    raise Refusal(R.ATTESTATION_MISMATCH, "P5", {"chip_id": hex(chip_id) if isinstance(chip_id, int) else chip_id,
                                                 "reason": "x48-branch reuse needs a dead 0x48 branch"})


def by_part(part: str) -> SensorDriver:
    _discover()
    d = DRIVERS.get(part)
    if d is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"part": part, "reason": "no sensor driver for this part"})
    return d


def locate_driver(driver: SensorDriver, data: bytes, sitemap: SiteMap, cm) -> DriverSites | None:
    """Run the driver's own locator; its result is NOT merged into the SiteMap.

    Refusals from the locator (``SIG_*``) propagate unchanged. A result whose
    keys collide with SiteMap symbol names, or whose part or digest is wrong,
    refuses ``CONSTRAINT``.
    """
    if driver.locate is None:
        return None
    ds = driver.locate(data, sitemap, cm)
    shared = sorted(set(ds.symbols) & set(sitemap.symbols))
    if shared:
        raise Refusal(R.CONSTRAINT, "P5", {"part": driver.part, "shared_symbols": shared,
                                            "reason": "driver symbols may not reuse SiteMap names"})
    if ds.part != driver.part or ds.digest != make_sites(ds.part, ds.symbols, ds.sites).digest:
        raise Refusal(R.CONSTRAINT, "P5", {"part": driver.part, "reason": "DriverSites part or digest mismatch"})
    return ds
