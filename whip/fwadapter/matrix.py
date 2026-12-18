"""Feature x family matrix, evaluated by planning (docs/UNIFIED_ADAPTER_PHASE2.md 4.8).

One ``Cell`` per registered ``Feature`` x documented ``FamilyRow``. A cell is
never a guess:

* an UNPORTED family (no image, no port, foreign container, out of scope) takes
  its own status and the reason recorded in ``families.py``; nothing is planned;
* a ported family x feature is evaluated by ``pipeline.plan()`` (plan only: no
  build, no proofs, no image bytes) on every ``base_eligible`` ledger image of
  that family, using a synthetic profile that contains only that feature, the
  family's documented sensor part (its chip ID is ASSUMED, so the ceiling is at
  most ANALYSIS_ONLY), ``VersionStamp.none()`` and placement ``x48-branch``;
* the worst per-image outcome wins. A plan that changes no payload byte is
  ``already-satisfied`` for that image (for example the 25 Hz period on the
  25 Hz base) and is not a failure.

``PLANNED`` therefore means "the located sites accept this feature's edits on
those archived bases" and nothing more: not built, not emulated, not booted.
``REPRODUCES`` is reported only for a reproduction-only feature whose
``FeatureReproduction`` row is equal to its pin. Features that are not ported
(HID) are ``NOT_PORTED`` with their recorded reason. No I/O except reading
archived base images under firmware/; no BLE; nothing is written.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from whip.fwadapter import drivers, families, features, recipes
from whip.fwadapter.contracts import Refusal
from whip.fwadapter.plan import VersionStamp
from whip.fwadapter.registry import Ledger

SCHEMA = "whip.fwadapter.matrix.v1"
CellStatus = Literal["PLANNED", "REPRODUCES", "PART_ABSENT", "REFUSED", "NOT_PORTED", "NO_IMAGE",
                     "NO_PORT", "FOREIGN_CONTAINER", "OUT_OF_SCOPE"]
CELL_STATUSES = ("PLANNED", "REPRODUCES", "PART_ABSENT", "REFUSED", "NOT_PORTED", "NO_IMAGE", "NO_PORT",
                 "FOREIGN_CONTAINER", "OUT_OF_SCOPE")
TIER_ORDER = ("REPRODUCTION_ONLY", "ANALYSIS_ONLY", "OFFLINE_PROVEN")
FIRMWARE_DIR = Path(__file__).resolve().parents[2] / "firmware"
ALREADY = "already-satisfied"
PLAN_ONLY = "plan only: not built, emulated, booted or physically validated"


@dataclass(frozen=True)
class Cell:
    feature: str
    family: str                          # FamilyRow.hardware
    status: CellStatus
    tier_ceiling: str | None             # PLANNED / REPRODUCES only
    images: tuple[tuple[str, str], ...]  # (ledger row id, per-image outcome)
    reason: str | None                   # required unless PLANNED or REPRODUCES

    def as_json(self) -> dict:
        return {"feature": self.feature, "family": self.family, "status": self.status,
                "tier_ceiling": self.tier_ceiling, "images": [list(i) for i in self.images],
                "reason": self.reason}


def _file_for_row(row: dict) -> Path | None:
    """The archived firmware/*.bin whose SHA-256 is the ledger row's (hash match only)."""
    want = row.get("file_sha256")
    for p in sorted(FIRMWARE_DIR.glob("*.bin")):
        if hashlib.sha256(p.read_bytes()).hexdigest() == want:
            return p
    return None


def _synthetic(feature: features.Feature, driver) -> recipes.Recipe:
    """A profile holding only ``feature``; process fields come from a profile that declares it."""
    host = [r for r in recipes.RECIPES.values() if feature.name in (r.features or r.stages)]
    emu_key = host[0].emu_key if host else "rate25"
    return recipes.Recipe(
        name=f"_matrix_{feature.name}", stages=(feature.name,), emu_key=emu_key,
        needs_template=feature.needs_template or any(r.needs_template for r in host),
        reproduction_only=feature.reproduction_only, chip_ids=frozenset({driver.chip_id}),
        layouts=frozenset(feature.layouts), runtime_contract=dict(host[0].runtime_contract) if host else {},
        features=(feature.name,))


def _short(exc: Refusal) -> str:
    d = exc.detail or {}
    keep = {k: d[k] for k in ("missing_symbols", "reason", "conflict", "layout", "part", "requires_parts",
                              "feature", "form") if k in d}
    return f"{exc.code.value} at {exc.stage}" + (f": {json.dumps(keep, sort_keys=True, default=str)}"
                                                 if keep else "")


def _plan_image(data: bytes, feature: features.Feature, driver, ledger: Ledger):
    import whip.fwadapter as fa
    rec = _synthetic(feature, driver)
    recipes.RECIPES[rec.name] = rec
    try:
        p = fa.plan(data, recipe=rec.name, placement="x48-branch", assume_chip_id=driver.chip_id,
                    stamp=VersionStamp.none(), ledger=ledger)
    except Refusal as exc:
        if exc.stage == "P7" and "changes no payload byte" in json.dumps(exc.detail, default=str):
            return ALREADY, None
        return f"REFUSED {_short(exc)}", None
    finally:
        recipes.RECIPES.pop(rec.name, None)
    return "PLANNED", p.tier_ceiling


def _min_tier(tiers) -> str | None:
    tiers = [t for t in tiers if t]
    return min(tiers, key=TIER_ORDER.index) if tiers else None


def _reproduces(feature: features.Feature, family: families.FamilyRow) -> list[str]:
    """Reproduction rows of ``feature`` on this family whose output equals the pin (in memory)."""
    out = []
    for rep in recipes.reproductions():
        prof = recipes.RECIPES[rep.profile]
        if feature.name not in (prof.features or prof.stages):
            continue
        if rep.row_id.split("/")[0] != _family_key(family):
            continue
        try:
            _, equal = recipes.reproduce_feature(rep.row_id)
        except Refusal:
            equal = False
        if equal:
            out.append(rep.row_id)
    return out


def evaluate(feature: str, family: str, *, ledger: Ledger | None = None) -> Cell:
    f = features.get(feature)
    fam = families.row(family)
    if fam is None:
        raise ValueError(f"unknown family {family!r}")
    ledger = ledger or Ledger.load_default()
    name = fam.hardware
    if fam.status != "ported":
        note = f"; feature also not ported: {f.not_ported_reason}" if f.status != "ported" else ""
        return Cell(f.name, name, fam.status, None, (), f"{fam.reason}{note}")
    if f.status != "ported":
        return Cell(f.name, name, "NOT_PORTED", None, (), f.not_ported_reason)
    ported_drivers = [d for part in fam.accel_parts for d in drivers.all_drivers()
                      if d.part == part and d.status == "ported"]
    if f.requires_parts and not set(f.requires_parts) & set(fam.accel_parts):
        return Cell(f.name, name, "PART_ABSENT", None, (),
                    f"feature needs {'/'.join(sorted(f.requires_parts))}; family documents "
                    f"{'/'.join(fam.accel_parts) or 'no part'}")
    if not ported_drivers:
        return Cell(f.name, name, "NOT_PORTED", None, (),
                    f"no ported sensor driver for {'/'.join(fam.accel_parts) or 'an unknown part'}")
    driver = ported_drivers[0]
    if f.uses_driver_hooks and driver.hooks is None:
        return Cell(f.name, name, "NOT_PORTED", None, (),
                    f"feature needs sensor-driver hooks; the {driver.part} driver has none")
    rows = [r for r in ledger.rows if r.get("family") == _family_key(fam) and r.get("base_eligible")]
    results, tiers, bad = [], [], []
    for r in rows:
        path = _file_for_row(dict(r))
        if path is None:
            results.append((r["id"], "REFUSED no archived file matches the ledger row's SHA-256"))
            bad.append(r["id"])
            continue
        outcome, tier = _plan_image(path.read_bytes(), f, driver, ledger)
        results.append((r["id"], outcome))
        tiers.append(tier)
        if outcome.startswith("REFUSED"):
            bad.append(r["id"])
    if not rows:
        return Cell(f.name, name, "REFUSED", None, (), "no base-eligible ledger image for this family")
    if bad:
        why = "; ".join(f"{i}: {o}" for i, o in results if i in bad)
        return Cell(f.name, name, "REFUSED", None, tuple(results), why)
    ceiling = _min_tier(tiers) or ("REPRODUCTION_ONLY" if f.reproduction_only else "ANALYSIS_ONLY")
    if f.reproduction_only and _reproduces(f, fam):
        return Cell(f.name, name, "REPRODUCES", "REPRODUCTION_ONLY", tuple(results), None)
    return Cell(f.name, name, "PLANNED", ceiling, tuple(results), None)


def _family_key(fam: families.FamilyRow) -> str:
    from whip.fwadapter.registry import FAMILIES
    return FAMILIES[fam.hardware].name


def compute(*, ledger: Ledger | None = None) -> tuple[Cell, ...]:
    """Every registered feature x every documented family row, in registry order."""
    ledger = ledger or Ledger.load_default()
    return tuple(evaluate(f.name, r.hardware, ledger=ledger)
                 for f in features.all_features() for r in families.FAMILY_ROWS)


def to_json(cells) -> dict:
    body = {"schema": SCHEMA, "physically_validated": False, "evaluated_by": "pipeline.plan only",
            "cells": [c.as_json() for c in cells]}
    from whip.fwadapter.contracts import canonical_sha256
    return {**body, "matrix_sha256": canonical_sha256(body)}


def render(cells) -> str:
    """Fixed-width table: one line per cell with its status, tier ceiling or exact reason."""
    cells = tuple(cells)
    fw = max(len(c.feature) for c in cells)
    hw = max(len(c.family) for c in cells)
    lines = [f"{'feature':<{fw}}  {'family':<{hw}}  {'status':<17}  tier / reason",
             f"{'-' * fw}  {'-' * hw}  {'-' * 17}  {'-' * 40}"]
    for c in cells:
        tail = (f"{c.tier_ceiling} ceiling ({PLAN_ONLY})" if c.status in ("PLANNED", "REPRODUCES")
                else c.reason)
        lines.append(f"{c.feature:<{fw}}  {c.family:<{hw}}  {c.status:<17}  {tail}")
        for rid, out in c.images:
            if c.status in ("PLANNED", "REPRODUCES", "REFUSED"):
                lines.append(f"{'':<{fw}}  {'':<{hw}}  {'':<17}    - {rid}: {out}")
    return "\n".join(lines)
