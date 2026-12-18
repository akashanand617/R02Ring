"""Profiles (recipes), feature-path reproductions and ``auto`` selection (design 6.7, phase 2 4.3).

A profile is an ordered list of features (``whip.fwadapter.features``); each
feature is a located stage that turns a ``SiteMap`` into ``Edit``s with no
offset of its own. Profiles are declared by the recipe modules themselves
(``PROFILES``) and discovered by the feature registry; ``RECIPES`` is filled
in place when this package finishes importing. Selection by located layout and
chip ID (attested, or assumed for ANALYSIS_ONLY builds); the chip ID chooses
the sensor driver (``drivers.for_chip``), one per accelerometer part:

=========  ==========  =========================  ==================================
layout     chip        recipe                     stages
=========  ==========  =========================  ==================================
A or B     0x23        ``stk_core``               rate25 + stk_core (x48-branch)
B          0x44        ``lis2dw12_core``          rate25 + LIS2DW12 V6 design
A          0x44        refuse RECIPE_NONE         (no layout-A LIS template)
any        other       refuse ATTESTATION_MISMATCH
=========  ==========  =========================  ==================================

Reproduction-only recipes (tier fixed at REPRODUCTION_ONLY): ``rt12col_v1``
(rate25 + the V1 owner/optical edits and V1 version stamp) and any build with
placement ``fee7-db``. Oracle rows (``recipes.oracle``) never run here: a forward
build never executes code with hard-coded offsets. No BLE; the only file read
is a feature-path reproduction's archived base (``reproduce_feature``).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping

from whip.fwadapter.contracts import HelperTemplate, Identity, Refusal, RefusalCode, SiteMap
from whip.fwadapter.signatures import CHIP_ID_LIS2DW12, CHIP_ID_STK8321

R = RefusalCode
REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class RecipeContext:
    data: bytes
    sitemap: SiteMap
    identity: Identity
    facts: Mapping
    placement: str
    template: HelperTemplate | None
    cm: object
    ram_range: tuple[int, int]
    driver: object | None = None          # drivers.SensorDriver selected by chip ID at P5
    driver_sites: object | None = None    # drivers.DriverSites: driver-only symbols, never in SiteMap


@dataclass
class StageOut:
    edits: list = field(default_factory=list)
    exports: dict = field(default_factory=dict)
    bl_targets: dict = field(default_factory=dict)     # offset -> (target, symbol, kind)
    carve_kinds: set = field(default_factory=set)
    notes: list = field(default_factory=list)


@dataclass(frozen=True)
class Recipe:
    name: str
    stages: tuple[str, ...]
    emu_key: str                       # key into contracts.REQUIRED_EMU_PROOFS
    needs_template: bool
    reproduction_only: bool
    chip_ids: frozenset[int]
    layouts: frozenset[str]
    runtime_contract: Mapping
    features: tuple[str, ...] = ()     # () means features == stages
    stamp: object | None = None        # plan.VersionStamp fixed for a reproduction profile


@dataclass(frozen=True)
class FeatureReproduction:
    row_id: str                 # e.g. "rt12col/v1-feature-path"; never an oracle.ROWS id
    base_file: str              # repo-relative path of the base container (read-only)
    base_sha256: str
    profile: str                # Recipe name (reproduction_only)
    chip_id: int                # assumed for planning (reproduction tier only)
    placement: str
    pin: str                    # expected output SHA-256
    pin_source: str             # "firmware/SHA256SUMS" or "<module>:<constant>"
    oracle_builder: str | None  # "module:function" (base bytes -> image bytes) that must agree


# motion_hold is what the HOST must do. True for STK8321 too (d507-candidate-01):
# the idle guard is proven only in emulation, and the one physical D507
# measurement (3.12.91) froze when still without the 3B hold.
RUNTIME_STK = {"enter": "A1 04", "exit": ["A1 05", "A1 02"], "rate_hz": 25,
               "lease_s": 0, "motion_hold": True}
RUNTIME_LIS = {"enter": "A1 04", "exit": ["A1 05", "A1 02"], "rate_hz": 25,
               "lease_s": 10, "lease_renewal": "lease-only", "motion_hold": True}
RUNTIME_RATE = {"rate_hz": 25, "enter": "A1 04", "exit": ["A1 05", "A1 02"]}

# Filled IN PLACE by ``features._discover`` from every recipe module's PROFILES
# and REPRODUCTIONS (the identity of these objects never changes).
RECIPES: dict[str, Recipe] = {}
_REPRODUCTIONS: list[FeatureReproduction] = []


def stage_fn(name: str) -> Callable:
    """The stage of feature ``name`` (unknown name refuses RECIPE_NONE)."""
    from whip.fwadapter import features
    f = features.get(name)
    if f.stage is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"feature": name, "status": f.status, "reason": f.not_ported_reason})
    return f.stage


def select(recipe: str, layout: str, chip_id: int) -> Recipe:
    """Resolve ``auto`` (or check an explicit name) against layout and chip.

    The chip ID selects the sensor driver first (``ATTESTATION_MISMATCH`` for a
    chip no ported driver claims); ``auto`` is the driver's default profile.
    """
    from whip.fwadapter import drivers
    driver = drivers.for_chip(chip_id)
    if recipe == "auto":
        recipe = driver.default_profile
        r = RECIPES.get(recipe) if recipe else None
        if r is None or layout not in r.layouts:
            raise Refusal(R.RECIPE_NONE, "P5", {"layout": layout, "chip_id": hex(chip_id),
                                                "reason": f"no layout-{layout} {driver.part} template"})
    r = RECIPES.get(recipe)
    if r is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"recipe": recipe})
    if layout not in r.layouts or chip_id not in r.chip_ids:
        raise Refusal(R.RECIPE_NONE, "P5", {"recipe": recipe, "layout": layout, "chip_id": hex(chip_id)})
    return r


def default_template(recipe: Recipe, layout: str, driver=None) -> str | None:
    """The helper template a templated profile uses: the driver's for ``layout``."""
    if not recipe.needs_template:
        return None
    if driver is None:
        from whip.fwadapter import drivers
        driver = drivers.for_chip(next(iter(sorted(recipe.chip_ids))))
    name = (driver.templates or {}).get(layout)
    if name is None:
        raise Refusal(R.TEMPLATE_LAYOUT, "P5", {"recipe": recipe.name, "part": driver.part, "layout": layout})
    return name


def reproductions() -> tuple[FeatureReproduction, ...]:
    from whip.fwadapter import features
    features._discover()
    return tuple(_REPRODUCTIONS)


def _resolve(spec: str) -> Callable:
    import importlib
    mod, _, fn = spec.partition(":")
    return getattr(importlib.import_module(mod), fn)


def reproduce_feature(row_id: str, *, base: bytes | None = None) -> tuple[str, bool]:
    """(output SHA-256, equals pin) of a feature-path reproduction, in memory only.

    Plans the reproduction profile with its fixed stamp on the archived base
    (whose SHA-256 must equal the row's), materialises it in memory and, when
    the row names an oracle builder, requires the builder's bytes to be equal
    (``DIGEST_DRIFT`` otherwise). Nothing is written.
    """
    import whip.fwadapter as fa
    rep = {r.row_id: r for r in reproductions()}.get(row_id)
    if rep is None:
        raise Refusal(R.RECIPE_NONE, "reproduce", {"row": row_id, "reason": "unknown feature reproduction"})
    data = base if base is not None else (REPO_ROOT / rep.base_file).read_bytes()
    if hashlib.sha256(data).hexdigest() != rep.base_sha256:
        raise Refusal(R.DIGEST_DRIFT, "reproduce", {"row": row_id, "reason": "base differs from the row's"})
    prof = RECIPES[rep.profile]
    if not prof.reproduction_only or prof.stamp is None:
        raise Refusal(R.RECIPE_NONE, "reproduce", {"row": row_id, "reason": "profile is not a fixed-stamp "
                                                                            "reproduction profile"})
    p = fa.plan(data, recipe=rep.profile, placement=rep.placement, assume_chip_id=rep.chip_id, stamp=prof.stamp)
    out = fa.materialise(p)
    got = hashlib.sha256(out).hexdigest()
    if rep.oracle_builder:
        oracle_bytes = _resolve(rep.oracle_builder)(data)
        if oracle_bytes != out:
            raise Refusal(R.DIGEST_DRIFT, "reproduce", {"row": row_id, "oracle": rep.oracle_builder,
                                                        "oracle_sha256": hashlib.sha256(oracle_bytes).hexdigest(),
                                                        "feature_sha256": got})
    return got, got == rep.pin


# Discovery runs last, once every type above exists (re-entrant; see features._discover).
from whip.fwadapter import features as _features  # noqa: E402

_features._discover()
