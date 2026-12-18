"""Feature registry (docs/UNIFIED_ADAPTER_PHASE2.md 4.2): write a change ONCE.

A ``Feature`` is a family-neutral, located stage: it turns a ``SiteMap`` (and,
for part-specific work, the selected sensor driver's ``DriverSites``) into
``Edit``s with no offset of its own. Profiles (``recipes.Recipe``) are ordered
feature lists; ``run`` executes them in order and merges their outputs exactly
as the pipeline merged recipe stages before phase 2.

Discovery: every module ``whip/fwadapter/recipes/<name>.py`` except
``oracle.py`` may define ``FEATURES``, ``PROFILES`` and ``REPRODUCTIONS``
tuples. Modules are imported in sorted file-name order, so registration is
deterministic; a duplicate name raises ``ValueError`` and a module that fails
to import fails discovery loudly. This module imports nothing from
``recipes`` at import time (``FeatureContext`` resolves lazily), so either
side may be imported first. No I/O, no BLE, no emulator import.
"""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Callable, Literal, Mapping, Sequence

from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, Refusal, RefusalCode, SiteMap

R = RefusalCode

# Fixed order of every emulated proof id; ``required_emu_proofs`` sorts by it.
EMU_ORDER = ("E-STARTUP", "E-ADV", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-IDLE-HOLD", "E-DISCONNECT",
             "E-LIS", "E-HID", "E-CD")
STATUSES = ("ported", "not-ported")


@dataclass(frozen=True)
class Feature:
    name: str                                   # registry key, unique
    summary: str                                # one line, user-facing
    stage: Callable | None                      # (FeatureContext) -> StageOut; None only when not ported
    requires_symbols: frozenset[str] = frozenset()      # SiteMap symbol/site keys or DriverSites keys
    requires_parts: frozenset[str] = frozenset()        # e.g. {"STK8321"}; empty = part-neutral
    layouts: frozenset[str] = frozenset({"A", "B"})
    needs_template: bool = False
    emu_proofs: tuple[str, ...] = ()            # added to the profile's required set
    runtime: Mapping = field(default_factory=dict)      # contribution to runtime_contract
    conflicts: frozenset[str] = frozenset()     # features whose edits it overlaps
    reproduction_only: bool = False
    status: Literal["ported", "not-ported"] = "ported"
    not_ported_reason: str | None = None        # required when status == "not-ported"
    module: str = ""                            # declaring module, filled by register()
    # E1 addition: the stage calls the selected driver's ``hooks``; only then do
    # the driver's own emulated proofs join the required set (a bare rate25
    # build must not require a driver proof its image cannot pass).
    uses_driver_hooks: bool = False
    # Phase-2 review d507-candidate-02: physical provenance. Edit role -> ledger
    # row ids of the (vendor) bases on whose code that edit, emitted by this
    # feature, has physically run on a ring. A plan that emits a declared role
    # on a base outside its set is capped at ANALYSIS_ONLY with a named reason.
    # Empty = the feature declares no provenance (not checked).
    ran_on: Mapping[str, frozenset[str]] = field(default_factory=dict)


_FEATURES: dict[str, Feature] = {}
_STATE = {"done": False, "running": False}


def _check(f: Feature) -> None:
    if not f.name or not isinstance(f.name, str):
        raise ValueError(f"feature without a name: {f!r}")
    if f.status not in STATUSES:
        raise ValueError(f"feature {f.name}: unknown status {f.status!r}")
    if f.status == "ported" and f.stage is None:
        raise ValueError(f"feature {f.name}: a ported feature needs a stage")
    if f.status == "not-ported" and not f.not_ported_reason:
        raise ValueError(f"feature {f.name}: a not-ported feature needs not_ported_reason")
    if f.name in f.conflicts:
        raise ValueError(f"feature {f.name} conflicts with itself")
    unknown = [p for p in f.emu_proofs if p not in EMU_ORDER]
    if unknown:
        raise ValueError(f"feature {f.name}: unknown emulated proofs {unknown}")


def register(f: Feature, module: str = "") -> Feature:
    """Add ``f`` to the registry; a duplicate name raises ``ValueError``."""
    _check(f)
    if f.name in _FEATURES:
        raise ValueError(f"duplicate feature {f.name!r} (declared by {_FEATURES[f.name].module} "
                         f"and {module or f.module})")
    if module and not f.module:
        from dataclasses import replace
        f = replace(f, module=module)
    _FEATURES[f.name] = f
    return f


def _recipe_modules() -> list[str]:
    import whip.fwadapter.recipes as pkg
    names = sorted(m.name for m in pkgutil.iter_modules(pkg.__path__)
                   if not m.name.startswith("_") and m.name != "oracle")
    return [f"{pkg.__name__}.{n}" for n in names]


def _discover() -> None:
    """Import every recipe module once and register its declarations.

    Re-entrant: the ``recipes`` package calls this at the end of its own
    import; a nested call while discovery runs returns immediately and the
    outer call fills the same registries in place.
    """
    if _STATE["done"] or _STATE["running"]:
        return
    _STATE["running"] = True
    try:
        import whip.fwadapter.recipes as rpkg
        profiles: dict = {}
        reproductions: list = []
        for modname in _recipe_modules():
            mod = importlib.import_module(modname)      # a failing import is NOT skipped
            for f in getattr(mod, "FEATURES", ()):
                register(f, module=modname)
            for p in getattr(mod, "PROFILES", ()):
                if p.name in profiles:
                    raise ValueError(f"duplicate profile {p.name!r} in {modname}")
                profiles[p.name] = p
            for rep in getattr(mod, "REPRODUCTIONS", ()):
                if any(r.row_id == rep.row_id for r in reproductions):
                    raise ValueError(f"duplicate reproduction {rep.row_id!r} in {modname}")
                reproductions.append(rep)
        for p in profiles.values():
            if p.emu_key not in REQUIRED_EMU_PROOFS:
                # regression-and-safety-01: an unknown key must never mean "no
                # emulated proofs"; discovery fails loudly instead.
                raise ValueError(f"profile {p.name} names unknown emu_key {p.emu_key!r} "
                                 f"(known: {sorted(REQUIRED_EMU_PROOFS)})")
            for n in (p.features or p.stages) + p.stages:
                if n not in _FEATURES:
                    raise ValueError(f"profile {p.name} names unknown feature {n!r}")
        rpkg.RECIPES.clear()
        rpkg.RECIPES.update(profiles)
        rpkg._REPRODUCTIONS[:] = reproductions
        _STATE["done"] = True
    except BaseException:
        _FEATURES.clear()
        raise
    finally:
        _STATE["running"] = False


def get(name: str) -> Feature:
    _discover()
    f = _FEATURES.get(name)
    if f is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"feature": name, "reason": "unknown feature"})
    return f


def all_features() -> tuple[Feature, ...]:
    """Every registered feature, in registration (sorted module, declaration) order."""
    _discover()
    return tuple(_FEATURES.values())


def symbols(sitemap: SiteMap, driver_sites=None) -> Mapping[str, int]:
    """``SiteMap.symbols`` united with the driver's own symbols.

    ``driver_sites`` is a ``drivers.DriverSites``, a plain mapping (rebuilt
    from plan facts) or None. A key present in both refuses ``CONSTRAINT``:
    driver symbols never shadow or extend the SiteMap's names.
    """
    out = dict(sitemap.symbols)
    extra = getattr(driver_sites, "symbols", driver_sites) or {}
    shared = sorted(set(out) & set(extra))
    if shared:
        raise Refusal(R.CONSTRAINT, "P5", {"shared_symbols": shared,
                                            "reason": "driver symbols may not reuse SiteMap names"})
    out.update(extra)
    return out


def _located_keys(ctx) -> set[str]:
    sm = ctx.sitemap
    return set(symbols(sm, ctx.driver_sites)) | set(sm.sites) | set(getattr(ctx.driver_sites, "sites", {}) or {})


def run(names: Sequence[str], ctx):
    """Run the named features' stages in order; merge like the pre-phase-2 pipeline.

    Refuses ``RECIPE_NONE`` (stage P5) for a conflict between two selected
    features, a required symbol that is located nowhere, a part the selected
    driver is not, a layout the feature does not support, and any not-ported
    feature. All checks run before any stage, so a refusal emits nothing.
    """
    from whip.fwadapter.recipes import StageOut
    feats = [get(n) for n in names]
    for f in feats:
        if f.status != "ported":
            raise Refusal(R.RECIPE_NONE, "P5", {"feature": f.name, "status": f.status,
                                                "reason": f.not_ported_reason})
    chosen = [f.name for f in feats]
    for f in feats:
        clash = sorted(set(f.conflicts) & set(chosen))
        if clash:
            raise Refusal(R.RECIPE_NONE, "P5", {"conflict": sorted([f.name, clash[0]])})
    located = _located_keys(ctx)
    part = getattr(ctx.driver, "part", None)
    for f in feats:
        missing = sorted(s for s in f.requires_symbols if s not in located)
        if missing:
            raise Refusal(R.RECIPE_NONE, "P5", {"feature": f.name, "missing_symbols": missing})
        if f.requires_parts and part not in f.requires_parts:
            raise Refusal(R.RECIPE_NONE, "P5", {"feature": f.name, "part": part,
                                                "requires_parts": sorted(f.requires_parts)})
        if ctx.sitemap.layout not in f.layouts:
            raise Refusal(R.RECIPE_NONE, "P5", {"feature": f.name, "layout": ctx.sitemap.layout})
    out = StageOut()
    for f in feats:
        o = f.stage(ctx)
        out.edits += o.edits
        out.exports.update(o.exports)
        out.bl_targets.update(o.bl_targets)
        out.carve_kinds |= o.carve_kinds
        out.notes += o.notes
    return out


def required_emu_proofs(names: Sequence[str], driver, base_key: str) -> tuple[str, ...]:
    """``REQUIRED_EMU_PROOFS[base_key]`` + feature proofs + driver proofs, de-duplicated.

    Driver proofs join only when a selected feature calls the driver's hooks.
    Ordered by ``EMU_ORDER``; an id outside it (none today) keeps its first
    position after every ordered id.

    Fails CLOSED (regression-and-safety-01): a ``base_key`` with no declared
    proof set refuses ``RECIPE_NONE`` at P5 rather than contributing nothing,
    and an empty result refuses too, so no plan can require zero emulated proofs.
    """
    if base_key not in REQUIRED_EMU_PROOFS:
        raise Refusal(R.RECIPE_NONE, "P5", {"emu_key": base_key,
                                            "reason": "no emulated proof set is declared for this key",
                                            "known": sorted(REQUIRED_EMU_PROOFS)})
    ids = list(REQUIRED_EMU_PROOFS[base_key])
    feats = [get(n) for n in names]
    for f in feats:
        ids += list(f.emu_proofs)
    if driver is not None and any(f.uses_driver_hooks for f in feats):
        ids += list(getattr(driver, "emu_proofs", ()))
    seen: list[str] = []
    for i in ids:
        if i not in seen:
            seen.append(i)
    known = sorted((i for i in seen if i in EMU_ORDER), key=EMU_ORDER.index)
    out = tuple(known + [i for i in seen if i not in EMU_ORDER])
    if not out:
        raise Refusal(R.RECIPE_NONE, "P5", {"emu_key": base_key, "reason": "empty emulated proof set"})
    return out


def __getattr__(name: str):
    if name == "FeatureContext":
        from whip.fwadapter.recipes import RecipeContext
        return RecipeContext
    raise AttributeError(name)


def unrun_roles(names: Sequence[str], edits, base_row_id: str | None) -> tuple[str, ...]:
    """Edit roles emitted by the named features that never physically ran on ``base_row_id``.

    Only roles a selected feature declares in ``ran_on`` are judged; an
    unledgered base (``None``) has run nothing.
    """
    prov: dict[str, set[str]] = {}
    for n in names:
        for role, rows in get(n).ran_on.items():
            prov.setdefault(role, set()).update(rows)
    return tuple(sorted({e.role for e in edits if e.role in prov and base_row_id not in prov[e.role]}))
