"""Sensor drivers: one per accelerometer part, selected by chip ID (phase 2, 4.4).

Offline only. Checks that ``for_chip`` keeps the pre-phase-2 chip refusal,
that the two STK8321 hooks now really come from the driver (replacing the
driver changes the plan; removing its hooks refuses), and that driver symbols
never enter the ``SiteMap`` or its digest.
"""
from __future__ import annotations

import dataclasses
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip.fwadapter import drivers, recipes
from whip.fwadapter.contracts import Refusal, RefusalCode, Site
from whip.fwadapter.drivers import stk8321
from whip.fwadapter.recipes import StageOut, stk_core

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
RC = RefusalCode
NONE = fa.VersionStamp.none()


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


@pytest.fixture
def patch_driver(monkeypatch):
    drivers.all_drivers()                     # discovery done before patching

    def apply(part: str, **changes):
        d = dataclasses.replace(drivers.DRIVERS[part], **changes)
        monkeypatch.setitem(drivers.DRIVERS, part, d)
        return d
    return apply


def test_drivers_by_part_and_chip():
    parts = {d.part: d for d in drivers.all_drivers()}
    assert set(parts) == {"STK8321", "LIS2DW12", "LIS3DH", "LIS2DOC"}
    stk = drivers.for_chip(0x23)
    assert (stk.part, stk.bus, stk.status, stk.default_profile, dict(stk.templates), stk.dead_branch_role) == \
        ("STK8321", "I2C 0x1f", "ported", "stk_core", {"A": "stk_compact_a", "B": "stk_gesture_b"}, "x48")
    assert stk.hooks is stk8321.hooks and stk.runtime == {"motion_hold": True}
    lis = drivers.for_chip(0x44)
    # E4: LIS2DW12 has a locator and the lis2dw12_v6 template; no hooks (its session is a feature stage)
    assert (lis.part, lis.default_profile, lis.hooks, dict(lis.templates)) == \
        ("LIS2DW12", "lis2dw12_core", None, {"B": "lis2dw12_v6"})
    for p in ("LIS3DH", "LIS2DOC"):
        d = drivers.by_part(p)
        assert d.status == "documented" and d.chip_id is None and d.locate is d.hooks is None
        assert d.default_profile is None and d.evidence


@pytest.mark.parametrize("chip", [0x00, 0x48, 0x99, None])
def test_unknown_or_documented_chip_refuses_like_before(chip):
    with pytest.raises(Refusal) as exc:
        drivers.for_chip(chip)
    assert exc.value.code is RC.ATTESTATION_MISMATCH and exc.value.stage == "P5"
    assert exc.value.detail["reason"] == "x48-branch reuse needs a dead 0x48 branch"


def test_by_part_unknown_refuses():
    with pytest.raises(Refusal) as exc:
        drivers.by_part("BMA400")
    assert exc.value.code is RC.RECIPE_NONE


def test_select_auto_goes_through_the_driver(patch_driver):
    assert recipes.select("auto", "B", 0x23).name == "stk_core"
    assert recipes.select("auto", "B", 0x44).name == "lis2dw12_core"
    with pytest.raises(Refusal) as exc:
        recipes.select("auto", "A", 0x44)
    assert exc.value.code is RC.RECIPE_NONE and exc.value.detail["reason"] == "no layout-A LIS2DW12 template"
    patch_driver("STK8321", default_profile="rate25")
    assert recipes.select("auto", "B", 0x23).name == "rate25"


def test_driver_registry_rejects_duplicates(monkeypatch):
    drivers.all_drivers()
    monkeypatch.setattr(drivers, "DRIVERS", dict(drivers.DRIVERS))
    with pytest.raises(ValueError, match="duplicate"):
        drivers._add(stk8321.DRIVER, "test")
    with pytest.raises(ValueError, match="claim chip ID"):
        drivers._add(dataclasses.replace(stk8321.DRIVER, part="STK-CLONE"), "test")
    with pytest.raises(ValueError, match="documented"):
        drivers._add(dataclasses.replace(stk8321.DRIVER, part="X", chip_id=None, status="documented"), "test")


@pytest.mark.parametrize("name", ["rt02cr-25hz.bin", "rt02cr-stock-3.12.02.bin"])
def test_the_two_stk_hooks_come_from_the_driver(name, patch_driver):
    base = image(name)
    p = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    roles = [e.role for e in p.edits]
    assert roles.index("sensor_enable") < roles.index("idle_site") < roles.index("chip_control") \
        < roles.index("raw_start") < roles.index("disc_hook")
    ctx = recipes.RecipeContext(data=base, sitemap=p.sitemap, identity=p.identity, facts=p.facts,
                                placement="x48-branch", template=None, cm=None, ram_range=(0, 0))
    direct = stk8321.hooks(ctx, p.helper_exports)
    assert [e for e in p.edits if e.role in ("idle_site", "raw_start")] == direct.edits
    # a driver without those hooks yields a plan without those edits ...
    patch_driver("STK8321", hooks=lambda ctx, exports: StageOut())
    q = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert [e.role for e in q.edits] == [r for r in roles if r not in ("idle_site", "raw_start")]
    # ... and a driver with no hooks at all refuses the gesture profile
    patch_driver("STK8321", hooks=None)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.RECIPE_NONE and exc.value.detail["part"] == "STK8321"


def test_a_driver_may_not_replace_a_neutral_hook_or_leave_a_stray_target(patch_driver):
    base = image("rt02cr-25hz.bin")

    def neutral(ctx, exports):
        o = stk8321.hooks(ctx, exports)
        o.edits[0] = dataclasses.replace(o.edits[0], role="disc_hook")
        return o
    patch_driver("STK8321", hooks=neutral)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.CONSTRAINT

    def stray(ctx, exports):
        o = stk8321.hooks(ctx, exports)
        o.bl_targets[1] = (2, "x", "bl")
        return o
    patch_driver("STK8321", hooks=stray)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.CONSTRAINT and "stray_bl_targets" in exc.value.detail


def test_raw_start_prefix_alias_is_the_drivers():
    for layout in ("A", "B"):
        assert stk_core._raw_start_prefix(layout) == stk8321.raw_start_prefix(layout)
    assert stk8321.raw_start_prefix("B") == bytes.fromhex("04207870")


def _site(off: int) -> Site:
    return Site(role="drv_site", offset=off, length=2, form="test", routes=(("r", off),), hits=1, margin=None,
                evidence_sha256="0" * 64)


def test_driver_sites_never_enter_the_sitemap(patch_driver):
    base = image("rt02cr-25hz.bin")
    ref = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    seen = []

    def locate(data, sm, cm):
        seen.append(sm.digest)
        return drivers.make_sites("STK8321", {"stk_test_symbol": 0x10, "stk_test_ram": 0x20}, {"drv_site": _site(4)})
    patch_driver("STK8321", locate=locate)
    p = fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert seen == [ref.sitemap.digest]
    assert p.sitemap.digest == ref.sitemap.digest and "stk_test_symbol" not in p.sitemap.symbols
    assert "drv_site" not in p.sitemap.sites
    assert p.facts["driver_symbols"] == {"stk_test_symbol": 0x10, "stk_test_ram": 0x20}
    ds = drivers.make_sites("STK8321", {"stk_test_symbol": 0x10, "stk_test_ram": 0x20}, {"drv_site": _site(4)})
    assert p.facts["driver_sites_digest"] == ds.digest
    assert drivers.make_sites("STK8321", {"stk_test_symbol": 0x11}, {}).digest != ds.digest
    assert [e.as_json() for e in p.edits] == [e.as_json() for e in ref.edits]


def test_driver_sites_that_reuse_a_sitemap_name_or_lie_about_their_digest_refuse(patch_driver):
    base = image("rt02cr-25hz.bin")
    patch_driver("STK8321", locate=lambda d, sm, cm: drivers.make_sites("STK8321", {"raw_start": 1}, {}))
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.CONSTRAINT and exc.value.detail["shared_symbols"] == ["raw_start"]
    forged = dataclasses.replace(drivers.make_sites("STK8321", {"a_sym": 1}, {}), symbols={"a_sym": 2})
    patch_driver("STK8321", locate=lambda d, sm, cm: forged)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.CONSTRAINT

    def refuse(d, sm, cm):
        raise Refusal(RC.SIG_MISSING, "P2", {"signature": "test"})
    patch_driver("STK8321", locate=refuse)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.SIG_MISSING


def test_p_literals_resolves_through_driver_symbols():
    """P-LITERALS reads slot values through SiteMap + plan-fact driver symbols; a driver
    symbol that shadows a SiteMap name fails the proof instead of resolving silently."""
    from whip.fwadapter import pipeline, proofs_static
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    out = fa.materialise(p)
    pi = pipeline._proof_input(p, out, ledger=fa.Ledger.load_default(), rollback=None, ring=None)
    assert proofs_static.p_literals(pi).passed
    p.facts["driver_symbols"] = {"drv_only_symbol": 1}
    assert proofs_static.p_literals(pi).passed
    p.facts["driver_symbols"] = {"accel_driver_base_ram": 1}
    r = proofs_static.p_literals(pi)
    assert not r.passed and r.detail["problems"][0][0] == "symbols"
