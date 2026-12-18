"""Regression tests for the phase-2 review findings (regression-and-safety-*,
d507-candidate-*). Offline only: no BLE, no DFU, no file written outside pytest's
tmp_path. Each test names the finding it pins.
"""
from __future__ import annotations

import dataclasses
import hashlib
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip.fwadapter import features, pipeline, recipes
from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, Refusal, RefusalCode as RC

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
FWD = fa.VersionStamp(date=None, wrapper=True, release="3.12.93_")


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


# ----------------------------------------------- regression-and-safety-01 --
@pytest.fixture
def typo_profile():
    features._discover()
    name = "_p2_typo"
    recipes.RECIPES[name] = dataclasses.replace(recipes.RECIPES["rate25"], name=name, emu_key="rate-25")
    try:
        yield name
    finally:
        recipes.RECIPES.pop(name, None)


def test_s01_unknown_emu_key_refuses_at_plan(typo_profile):
    with pytest.raises(Refusal) as exc:
        fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe=typo_profile, placement="x48-branch",
                assume_chip_id=0x23, stamp=FWD)
    assert exc.value.code is RC.RECIPE_NONE and exc.value.stage == "P5"
    assert exc.value.detail["emu_key"] == "rate-25"


def test_s01_required_emu_proofs_is_strict():
    with pytest.raises(Refusal) as exc:
        features.required_emu_proofs(("rate25",), None, "rate-25")
    assert exc.value.code is RC.RECIPE_NONE
    assert features.required_emu_proofs(("rate25",), None, "rate25") == REQUIRED_EMU_PROOFS["rate25"]


@pytest.mark.parametrize("facts", [{"emu_key": "rate-25"}, {"emu_key": "rate25", "required_emu": []},
                                   {"emu_key": None}, {}])
def test_s01_pipeline_required_emu_never_returns_empty(facts):
    with pytest.raises(Refusal) as exc:
        pipeline.required_emu(facts)
    assert exc.value.code is RC.PROOF_MISSING and exc.value.stage == "P10"


def test_s01_build_refuses_a_plan_whose_required_set_was_emptied():
    p = fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="rate25", placement="x48-branch",
                assume_chip_id=0x23, stamp=FWD)
    p.facts["required_emu"] = []
    p.facts["emu_key"] = "rate-25"
    with pytest.raises(Refusal) as exc:
        pipeline.build(p, determinism=False)
    assert exc.value.code is RC.PROOF_MISSING and exc.value.stage == "P10"


def test_s01_discovery_rejects_an_unknown_profile_emu_key(monkeypatch):
    import types, sys
    mod = types.ModuleType("whip.fwadapter.recipes.zz_p2_typo")
    mod.PROFILES = (dataclasses.replace(recipes.RECIPES["rate25"], name="zz_p2_typo", emu_key="rate-25"),)
    monkeypatch.setitem(sys.modules, mod.__name__, mod)
    monkeypatch.setattr(features, "_recipe_modules",
                        lambda orig=features._recipe_modules: orig() + [mod.__name__])
    saved_feats = dict(features._FEATURES)
    saved_recipes = dict(recipes.RECIPES)
    saved_reps = list(recipes._REPRODUCTIONS)
    monkeypatch.setitem(features._STATE, "done", False)
    features._FEATURES.clear()
    try:
        with pytest.raises(ValueError, match="unknown emu_key"):
            features._discover()
    finally:
        features._FEATURES.clear()
        features._FEATURES.update(saved_feats)
        recipes.RECIPES.clear()
        recipes.RECIPES.update(saved_recipes)
        recipes._REPRODUCTIONS[:] = saved_reps
        features._STATE["done"] = True


def test_s01_every_shipped_profile_has_a_declared_nonempty_proof_set():
    features._discover()
    for name, prof in recipes.RECIPES.items():
        assert REQUIRED_EMU_PROOFS.get(prof.emu_key), name


# ----------------------------------------------- regression-and-safety-02 --
RT12 = "rt12col-stock-1.00.00.bin"
RT12_ROW = "rt12col/stock-1.00.00"


def _rt12_ledger(**extra) -> fa.Ledger:
    base = image(RT12)
    ident = fa.identify(base)
    row = dict(fa.Ledger.load_default().row(RT12_ROW))
    row.update(reviewed_by="test")
    row.update(extra)
    return fa.Ledger.load_default().without(ident.file_sha256, ident.payload_sha256).with_rows(row)


def _plan_rt12(**kw):
    return fa.plan(image(RT12), recipe="lis2dw12_core", assume_chip_id=0x44,
                   stamp=fa.VersionStamp.none(), **kw)


def test_s02_ledger_pins_the_lis2dw12_driver_sites():
    p = _plan_rt12()
    pin = fa.Ledger.load_default().row(RT12_ROW)["driver_sites_digest"]
    assert pin == {"LIS2DW12": p.facts["driver_sites_digest"]}


def test_s02_a_wrong_pin_refuses_locate_regression():
    with pytest.raises(Refusal) as exc:
        _plan_rt12(ledger=_rt12_ledger(driver_sites_digest={"LIS2DW12": "0" * 64}))
    assert exc.value.code is RC.LOCATE_REGRESSION and exc.value.detail["part"] == "LIS2DW12"


def test_s02_a_drifted_driver_locator_refuses(monkeypatch):
    from whip.fwadapter import drivers
    real = drivers.for_chip(0x44)

    def drifted(data, sm, cm):
        ds = real.locate(data, sm, cm)
        syms = dict(ds.symbols)
        syms["lis_write"] += 2                       # the locator now names another place
        return drivers.make_sites(ds.part, syms, ds.sites)

    fake = dataclasses.replace(real, locate=drifted)
    monkeypatch.setattr(drivers, "for_chip", lambda chip: fake if chip == 0x44 else real)
    with pytest.raises(Refusal) as exc:
        _plan_rt12()
    assert exc.value.code is RC.LOCATE_REGRESSION and exc.value.stage == "P5"


def test_s02_reviewed_row_without_a_driver_pin_is_capped():
    p = _plan_rt12(ledger=_rt12_ledger(driver_sites_digest=None))
    assert p.tier_ceiling == "ANALYSIS_ONLY"
    reason = [r for r in p.tier_reasons if "driver_sites_digest" in r]
    assert reason and pipeline.explain_reason(reason[0])["who"] == "human"
    # with the pin present the driver reason disappears
    p2 = _plan_rt12(ledger=_rt12_ledger())
    assert not any("driver_sites_digest" in r for r in p2.tier_reasons)


# ----------------------------------------------- regression-and-safety-03 --
@pytest.mark.parametrize("recipe", ["auto", "stk_core"])
def test_s03_stk_profiles_refuse_on_rt12col(recipe):
    with pytest.raises(Refusal) as exc:
        fa.plan(image(RT12), recipe=recipe, placement="x48-branch", assume_chip_id=0x23, stamp=FWD)
    assert exc.value.code is RC.RECIPE_NONE and exc.value.stage == "P5"
    assert exc.value.detail["part"] == "STK8321" and exc.value.detail["documented_parts"] == ["LIS2DW12"]


def test_s03_lis_reproduction_profile_refuses_on_rt02cr():
    with pytest.raises(Refusal) as exc:
        fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="rt12col_v1", assume_chip_id=0x44,
                stamp=fa.VersionStamp.none())
    assert exc.value.code is RC.RECIPE_NONE and exc.value.detail["part"] == "LIS2DW12"


def test_s03_part_neutral_rate25_is_unaffected():
    p = fa.plan(image(RT12), recipe="rate25", assume_chip_id=0x23, stamp=fa.VersionStamp.none())
    assert p.recipe == "rate25"


def test_s03_matrix_agrees_with_plan_for_stk_on_rt12col():
    from whip.fwadapter import matrix
    for feat in ("gesture_core", "stk_core"):
        cell = matrix.evaluate(feat, "RT12COL_V1.0")
        assert cell.status == "NOT_PORTED"


# ----------------------------------------------- regression-and-safety-04 --
@pytest.mark.parametrize("name", ["rt02cr-d507-25hz-3.12.91-experimental.bin",
                                  "rt02cr-d507-25hz-accel-3.12.92-experimental.bin"])
@pytest.mark.parametrize("recipe", ["stk_core", "rate25"])
def test_s04_derived_d507_images_refuse_as_bases(name, recipe):
    with pytest.raises(Refusal) as exc:
        fa.plan(image(name), recipe=recipe, placement="x48-branch", assume_chip_id=0x23, stamp=FWD)
    assert exc.value.code is RC.ALREADY_PATCHED and exc.value.stage == "P2"


def test_s04_every_derived_non_eligible_row_with_a_file_refuses():
    led = fa.Ledger.load_default()
    seen = 0
    for p in sorted(FW.glob("*.bin")):
        d = p.read_bytes()
        ident_row = None
        try:
            ident = fa.identify(d)
            ident_row = led.lookup(file_sha256=ident.file_sha256, payload_sha256=ident.payload_sha256)
        except Refusal:
            pass
        if not ident_row or ident_row.get("kind") != "derived" or ident_row.get("base_eligible"):
            continue
        seen += 1
        with pytest.raises(Refusal) as exc:
            fa.plan(d, assume_chip_id=0x23, stamp=fa.VersionStamp.none())
        assert exc.value.code in (RC.ALREADY_PATCHED, RC.DENY_REVOKED), p.name
    assert seen >= 2


# ----------------------------------------------- regression-and-safety-05 --
@pytest.mark.parametrize("ring_fw", ["RT02CR_3.12.93_260428", "RT02CR_3.12.92_260428", "RT02CR_9.99.99_260428"])
def test_s05_any_d507_lineage_dis_is_locked(ring_fw):
    from whip import flashing
    assert flashing.lineage_locked_images(ring_fw) == flashing.LINEAGE_LOCKED_IMAGES["RT02CR_3.12.01_260428"]


@pytest.mark.parametrize("ring_fw", ["RT02CR_3.12.93_260428", "RT02CR_3.12.93_261217", "RT02CR_3.12.05_260901",
                                     "", None])
@pytest.mark.parametrize("target", ["stock", "gesture"])
def test_s05_generic_targets_refuse_unknown_lineages(ring_fw, target, monkeypatch):
    import asyncio
    from whip import capture, flashing
    monkeypatch.chdir(ROOT)
    info = capture.DeviceInfo(address="x", name="COLMI R02_D507", firmware=ring_fw, hardware="RT02CR_V3.1")
    with pytest.raises(flashing.FlashAborted, match="its own installed code|not a known generic RT02CR lineage"):
        asyncio.run(flashing.flash_connected(None, info, ROOT / flashing.FLASH_TARGETS[target]["image"],
                                             init_type=4, allow_unpinned=True,
                                             progress=lambda *_, **__: None))


@pytest.mark.parametrize("ring_fw", sorted(__import__("whip.flashing", fromlist=["x"]).GENERIC_TARGET_RING_FIRMWARE))
def test_s05_generic_targets_still_pass_the_lineage_gates_on_known_rings(ring_fw, monkeypatch):
    from whip import flashing
    monkeypatch.chdir(ROOT)
    for t in flashing.FLASH_TARGETS.values():
        sha = __import__("hashlib").sha256((ROOT / t["image"]).read_bytes()).hexdigest()
        assert flashing.lineage_locked_images(ring_fw) is None
        assert flashing.generic_target_refusal(sha, ring_fw) is None


# --------------------------------------------------- d507-candidate-01/02 --
D507_BASE = "rt02cr-d507-stock-3.12.01-restore.bin"
D507_STAMP = fa.VersionStamp(date=None, wrapper=True, release="3.12.93_")


@lru_cache(maxsize=None)
def d507_candidate_plan():
    return fa.plan(image(D507_BASE), recipe="stk_core", placement="x48-branch", assume_chip_id=0x23,
                   stamp=D507_STAMP)


def test_d01_d507_candidate_keeps_the_host_hold_even_with_passed_emulated_proofs():
    from whip.fwadapter import signal_contract as sc
    from whip.fwadapter.contracts import ProofResult
    p = d507_candidate_plan()
    out = fa.materialise(p)
    passed = tuple(ProofResult(i, True, {}, "test") for i in p.facts["required_emu"])
    assert {"E-IDLE-HOLD", "E-GESTURE"} <= {x.id for x in passed}
    r = sc.check(out, reference_base=image(D507_BASE), part="STK8321", emu_results=passed)
    assert r.host_hold_required is True
    assert p.facts["runtime_contract"]["motion_hold"] is True
    assert hashlib.sha256(out).hexdigest() not in sc.HOLD_FREE_MEASURED


def test_d02_d507_candidate_names_the_unrun_rate25_edits():
    p = d507_candidate_plan()
    reason = [r for r in p.tier_reasons if r.startswith("edits never physically ran on this base's code")]
    # conn_param_call is the user's recorded device trial on this reviewed row (2026-12-17):
    # it moves from the tier reason to a plan note; the other five still cap the tier
    assert reason == ["edits never physically ran on this base's code (rt02cr/d507-stock-3.12.01): "
                      "maintenance_literal, queue_retry_dfu_delay, queue_retry_dfu_limit, "
                      "queue_retry_uart_delay, queue_retry_uart_limit"]
    assert any(n.startswith("edit conn_param_call never physically ran") for n in p.facts["notes"])
    assert pipeline.explain_reason(reason[0])["who"] == "human + device"
    # the four roles 3.12.91/3.12.92 ran on the ring are not named
    for role in ("raw_timer_imm", "notify_call_1", "notify_call_2", "notify_call_5"):
        assert role not in reason[0]


def test_d02_provenance_matches_the_archived_d507_images():
    """The roles declared as run on the D507 body are exactly the rate25 roles whose
    bytes the archived 3.12.92 image (what the ring runs) carries."""
    from whip.fwadapter.recipes import rate25
    p = fa.plan(image(D507_BASE), recipe="rate25", assume_chip_id=0x23, stamp=D507_STAMP)
    a92 = image("rt02cr-d507-25hz-accel-3.12.92-experimental.bin")
    ran = {e.role for e in p.edits if e.role in rate25.RAN_ON
           and all(a92[e.offset + i] == e.new[i] for i in range(len(e.new)))}
    declared = {r for r, rows in rate25.RAN_ON.items() if "rt02cr/d507-stock-3.12.01" in rows}
    assert ran == declared == {"raw_timer_imm", "notify_call_1", "notify_call_2", "notify_call_5"}


def test_d02_bases_whose_lineage_ran_rate25_carry_no_provenance_reason():
    p = fa.plan(image(RT12), recipe="lis2dw12_core", assume_chip_id=0x44, stamp=fa.VersionStamp.none())
    assert not any(r.startswith("edits never physically ran") for r in p.tier_reasons)
    stock = fa.plan(image("rt02cr-stock-3.12.02.bin"), recipe="rate25", assume_chip_id=0x23, stamp=D507_STAMP)
    assert any(r.startswith("edits never physically ran on this base's code (rt02cr/stock-3.12.02)")
               for r in stock.tier_reasons)
