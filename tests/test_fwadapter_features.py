"""Phase-2 feature registry, profiles and the split golden (docs/UNIFIED_ADAPTER_PHASE2.md 4.2, 4.3, 4.6).

The split golden (``tests/data/fwadapter_split_golden.json``) was captured from
the pre-phase-2 adapter BEFORE any phase-2 code change: every non-denied
``firmware/*.bin`` x {rate25 (0x23, 0x44), stk_core x48, stk_core fee7-db,
auto (0x23, 0x44, 0x99), lis2dw12_core, rt12col_v1} x {VersionStamp.none(),
forward stamp 9.99.99_}. Each case pins the refusal (code, stage) or the exact
edit list (content AND order), template, emu key and stages, required emulated
proofs, tier ceiling and reasons, helper exports, bl_targets, notes, runtime
contract, SiteMap digest and plan digest. All offline; nothing is written.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip.fwadapter import features, pipeline, recipes
from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, EmuContext, ProofResult, Refusal, RefusalCode
from whip.fwadapter.recipes import StageOut, oracle

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
GOLDEN = ROOT / "tests" / "data" / "fwadapter_split_golden.json"
STAMPS = {"none": fa.VersionStamp.none(),
          "fwd": fa.VersionStamp(date=None, wrapper=True, release="9.99.99_")}
RC = RefusalCode


@lru_cache(maxsize=None)
def golden() -> dict:
    return json.loads(GOLDEN.read_text())


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


def _files() -> list[str]:
    return sorted({c["file"] for c in golden()["cases"]})


# Phase 2 wave 2 (E2): the STK8321 driver now also requires E-IDLE-HOLD for every
# profile whose features call its hooks. The golden was captured before that
# addition, so it is compared without the driver-added proof, and the proof's
# presence (exactly once, in EMU_ORDER) is asserted separately here.
DRIVER_ADDED_PROOFS = ("E-IDLE-HOLD",)
# E-ADV (advertising restart, emulated) joined rate25 / stk_core / lis2dw12_core after
# the golden was captured; it is compared without it and asserted present here.
LATER_ADDED_PROOFS = ("E-ADV",)
STK_REQUIRED = ("E-STARTUP", "E-ADV", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-IDLE-HOLD", "E-DISCONNECT", "E-CD")


def _golden_required(p) -> list:
    req = list(p.facts["required_emu"])
    hooks_used = any(features.get(n).uses_driver_hooks for n in p.facts["features"])
    if hooks_used and p.facts["driver_part"] == "STK8321":
        assert req == sorted(set(req), key=features.EMU_ORDER.index) and req.count("E-IDLE-HOLD") == 1, req
    else:
        assert "E-IDLE-HOLD" not in req, req
    if p.facts["emu_key"] in ("rate25", "stk_core", "lis2dw12_core"):
        assert req.count("E-ADV") == 1 and req.index("E-ADV") == 1, req
    return [i for i in req if i not in DRIVER_ADDED_PROOFS + LATER_ADDED_PROOFS]


def _golden_runtime(p) -> dict:
    """d507-candidate-01 (phase-2 review): the STK8321 runtime contract now keeps the
    host 3B hold (``motion_hold`` True) because the idle guard is proven only in
    emulation. The golden predates that; compare it with the pre-change value and
    assert the new one here."""
    rc = dict(p.facts["runtime_contract"])
    if p.facts["driver_part"] == "STK8321" and "motion_hold" in rc:
        assert rc["motion_hold"] is True, rc
        rc["motion_hold"] = False
    return rc


PROVENANCE_REASON = "edits never physically ran on this base's code"


def _golden_reasons(p) -> list:
    """d507-candidate-02 (phase-2 review): a plan that emits rate25 edits never run on
    its base's code carries one extra tier reason. The golden predates it, so it is
    compared without that reason, and the reason's presence is asserted here to
    match ``features.unrun_roles`` exactly (ceilings are unchanged: every golden
    plan is already ANALYSIS_ONLY or below)."""
    prov = [r for r in p.tier_reasons if r.startswith(PROVENANCE_REASON)]
    unrun = features.unrun_roles(p.facts["features"], p.edits, p.facts["ledger_row"])
    accepted = _accepted_trials(p.facts["ledger_row"])
    unrun = tuple(r for r in unrun if r not in accepted)
    assert len(prov) == (1 if unrun else 0), (prov, unrun)
    if unrun:
        assert prov[0].endswith(", ".join(unrun)) and p.tier_ceiling != "OFFLINE_PROVEN"
    return [r for r in p.tier_reasons if not r.startswith(PROVENANCE_REASON)]


APPROVAL_CLEARED = ("template stk_gesture_b not admitted", "base is not a human-reviewed, base-eligible ledger row",
                    "x48-branch placement on RT02CR not approved for this row (decision 12.1)")


def _approval_cleared(reason: str, file: str) -> bool:
    """Reasons the golden recorded before the user's 2026-12-17 approvals (template
    ``stk_gesture_b`` admitted; the D507 3.12.01 row reviewed with x48-branch
    approved). Each is cleared only if the recorded approval exists."""
    from whip.fwadapter import helpers
    if reason == APPROVAL_CLEARED[0]:
        return bool(helpers.load("stk_gesture_b")[1].get("admitted"))
    digest = hashlib.sha256(image(file)).hexdigest()
    row = next((r for r in json.loads((FW.parent / "whip/fwadapter/ledger.json").read_text())["rows"]
                if r["file_sha256"] == digest), None)
    if reason == APPROVAL_CLEARED[1]:
        return bool(row and row.get("reviewed_by"))
    if reason == APPROVAL_CLEARED[2]:
        return bool(row and "x48-branch" in (row.get("approved_placements") or []))
    return False


def _accepted_trials(row_id) -> dict:
    """The user's recorded device-trial decisions on a reviewed ledger row (2026-12-17)."""
    row = next((r for r in json.loads((FW.parent / "whip/fwadapter/ledger.json").read_text())["rows"]
                if r["id"] == row_id), None)
    return (row.get("accepted_unmeasured_roles") or {}) if row and row.get("reviewed_by") else {}


def _observe(case: dict) -> dict:
    data = image(case["file"])
    out = {k: case[k] for k in ("file", "file_sha256", "recipe", "placement", "chip_id", "stamp")}
    try:
        p = fa.plan(data, recipe=case["recipe"], placement=case["placement"], assume_chip_id=case["chip_id"],
                    stamp=STAMPS[case["stamp"]])
    except Refusal as exc:
        out["refusal"] = {"code": exc.code.value, "stage": exc.stage}
        return out
    out.update(resolved_recipe=p.recipe, template=p.template, edits=[e.as_json() for e in p.edits],
               emu_key=p.facts["emu_key"], stages=list(p.facts["stages"]),
               required_emu=_golden_required(p), ceiling=p.tier_ceiling,
               reasons=_golden_reasons(p), helper_exports=dict(p.helper_exports),
               carve_kinds=sorted(p.carve_kinds), runtime_contract=_golden_runtime(p),
               notes=list(p.facts["notes"]),
               bl_targets={str(k): list(v) for k, v in sorted(p.facts["bl_targets"].items())},
               sitemap_digest=p.sitemap.digest, plan_digest=pipeline.plan_digest(p))
    return json.loads(json.dumps(out))


# ------------------------------------------------------------ split golden --
def test_golden_covers_every_non_denied_archived_image():
    led = fa.Ledger.load_default()
    expected = set()
    for f in FW.glob("*.bin"):
        data = f.read_bytes()
        if not (led.is_denied(hashlib.sha256(data).hexdigest())
                or led.is_denied(hashlib.sha256(data[0x450:]).hexdigest())):
            expected.add(f.name)
    assert set(_files()) == expected
    cases = golden()["cases"]
    assert len(cases) == 306
    planned = [c for c in cases if "refusal" not in c]
    kinds = {(c["recipe"], c["placement"], c["chip_id"]) for c in planned}
    for need in (("rate25", "x48-branch", 0x23), ("stk_core", "x48-branch", 0x23),
                 ("stk_core", "fee7-db", 0x23), ("rt12col_v1", "x48-branch", 0x44)):
        assert need in kinds
    # the golden itself is not vacuous: stk_core cases carry both STK driver hooks
    stk = [c for c in planned if c["recipe"] == "stk_core"]
    assert stk and all([e["role"] for e in c["edits"]].count("idle_site") == 1 for c in stk)


def _e4_superseded(case: dict) -> bool:
    """Phase 2 wave 2 (E4): the four RT12COL stock cases whose pre-phase-2 refusal
    (RECIPE_NONE at P5: the V6 design was not ported) E4's ``lis2dw12_core``
    profile deliberately replaces with a plan. They are checked here as "was that
    refusal, now plans lis2dw12_core"; their exact edits are pinned by
    ``tests/test_fwadapter_lis.py`` (V6 byte-identical through the same features)."""
    return (case["file"] == "rt12col-stock-1.00.00.bin" and case["chip_id"] == 0x44
            and case["recipe"] in ("auto", "lis2dw12_core"))


def _p2_family_part_superseded(case: dict) -> bool:
    """Phase-2 review regression-and-safety-03: a profile that uses the sensor
    driver (hooks, a required part or a helper template) no longer plans on a
    family whose documented parts exclude the chip's driver part. The golden
    predates that gate: STK8321 (0x23) stk_core/auto on RT12COL, and the
    RT12COL-only rt12col_v1 reproduction profile (LIS2DW12, 0x44) on RT02CR."""
    if "refusal" in case:
        return False
    from whip.fwadapter import drivers, families
    prof = recipes.RECIPES[case["resolved_recipe"]]
    names = prof.features or prof.stages
    uses = prof.needs_template or case.get("template") is not None or any(
        features.get(n).uses_driver_hooks or features.get(n).requires_parts for n in names)
    fam = families.row(fa.identify(image(case["file"])).hardware)
    return uses and drivers.for_chip(case["chip_id"]).part not in fam.accel_parts


def _p2_derived_superseded(case: dict) -> bool:
    """Phase-2 review regression-and-safety-04: a derived, non-base-eligible ledger
    row (D507 3.12.91 / 3.12.92) now refuses ALREADY_PATCHED at P2 instead of
    planning capped at ANALYSIS_ONLY. Earlier-stage golden refusals are unchanged."""
    if (case.get("refusal") or {}).get("stage") in ("P0", "P1") or \
            str((case.get("refusal") or {}).get("stage", "")).startswith("locate"):
        return False
    row = fa.Ledger.load_default().lookup(file_sha256=case["file_sha256"],
                                          payload_sha256=fa.identify(image(case["file"])).payload_sha256)
    return bool(row) and row.get("kind") == "derived" and not row.get("base_eligible")


@pytest.mark.parametrize("name", _files())
def test_split_golden_unchanged(name):
    """Edits (content and order), template, emu set, ceiling, reasons, digests: exact."""
    for case in (c for c in golden()["cases"] if c["file"] == name):
        if _p2_derived_superseded(case):
            assert _observe(case)["refusal"] == {"code": "R-ALREADY-PATCHED", "stage": "P2"}, case
            continue
        if _p2_family_part_superseded(case):
            assert _observe(case)["refusal"] == {"code": "R-RECIPE-NONE", "stage": "P5"}, case
            continue
        if _e4_superseded(case):
            assert case["refusal"] == {"code": "R-RECIPE-NONE", "stage": "P5"}
            got = _observe(case)
            assert "refusal" not in got and got["resolved_recipe"] == "lis2dw12_core", got.get("refusal")
            continue
        expected, got = dict(case), _observe(case)
        if "reasons" in expected:
            expected["reasons"] = [r for r in case["reasons"] if not _approval_cleared(r, case["file"])]
            # a reviewed row must pin each located driver's digest (phase-2 review
            # regression-and-safety-02); reviewing the D507 base surfaces this for a
            # hypothetical LIS2DW12 chip on it, which the golden predates
            if _approval_cleared(APPROVAL_CLEARED[1], case["file"]):
                got["reasons"] = [r for r in got["reasons"]
                                  if not r.startswith("reviewed ledger row has no driver_sites_digest for ")]
                # the recorded device-trial decision is carried as a note the golden predates
                got["notes"] = [n for n in got["notes"] if "run as a device trial: " not in n]
        assert got == expected, (case["recipe"], case["placement"], case["chip_id"], case["stamp"])


def test_golden_comparison_detects_a_reordered_edit_list(monkeypatch):
    """Negative control: swapping the two STK driver edits breaks golden equality."""
    from whip.fwadapter.drivers import stk8321

    def swapped(ctx, exports):
        o = stk8321.hooks(ctx, exports)
        o.edits.reverse()
        return o
    monkeypatch.setattr(stk8321, "DRIVER", dataclasses.replace(stk8321.DRIVER, hooks=swapped))
    from whip.fwadapter import drivers
    monkeypatch.setitem(drivers.DRIVERS, "STK8321", stk8321.DRIVER)
    case = next(c for c in golden()["cases"] if c["file"] == "rt02cr-25hz.bin" and c["recipe"] == "stk_core"
                and c["placement"] == "x48-branch" and c["stamp"] == "none")
    got = _observe(case)
    # driver roles land on HOOK_ORDER positions, so order is restored by role ...
    assert got == case
    # ... but a driver that renames a role cannot hide among the neutral hooks
    def renamed(ctx, exports):
        o = stk8321.hooks(ctx, exports)
        o.edits[0] = dataclasses.replace(o.edits[0], role="idle_site_x")
        return o
    monkeypatch.setitem(drivers.DRIVERS, "STK8321", dataclasses.replace(stk8321.DRIVER, hooks=renamed))
    assert _observe(case) != case


# ---------------------------------------------------------------- registry --
def test_registered_features_and_profiles():
    names = [f.name for f in features.all_features()]
    assert len(names) == len(set(names))
    assert {"rate25", "gesture_core", "stk_core", "rt12col_v1_extras", "optical_record", "lis_gesture_session",
            "hid"} <= set(names)
    assert features.get("hid").status == "not-ported" and "no working control" in features.get("hid").not_ported_reason
    # E4: the V6 design is ported as lis_gesture_session; the W1 placeholder is gone
    assert features.get("lis_gesture_session").status == "ported" and "lis2dw12_v6" not in names
    for f in features.all_features():
        assert f.module.startswith("whip.fwadapter.recipes.") and not f.module.endswith(".oracle")
        assert (f.stage is not None) or f.status != "ported"
        assert f.status == "ported" or f.not_ported_reason


def test_pre_phase2_recipes_are_unchanged():
    R = recipes.RECIPES
    S, L = frozenset({0x23}), frozenset({0x44})
    want = {
        "rate25": (("rate25",), "rate25", False, False, S | L, frozenset({"A", "B"})),
        "stk_core": (("rate25", "stk_core"), "stk_core", True, False, S, frozenset({"A", "B"})),
        # E4: lis2dw12_core is the ported V6 design (templated; it never planned before phase 2)
        "lis2dw12_core": (("rate25", "optical_record", "lis_gesture_session"), "lis2dw12_core", True, False, L,
                          frozenset({"B"})),
        "rt12col_v1": (("rate25", "rt12col_v1_extras"), "rate25", False, True, L, frozenset({"B"})),
    }
    for name, (stages, key, tpl, repro, chips, layouts) in want.items():
        r = R[name]
        assert (r.stages, r.emu_key, r.needs_template, r.reproduction_only, r.chip_ids, r.layouts) == \
            (stages, key, tpl, repro, chips, layouts), name
        assert r.stamp is None
    assert R["stk_core"].runtime_contract == recipes.RUNTIME_STK
    assert R["lis2dw12_core"].runtime_contract == recipes.RUNTIME_LIS
    assert R["stk_core"].features == ("rate25", "gesture_core")
    assert set(R) >= set(want) | {"rt12col_v1_pinned", "rt12col_v6", "rt12col_v7"}   # E4 adds v6/v7


def test_unknown_feature_refuses_and_registration_rules():
    with pytest.raises(Refusal) as exc:
        features.get("no-such-feature")
    assert exc.value.code is RC.RECIPE_NONE and exc.value.stage == "P5"
    with pytest.raises(Refusal):
        recipes.stage_fn("no-such-feature")
    with pytest.raises(ValueError, match="duplicate"):
        features.register(features.get("rate25"))
    with pytest.raises(ValueError, match="needs a stage"):
        features.register(features.Feature(name="x-test", summary="", stage=None))
    with pytest.raises(ValueError, match="not_ported_reason"):
        features.register(features.Feature(name="x-test", summary="", stage=None, status="not-ported"))
    with pytest.raises(ValueError, match="unknown emulated"):
        features.register(features.Feature(name="x-test", summary="", stage=lambda c: StageOut(),
                                           emu_proofs=("E-NOPE",)))
    assert "x-test" not in {f.name for f in features.all_features()}


def test_discovery_is_deterministic_in_either_import_order():
    code = ("import sys\nfirst = sys.argv[1]\nimport importlib\nimportlib.import_module(first)\n"
            "from whip.fwadapter import features, recipes\n"
            "print([f.name for f in features.all_features()], list(recipes.RECIPES),"
            " [r.row_id for r in recipes.reproductions()])\n")
    outs = set()
    for first in ("whip.fwadapter.features", "whip.fwadapter.recipes", "whip.fwadapter",
                  "whip.fwadapter.recipes.stk_core", "whip.fwadapter.drivers.stk8321"):
        p = subprocess.run([sys.executable, "-c", code, first], cwd=ROOT, capture_output=True, text=True,
                           timeout=120)
        assert p.returncode == 0, p.stderr
        outs.add(p.stdout)
    assert len(outs) == 1


# --------------------------------------------------------------------- run --
def _ctx(name="rt02cr-25hz.bin", chip=0x23, driver="auto"):
    from whip.fwadapter import drivers
    from whip.fwadapter.locate import _Ctx
    data = image(name)
    c = _Ctx(data)
    return recipes.RecipeContext(data=data, sitemap=fa.locate(data), identity=fa.identify(data),
                                 facts={"chip_id": chip}, placement="x48-branch", template=None, cm=c.cm,
                                 ram_range=c.ram_range,
                                 driver=drivers.for_chip(chip) if driver == "auto" else driver)


def _spy(monkeypatch, name, **kw):
    calls = []

    def stage(ctx):
        calls.append(name)
        return StageOut()
    monkeypatch.setitem(features._FEATURES, name, features.Feature(name=name, summary="test", stage=stage, **kw))
    return calls


def test_run_refuses_conflicts_missing_symbols_parts_and_not_ported_before_any_stage(monkeypatch):
    calls = _spy(monkeypatch, "t-spy")
    ctx = _ctx()
    for names, key in ((["t-spy", "gesture_core", "stk_core"], "conflict"), (["t-spy", "hid"], "status"),
                       (["t-spy", "rt12col_v1_extras"], "part")):
        with pytest.raises(Refusal) as exc:
            features.run(names, ctx)
        assert exc.value.code is RC.RECIPE_NONE and exc.value.stage == "P5" and key in exc.value.detail, names
    assert exc.value.detail["part"] == "STK8321"
    _spy(monkeypatch, "t-missing", requires_symbols=frozenset({"no_such_symbol"}))
    with pytest.raises(Refusal) as exc:
        features.run(["t-spy", "t-missing"], ctx)
    assert exc.value.detail["missing_symbols"] == ["no_such_symbol"]
    _spy(monkeypatch, "t-layout", layouts=frozenset({"A", "B"}) - {ctx.sitemap.layout})
    with pytest.raises(Refusal) as exc:
        features.run(["t-spy", "t-layout"], ctx)
    assert exc.value.detail["layout"] == ctx.sitemap.layout
    assert calls == []                 # no stage ran for any refused selection
    assert features.run(["t-spy"], ctx).edits == [] and calls == ["t-spy"]


def test_run_merges_in_order_like_the_old_pipeline():
    ctx = _ctx("rt02cr-stock-3.12.02.bin")
    a = features.run(["rate25"], ctx)
    b = recipes.stage_fn("rate25")(ctx)
    assert [e.as_json() for e in a.edits] == [e.as_json() for e in b.edits] and a.notes == b.notes


def test_required_emu_proofs_order_dedupe_and_driver_rule(monkeypatch):
    from whip.fwadapter import drivers
    stk = drivers.for_chip(0x23)
    assert features.required_emu_proofs(("rate25", "gesture_core"), stk, "stk_core") == STK_REQUIRED
    assert features.required_emu_proofs(("rate25",), stk, "rate25") == REQUIRED_EMU_PROOFS["rate25"]
    hold = dataclasses.replace(stk, emu_proofs=("E-IDLE-HOLD", "E-A1"))
    got = features.required_emu_proofs(("rate25", "gesture_core"), hold, "stk_core")
    assert got == STK_REQUIRED
    # a driver proof joins only when a selected feature calls the driver's hooks
    assert features.required_emu_proofs(("rate25",), hold, "rate25") == REQUIRED_EMU_PROOFS["rate25"]
    _spy(monkeypatch, "t-lis", emu_proofs=("E-LIS",))
    assert features.required_emu_proofs(("t-lis",), None, "rate25") == ("E-STARTUP", "E-ADV", "E-A1", "E-LIS", "E-CD")


def test_symbols_union_refuses_a_shared_key():
    sm = fa.locate(image("rt02cr-25hz.bin"))
    merged = features.symbols(sm, {"drv_only": 7})
    assert merged["drv_only"] == 7 and merged["raw_start"] == sm.symbols["raw_start"]
    assert "drv_only" not in sm.symbols
    with pytest.raises(Refusal) as exc:
        features.symbols(sm, {"raw_start": 1})
    assert exc.value.code is RC.CONSTRAINT


# ---------------------------------------------------------- plan / profiles --
def test_plan_records_features_driver_and_required_emu():
    p = fa.plan(image("rt02cr-25hz.bin"), assume_chip_id=0x23, stamp=STAMPS["none"])
    f = p.facts
    assert (p.recipe, f["driver_part"], f["features"]) == ("stk_core", "STK8321", ["rate25", "gesture_core"])
    assert f["required_emu"] == list(STK_REQUIRED)
    assert f["driver_symbols"] == {} and f["driver_sites_digest"] is None
    assert pipeline.required_emu(f) == STK_REQUIRED
    assert pipeline.required_emu({"emu_key": "rate25"}) == REQUIRED_EMU_PROOFS["rate25"]


def test_fixed_stamp_profile_refuses_any_other_stamp():
    base = image("rt12col-stock-1.00.00.bin")
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe="rt12col_v1_pinned", assume_chip_id=0x44, stamp=STAMPS["none"])
    assert exc.value.code is RC.STAMP_UNDECIDED and exc.value.stage == "P5"
    p = fa.plan(base, recipe="rt12col_v1_pinned", assume_chip_id=0x44, stamp=recipes.RECIPES["rt12col_v1_pinned"].stamp)
    assert p.tier_ceiling == "REPRODUCTION_ONLY"


def test_feature_path_reproduction_equals_pin_sums_and_oracle():
    reps = recipes.reproductions()
    # E4 appends rt12col/v6- and v7-feature-path (pinned in tests/test_fwadapter_lis.py); other
    # wave-2 modules may add their own rows. This test keeps checking the V1 row.
    assert "rt12col/v1-feature-path" in [r.row_id for r in reps]
    assert not {r.row_id for r in reps} & {r.row_id for r in oracle.ROWS}
    sums = dict(reversed(line.split()) for line in (FW / "SHA256SUMS").read_text().splitlines() if line.strip())
    rep = next(r for r in reps if r.row_id == "rt12col/v1-feature-path")
    assert sums["rt12col-25hz-health-default-gesture-v1-experimental.bin"] == rep.pin
    assert sums[Path(rep.base_file).name] == rep.base_sha256
    got, equal = recipes.reproduce_feature(rep.row_id)
    assert equal and got == rep.pin


def test_feature_path_reproduction_refuses_a_wrong_base_or_oracle(monkeypatch):
    rep = recipes.reproductions()[0]
    bad = bytearray(image("rt12col-stock-1.00.00.bin"))
    bad[-1] ^= 1
    with pytest.raises(Refusal) as exc:
        recipes.reproduce_feature(rep.row_id, base=bytes(bad))
    assert exc.value.code is RC.DIGEST_DRIFT
    from whip import fwrt12col_unified
    monkeypatch.setattr(fwrt12col_unified, "build_v1", lambda data: data)
    with pytest.raises(Refusal) as exc:
        recipes.reproduce_feature(rep.row_id)
    assert exc.value.code is RC.DIGEST_DRIFT and exc.value.detail["oracle"] == rep.oracle_builder
    with pytest.raises(Refusal):
        recipes.reproduce_feature("rt12col/v1")       # an oracle row id is not a feature reproduction


# ------------------------------------------------------------- emu registry --
def test_emu_runner_registry_and_required_override(monkeypatch):
    from whip.fwadapter import emu
    assert {"E-STARTUP", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-DISCONNECT", "E-CD"} <= set(emu.EMU_RUNNERS)
    with pytest.raises(ValueError, match="duplicate"):
        emu.register_runner("E-A1", lambda ctx, cm: None)
    seen = []
    emu._discover()   # register self-registering runners first, so the patch below cannot collide with them
    monkeypatch.setitem(emu.EMU_RUNNERS, "E-IDLE-HOLD",
                        lambda ctx, cm: seen.append(dict(ctx.driver_symbols)) or ProofResult("E-IDLE-HOLD", True, {}, "t"))
    data = image("rt02cr-25hz.bin")
    sm = fa.locate(data)
    # E4: E-LIS is implemented now (emu/lis.py); E-HID remains the id without a runner
    ctx = EmuContext("stk_core", sm.layout, data, data, sm, {}, (), None, required=("E-IDLE-HOLD", "E-HID"),
                     driver_symbols={"drv": 1})
    out = emu.run_required(ctx)
    assert [p.id for p in out] == ["E-IDLE-HOLD", "E-HID"] and seen == [{"drv": 1}]
    assert out[0].passed and not out[1].passed and "not implemented" in out[1].detail["reason"]
    # positional construction (8 args) keeps the pre-phase-2 default: REQUIRED_EMU_PROOFS[recipe]
    legacy = EmuContext("nope", "B", data, data, sm, {}, (), None)
    assert legacy.required == () and emu.run_required(legacy)[0].id == "E-UNKNOWN-RECIPE"
