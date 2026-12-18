"""Feature x family matrix (docs/UNIFIED_ADAPTER_PHASE2.md 4.8, section 8 E6).

One test per cell against the reviewed snapshot ``tests/data/fwadapter_matrix_expected.json``, plus
independent assertions that do not read the snapshot. PLANNED means "plan() accepted the feature's
edits on every archived base-eligible image of the family"; it is not built, emulated, booted or
physically validated.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

import pytest

from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import families, features, matrix, recipes
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = json.loads((ROOT / "tests" / "data" / "fwadapter_matrix_expected.json").read_text())
EXPECTED_CELLS = {(c["feature"], c["family"]): c for c in EXPECTED["cells"]}
FEATURES = [f.name for f in features.all_features()]
FAMILIES = [r.hardware for r in families.FAMILY_ROWS]
PLANNED_LIKE = ("PLANNED", "REPRODUCES")
UNPORTED = {"NO_IMAGE", "NO_PORT", "FOREIGN_CONTAINER", "OUT_OF_SCOPE"}


@lru_cache(maxsize=None)
def computed() -> dict:
    return {(c.feature, c.family): c for c in matrix.compute()}


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("feature", FEATURES)
def test_cell_matches_the_reviewed_snapshot(feature, family):
    got = computed()[(feature, family)].as_json()
    assert got == EXPECTED_CELLS[(feature, family)]


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("feature", FEATURES)
def test_every_cell_is_planned_or_has_an_exact_reason(feature, family):
    c = computed()[(feature, family)]
    assert c.status in matrix.CELL_STATUSES
    if c.status in PLANNED_LIKE:
        assert c.reason is None and c.tier_ceiling in ("ANALYSIS_ONLY", "REPRODUCTION_ONLY") and c.images
        assert all(not out.startswith("REFUSED") for _, out in c.images)
    else:
        assert c.reason and len(c.reason) > 10 and c.tier_ceiling is None


def test_snapshot_covers_exactly_the_cross_product_and_no_extra_cells():
    assert set(EXPECTED_CELLS) == {(f, r) for f in FEATURES for r in FAMILIES}
    assert len(EXPECTED["cells"]) == len(EXPECTED_CELLS) == len(FEATURES) * len(FAMILIES) == 132
    assert len(computed()) == 132


def test_snapshot_never_claims_more_than_analysis_only_for_a_planned_cell():
    for c in EXPECTED["cells"]:
        if c["status"] == "PLANNED":
            assert c["tier_ceiling"] == "ANALYSIS_ONLY"        # chip ID is assumed in the matrix
        if c["status"] == "REPRODUCES":
            assert c["tier_ceiling"] == "REPRODUCTION_ONLY"
        assert not c["status"] == "OFFLINE_PROVEN"


# ------------------------------------------- independent expectations ----
def test_unported_families_take_their_registry_status_and_reason():
    for f in FEATURES:
        for r in families.FAMILY_ROWS:
            if r.status == "ported":
                continue
            c = computed()[(f, r.hardware)]
            assert c.status == r.status and c.status in UNPORTED and c.images == ()
            assert c.reason.startswith(r.reason)
    # the documented families the user listed are all rows, none ported
    for name in ("RT02R_V3.1", "RT09_V3.1", "RT11CR_V1.0", "RY02_V3.0", "RY03CR_V1.0", "R02_V3.0"):
        assert families.row(name).status != "ported"
    assert families.row("RT02R12_V3.1") is families.row("RT02R_V3.1")


def test_hid_is_not_ported_everywhere_it_could_be():
    for r in families.FAMILY_ROWS:
        c = computed()[("hid", r.hardware)]
        if r.status == "ported":
            assert c.status == "NOT_PORTED" and "phone" in c.reason
        else:
            assert c.status == r.status and "feature also not ported" in c.reason


def test_lis_features_are_absent_on_the_stk_family_and_stk_hooks_not_ported_on_lis():
    for f in ("lis_gesture_session", "lis_gesture_session_odr100", "rt12col_v1_extras"):
        c = computed()[(f, "RT02CR_V3.1")]
        assert c.status == "PART_ABSENT" and "LIS2DW12" in c.reason and "STK8321" in c.reason
    for f in ("gesture_core", "stk_core"):
        c = computed()[(f, "RT12COL_V1.0")]
        assert c.status == "NOT_PORTED" and "LIS2DW12" in c.reason


def test_a_template_layout_the_feature_cannot_handle_is_a_named_refusal():
    c = computed()[("optical_record", "RT02CR_V3.1")]
    assert c.status == "REFUSED"
    by = dict(c.images)
    assert by["rt02cr/stock-3.12.02"] == "PLANNED" and by["rt02cr/d507-stock-3.12.01"] == "PLANNED"
    for row in ("rt02cr/25hz", "rt02cr/33hz", "rt02cr/low-latency"):
        assert by[row].startswith("REFUSED R-RECIPE-NONE at P5") and '"layout": "A"' in by[row]
    assert "R-RECIPE-NONE at P5" in c.reason


def test_a_plan_that_changes_nothing_is_already_satisfied_not_a_failure():
    by = dict(computed()[("rate25", "RT02CR_V3.1")].images)
    assert by["rt02cr/25hz"] == matrix.ALREADY and by["rt02cr/33hz"] == "PLANNED"
    assert computed()[("rate25", "RT02CR_V3.1")].status == "PLANNED"
    assert set(dict(computed()[("accel_only_notify", "RT02CR_V3.1")].images).values()) == {"PLANNED", matrix.ALREADY}


def test_every_base_eligible_image_of_a_ported_family_is_evaluated():
    led = Ledger.load_default()
    for r in families.FAMILY_ROWS:
        if r.status != "ported":
            continue
        want = sorted(x["id"] for x in led.rows if x["family"] == matrix._family_key(r) and x["base_eligible"])
        c = computed()[("rate25", r.hardware)]
        assert sorted(i for i, _ in c.images) == want and want


def test_reproduces_only_with_a_pinned_equal_reproduction():
    rows = {c.feature for c in computed().values() if c.status == "REPRODUCES"}
    assert rows == {"rt12col_v1_extras", "lis_gesture_session_odr100"}
    for f in rows:
        assert features.get(f).reproduction_only
    assert {r.row_id for r in recipes.reproductions() if r.row_id.startswith("rt12col/")} >= {
        "rt12col/v1-feature-path", "rt12col/v7-feature-path"}


# ----------------------------------------------------- negative controls ----
def test_a_feature_whose_symbols_are_missing_refuses_instead_of_planning(monkeypatch):
    f = features.get("rate25")
    broken = features.Feature(**{**f.__dict__, "requires_symbols": frozenset({"no_such_symbol"})})
    monkeypatch.setitem(features._FEATURES, "rate25", broken)
    c = matrix.evaluate("rate25", "RT02CR_V3.1")
    assert c.status == "REFUSED" and "missing_symbols" in c.reason and "no_such_symbol" in c.reason


def test_a_family_with_no_base_eligible_image_is_refused_not_planned():
    empty = Ledger.load_default().__class__([], source_sha256="x")
    c = matrix.evaluate("rate25", "RT02CR_V3.1", ledger=empty)
    assert c.status == "REFUSED" and "no base-eligible ledger image" in c.reason


def test_the_synthetic_profile_never_leaks_into_the_registry():
    before = set(recipes.RECIPES)
    matrix.evaluate("rate25", "RT12COL_V1.0")
    assert set(recipes.RECIPES) == before and not any(n.startswith("_matrix_") for n in recipes.RECIPES)
    with pytest.raises(ValueError):
        matrix.evaluate("rate25", "no-such-family")


# ----------------------------------------------------------- rendering ----
def test_render_prints_every_cell_with_its_status_and_reason():
    text = matrix.render(computed().values())
    for f in FEATURES:
        for r in FAMILIES:
            assert re.search(rf"^{re.escape(f)}\s+{re.escape(r)}\s+\S+", text, re.M), (f, r)
    assert "PLANNED" in text and "NOT_PORTED" in text and "ring-sent HID gave no working control" in text
    assert "no image in repo" in text and "BlueX container" in text


def test_to_json_is_stable_and_self_hashed():
    doc = matrix.to_json(computed().values())
    assert doc["schema"] == matrix.SCHEMA and doc["physically_validated"] is False
    assert [c["feature"] for c in doc["cells"]][:1] == [FEATURES[0]]
    body = {k: v for k, v in doc.items() if k != "matrix_sha256"}
    from whip.fwadapter.contracts import canonical_sha256
    assert doc["matrix_sha256"] == canonical_sha256(body)
    assert matrix.to_json(computed().values()) == doc


def test_cli_matrix_prints_and_json_parses(capsys):
    from probe import fwadapter as cli
    assert cli.main(["matrix"]) == 0
    out = capsys.readouterr().out
    assert "RT11CR_V1.0" in out and "no image in repo" in out and "Nothing is built" in out
    assert cli.main(["matrix", "--json"]) == 0
    text = capsys.readouterr().out.rsplit("No BLE connection", 1)[0]
    assert json.loads(text)["schema"] == matrix.SCHEMA
