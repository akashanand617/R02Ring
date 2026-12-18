"""Family registry and the declared feature x family skeleton (phase 2, 4.5 and section 6).

Unported families are documentation: every one has a reason, no port and no
image, and never plans. ``registry.FAMILIES`` (used by the pipeline) and the
ported rows must agree exactly. Offline; no BLE.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from whip.fwadapter import drivers, families, features
from whip.fwadapter.contracts import APP_PAYLOAD_ADDRESS
from whip.fwadapter.registry import FAMILIES, Ledger

ROOT = Path(__file__).resolve().parents[1]
SECTION6 = ("RT02CR_V3.1", "RT12COL_V1.0", "RT02R_V3.1", "RT09_V3.1", "RT11CR_V1.0", "RY02_V3.0",
            "RY03CR_V1.0", "R02_V1.0", "RY10HCR", "R02_V3.0", "R01_V1.0", "SmartHealth R99")


def test_rows_are_the_documented_families():
    assert tuple(r.hardware for r in families.FAMILY_ROWS) == SECTION6
    st = {r.hardware: r.status for r in families.FAMILY_ROWS}
    assert [h for h, s in st.items() if s == "ported"] == ["RT02CR_V3.1", "RT12COL_V1.0"]
    assert {h for h, s in st.items() if s == "FOREIGN_CONTAINER"} == {"R02_V3.0", "R01_V1.0"}
    assert st["SmartHealth R99"] == "OUT_OF_SCOPE"
    assert all(s == "NO_IMAGE" for h, s in st.items() if h in SECTION6[2:9])


def test_registry_families_equal_ported_rows():
    assert {r.hardware for r in families.ported()} == set(FAMILIES)
    for r in families.ported():
        assert r.port == families.PORT_REALTEK and r.reason is None and r.sha_scheme_written == "payload"
        assert r.container == "e5c3bd81" and r.app_base == APP_PAYLOAD_ADDRESS


def test_ported_images_are_exactly_the_ledger_rows_of_the_family():
    led = Ledger.load_default()
    for r in families.ported():
        fam = FAMILIES[r.hardware].name
        assert r.images_in_repo == tuple(x["id"] for x in led.rows if x.get("family") == fam)
        assert r.images_in_repo


def test_unported_rows_never_guess():
    for r in families.FAMILY_ROWS:
        assert r.evidence and all(e.startswith("[") for e in r.evidence), r.hardware
        if r.status == "ported":
            continue
        assert r.reason and r.port is None and r.images_in_repo == () and r.hardware not in FAMILIES
        assert r.app_base is None and r.accel_parts == () and r.sha_scheme_written is None, r.hardware


def test_every_ported_part_has_a_ported_driver():
    parts = {d.part for d in drivers.all_drivers() if d.status == "ported"}
    for r in families.ported():
        assert r.accel_parts and set(r.accel_parts) <= parts, r.hardware


def test_row_lookup_by_hardware_and_alias():
    assert families.row("RT02R12_V3.1").hardware == "RT02R_V3.1"
    assert families.row("RT02CR_V3.1").status == "ported"
    assert families.row("RT99_V9.9") is None


def test_row_checks_reject_bad_rows(monkeypatch):
    import dataclasses
    bad = dataclasses.replace(families.FAMILY_ROWS[2], reason=None)
    monkeypatch.setattr(families, "FAMILY_ROWS", families.FAMILY_ROWS + (dataclasses.replace(bad, hardware="X", aliases=()),))
    with pytest.raises(ValueError, match="unported row needs a reason"):
        families._check_rows()
    monkeypatch.setattr(families, "FAMILY_ROWS", families.FAMILY_ROWS[:-1] + (families.FAMILY_ROWS[0],))
    with pytest.raises(ValueError, match="duplicate"):
        families._check_rows()


def _cells():
    return {(c["feature"], c["family"]): c for c in families.static_matrix(features.all_features())}


def test_static_matrix_covers_the_cross_product_with_reasons():
    cells = _cells()
    feats = [f.name for f in features.all_features()]
    assert set(cells) == {(f, r.hardware) for f in feats for r in families.FAMILY_ROWS}
    for c in cells.values():
        assert (c["status"] == "DECLARED") == (c["reason"] is None), c


def test_static_matrix_declared_statuses():
    c = _cells()
    for r in families.FAMILY_ROWS:
        assert c[("hid", r.hardware)]["status"] == (r.status if r.status != "ported" else "NOT_PORTED")
        if r.status != "ported":
            assert {c[(f.name, r.hardware)]["status"] for f in features.all_features()} == {r.status}
    assert "no working control" in c[("hid", "RT02CR_V3.1")]["reason"]
    assert c[("rate25", "RT02CR_V3.1")]["status"] == c[("rate25", "RT12COL_V1.0")]["status"] == "DECLARED"
    assert c[("gesture_core", "RT02CR_V3.1")]["status"] == "DECLARED"
    assert c[("gesture_core", "RT12COL_V1.0")]["status"] == "NOT_PORTED"     # LIS2DW12 has no hooks yet
    assert c[("rt12col_v1_extras", "RT02CR_V3.1")]["status"] == "PART_ABSENT"
    assert c[("rt12col_v1_extras", "RT12COL_V1.0")]["status"] == "DECLARED"
    # E4: the V6 design is the ported feature lis_gesture_session (LIS2DW12 only)
    assert c[("lis_gesture_session", "RT12COL_V1.0")]["status"] == "DECLARED"
    assert c[("lis_gesture_session", "RT02CR_V3.1")]["status"] == "PART_ABSENT"


def test_cli_matrix_and_reproduce_features():
    p = subprocess.run([sys.executable, "-m", "probe.fwadapter", "matrix", "--json"], cwd=ROOT,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    doc = json.loads(p.stdout[:p.stdout.rindex("}") + 1])
    # E6: the CLI now prints the EVALUATED matrix (matrix.compute); the static skeleton stays in families.
    assert doc["schema"] == "whip.fwadapter.matrix.v1" and doc["physically_validated"] is False
    assert len(doc["cells"]) == len(_cells())
    assert "No BLE connection, no flash performed" in p.stdout
    p = subprocess.run([sys.executable, "-m", "probe.fwadapter", "reproduce", "--features"], cwd=ROOT,
                       capture_output=True, text=True, timeout=300)
    assert p.returncode == 0 and "rt12col/v1-feature-path" in p.stdout and " OK" in p.stdout, p.stdout + p.stderr
    p = subprocess.run([sys.executable, "-m", "probe.fwadapter", "reproduce"], cwd=ROOT,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 2
