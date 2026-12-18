"""Phase 2 E4: the RT12COL V6 "sleep fix" through the portable path (docs/UNIFIED_ADAPTER_PHASE2.md 7.3).

Acceptance: RT12COL V6 and V7 are byte-identical through FEATURES (SiteMap +
LIS2DW12 driver symbols + the ``lis2dw12_v6`` template) and equal to the oracle
builders ``whip.fwrt12col_unified.build_v6/build_v7``. Every new driver symbol
has a golden value on RT12COL stock 1.00.00 and 0 hits on every RT02CR base;
a signature that stops matching refuses and names the symbol. E-LIS passes
with in-proof negative controls. All in memory, offline; nothing is written,
no BLE, no flash. Nothing here is physical validation.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip import fwrt12col_unified as u
from whip.fwadapter import container, drivers, features, helpers, pipeline, recipes
from whip.fwadapter.contracts import EmuContext, Refusal, RefusalCode
from whip.fwadapter.drivers import lis2dw12
from whip.fwadapter.emu import a1 as a1_mod
from whip.fwadapter.emu import harness, lis
from whip.fwadapter.locate import _Ctx
from whip.fwadapter.recipes import lis2dw12_core
from whip.fwadapter.tools import gen_lis_template

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
STOCK = "rt12col-stock-1.00.00.bin"
RC = RefusalCode
FWD = fa.VersionStamp(date=None, wrapper=True, release="9.99.99_")

# Golden values on RT12COL stock 1.00.00, cross-checked against the oracle constants.
GOLDEN = {
    "lis_write": 0xBCE4, "lis_active_odr": u.LIS2DW12_ACTIVE_ODR, "raw_oneshot_call": u.RAW_START_ONESHOT_CALL,
    "a1_handler_exit": 0x22EE, "raw_timer_path": 0x2240, "motion_state_set": 0xD408, "motion_release": 0xC61C,
}
RT02CR_BASES = ("rt02cr-25hz.bin", "rt02cr-33hz.bin", "rt02cr-low-latency.bin", "rt02cr-stock-3.12.02.bin",
                "rt02cr-d507-stock-3.12.01-restore.bin", "rt02cr-d507-25hz-3.12.91-experimental.bin",
                "rt02cr-d507-25hz-accel-3.12.92-experimental.bin")


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


@lru_cache(maxsize=None)
def located(name: str):
    data = image(name)
    sm = fa.locate(data)
    return data, sm, _Ctx(data).cm


def _plan(data, recipe="lis2dw12_core", stamp=FWD, **kw):
    return fa.plan(data, recipe=recipe, placement=kw.pop("placement", "x48-branch"), assume_chip_id=0x44,
                   stamp=stamp, **kw)


# ---------------------------------------------------------------- driver --
def test_driver_symbols_golden_on_rt12col():
    data, sm, cm = located(STOCK)
    ds = drivers.locate_driver(drivers.by_part("LIS2DW12"), data, sm, cm)
    assert dict(ds.symbols) == GOLDEN
    assert set(ds.symbols).isdisjoint(sm.symbols)                       # never merged into the SiteMap
    assert set(GOLDEN) == set(lis2dw12.SYMBOLS)
    assert {k: (s.offset, s.length) for k, s in ds.sites.items()} == {
        "lis_active_odr": (0xC04A, 8), "raw_oneshot_call": (0x22EA, 4)}
    mr = lis2dw12.scan(data, sm, cm)["motion_release"]
    assert dict(mr["routes"]) == {"body": 0xC61C, "disc_cleanup": 0xC61C}   # two routes agree
    # the oracle's helper calls are exactly the located callees
    want = {0xBCE4: "lis_write", 0xD408: "motion_state_set", 0xC61C: "motion_release"}
    for target, name in want.items():
        assert target in u.V6_HELPER_CALLS.values() and ds.symbols[name] == target
    led = fa.Ledger.load_default()
    row = led.lookup(file_sha256=hashlib.sha256(data).hexdigest(), payload_sha256=hashlib.sha256(data[0x450:]).hexdigest())
    assert row["sitemap_digest"] == sm.digest                          # ledger SiteMap digest stays byte-stable


@pytest.mark.parametrize("name", RT02CR_BASES)
def test_driver_has_zero_hits_on_every_rt02cr_base(name):
    data, sm, cm = located(name)
    ds = drivers.locate_driver(drivers.by_part("LIS2DW12"), data, sm, cm)
    assert dict(ds.symbols) == {} and dict(ds.sites) == {}
    assert lis2dw12.family_documents_part(data) == (False, "RT02CR_V3.1")
    with pytest.raises(Refusal) as exc:
        _plan(data)
    if "3.12.9" in name:
        # phase-2 review regression-and-safety-04: derived ledger rows never plan
        assert exc.value.code is RC.ALREADY_PATCHED and exc.value.stage == "P2"
        return
    # phase-2 review regression-and-safety-03: RT02CR documents STK8321 only, so the
    # LIS2DW12 profile refuses on the family-part gate before any feature stage
    assert exc.value.code is RC.RECIPE_NONE and exc.value.stage == "P5"
    if sm.layout == "B":
        assert exc.value.detail["part"] == "LIS2DW12" and exc.value.detail["documented_parts"] == ["STK8321"]
        assert not set(GOLDEN) & set(ds.symbols)
    else:                       # profile selection refuses first: lis2dw12_core is layout B only
        assert exc.value.detail == {"recipe": "lis2dw12_core", "layout": "A", "chip_id": "0x44"}


def test_rt02cr_layout_b_contains_the_shared_sdk_lis_code_structurally():
    """Stated fact, not a port: every signature also matches the RT02CR images' own
    (shared-SDK) LIS2DW12 driver code; only the family gate keeps it out."""
    for name in ("rt02cr-stock-3.12.02.bin", "rt02cr-d507-stock-3.12.01-restore.bin"):
        data, sm, cm = located(name)
        s = lis2dw12.scan(data, sm, cm)
        assert all(v["offset"] is not None for v in s.values()), {k: v["why"] for k, v in s.items()}


def _mutated(name: str, at: int, old: bytes, new: bytes) -> bytes:
    data = bytearray(image(name))
    assert bytes(data[at:at + len(old)]) == old
    data[at:at + len(old)] = new
    return container.refresh(bytes(data))


@pytest.mark.parametrize("symbol,at,old,new", [
    ("lis_write", 0xBCFE, bytes.fromhex("1920"), bytes.fromhex("1820")),        # bus call slave 0x19 -> 0x18
    ("lis_active_odr", 0xC04A, bytes.fromhex("3221"), bytes.fromhex("3321")),   # stock CTRL1 0x32 -> 0x33
    ("raw_oneshot_call", 0x22E8, bytes.fromhex("0020"), bytes.fromhex("0120")),  # movs r0,#0 -> #1
    ("motion_state_set", 0xD412, bytes.fromhex("0a2b"), bytes.fromhex("0b2b")),  # body changed
    ("motion_release", 0xC630, bytes.fromhex("4429"), bytes.fromhex("4529")),    # chip 0x44 compare changed
])
def test_a_broken_signature_refuses_and_names_the_symbol(symbol, at, old, new):
    data = _mutated(STOCK, at, old, new)
    sm = fa.locate(data)
    s = lis2dw12.scan(data, sm, _Ctx(data).cm)
    assert s[symbol]["offset"] is None and s[symbol]["why"]
    with pytest.raises(Refusal) as exc:
        _plan(data)
    assert exc.value.code is RC.RECIPE_NONE and symbol in exc.value.detail["missing_symbols"]
    # the unrelated part-neutral profile still plans on the same image
    assert fa.plan(data, recipe="rate25", assume_chip_id=0x44, stamp=FWD).edits


def test_raw_timer_path_requires_the_located_timer_setup():
    data, sm, cm = located(STOCK)
    assert lis2dw12.scan(data, sm, cm)["raw_timer_path"]["offset"] == 0x2240
    moved = dataclasses.replace(sm, symbols={**sm.symbols, "raw_timer_imm": sm.symbols["raw_timer_imm"] + 2})
    assert lis2dw12.scan(data, moved, cm)["raw_timer_path"]["offset"] is None
    moved = dataclasses.replace(sm, symbols={**sm.symbols, "timer_create": sm.symbols["timer_stop_delete"]})
    assert lis2dw12.scan(data, moved, cm)["raw_timer_path"]["offset"] is None


# -------------------------------------------------------------- template --
def test_template_json_is_the_generator_output_and_pins_v6_bytes():
    doc = json.loads((helpers.TEMPLATE_DIR / "lis2dw12_v6.json").read_text())
    assert doc == gen_lis_template.generate()
    assert doc["admitted"] is False and doc["requires"] == ["chip:0x44", "layout:B"]
    assert doc["reference_sha256"] == hashlib.sha256(u.V6_HELPER_BYTES).hexdigest()
    assert doc["reference_sha256_ctrl1_0x51"] == hashlib.sha256(u.V7_HELPER_BYTES).hexdigest()
    kinds = [s[1] for s in doc["slots"]]
    assert (kinds.count("bl"), kinds.count("b11"), kinds.count("lit_ram"), len(kinds)) == (14, 1, 1, 16)
    assert [s[2] for s in doc["slots"] if s[1] == "lit_ram"] == ["state_base_ram"]
    tpl, meta = helpers.load("lis2dw12_v6")
    assert meta["admitted"] is False and len(tpl.code) == 212
    assert doc["parameters"]["gesture_ctrl1"]["allowed"] == [0x61, 0x51]


def test_template_loader_refuses_drift_and_driver_name_shadowing(tmp_path):
    doc = json.loads((helpers.TEMPLATE_DIR / "lis2dw12_v6.json").read_text())
    bad = dict(doc, code=doc["code"][:4] + ("00" if doc["code"][4:6] != "00" else "01") + doc["code"][6:])
    (tmp_path / "lis2dw12_v6.json").write_text(json.dumps(bad))
    with pytest.raises(ValueError):
        helpers.load("lis2dw12_v6", directory=tmp_path)
    shadow = dict(doc, driver_symbols=doc["driver_symbols"] + ["producer"])
    (tmp_path / "lis2dw12_v6.json").write_text(json.dumps(shadow))
    with pytest.raises(ValueError, match="reuse SiteMap names"):
        helpers.load("lis2dw12_v6", directory=tmp_path)
    undeclared = dict(doc, driver_symbols=["lis_write"])          # motion_* no longer declared
    (tmp_path / "lis2dw12_v6.json").write_text(json.dumps(undeclared))
    with pytest.raises(ValueError, match="bad slot"):
        helpers.load("lis2dw12_v6", directory=tmp_path)


# ---------------------------------------------------------- acceptance --
@pytest.mark.parametrize("row,archived,builder", [
    ("rt12col/v6-feature-path", "rt12col-25hz-health-default-gesture-v6-sleep-fix-experimental.bin", u.build_v6),
    ("rt12col/v7-feature-path", "rt12col-25hz-health-default-gesture-v7-100hz-comparison-experimental.bin",
     u.build_v7),
])
def test_v6_and_v7_byte_identical_through_features(row, archived, builder):
    got, equal = recipes.reproduce_feature(row)          # also requires equality with the oracle builder
    assert equal
    rep = {r.row_id: r for r in recipes.reproductions()}[row]
    p = fa.plan(image(STOCK), recipe=rep.profile, assume_chip_id=0x44, stamp=recipes.RECIPES[rep.profile].stamp)
    out = fa.materialise(p)
    assert out == builder(image(STOCK)) == image(archived)
    assert hashlib.sha256(out).hexdigest() == got == rep.pin
    sums = dict(reversed(line.split()) for line in (FW / "SHA256SUMS").read_text().splitlines() if line.strip())
    assert sums[archived] == rep.pin
    assert p.tier_ceiling == "REPRODUCTION_ONLY"
    assert p.facts["features"][-1] in ("lis_gesture_session", "lis_gesture_session_odr100")


def test_feature_path_detects_a_wrong_edit():
    """Negative control: the feature path is compared, not assumed: one changed byte refuses."""
    p = fa.plan(image(STOCK), recipe="rt12col_v6", assume_chip_id=0x44,
                stamp=recipes.RECIPES["rt12col_v6"].stamp)
    out = fa.materialise(p)
    assert out == u.build_v6(image(STOCK))
    helper = next(e for e in p.edits if e.kind == "helper")
    bad = dataclasses.replace(helper, new=helper.new[:2] + b"\x00" + helper.new[3:])
    p2 = dataclasses.replace(p, edits=tuple(bad if e is helper else e for e in p.edits))
    assert fa.materialise(p2) != u.build_v6(image(STOCK))


def test_v6_edit_set_and_roles():
    p = fa.plan(image(STOCK), recipe="rt12col_v6", assume_chip_id=0x44, stamp=recipes.RECIPES["rt12col_v6"].stamp)
    roles = {e.role: (e.offset, len(e.new)) for e in p.edits if e.kind != "stamp"}
    for role, where in {"x48_beq": (0xBFE2, 2), "helper:x48-branch": (0xC064, 212), "lis_active_odr": (0xC04A, 8),
                        "raw_start_gate": (0x21C8, 22), "raw_oneshot_call": (0x22EA, 4),
                        "raw_stop_call": (0x21F0, 4), "disc_hook": (0x692E, 4), "lease_body": (0x1FC8, 10),
                        "optical_record": (0xF670, 2)}.items():
        assert roles[role] == where, role
    assert "raw_owner" not in roles                     # the gate replaces V1's owner edit


def test_forward_lis2dw12_core_plans_at_most_analysis_only():
    p = _plan(image(STOCK))
    assert p.recipe == "lis2dw12_core" and p.template == "lis2dw12_v6"
    assert p.tier_ceiling == "ANALYSIS_ONLY"
    assert set(p.tier_reasons) == {"chip ID assumed, not attested",
                                   "base is not a human-reviewed, base-eligible ledger row",
                                   "template lis2dw12_v6 not admitted"}
    assert p.facts["required_emu"] == ["E-STARTUP", "E-ADV", "E-A1", "E-LIS", "E-CD"]
    assert p.facts["driver_part"] == "LIS2DW12" and p.facts["driver_symbols"] == GOLDEN
    assert fa.plan(image(STOCK), recipe="auto", assume_chip_id=0x44, stamp=FWD).recipe == "lis2dw12_core"
    # identical session edits to the V6 reproduction (only the stamp differs)
    v6 = fa.plan(image(STOCK), recipe="rt12col_v6", assume_chip_id=0x44, stamp=recipes.RECIPES["rt12col_v6"].stamp)
    strip = lambda pl: [e.as_json() for e in pl.edits if e.kind != "stamp"]   # noqa: E731
    assert strip(p) == strip(v6)


@pytest.mark.parametrize("kw,code", [({"placement": "fee7-db"}, RC.RECIPE_NONE),
                                     ({"template": "stk_gesture_b"}, RC.TEMPLATE_LAYOUT)])
def test_lis_session_refusals(kw, code):
    with pytest.raises(Refusal) as exc:
        _plan(image(STOCK), **kw)
    assert exc.value.code is code
    with pytest.raises(Refusal) as exc:
        fa.plan(image("rt02cr-25hz.bin"), recipe="lis2dw12_core", assume_chip_id=0x44, stamp=FWD)
    assert exc.value.code is RC.RECIPE_NONE                 # layout A


def test_state_layout_precondition_refuses():
    data, sm, cm = located(STOCK)
    syms = dict(features.symbols(sm, drivers.locate_driver(drivers.by_part("LIS2DW12"), data, sm, cm)))
    lis2dw12_core._check_context(data, sm, syms)
    for name, delta in (("timer_slot_ram", 4), ("mode_byte_ram", 1)):
        with pytest.raises(Refusal) as exc:
            lis2dw12_core._check_context(data, sm, {**syms, name: syms[name] + delta})
        assert exc.value.code is RC.CONSTRAINT and exc.value.detail["symbol"] == name
    with pytest.raises(Refusal) as exc:
        lis2dw12_core._check_context(data, sm, {**syms, "raw_timer_path": syms["raw_timer_path"] + 2})
    assert exc.value.code is RC.FORM_UNKNOWN


def test_hid_is_declared_not_ported():
    f = features.get("hid")
    assert f.status == "not-ported" and f.stage is None and "no working control" in f.not_ported_reason


# ----------------------------------------------------------------- E-LIS --
def _ctx(p, out):
    return EmuContext(p.facts["emu_key"], "B", p.base, out, p.sitemap, dict(p.helper_exports), (), None,
                      required=tuple(p.facts["required_emu"]), driver_symbols=p.facts["driver_symbols"])


@lru_cache(maxsize=None)
def _forward():
    p = _plan(image(STOCK))
    return p, fa.materialise(p)


def test_elis_passes_with_negative_controls_killed():
    p, out = _forward()
    r = lis.prove(_ctx(p, out), harness.code_map(p.base))
    assert r.passed, r.detail
    assert [c[1] for c in r.detail["negative_controls"]] == ["killed"] * 4
    assert r.detail["gesture_ctrl1"] == ["0x61"]


def test_elis_reports_v7_ctrl1():
    p = fa.plan(image(STOCK), recipe="rt12col_v7", assume_chip_id=0x44, stamp=recipes.RECIPES["rt12col_v7"].stamp)
    r = lis.prove(_ctx(p, fa.materialise(p)), harness.code_map(p.base))
    assert r.passed and r.detail["gesture_ctrl1"] == ["0x51"]


def test_elis_fails_on_the_unpatched_base_and_on_a_wrong_restore():
    p, out = _forward()
    assert lis.prove(_ctx(p, p.base), harness.code_map(p.base)).passed is False
    x = p.helper_exports
    at = out.find(bytes.fromhex("41213420"), x["restore_stock"], x["disconnect_restore"])
    bad = bytearray(out)
    bad[at] = 0x40                                    # restore WAKE_UP_THS 0x40 instead of exact stock 0x41
    r = lis.prove(_ctx(p, bytes(bad)), harness.code_map(p.base))
    assert r.passed is False
    assert any(pr[0] in ("A1 05 restore", "disconnect", "lease expiry") for pr in r.detail["problems"])
    # missing driver symbols fail the proof (never a skip)
    ctx = dataclasses.replace(_ctx(p, out), driver_symbols={})
    assert lis.prove(ctx, harness.code_map(p.base)).passed is False


def test_ea1_lease_only_contract_and_its_negative_control():
    p, out = _forward()
    assert a1_mod.prove(_ctx(p, out)).passed
    gate = p.sitemap.symbols["arm04"]
    bad = bytearray(out)
    assert bad[gate + 12:gate + 14] == bytes.fromhex("3e71")
    bad[gate + 12:gate + 14] = bytes.fromhex("00bf")     # repeated A1 04 no longer renews the lease
    r = a1_mod.prove(_ctx(p, bytes(bad)))
    assert r.passed is False and any("lease-only" in str(x) for x in r.detail["problems"])


def test_forward_build_passes_every_proof_in_memory():
    p, out = _forward()
    r = pipeline.build(p, determinism=False)
    assert r.tier == "ANALYSIS_ONLY" and r.image == out
    failed = [pr.id for pr in r.proofs if not pr.passed]
    assert failed == []
    ids = {pr.id for pr in r.proofs}
    assert {"E-STARTUP", "E-A1", "E-LIS", "E-CD", "P-LITERALS", "P-CLOSURE", "P-BL-TARGETS"} <= ids
