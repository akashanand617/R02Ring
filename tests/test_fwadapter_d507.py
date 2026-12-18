"""D507 lineage through the feature path (docs/UNIFIED_ADAPTER_PHASE2.md 5, 7.2; engineer E2).

* ``raw_rate_25hz`` and ``accel_only_notify`` are role-filtered views of the
  reviewed ``rate25`` stage; on the D507 factory 3.12.01 restore image the
  profiles ``d507_rate`` / ``d507_accel`` reproduce the archived 3.12.91 /
  3.12.92 images byte for byte, equal to firmware/SHA256SUMS AND to the
  ``whip.fwrt02cr_d507`` oracle builders on the archived partition.
* Ledger rows for the three D507 images; ``RESERVED_DIS`` no longer calls
  3.12.92 vendor stock, and forward stamps to it still refuse.
* ``E-IDLE-HOLD`` (STK8321 driver proof) passes on the 25 Hz, stock 3.12.02 and
  D507 candidates; its negative control, mutant and vacuity guard fire.
* The stk_core candidate from 3.12.01 builds in memory to ANALYSIS_ONLY with
  exactly five reasons; emit refuses.

Offsets in this file are test oracles only (from ``whip.fwrt02cr_d507``).
Entirely offline: no BLE, no DFU, no flash. Nothing here is physical validation.
"""
from __future__ import annotations

import dataclasses
import hashlib
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip import fwrt02cr_d507 as oracle_mod
from whip.fwadapter import features, partition, pipeline, recipes, registry, thumb
from whip.fwadapter.contracts import Refusal, RefusalCode
from whip.fwadapter.emu import harness
from whip.fwadapter.locate import locate
from whip.fwadapter.recipes import rate25, rt02cr_d507

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
RC = RefusalCode
RESTORE = "rt02cr-d507-stock-3.12.01-restore.bin"
HZ91 = "rt02cr-d507-25hz-3.12.91-experimental.bin"
ACC92 = "rt02cr-d507-25hz-accel-3.12.92-experimental.bin"
PARTITION = ROOT / "firmware/research/2026-10-10/rt02cr-d507-read/rt02cr-installed-partition.bin"
PARTITION_VERIFY = ROOT / "firmware/research/2026-10-10/rt02cr-d507-read-verify/rt02cr-installed-partition.bin"
NONE = fa.VersionStamp.none()
STK = 0x23
# In-memory forward hashes pinned before phase 2 (UNIFIED_ADAPTER.md 14.2; E1 report).
FORWARD_25HZ = "86ecb810de37107f79666dc1e41eb67c8ce33f5141563d93342fb202c7ed7848"
FORWARD_STOCK = "f4eb7ba24ec54a31e8277bba22553cfb34ae456cee5ded5cba79c5355d40f2be"
# E2 candidate: stk_core x48 on the D507 3.12.01 restore image, release 3.12.93_ (in memory only).
CANDIDATE_STAMP = fa.VersionStamp(date=None, wrapper=True, release="3.12.93_")
CANDIDATE_SHA256 = "8731b255a1650b2573475310d72ae0e8c18785441f6519373e78e6f745aa4760"
# After the user's 2026-12-17 approvals (base reviewed, x48-branch approved,
# template stk_gesture_b admitted) only provenance and the chip-ID source remain.
CANDIDATE_REASONS = [
    # phase-2 review d507-candidate-02: six rate25 edits never ran on the D507 body
    # (conn_param_call is excluded by the row's recorded device-trial decision)
    "edits never physically ran on this base's code (rt02cr/d507-stock-3.12.01): "
    "maintenance_literal, queue_retry_dfu_delay, queue_retry_dfu_limit, queue_retry_uart_delay, "
    "queue_retry_uart_limit",
    "chip ID assumed, not attested",
]


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


def sums() -> dict[str, str]:
    out = {}
    for line in (FW / "SHA256SUMS").read_text().splitlines():
        if line.strip():
            digest, name = line.split()
            out[name] = digest
    return out


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ctx_for(data: bytes, sm=None, *, cm_from: bytes | None = None):
    from whip.fwadapter.locate import _Ctx
    c = _Ctx(cm_from if cm_from is not None else data)
    return recipes.RecipeContext(data=data, sitemap=sm or locate(data), identity=None, facts={"chip_id": STK},
                                 placement="x48-branch", template=None, cm=c.cm, ram_range=c.ram_range)


def located_bases() -> list[str]:
    led = fa.Ledger.load_default()
    out = []
    for p in sorted(FW.glob("*.bin")):
        d = p.read_bytes()
        if led.is_denied(sha(d)) or led.is_denied(sha(d[0x450:])):
            continue
        try:
            locate(d)
        except Refusal as exc:
            assert exc.code is RC.ALREADY_PATCHED, (p.name, exc.code)
            continue
        out.append(p.name)
    return out


# ------------------------------------------------------- reproductions ----
@pytest.mark.parametrize("row_id,archive", [("rt02cr/d507-25hz-3.12.91", HZ91), ("rt02cr/d507-accel-3.12.92", ACC92)])
def test_feature_path_reproduces_the_archived_d507_images(row_id, archive):
    rep = {r.row_id: r for r in recipes.reproductions()}[row_id]
    got, equal = recipes.reproduce_feature(row_id)          # includes oracle-builder agreement
    assert equal and got == rep.pin == sums()[archive] == sha(image(archive))
    assert rep.base_sha256 == sums()[RESTORE] == sha(image(RESTORE))


def test_oracle_builders_agree_with_fwrt02cr_d507_on_the_archived_partition():
    part = PARTITION.read_bytes()
    assert part == PARTITION_VERIFY.read_bytes()            # the two archived reads are equal
    assert oracle_mod.stock_ota(part) == image(RESTORE)
    assert rt02cr_d507.oracle_rate(image(RESTORE)) == oracle_mod.hz25_ota(part) == image(HZ91)
    assert rt02cr_d507.oracle_accel(image(RESTORE)) == oracle_mod.accel_only_ota(part) == image(ACC92)


def test_feature_path_bytes_equal_the_archived_files():
    for prof, archive in (("d507_rate", HZ91), ("d507_accel", ACC92)):
        rec = recipes.RECIPES[prof]
        p = fa.plan(image(RESTORE), recipe=prof, assume_chip_id=STK, stamp=rec.stamp)
        assert fa.materialise(p) == image(archive)
        assert p.tier_ceiling == "REPRODUCTION_ONLY" or p.tier_ceiling == "ANALYSIS_ONLY"
        assert f"recipe {prof} is reproduction-only" in p.tier_reasons


def test_reproduction_refuses_a_tampered_oracle(monkeypatch):
    monkeypatch.setattr(rt02cr_d507, "oracle_rate", lambda base: image(ACC92))
    with pytest.raises(Refusal) as exc:
        recipes.reproduce_feature("rt02cr/d507-25hz-3.12.91")
    assert exc.value.code is RC.DIGEST_DRIFT and exc.value.detail["oracle"].endswith(":oracle_rate")


def test_reproduction_refuses_another_base():
    with pytest.raises(Refusal) as exc:
        recipes.reproduce_feature("rt02cr/d507-25hz-3.12.91", base=image("rt02cr-stock-3.12.02.bin"))
    assert exc.value.code is RC.DIGEST_DRIFT
    with pytest.raises(Refusal) as exc:
        rt02cr_d507.oracle_rate(image("rt02cr-stock-3.12.02.bin"))
    assert exc.value.code is RC.DIGEST_DRIFT


def test_reproduction_detects_a_one_byte_feature_change(monkeypatch):
    """Negative control: a view that keeps one more rate25 role no longer reproduces 3.12.91."""
    monkeypatch.setattr(rt02cr_d507, "RAW_RATE_ROLES", ("raw_timer_imm", "conn_param_call"))
    with pytest.raises(Refusal) as exc:
        recipes.reproduce_feature("rt02cr/d507-25hz-3.12.91")
    assert exc.value.code is RC.DIGEST_DRIFT


def test_d507_edits_are_exactly_the_oracle_sites():
    rate = fa.plan(image(RESTORE), recipe="d507_rate", assume_chip_id=STK, stamp=rt02cr_d507.RATE_STAMP)
    acc = fa.plan(image(RESTORE), recipe="d507_accel", assume_chip_id=STK, stamp=rt02cr_d507.ACCEL_STAMP)
    rate_roles = {e.offset: e.role for e in rate.edits if e.role != "version_release"}
    assert rate_roles == {oracle_mod.RAW_PERIOD_OFFSET: "raw_timer_imm"}
    assert sorted(e.offset for e in rate.edits if e.role == "version_release") == list(oracle_mod.VERSION_TEXT_OFFSETS)
    assert len(rate.edits) == 4 and len(acc.edits) == 7
    acc_roles = {e.offset: e.role for e in acc.edits if e.role != "version_release"}
    want = {oracle_mod.RAW_PERIOD_OFFSET: "raw_timer_imm",
            **{off: f"notify_call_{sub}" for off, sub in oracle_mod.DROPPED_NOTIFY_CALLS.items()}}
    assert acc_roles == want
    kept = [s for s, sub, k in acc.sitemap.notify_calls if sub == 3]
    assert kept == [oracle_mod.KEPT_NOTIFY_CALL]
    assert thumb.bl_target(image(RESTORE), kept[0]) == oracle_mod.NOTIFY_TARGET


# ------------------------------------------------------ views of rate25 ----
@pytest.mark.parametrize("name", located_bases())
def test_views_are_role_subsets_of_rate25_on_every_located_base(name):
    d = image(name)
    ctx = ctx_for(d)
    full = rate25.stage(ctx).edits
    raw = rt02cr_d507.raw_rate_stage(ctx).edits
    acc = rt02cr_d507.accel_only_stage(ctx).edits
    assert raw == [e for e in full if e.role in rt02cr_d507.RAW_RATE_ROLES]
    assert acc == [e for e in full if e.role in rt02cr_d507.ACCEL_ONLY_ROLES]
    assert all(e in full for e in raw + acc)


def test_located_bases_cover_both_families_and_the_d507_lineage():
    names = located_bases()
    assert {RESTORE, HZ91, ACC92, "rt02cr-25hz.bin", "rt02cr-stock-3.12.02.bin",
            "rt12col-stock-1.00.00.bin"} <= set(names)


def test_views_on_already_satisfied_bases_emit_nothing():
    """3.12.92 already has rate 4 and only the subtype-3 call: both views are empty."""
    ctx = ctx_for(image(ACC92))
    assert rt02cr_d507.raw_rate_stage(ctx).edits == [] and rt02cr_d507.accel_only_stage(ctx).edits == []
    ctx = ctx_for(image(HZ91))
    assert rt02cr_d507.raw_rate_stage(ctx).edits == []
    assert {e.role for e in rt02cr_d507.accel_only_stage(ctx).edits} == {"notify_call_1", "notify_call_2",
                                                                          "notify_call_5"}


def test_views_conflict_with_rate25():
    ctx = ctx_for(image(RESTORE))
    for pair in (("rate25", "raw_rate_25hz"), ("accel_only_notify", "rate25")):
        with pytest.raises(Refusal) as exc:
            features.run(pair, ctx)
        assert exc.value.code is RC.RECIPE_NONE and "rate25" in exc.value.detail["conflict"]
    out = features.run(("raw_rate_25hz", "accel_only_notify"), ctx)
    assert len(out.edits) == 4


def test_accel_only_refuses_without_a_single_subtype3_bl():
    d = image(RESTORE)
    sm = locate(d)
    nc = sm.notify_calls
    as_nop = tuple((s, sub, "nop" if sub == 3 else k) for s, sub, k in nc)
    doubled = nc + tuple((s, sub, k) for s, sub, k in nc if sub == 3)
    for calls in (as_nop, doubled, tuple(c for c in nc if c[1] != 3)):
        with pytest.raises(Refusal) as exc:
            rt02cr_d507.accel_only_stage(ctx_for(d, dataclasses.replace(sm, notify_calls=calls)))
        assert exc.value.code is RC.FORM_UNKNOWN


def test_accel_only_refuses_a_dropped_call_to_another_function():
    d = bytearray(image(RESTORE))
    sm = locate(bytes(d))
    slot = next(s for s, sub, k in sm.notify_calls if sub == 1)
    other = sm.symbols["accel_wake"]
    d[slot:slot + 4] = thumb.encode_bl(slot, other)
    with pytest.raises(Refusal) as exc:
        rt02cr_d507.accel_only_stage(ctx_for(bytes(d), sm, cm_from=image(RESTORE)))
    assert exc.value.code is RC.FORM_UNKNOWN and exc.value.detail["role"] == "notify_call_1"
    # control: the unmodified bytes pass the same check
    assert len(rt02cr_d507.accel_only_stage(ctx_for(image(RESTORE), sm)).edits) == 3


def test_fixed_stamp_profiles_refuse_any_other_stamp():
    for prof in ("d507_rate", "d507_accel"):
        for st in (NONE, CANDIDATE_STAMP):
            with pytest.raises(Refusal) as exc:
                fa.plan(image(RESTORE), recipe=prof, assume_chip_id=STK, stamp=st)
            assert exc.value.code is RC.STAMP_UNDECIDED


def test_d507_profiles_require_no_driver_proof():
    for prof in ("d507_rate", "d507_accel"):
        p = fa.plan(image(RESTORE), recipe=prof, assume_chip_id=STK, stamp=recipes.RECIPES[prof].stamp)
        assert "E-IDLE-HOLD" not in p.facts["required_emu"]
        assert recipes.RECIPES[prof].reproduction_only


# ---------------------------------------------------- ledger / registry ----
def test_ledger_rows_for_the_d507_lineage():
    led = fa.Ledger.load_default()
    s = sums()
    rows = {r: led.row(r) for r in ("rt02cr/d507-stock-3.12.01", "rt02cr/d507-25hz-3.12.91",
                                    "rt02cr/d507-accel-3.12.92")}
    for (rid, row), name in zip(rows.items(), (RESTORE, HZ91, ACC92)):
        d = image(name)
        assert row["file_sha256"] == s[name] == sha(d), rid
        assert row["payload_sha256"] == sha(d[0x450:]), rid
        assert row["family"] == "rt02cr"
        # only the factory base carries the user's 2026-12-17 review and x48 approval
        if rid == "rt02cr/d507-stock-3.12.01":
            assert row["reviewed_by"].startswith("Akash Anand, 2026-12-17")
            assert row["approved_placements"] == ["x48-branch"]
        else:
            assert row["reviewed_by"] is None and not row.get("approved_placements")
        ident = fa.identify(d)
        assert ident.ledger_row == rid
        assert f"RT02CR_{row['embedded_version']}" == ident.dis_firmware
    base = rows["rt02cr/d507-stock-3.12.01"]
    assert base["base_eligible"] is True and base["kind"] == "reconstructed"
    assert base["sitemap_digest"] == locate(image(RESTORE)).digest
    assert fa.identify(image(RESTORE)).ledger_status == "known-base"
    for rid in ("rt02cr/d507-25hz-3.12.91", "rt02cr/d507-accel-3.12.92"):
        assert rows[rid]["base_eligible"] is False and rows[rid]["kind"] == "derived"
        assert rows[rid]["sitemap_digest"] is None


def test_restore_row_acquisition_auth_is_the_scheme_derived_tier():
    led = fa.Ledger.load_default()
    row = led.row("rt02cr/d507-stock-3.12.01")
    fields = partition.parse_partition(PARTITION.read_bytes())
    assert fields.sha_scheme == row["acquisition_sha_scheme"] == "vendor-3region"
    assert row["acquisition_auth"] == "header-sha256"
    assert oracle_mod.PARTITION_SHA256 == sha(PARTITION.read_bytes())


def test_locate_regression_guard_covers_the_restore_row():
    led = fa.Ledger.load_default()
    rows = [dict(r) for r in led.rows]
    for r in rows:
        if r["id"] == "rt02cr/d507-stock-3.12.01":
            r["sitemap_digest"] = "0" * 64
    with pytest.raises(Refusal) as exc:
        fa.plan(image(RESTORE), recipe="rate25", assume_chip_id=STK, stamp=NONE,
                ledger=fa.Ledger(rows, source_sha256="test"))
    assert exc.value.code is RC.LOCATE_REGRESSION


def test_reserved_dis_no_longer_calls_3_12_92_vendor_stock():
    assert "RT02CR_3.12.92_260428" not in registry.RESERVED_DIS["rt02cr"]
    assert "RT02CR_3.12.00_251205" in registry.RESERVED_DIS["rt02cr"]


@pytest.mark.parametrize("release", ["3.12.92_", "3.12.91_", "3.12.01_"])
@pytest.mark.parametrize("recipe", ["stk_core", "rate25"])
def test_forward_stamps_to_a_d507_identity_still_refuse(release, recipe):
    base = image(RESTORE) if release != "3.12.01_" else image("rt02cr-25hz.bin")
    st = fa.VersionStamp(date="260428", wrapper=True, release=release)
    with pytest.raises(Refusal) as exc:
        fa.plan(base, recipe=recipe, assume_chip_id=STK, stamp=st)
    assert exc.value.code is RC.STAMP_UNDECIDED
    assert exc.value.detail["stamped"] == f"RT02CR_{release}260428"


def test_derived_d507_images_refuse_as_bases():
    """They locate (rate-only edits), but plan() refuses a derived, non-base-eligible
    ledger row (phase-2 review regression-and-safety-04): never a base."""
    for name in (HZ91, ACC92):
        ident = fa.identify(image(name))
        assert ident.ledger_status == "known-derived"
        locate(image(name))                                 # still locatable (rate-view forms)
        for recipe in ("stk_core", "rate25", "auto"):
            with pytest.raises(Refusal) as exc:
                fa.plan(image(name), recipe=recipe, assume_chip_id=STK, stamp=NONE)
            assert exc.value.code is RC.ALREADY_PATCHED and exc.value.stage == "P2"


# ------------------------------------------------------------ E-IDLE-HOLD ----
@lru_cache(maxsize=None)
def candidate(name: str):
    d = image(name)
    p = fa.plan(d, recipe="stk_core", placement="x48-branch", assume_chip_id=STK, stamp=NONE)
    return d, fa.materialise(p), p


@pytest.mark.parametrize("name", ["rt02cr-25hz.bin", "rt02cr-stock-3.12.02.bin", RESTORE])
def test_idle_hold_passes_on_the_candidates(name):
    from whip.fwadapter.emu import idle_hold
    base, out, p = candidate(name)
    ok, det = idle_hold.check(base, out, p.sitemap, harness.code_map(base))
    assert ok, det["problems"]
    assert det["negative_control_fired"] and det["mutant_killed"] and det["cases"] == 55
    assert len(det["boundaries"]) >= 3


@pytest.mark.parametrize("name", ["rt02cr-25hz.bin", RESTORE])
def test_idle_hold_fails_without_the_hook(name):
    """Vendor base as the 'output': the idle request is honoured, rule (a) and the mutant fail."""
    from whip.fwadapter.emu import idle_hold
    base, _, p = candidate(name)
    ok, det = idle_hold.check(base, base, p.sitemap, harness.code_map(base))
    assert not ok and not det["mutant_killed"]
    assert any("hold:" in s for s in det["problems"])


def test_idle_hold_catches_a_guard_that_ignores_the_link():
    """Helper mutant: the link-state ``bne`` becomes ``nop``, so the guard also holds when disconnected."""
    from whip.fwadapter.emu import idle_hold
    base, out, p = candidate(RESTORE)
    guard = p.helper_exports["idle_guard"]
    mut = bytearray(out)
    bnes = [o for o in range(guard, guard + 0x14, 2) if thumb.hw(out, o) & 0xFF00 == 0xD100]
    assert len(bnes) == 2
    mut[bnes[1]:bnes[1] + 2] = thumb.NOP
    ok, det = idle_hold.check(base, bytes(mut), p.sitemap, harness.code_map(base))
    assert not ok
    assert any("outside connected Gesture" in s for s in det["problems"])


def test_idle_hold_fails_when_the_negative_control_is_vacuous(monkeypatch):
    """A pending byte written where the function never reads it makes (b) silent: the proof must fail."""
    from whip.fwadapter.emu import idle_hold
    base, out, p = candidate(RESTORE)
    monkeypatch.setattr(idle_hold, "_idle_request_offset", lambda: 0x40)
    ok, det = idle_hold.check(base, out, p.sitemap, harness.code_map(base))
    assert not ok and not det["negative_control_fired"]


def test_idle_hold_prologue_must_load_the_located_base():
    from whip.fwadapter.emu import idle_hold
    base, out, p = candidate(RESTORE)
    s = dict(p.sitemap.symbols)
    s["accel_driver_base_ram"] += 4
    sm = dataclasses.replace(p.sitemap, symbols=s)
    res = idle_hold.prove(fa.contracts.EmuContext(
        recipe="stk_core", layout="B", base=base, output=out, base_sitemap=sm,
        helper_exports=dict(p.helper_exports), expected_services_out=(), fingerprint=None),
        harness.code_map(base))
    assert not res.passed and res.detail["fault"] == "idle-prologue-base-load"


def test_idle_hold_is_a_registered_runner_and_a_driver_proof():
    from whip.fwadapter import drivers, emu
    emu._discover()
    assert "E-IDLE-HOLD" in emu.EMU_RUNNERS
    assert drivers.for_chip(STK).emu_proofs == ("E-IDLE-HOLD",)
    p = fa.plan(image("rt02cr-25hz.bin"), recipe="stk_core", assume_chip_id=STK, stamp=NONE)
    req = p.facts["required_emu"]
    assert req == ["E-STARTUP", "E-ADV", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-IDLE-HOLD", "E-DISCONNECT", "E-CD"]
    r25 = fa.plan(image(RESTORE), recipe="rate25", assume_chip_id=STK, stamp=NONE)
    assert "E-IDLE-HOLD" not in r25.facts["required_emu"]


def test_adding_idle_hold_changes_no_image_hash():
    assert sha(candidate("rt02cr-25hz.bin")[1]) == FORWARD_25HZ
    assert sha(candidate("rt02cr-stock-3.12.02.bin")[1]) == FORWARD_STOCK


# ----------------------------------------------------------- candidate ----
@lru_cache(maxsize=None)
def candidate_build():
    p = fa.plan(image(RESTORE), recipe="stk_core", placement="x48-branch", assume_chip_id=STK,
                stamp=CANDIDATE_STAMP)
    return p, fa.build(p)


def test_d507_candidate_plan():
    p, _ = candidate_build()
    assert p.template == "stk_gesture_b" and len(p.edits) == 20
    assert p.facts["expected_post_flash_dis"] == "RT02CR_3.12.93_260428"
    assert list(p.tier_reasons) == CANDIDATE_REASONS and p.tier_ceiling == "ANALYSIS_ONLY"


def test_d507_candidate_builds_to_analysis_only_with_every_proof(tmp_path):
    p, r = candidate_build()
    assert r.tier == "ANALYSIS_ONLY" and list(r.manifest["tier_reasons"]) == CANDIDATE_REASONS
    assert sha(r.image) == CANDIDATE_SHA256
    ids = [x.id for x in r.proofs]
    assert all(x.passed for x in r.proofs)
    assert set(p.facts["required_emu"]) <= set(ids) and "E-IDLE-HOLD" in ids
    assert r.manifest["proofs"]["mutation"] and all(row.get("killed") is not False
                                                    for row in r.manifest["proofs"]["mutation"])
    with pytest.raises(Refusal) as exc:
        fa.emit(r, tmp_path / "out")
    assert exc.value.code is RC.IMAGE_UNREGISTERED and not (tmp_path / "out").exists()


def test_candidate_is_not_any_archived_image():
    _, r = candidate_build()
    assert sha(r.image) not in sums().values()
    assert fa.identify(r.image).ledger_status == "unknown-version"


# ------------------------------------------------------ lean candidate --
# The Health-default / temporary-Gesture build that carries only the rate
# edits 3.12.92 already runs on this body, so the six never-ran reasons drop.
LEAN_SHA256 = "3d5624dd485a1f0bc7b737b30cc80551e9ae937ff547ffd8761fd6bc8e0c2990"
LEAN_STAMP = fa.VersionStamp(date=None, wrapper=True, release="3.12.94_")
LEAN_ROLES_FROM_92 = {"raw_timer_imm", "notify_call_1", "notify_call_2", "notify_call_5"}


@lru_cache(maxsize=1)
def lean_build():
    p = fa.plan(image(RESTORE), recipe="d507_gesture_lean", placement="x48-branch", assume_chip_id=STK,
                stamp=LEAN_STAMP)
    return p, fa.build(p)


def test_lean_candidate_carries_only_rate_edits_that_ran_on_d507():
    p, _ = lean_build()
    full, _ = candidate_build()
    rate_roles = {e.role for e in full.edits} & set(rate25.RAN_ON)
    lean_roles = {e.role for e in p.edits}
    assert rate_roles & lean_roles == LEAN_ROLES_FROM_92
    assert all(rate25._D507_STOCK in rate25.RAN_ON[r] for r in LEAN_ROLES_FROM_92)
    # every non-rate edit of the full candidate is also in the lean one, at the same offset
    non_rate = lambda plan: {(e.role, e.offset) for e in plan.edits if e.role not in rate25.RAN_ON
                             and e.role != "version_release"}
    assert non_rate(p) == non_rate(full)
    assert p.facts["expected_post_flash_dis"] == "RT02CR_3.12.94_260428" and len(p.edits) == 14


def test_lean_candidate_builds_to_analysis_only_with_every_proof(tmp_path):
    p, r = lean_build()
    assert list(r.manifest["tier_reasons"]) == CANDIDATE_REASONS[1:]   # no never-ran reason
    assert r.tier == "ANALYSIS_ONLY" and sha(r.image) == LEAN_SHA256
    assert all(x.passed for x in r.proofs) and set(p.facts["required_emu"]) <= {x.id for x in r.proofs}
    with pytest.raises(Refusal) as exc:
        fa.emit(r, tmp_path / "out")
    assert exc.value.code is RC.IMAGE_UNREGISTERED and not (tmp_path / "out").exists()


# ---------------------------------------------- lean + no conn-param request --
# D507 3.12.92 fell from ~24 Hz to ~15 Hz about 20 s into a stream, in packet
# pairs ~120 ms apart (2026-12-17): the factory code requests a connection
# update and repeats it every 5 s. This build drops only that call on top of lean.
CONN_SHA256 = "d6ffac6fbcf6ca398cecda99f0720f26d14a7f030075ad3b4a7f70cbadf56e1d"
CONN_STAMP = fa.VersionStamp(date=None, wrapper=True, release="3.12.95_")


@lru_cache(maxsize=1)
def conn_build():
    p = fa.plan(image(RESTORE), recipe="d507_gesture_conn", placement="x48-branch", assume_chip_id=STK,
                stamp=CONN_STAMP)
    return p, fa.build(p)


def test_conn_candidate_is_lean_plus_only_the_conn_param_nop():
    lean, _ = lean_build()
    conn, _ = conn_build()
    strip = lambda plan: {(e.role, e.offset, bytes(e.new)) for e in plan.edits if e.role != "version_release"}
    extra = strip(conn) - strip(lean)
    assert strip(lean) <= strip(conn) and len(extra) == 1
    (role, offset, new), = extra
    assert role == "conn_param_call" and new == thumb.NOP2
    assert thumb.bl_target(image(RESTORE), offset) is not None       # a real call is removed


def test_conn_candidate_carries_the_recorded_trial_decision_and_passes_every_proof(tmp_path):
    p, r = conn_build()
    # the reviewed row records the user's decision to trial conn_param_call, so it no
    # longer caps the tier; the decision is carried into the plan notes instead
    assert list(r.manifest["tier_reasons"]) == CANDIDATE_REASONS[1:]
    assert any(n.startswith("edit conn_param_call never physically ran") and "device trial" in n
               for n in p.facts["notes"])
    assert r.tier == "ANALYSIS_ONLY" and sha(r.image) == CONN_SHA256
    assert all(x.passed for x in r.proofs) and "E-ADV" in {x.id for x in r.proofs}
    with pytest.raises(Refusal):
        fa.emit(r, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_trial_acceptance_needs_a_reviewed_row_and_covers_only_named_roles():
    led = fa.Ledger.load_default()
    row = led.row("rt02cr/d507-stock-3.12.01")
    assert set(row["accepted_unmeasured_roles"]) == {"conn_param_call"}
    # the full candidate's five other never-ran edits still cap it
    p, _ = candidate_build()
    reason = next(r for r in p.tier_reasons if r.startswith("edits never physically ran"))
    assert "conn_param_call" not in reason and "queue_retry_uart_limit" in reason
    # an unreviewed row's acceptance is ignored
    unreviewed = dict(row, reviewed_by=None)
    led2 = led.without(row["file_sha256"], row["payload_sha256"]).with_rows(unreviewed)
    p2 = fa.plan(image(RESTORE), recipe="d507_gesture_conn", placement="x48-branch", assume_chip_id=STK,
                 stamp=CONN_STAMP, ledger=led2)
    assert any(r.endswith("): conn_param_call") for r in p2.tier_reasons)
