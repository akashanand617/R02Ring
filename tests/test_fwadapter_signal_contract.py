"""Gesture signal contract C1..C4 per image (docs/UNIFIED_ADAPTER_PHASE2.md 4.10, section 8 E6).

Every outcome below is a reviewed expectation about archived bytes, not a
measurement of a ring. Offsets appear only here, as oracles for the mutants.
Revoked images (the RT02CR V1 candidate and RT12COL V3-V5) are never opened.
"""
from __future__ import annotations

import dataclasses
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip import accel, ring_profile
from whip.fwadapter import container, signal_contract as sc
from whip.fwadapter.contracts import ProofResult

FW = Path(__file__).resolve().parents[1] / "firmware"
NONE = fa.VersionStamp.none()
STOCK02, STK_25 = "rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin"
D507_BASE = "rt02cr-d507-stock-3.12.01-restore.bin"
RT12_BASE = "rt12col-stock-1.00.00.bin"
V = "rt12col-25hz-health-default-gesture-v"


@lru_cache(maxsize=None)
def img(name: str) -> bytes:
    return (FW / name).read_bytes()


# image -> (base it is compared with, part, C1 immediate, host hold). All other columns are the same for every
# row: +/-4 g from the (register 0x0f, value 5) STK write or the CTRL6 (0x25, 0x10) LIS write, frame and getter
# unchanged. 33 Hz, 50 Hz and the factory 125 images fail C1 by design: they are not the training contract.
STK = "STK8321"
LIS = "LIS2DW12"
TABLE = {
    "rt02cr-25hz.bin": (STK_25, STK, 4, ()),
    "rt02cr-33hz.bin": (STK_25, STK, 3, ("C1",)),
    "rt02cr-low-latency.bin": (STK_25, STK, 2, ("C1",)),
    STOCK02: (STOCK02, STK, 125, ("C1",)),
    D507_BASE: (D507_BASE, STK, 125, ("C1",)),
    "rt02cr-d507-25hz-3.12.91-experimental.bin": (D507_BASE, STK, 4, ()),
    "rt02cr-d507-25hz-accel-3.12.92-experimental.bin": (D507_BASE, STK, 4, ()),
    "rt02cr-25hz-optical-off-experimental.bin": (STK_25, STK, 4, ()),
    "rt02cr-25hz-optical-off-v2-experimental.bin": (STK_25, STK, 4, ()),
    RT12_BASE: (RT12_BASE, LIS, 125, ("C1",)),
    **{f"{V}{n}": (RT12_BASE, LIS, 4, ()) for n in (
        "2-experimental.bin", "6-sleep-fix-experimental.bin", "7-100hz-comparison-experimental.bin",
        "8-hid-experimental.bin", "9-hid-experimental.bin", "10-hid-keyboard-primary-experimental.bin")},
}
# The RT12COL V1 file shares the V2+ layout but is a distinct archived image; it is listed separately so its
# row is explicit rather than implied.
TABLE["rt12col-25hz-health-default-gesture-v1-experimental.bin"] = (RT12_BASE, LIS, 4, ())


def _codes(report):
    return tuple(sorted({p.split(":")[0] for p in report.problems}))


@pytest.mark.parametrize("name", sorted(TABLE))
def test_archived_image_contract(name):
    base, part, imm, codes = TABLE[name]
    r = sc.check(img(name), reference_base=img(base), part=part)
    assert r.raw_period_immediate == imm
    assert _codes(r) == codes, r.problems
    assert r.range_register == ((15, 5) if part == STK else (37, 16)) and r.full_scale_g == 4
    assert r.frame_unchanged and r.sample_getter_unchanged
    assert r.host_hold_required is True              # no emulated proofs were supplied
    assert r.frame_span[0] < r.frame_span[1] and r.part == part
    assert r.image_sha256 == fa.identify(img(name)).file_sha256


def test_the_table_covers_every_non_revoked_archived_image():
    names = sorted(p.name for p in FW.glob("*.bin"))
    revoked = [n for n in names if n == "rt02cr-25hz-health-default-gesture-v1-experimental.bin"
               or any(n.startswith(f"{V}{k}-") for k in (3, 4, 5))]
    assert len(revoked) == 4, revoked                # one RT02CR file and RT12COL V3-V5, all excluded unread
    assert sorted(set(names) - set(revoked)) == sorted(TABLE)


def test_counts_per_g_is_the_corpus_contract():
    assert accel.COUNTS_PER_G == sc.COUNTS_PER_G_CONTRACT == 8005


# ------------------------------------------------------------ mutants ----
def _mutant(name: str, offset: int, value: int) -> bytes:
    b = bytearray(img(name))
    b[offset] = value
    return container.refresh(bytes(b))


def test_c1_fails_on_a_changed_period_and_names_it():
    site = fa.locate(img(STK_25)).symbols["raw_timer_imm"]
    r = sc.check(_mutant(STK_25, site, 3), reference_base=img(STK_25), part=STK)
    assert r.raw_period_immediate == 3 and any(p.startswith("C1") for p in r.problems)
    assert sc.check(img(STK_25), reference_base=img(STK_25), part=STK).problems == ()


def test_c2_fails_when_the_stk_range_changes():
    triples = [t for ws in sc.register_write_triples(img(STK_25)).values() for t in ws
               if (t[1], t[2]) == (15, 5)]
    assert len(triples) == 1
    off = triples[0][0]
    h0 = int.from_bytes(img(STK_25)[off:off + 2], "little")
    value_at = off if (h0 >> 8) & 7 == 1 else off + 2          # whichever movs loads r1
    r = sc.check(_mutant(STK_25, value_at, 8), reference_base=img(STK_25), part=STK)
    assert r.range_register == (15, 8) and r.full_scale_g == 8
    assert any(p.startswith("C2") and "8 g" in p for p in r.problems)


def test_c2_fails_when_the_soft_reset_anchor_is_gone():
    off = [t[0] for ws in sc.register_write_triples(img(STK_25)).values() for t in ws
           if (t[1], t[2]) == sc.SOFT_RESET_WRITE]
    assert len(off) == 1
    h0 = int.from_bytes(img(STK_25)[off[0]:off[0] + 2], "little")
    value_at = off[0] if (h0 >> 8) & 7 == 1 else off[0] + 2
    r = sc.check(_mutant(STK_25, value_at, 0xB7), reference_base=img(STK_25), part=STK)
    assert r.range_register is None and any(p.startswith("C2") for p in r.problems)


def test_c2_lis_fails_on_a_wider_full_scale_in_the_gesture_helper():
    name = f"{V}6-sleep-fix-experimental.bin"
    base = img(RT12_BASE)
    sm = fa.locate(base)
    from whip.fwadapter import drivers
    from whip.fwadapter.locate import _Ctx
    writer = drivers.locate_driver(drivers.by_part(LIS), base, sm, _Ctx(base).cm).symbols["lis_write"]
    helper_ctrl6 = [t[0] for t in sc.register_write_triples(img(name))[writer] if (t[1], t[2]) == (37, 16)]
    assert len(helper_ctrl6) == 2                               # stock init and the Gesture helper
    off = helper_ctrl6[1]
    h0 = int.from_bytes(img(name)[off:off + 2], "little")
    value_at = off if (h0 >> 8) & 7 == 1 else off + 2
    r = sc.check(_mutant(name, value_at, 0x20), reference_base=base, part=LIS)
    assert any(p.startswith("C2") and "0x20" in p for p in r.problems)
    assert r.full_scale_g == 4                                  # the first (stock) value is still +/-4 g


def test_c3_fails_when_the_subtype_3_notify_is_nopped_or_the_getter_changes():
    sm = fa.locate(img(STK_25))
    slot3 = next(s for s, sub, _ in sm.notify_calls if sub == 3)
    b = bytearray(img(STK_25))
    b[slot3:slot3 + 4] = b"\x00\xbf\x00\xbf"
    r = sc.check(container.refresh(bytes(b)), reference_base=img(STK_25), part=STK)
    assert not r.frame_unchanged and any("subtype-3 notify call is not a bl" in p for p in r.problems)
    span = sc.check(img(STK_25), reference_base=img(STK_25), part=STK).frame_span
    # change one non-masked byte inside the span: the frame block differs
    assert span == (next(s for s, sub, _ in sm.notify_calls if sub == 2) + 4, slot3 + 4)
    probe = next(i for i in range(span[0], span[1]) if i not in set(sm.queue_retry_limits))
    r = sc.check(_mutant(STK_25, probe, img(STK_25)[probe] ^ 0x01), reference_base=img(STK_25), part=STK)
    assert not r.frame_unchanged and any("frame block differs" in p for p in r.problems)


def test_c3_getter_body_change_is_reported_separately():
    from whip.fwadapter import thumb
    base = img(STK_25)
    sm = fa.locate(base)
    lo = next(s for s, sub, _ in sm.notify_calls if sub == 2) + 4
    o = lo
    while thumb.bl_target(base, o) is None or not thumb.is_32bit(thumb.hw(base, o)):
        o += 2
    getter = thumb.bl_target(base, o)
    from whip.fwadapter.locate import _Ctx
    inside = sorted(_Ctx(base).cm.functions[getter])
    victim = inside[len(inside) // 2]
    r = sc.check(_mutant(STK_25, victim, base[victim] ^ 0x01), reference_base=base, part=STK)
    assert r.frame_unchanged and not r.sample_getter_unchanged
    assert any("sample getter body differs" in p for p in r.problems)


def test_a_reference_of_another_size_is_refused_in_the_report():
    r = sc.check(img(STK_25), reference_base=img(STOCK02), part=STK)
    assert not r.ok and any("different size" in p for p in r.problems)
    assert not r.frame_unchanged and r.host_hold_required


def test_counts_per_g_drift_is_reported(monkeypatch):
    monkeypatch.setattr(accel, "COUNTS_PER_G", 8192)
    r = sc.check(img(STK_25), reference_base=img(STK_25), part=STK)
    assert any("COUNTS_PER_G" in p for p in r.problems)


def test_an_unknown_part_has_no_range_check():
    r = sc.check(img(STK_25), reference_base=img(STK_25), part="LIS3DH")
    assert r.range_register is None and any("no range check for part" in p for p in r.problems)


# ------------------------------------------------------------------ C4 ----
def _ok(i):
    return ProofResult(i, True, {}, "test")


def _failed(i):
    return ProofResult(i, False, {}, "test")


def test_c4_hold_is_false_only_with_both_passed_proofs_and_a_measurement(monkeypatch):
    kw = dict(reference_base=img(STK_25), part=STK)
    hold = lambda emu: sc.check(img(STK_25), emu_results=emu, **kw).host_hold_required  # noqa: E731
    assert hold(()) is True
    assert hold((_ok("E-IDLE-HOLD"),)) is True
    assert hold((_ok("E-GESTURE"),)) is True
    assert hold((_ok("E-IDLE-HOLD"), _failed("E-GESTURE"))) is True
    # d507-candidate-01: emulated proofs alone keep the hold
    assert hold((_ok("E-IDLE-HOLD"), _ok("E-GESTURE"))) is True
    monkeypatch.setitem(sc.HOLD_FREE_MEASURED, fa.identify(img(STK_25)).file_sha256, "test-record")
    assert hold((_ok("E-IDLE-HOLD"), _ok("E-GESTURE"))) is False
    assert hold((_ok("E-IDLE-HOLD"),)) is True


def test_c4_lis_keeps_the_host_hold_even_with_stk_proofs():
    r = sc.check(img(f"{V}6-sleep-fix-experimental.bin"), reference_base=img(RT12_BASE), part=LIS,
                 emu_results=(_ok("E-IDLE-HOLD"), _ok("E-GESTURE")))
    assert r.host_hold_required is True


def test_c4_agrees_with_ring_profile_for_every_identity_it_knows():
    """ring_profile requires the host hold for D507 3.12.91/92; the contract must never say otherwise."""
    seen = 0
    for name in TABLE:
        ident = fa.identify(img(name))
        r = sc.check(img(name), reference_base=img(TABLE[name][0]), part=TABLE[name][1])
        if ring_profile.needs_host_motion_hold(ident.dis_firmware):
            seen += 1
            assert r.host_hold_required, name
    assert seen == 2
    assert ring_profile.HOST_MOTION_HOLD_FIRMWARE == {"RT02CR_3.12.91_260428", "RT02CR_3.12.92_260428"}


# ------------------------------------------------- in-memory candidates ----
def _forward(base_name, recipe, chip, stamp=NONE):
    base = img(base_name)
    return base, fa.materialise(fa.plan(base, recipe=recipe, placement="x48-branch", assume_chip_id=chip,
                                        stamp=stamp))


@pytest.mark.parametrize("base_name", [STK_25, STOCK02, D507_BASE])
def test_forward_stk_core_candidates_keep_the_frame_and_range(base_name):
    base, out = _forward(base_name, "stk_core", 0x23)
    r = sc.check(out, reference_base=base, part=STK)
    assert r.range_register == (15, 5) and r.frame_unchanged and r.sample_getter_unchanged
    assert r.raw_period_immediate == 4 and r.problems == ()


def test_forward_d507_candidate_with_the_reviewed_stamp():
    base, out = _forward(D507_BASE, "stk_core", 0x23, fa.VersionStamp(None, True, "3.12.93_"))
    r = sc.check(out, reference_base=base, part=STK)
    assert r.problems == () and r.frame_unchanged


def test_rt12col_v6_feature_path_candidate():
    from whip.fwadapter import recipes
    prof = recipes.RECIPES["rt12col_v6"]
    base, out = _forward(RT12_BASE, "rt12col_v6", 0x44, prof.stamp)
    r = sc.check(out, reference_base=base, part=LIS)
    assert r.problems == () and r.range_register == (37, 16) and r.frame_unchanged


def test_report_is_frozen_and_json_round_trips():
    r = sc.check(img(STK_25), reference_base=img(STK_25), part=STK)
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.part = "x"
    assert r.as_json()["range_register"] == [15, 5] and r.ok
