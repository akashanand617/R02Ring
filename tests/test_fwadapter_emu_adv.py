"""E-ADV (advertising restart, emulated): base images, forward builds, negative controls.

A build that stops the ring advertising makes it unrecoverable. E-ADV runs GAP
init, the stack-ready handler and the connection-state handler's disconnect
branch (through the disc_hook helper in hooked builds) on base and output, with
the ROM trapped, and requires identical advertising calls and argument bytes.
Offline: images are read from firmware/ and modified only in memory.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import features, mutation, pipeline, thumb
from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, EmuContext
from whip.fwadapter.emu import adv, harness
from whip.fwadapter.plan import VersionStamp

FW = Path(__file__).resolve().parents[1] / "firmware"
BASES = ("rt02cr-25hz.bin", "rt02cr-stock-3.12.02.bin", "rt02cr-d507-stock-3.12.01-restore.bin",
         "rt12col-stock-1.00.00.bin")
NONE = VersionStamp.none()
FWD = VersionStamp(date=None, wrapper=True, release="9.99.99_")
STK, LIS = 0x23, 0x44
# (base, recipe, chip): the forward (non-reproduction) profiles that now require E-ADV.
FORWARD = (("rt02cr-25hz.bin", "stk_core", STK), ("rt02cr-stock-3.12.02.bin", "stk_core", STK),
           ("rt02cr-d507-stock-3.12.01-restore.bin", "d507_gesture_lean", STK),
           ("rt02cr-stock-3.12.02.bin", "rate25", STK), ("rt12col-stock-1.00.00.bin", "lis2dw12_core", LIS))


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


@lru_cache(maxsize=None)
def sitemap(name: str):
    return fa.locate(image(name))


@lru_cache(maxsize=None)
def forward(name: str, recipe: str, chip: int):
    p = fa.plan(image(name), recipe=recipe, assume_chip_id=chip, stamp=FWD)
    return p, fa.materialise(p)


def _ctx(base: bytes, out: bytes, sm, exports=None, changes=()) -> EmuContext:
    return EmuContext("stk_core", sm.layout, base, out, sm, dict(exports or {}), (), None,
                      required=("E-ADV",), adv_changes=tuple(changes))


def _problems(res) -> list[str]:
    return [p[0] for p in res.detail.get("problems", [])]


# ------------------------------------------------------------------ bases --
@pytest.mark.parametrize("name", BASES)
def test_base_against_itself_passes_with_both_controls_killed(name):
    data, sm = image(name), sitemap(name)
    res = adv.prove(_ctx(data, data, sm))
    assert res.passed, res.detail
    d = res.detail
    assert [c["killed"] for c in d["controls"]] == [True, True]
    assert len(d["restart"]) == 1 and d["start_bls"] and len(d["gap_init"]) == 1
    for path in ("gap_init", "stack_ready", "disconnect"):
        assert d["base_paths"][path]["faults"] == 0 and d["base_paths"][path]["with_adv_calls"] >= 1
    assert d["base_paths"]["disconnect"]["disc"] >= 1
    # GAP init sets the advertising data and scan response: 31-byte buffers.
    assert any(c[3] and len(c[3]) == 62 for c in d["gap_init_calls_base"])
    assert "not radio transmission" in res.limits


@pytest.mark.parametrize("name", BASES)
def test_structure_is_located_not_assumed(name):
    st = adv.structure(image(name), harness.code_map(image(name)))
    g = st.gap
    assert set(g["adv_wrappers"]) <= set(st.wrappers) and st.start_wrapper in g["adv_wrappers"]
    assert st.restart_wrappers == set(g["adv_wrappers"])
    assert all(thumb.bl_target(image(name), s) == st.start_wrapper for s in st.start_bls)
    assert st.ready and g["conn"] not in st.ready


# ---------------------------------------------------------- forward builds --
@pytest.mark.parametrize("name,recipe,chip", FORWARD)
def test_forward_build_advertises_byte_identically(name, recipe, chip):
    p, out = forward(name, recipe, chip)
    assert "E-ADV" in p.facts["required_emu"]
    res = adv.prove(_ctx(image(name), out, p.sitemap, p.helper_exports))
    assert res.passed, res.detail
    d = res.detail
    assert d["declared_changes_used"] == []                 # no advertising difference at all
    assert d["output_paths"]["disconnect"]["disc"] == d["base_paths"]["disconnect"]["disc"] >= 1
    assert [c["killed"] for c in d["controls"]] == [True, True]


def test_hooked_disconnect_really_runs_the_helper():
    p, out = forward("rt02cr-stock-3.12.02.bin", "stk_core", STK)
    d = adv.prove(_ctx(image("rt02cr-stock-3.12.02.bin"), out, p.sitemap, p.helper_exports)).detail
    # The helper executes extra instructions before the restart on the disconnect path.
    assert d["output_paths"]["disconnect"]["max_executed_offsets"] > d["base_paths"]["disconnect"]["max_executed_offsets"]


# ------------------------------------------------------- negative controls --
@pytest.mark.parametrize("name,recipe,chip", FORWARD[:3])
def test_nop_of_the_advertising_start_bl_fails(name, recipe, chip):
    p, out = forward(name, recipe, chip)
    st = adv.structure(image(name), harness.code_map(image(name)))
    m = bytearray(out)
    for s in st.start_bls:
        m[s:s + 4] = thumb.NOP2
    res = adv.prove(_ctx(image(name), bytes(m), p.sitemap, p.helper_exports), controls=False)
    assert not res.passed and "advertising call count differs" in _problems(res)


def _adv_data_byte(name: str, out: bytes):
    """(file offset, call) of the first GAP-init advertising buffer whose bytes are stored in the image."""
    st = adv.structure(image(name), harness.code_map(image(name)))
    r = adv._Runner(out, st)
    r.run(st.init[0], {}, ())
    for c in r.calls:
        if c.buffer:
            off = adv._file_offset(r.m, dict(c.regs)[3])
            if off is not None:
                return off, c
    raise AssertionError("no image-backed advertising buffer")


@pytest.mark.parametrize("name", ["rt02cr-d507-stock-3.12.01-restore.bin", "rt12col-stock-1.00.00.bin"])
def test_corrupt_advertising_data_byte_fails(name):
    base = image(name)
    off, call = _adv_data_byte(name, base)
    m = bytearray(base)
    m[off] ^= 0x01
    res = adv.prove(_ctx(base, bytes(m), sitemap(name)), controls=False)
    assert not res.passed and "advertising call differs" in _problems(res)


def test_declared_advertising_change_is_the_only_accepted_difference():
    name = "rt02cr-25hz.bin"
    base = image(name)
    off, call = _adv_data_byte(name, base)
    m = bytearray(base)
    m[off] ^= 0x01
    r = adv._Runner(bytes(m), adv.structure(base, harness.code_map(base)))
    r.run(r.st.init[0], {}, ())
    changed = next(c for c in r.calls if c.regs == call.regs)
    assert changed.buffer != call.buffer
    declared = {"param": call.param(), "old": call.buffer.hex(), "new": changed.buffer.hex()}
    ok = adv.prove(_ctx(base, bytes(m), sitemap(name), changes=[declared]), controls=False)
    assert ok.passed, ok.detail
    assert ok.detail["declared_changes_used"]
    wrong = dict(declared, param=declared["param"] + 1)     # a declaration for another parameter
    assert not adv.prove(_ctx(base, bytes(m), sitemap(name), changes=[wrong]), controls=False).passed


def _conn_epilogue(data: bytes, conn: int) -> bytes:
    """The connection-state handler's own ``add sp,#imm; pop {..., pc}`` (its return)."""
    cm = harness.code_map(data)
    offs = sorted(cm.functions[conn])
    for o in reversed(offs):
        h, n = thumb.hw(data, o), thumb.hw(data, o + 2)
        if (h & 0xFF80) == 0xB000 and (n & 0xFF00) == 0xBD00:
            return data[o:o + 4]
    raise AssertionError("no epilogue")


@pytest.mark.parametrize("name,recipe,chip", FORWARD[:3])
def test_disc_hook_helper_that_skips_the_restart_fails(name, recipe, chip):
    """Mutant: the disconnect helper returns straight out of the connection-state
    handler (its epilogue), so the vendor cleanup runs nowhere and the advertising
    restart is skipped. Static proofs cannot see this; E-ADV must."""
    p, out = forward(name, recipe, chip)
    st = adv.structure(image(name), harness.code_map(image(name)))
    target = thumb.bl_target(out, st.gap["hook_slot"][0])
    assert target in p.helper_exports.values()               # the slot calls the helper
    m = bytearray(out)
    m[target:target + 4] = _conn_epilogue(image(name), st.gap["conn"])
    res = adv.prove(_ctx(image(name), bytes(m), p.sitemap, p.helper_exports), controls=False)
    assert not res.passed and "advertising call count differs" in _problems(res)


def test_null_function_pointer_in_the_disconnect_helper_is_a_fault():
    name = "rt02cr-stock-3.12.02.bin"
    p, out = forward(name, "stk_core", STK)
    st = adv.structure(image(name), harness.code_map(image(name)))
    target = thumb.bl_target(out, st.gap["hook_slot"][0])
    m = bytearray(out)
    m[target:target + 4] = bytes.fromhex("0020" "8047")      # movs r0,#0; blx r0
    res = adv.prove(_ctx(image(name), bytes(m), p.sitemap, p.helper_exports), controls=False)
    assert not res.passed and "output faulted" in _problems(res)
    assert res.detail["output_paths"]["disconnect"]["faults"] >= 1


# ----------------------------------------------------- registration / tiers --
def test_e_adv_is_required_for_forward_profiles_and_registered():
    from whip.fwadapter import emu
    emu._discover()
    assert "E-ADV" in emu.EMU_RUNNERS and "E-ADV" in features.EMU_ORDER
    for key in ("rate25", "stk_core", "lis2dw12_core"):
        assert "E-ADV" in REQUIRED_EMU_PROOFS[key], key
    p = fa.plan(image("rt02cr-d507-stock-3.12.01-restore.bin"), recipe="d507_gesture_lean",
                assume_chip_id=STK, stamp=FWD)
    assert p.facts["emu_key"] == "stk_core" and "E-ADV" in pipeline.required_emu(p.facts)


def test_mutation_self_test_d13_row_is_killed():
    p, out = forward("rt02cr-stock-3.12.02.bin", "stk_core", STK)
    pi = pipeline._proof_input(p, out, ledger=fa.Ledger.load_default(), rollback=None, ring=None,
                               rollback_auth=None, rollback_simulated=False)
    rows: list = []
    mutation._adv_mutant(pi, lambda *a, **k: rows.append((a, k)), True)
    assert len(rows) == 1 and rows[0][0][0] == "D13" and rows[0][0][2] == "E-ADV" and rows[0][0][3] is True
    rows.clear()
    mutation._adv_mutant(pi, lambda *a, **k: rows.append((a, k)), False)
    assert rows[0][0][3] is None                             # not-run without the default runner
