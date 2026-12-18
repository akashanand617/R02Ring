"""Mutation self-test: each real defect class D1..D10 is refused by its proof."""
from __future__ import annotations

import dataclasses
import hashlib
import importlib
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip.fwadapter import mutation, proofs_static
from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, REVOKED_SHA256, ProofResult, Refusal, RefusalCode
from whip.fwadapter.registry import Ledger

pipeline = importlib.import_module("whip.fwadapter.pipeline")
FW = Path(__file__).resolve().parents[1] / "firmware"
NONE = fa.VersionStamp.none()


def fake_runner(ctx):
    return tuple(ProofResult(i, True, {"fake": True}, "test-only") for i in (ctx.required or REQUIRED_EMU_PROOFS[ctx.recipe]))


@lru_cache(maxsize=None)
def proof_input(placement: str):
    base = (FW / "rt02cr-25hz.bin").read_bytes()
    p = fa.plan(base, recipe="stk_core", placement=placement, assume_chip_id=0x23, stamp=NONE)
    img = fa.materialise(p)
    return pipeline._proof_input(p, img, ledger=Ledger.load_default(), rollback=None, ring=None)


@pytest.mark.parametrize("placement", ["x48-branch", "fee7-db"])
def test_every_applicable_mutant_is_killed(placement):
    pi = proof_input(placement)
    rows, ok = mutation.run(pi, emu_available=False)
    assert ok
    ids = {r["id"] for r in rows}
    assert {"D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10", "D11"} <= ids
    assert set(proofs_static.STATIC_PROOFS) <= mutation.covered(rows)
    for did in ("D1", "D2", "D3", "D4", "D5", "D6", "D7", "D10", "D11"):
        relevant = [r for r in rows if r["id"] == did and r["killed"] is not None]
        assert relevant and all(r["killed"] for r in relevant), did
    assert [r["killed"] for r in rows if r["id"] == "D8"] == [None]       # needs C's E-HOOK-EQUIV


def test_d1_mutants_never_hash_to_the_revoked_image():
    """The mutants are never body-sum refreshed, so a whole-FILE hash comparison
    could not fail; the PAYLOAD hash is compared too (test-quality-r1)."""
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    pi = proof_input("fee7-db")
    sm = pi.plan.sitemap
    for s in sm.services:
        if s.kind == "FEE7":
            continue
        m = bytearray(pi.image)
        m[s.call_site:s.call_site + 4] = bytes.fromhex("ff2000bf")
        assert hashlib.sha256(bytes(m)).hexdigest() not in REVOKED_SHA256
        assert hashlib.sha256(bytes(m[0x450:])).hexdigest() not in REVOKED_PAYLOAD_SHA256
        assert not mutation.revoked(bytes(m))
        assert not proofs_static.p_svc_static(dataclasses.replace(pi, image=bytes(m))).passed
    # The check is live: a payload on the deny-list is recognised under any wrapper.
    any_payload = hashlib.sha256(pi.image[0x450:]).hexdigest()
    import whip.fwadapter.mutation as mut_mod
    saved = mut_mod.REVOKED_PAYLOAD_SHA256
    mut_mod.REVOKED_PAYLOAD_SHA256 = saved | {any_payload}
    try:
        assert mutation.revoked(bytes(0x10) + pi.image[0x10:])
    finally:
        mut_mod.REVOKED_PAYLOAD_SHA256 = saved


def test_d9_layout_a_template_on_layout_b_refused():
    with pytest.raises(Refusal) as exc:
        fa.plan((FW / "rt02cr-stock-3.12.02.bin").read_bytes(), recipe="stk_core", template="stk_compact_a",
                assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RefusalCode.TEMPLATE_LAYOUT


def test_d10_archived_patched_images_refused_as_bases():
    # Phase-2 review regression-and-safety-04: the D507 rate-view derived rows
    # locate like the 25 Hz base, but plan() refuses every derived,
    # non-base-eligible ledger row (ALREADY_PATCHED at P2), so no archived
    # patched image is exempt any more.
    rate_view = {r["file_sha256"] for r in Ledger.load_default().rows
                 if r["id"] in ("rt02cr/d507-25hz-3.12.91", "rt02cr/d507-accel-3.12.92")}
    assert len(rate_view) == 2
    seen = 0
    for p in sorted(FW.glob("*experimental*.bin")):
        d = p.read_bytes()
        seen += hashlib.sha256(d).hexdigest() in rate_view
        with pytest.raises(Refusal) as exc:
            fa.plan(d, assume_chip_id=0x23, stamp=NONE)
        assert exc.value.code in (RefusalCode.ALREADY_PATCHED, RefusalCode.DENY_REVOKED), p.name
    assert seen == 2


def test_weakened_proof_lets_a_mutant_survive_and_blocks_the_build(monkeypatch):
    pi = proof_input("x48-branch")
    weak = dict(proofs_static.PROOFS)
    weak["P-BL-TARGETS"] = lambda _pi: ProofResult("P-BL-TARGETS", True, {}, "weakened")
    monkeypatch.setattr(proofs_static, "PROOFS", weak)
    rows, ok = mutation.run(pi, emu_available=False)
    assert not ok and any(r["id"] == "D2" and r["killed"] is False for r in rows)
    with pytest.raises(Refusal) as exc:
        fa.build(pi.plan, emu=fake_runner, determinism=False)
    assert exc.value.code is RefusalCode.PROOF_WEAK
