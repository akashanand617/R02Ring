"""Alignment witness (engineer C; design 8.3). Offline, in memory."""
from __future__ import annotations

import dataclasses
import random
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import align
from whip.fwadapter.contracts import RefusalCode

FW = Path(__file__).resolve().parents[1] / "firmware"
NAMES = {"stock": "rt02cr-stock-3.12.02.bin", "25hz": "rt02cr-25hz.bin", "rt12": "rt12col-stock-1.00.00.bin",
         "33hz": "rt02cr-33hz.bin", "50hz": "rt02cr-low-latency.bin"}


@pytest.fixture(scope="module")
def imgs():
    return {k: (FW / v).read_bytes() for k, v in NAMES.items()}


@pytest.fixture(scope="module")
def stock_report(imgs):
    sm = fa.locate(imgs["stock"])
    return sm, align.witness(imgs["stock"], sm, {"25hz": imgs["25hz"], "rt12": imgs["rt12"]})


def test_stock_aligns_to_both_references_with_every_role_matched(stock_report, imgs):
    sm, rep = stock_report
    assert rep.passed and rep.unmatched_roles == () and rep.floor == 0.85
    cov = sorted(rep.coverage.values())
    assert 0.92 < cov[0] and cov[1] < 0.94                   # research notes: 92.5..93.6 %
    sha25 = [s for s in rep.reference_sha256s if s.startswith("f13e63d3")][0]
    sha12 = [s for s in rep.reference_sha256s if s.startswith("b180b27a")][0]
    # Golden cross-map offsets (design 6.5): the FEE7 call, the DFU timer immediate, the 0x48 region.
    assert rep.site_mapping["service_call_fee7"] == {sha25: 0x74B6, sha12: 0x74D2}
    assert rep.site_mapping["dfu_timer_imm"] == {sha25: 0x7ED4, sha12: 0x7EF4}
    assert rep.site_mapping["x48_region"] == {sha25: 0xC02C, sha12: 0xC064}
    assert rep.site_mapping["maintenance_literal"][sha12] == 0x1257C   # literal pools map through their ldr


@pytest.mark.parametrize("cand,refs", [("25hz", ("stock", "rt12")), ("rt12", ("stock", "25hz")),
                                       ("33hz", ("stock", "rt12")), ("50hz", ("stock",))])
def test_every_known_image_passes_against_the_others(imgs, cand, refs):
    rep = align.witness(imgs[cand], fa.locate(imgs[cand]), {r: imgs[r] for r in refs})
    assert rep.passed and not rep.unmatched_roles, rep.unmatched_roles


def test_a_site_that_maps_elsewhere_is_unmatched(stock_report, imgs):
    sm, _ = stock_report
    sites = dict(sm.sites)
    sites["idle_site"] = dataclasses.replace(sites["idle_site"], offset=sites["idle_site"].offset + 2)
    rep = align.witness(imgs["stock"], dataclasses.replace(sm, sites=sites), {"25hz": imgs["25hz"]})
    assert not rep.passed and rep.unmatched_roles == ("idle_site",)


def test_low_coverage_fails_the_floor(stock_report, imgs):
    sm, _ = stock_report
    windows = sorted((s.offset, s.offset + s.length) for s in sm.sites.values())
    gaps = [(a1, b0) for (_, a1), (b0, _) in zip(windows, windows[1:]) if b0 - a1 >= 0x4000]
    lo, hi = max(gaps, key=lambda g: g[1] - g[0])
    rng = random.Random(7)
    mut = bytearray(imgs["stock"])
    for o in range(lo + 0x40, hi - 0x40):
        mut[o] = rng.randrange(256)
    rep = align.witness(bytes(mut), sm, {"25hz": imgs["25hz"]})
    assert not rep.passed and max(rep.coverage.values()) < 0.85
    assert align.witness(imgs["stock"], sm, {"25hz": imgs["25hz"]}, floor=0.99).passed is False


def test_refuses_without_references_or_against_itself(stock_report, imgs):
    sm, _ = stock_report
    for refs in ({}, {"self": imgs["stock"]}):
        with pytest.raises(fa.Refusal) as exc:
            align.witness(imgs["stock"], sm, refs)
        assert exc.value.code is RefusalCode.NOVEL_CODE


def test_report_json_round_trips(stock_report):
    _, rep = stock_report
    doc = align.report_json(rep)
    assert doc["passed"] is True and set(doc["coverage"]) == set(rep.reference_sha256s)
