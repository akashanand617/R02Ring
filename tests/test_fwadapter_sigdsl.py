"""Token compiler, masked search and the pinned decoy-margin metric (design 6.4)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import pytest

from whip.fwadapter import sigdsl
from whip.fwadapter import signatures as S

FW = Path(__file__).resolve().parents[1] / "firmware"
MAPS = ("rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin")


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


def test_token_masks_come_from_one_table():
    sig = sigdsl.compile("<bl> ..48 <b> 0120")
    assert sig.mask == bytes.fromhex("00f800d0" "00ff" "00f8" "ffff")
    assert sig.pattern == bytes.fromhex("00f000d0" "0048" "00e0" "0120")
    assert sig.masked_bytes == 6           # bytes with any mask bit
    with pytest.raises(ValueError):
        sigdsl.compile("012")
    with pytest.raises(ValueError):
        sigdsl.compile("....")


def test_required_margin_rule():
    assert sigdsl.compile("0102").required_margin == 5
    big = sigdsl.compile(S.ANCHORS["chip_control"].text)
    assert big.required_margin == -(-big.masked_bytes // 4)


@pytest.mark.parametrize("name", MAPS)
def test_margin_metric_reproduces_design_values(name):
    d = image(name)
    want = {"service_setup": 19, "idle": 5, "disc_hook": 9, "dfu_timer": 7}
    for role, margin in want.items():
        sig = sigdsl.compile(S.ANCHORS[role].text)
        hits = sigdsl.search(d, sig)
        assert len(hits) == 1, role
        assert sigdsl.margin(d, sig, hits[0]) == margin, role


@pytest.mark.parametrize("name", MAPS)
def test_every_anchor_unique_with_margin(name):
    d = image(name)
    for role, a in S.ANCHORS.items():
        sig = sigdsl.compile(a.text, align=a.align)
        hits = sigdsl.search(d, sig)
        assert len(hits) == a.expect, (role, [hex(h) for h in hits])
        assert sigdsl.margin(d, sig, hits[0]) >= sig.required_margin, role


def test_short_cd_and_retry_a_forms_are_too_weak_as_anchors():
    """Why the CD anchor is long and retry block A is a shape, not an anchor."""
    d = image("rt02cr-stock-3.12.02.bin")
    short = sigdsl.compile("cd216a461170")
    assert sigdsl.margin(d, short, sigdsl.search(d, short)[0]) < short.required_margin
    retry_a = sigdsl.compile(S.SHAPES["queue_retry_a"])
    assert sigdsl.margin(d, retry_a, sigdsl.search(d, retry_a)[0]) < retry_a.required_margin


def test_search_respects_alignment_and_matches_at():
    data = bytes(0x450) + bytes.fromhex("00 0102 0304 0102")
    sig = sigdsl.compile("0102")
    assert sigdsl.search(data, sig) == []           # both copies sit at odd offsets
    exact = sigdsl.exact(bytes.fromhex("0102"), align=1)
    assert sigdsl.search(data, exact) == [0x451, 0x455]
    assert sigdsl.matches_at(data, exact, 0x451) and not sigdsl.matches_at(data, exact, 0x452)


def test_crc_table_generator():
    t = S.crc16_modbus_table()
    assert len(t) == 512 and t[2:4] == bytes.fromhex("c1c0")
