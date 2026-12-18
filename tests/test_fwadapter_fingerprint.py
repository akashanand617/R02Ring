"""Post-flash fingerprint ReadPlan and its classifier (design 6.10, K8)."""
from __future__ import annotations

import dataclasses
import json
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from whip.fwadapter import fingerprint as fp
from whip.fwadapter.contracts import (
    APP_PARTITION_ADDRESS, APP_PARTITION_SIZE, CD01_MAX_READ, ReadResult, RingIdentity,
)

FW = Path(__file__).resolve().parents[1] / "firmware"
RING = RingIdentity(address="AA:BB:CC:DD:EE:FF", name="COLMI R02_TEST", dis_hardware="RT02CR_V3.1",
                    dis_firmware="RT02CR_3.12.07_260514")


@lru_cache(maxsize=None)
def built(placement: str):
    base = (FW / "rt02cr-25hz.bin").read_bytes()
    p = fa.plan(base, recipe="stk_core", placement=placement, assume_chip_id=0x23, stamp=fa.VersionStamp.none())
    return p, base, fa.materialise(p)


def _plan(placement="x48-branch"):
    p, base, img = built(placement)
    host = p.facts["host"]
    return fp.build_plan(base, img, p.sitemap, RING, host=tuple(host)), p, base, img


@pytest.mark.parametrize("placement", ["x48-branch", "fee7-db"])
def test_reads_cover_every_changed_byte_and_guards(placement):
    plan, p, base, img = _plan(placement)
    ok, detail = fp.covers(plan, base, img, p.sitemap, host=tuple(p.facts["host"]))
    assert ok, detail
    assert plan.purpose == "post-flash-fingerprint" and plan.repeats == 1
    assert 1 <= len(plan.reads) <= fp.MAX_READS
    for addr, n in plan.reads:
        assert 1 <= n <= CD01_MAX_READ
        assert APP_PARTITION_ADDRESS <= addr and addr + n <= APP_PARTITION_ADDRESS + APP_PARTITION_SIZE
    read = set()
    for addr, n in plan.reads:
        read.update(range(addr - p.sitemap.bias, addr - p.sitemap.bias + n))
    assert set(fp.changed_payload(base, img)) <= read
    setup = p.sitemap.symbols["service_setup"]
    assert set(range(setup, setup + 52)) <= read
    assert set(range(0x1C4, 0x1E4)).isdisjoint(read)          # installer-written header SHA is not sampled


def test_dropping_a_read_breaks_coverage():
    plan, p, base, img = _plan()
    short = dataclasses.replace(plan, reads=plan.reads[1:], expect_target=plan.expect_target[1:],
                                expect_base=plan.expect_base[1:])
    assert not fp.covers(short, base, img, p.sitemap, host=tuple(p.facts["host"]))[0]


def test_json_round_trip_and_tamper_detection():
    plan, *_ = _plan()
    doc = fp.to_json(plan)
    assert fp.from_json(json.loads(json.dumps(doc))).sha256() == plan.sha256()
    doc["reads"][0][1] = 1
    with pytest.raises(ValueError):
        fp.from_json(doc)


def _result(plan, replies, sha=None):
    return ReadResult(plan_sha256=sha or plan.sha256(), replies=tuple(replies), transcript_sha256="0" * 64,
                      disconnect_confirmed=True)


def _serve(plan, memory: bytes, bias: int):
    return [memory[a - bias:a - bias + n] for a, n in plan.reads]


def _session(plan, container: bytes):
    """The plan executed against a SIMULATED ring holding ``container`` in this
    process: a session-bound result (acquisition-safety-r2-03)."""
    from tests import fwadapter_fake_ring as fr
    return fr.verified_result(plan, fr.partition_memory(container[0x50:]))


def test_classify_target_base_and_mutant():
    plan, p, base, img = _plan()
    bias = p.sitemap.bias
    assert fp.classify(plan, _session(plan, img)) == "target"
    assert fp.classify(plan, _session(plan, base)) == "base"
    mutant = bytearray(img)
    a, n = plan.reads[len(plan.reads) // 2]
    mutant[a - bias] ^= 1
    assert fp.classify(plan, _session(plan, bytes(mutant))) == "unknown"
    good = _session(plan, img)
    assert fp.classify(plan, dataclasses.replace(good, plan_sha256="f" * 64)) == "unknown"
    assert fp.classify(plan, dataclasses.replace(good, replies=good.replies[:-1])) == "unknown"
    assert fa.classify_fingerprint(plan, good) == "target"


def test_hand_built_result_with_the_right_bytes_classifies_unknown():
    """acquisition-safety-r2-03: a ReadResult assembled from JSON fields (here
    the exact target bytes, disconnect_confirmed=True) used to classify
    'target' with no session behind it."""
    plan, p, base, img = _plan()
    assert fp.classify(plan, _result(plan, _serve(plan, img, p.sitemap.bias))) == "unknown"


def test_plan_passes_acquisition_validator():
    acquire = pytest.importorskip("whip.fwadapter.acquire")
    plan, *_ = _plan()
    acquire.validate_read_plan(plan)
