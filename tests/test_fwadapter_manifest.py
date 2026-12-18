"""Canonical manifest: schema, self-hash, stability, physically_validated false."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import whip.fwadapter as fa
from whip.fwadapter import manifest as m
from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, ProofResult

FW = Path(__file__).resolve().parents[1] / "firmware"


def fake_runner(ctx):
    return tuple(ProofResult(i, True, {"fake": True}, "test-only") for i in REQUIRED_EMU_PROOFS[ctx.recipe])


@lru_cache(maxsize=None)
def result():
    base = (FW / "rt12col-stock-1.00.00.bin").read_bytes()
    p = fa.plan(base, recipe="rt12col_v1", assume_chip_id=0x44,
                stamp=fa.VersionStamp(date="260927", wrapper=True, release="1.00.01_"))
    return fa.build(p, emu=fake_runner, determinism=False)


def test_schema_keys_and_self_hash():
    doc = result().manifest
    assert doc["schema"] == m.SCHEMA and m.verify(doc) == []
    for k in m.REQUIRED_KEYS:
        assert k in doc
    assert doc["physically_validated"] is False
    assert doc["rollback"]["install_approved"] is False
    assert doc["output"]["sha256"] == "52736f328dd2ea60e284a25438284447b54837e93a0dbcc2da88737968b4483b"
    assert doc["tier"] == "REPRODUCTION_ONLY"


def test_physically_validated_cannot_be_written_true():
    body = {k: v for k, v in result().manifest.items() if k != "manifest_sha256"}
    body["physically_validated"] = True
    body["flash_blockers"] = []
    doc = m.finalise(body)
    assert doc["physically_validated"] is False and doc["flash_blockers"][0] == m.ALWAYS_BLOCKED


def test_tamper_is_detected():
    doc = json.loads(json.dumps(result().manifest))
    doc["tier"] = "OFFLINE_PROVEN"
    assert "manifest self-hash mismatch" in m.verify(doc)


def test_stable_across_two_builds():
    a = result()
    b = fa.build(a.plan, emu=fake_runner, determinism=False)
    assert a.manifest["manifest_sha256"] == b.manifest["manifest_sha256"]
    assert m.dumps(a.manifest) == m.dumps(b.manifest)


def test_no_timestamps_in_body():
    text = m.dumps(result().manifest)
    for word in ("timestamp", "created_at", "time"):
        assert f'"{word}"' not in text
