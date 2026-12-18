"""Canonical JSON manifest with a self-hash (design 6.10).

Sorted keys, no timestamps in the hashed body. ``manifest_sha256`` is the
canonical SHA-256 of every other key. ``physically_validated`` is always
False: this builder has no way to write True. ``flash_blockers`` is never empty
offline (at least "never booted on hardware").
"""
from __future__ import annotations

import json
from typing import Mapping

from whip.fwadapter.contracts import canonical_sha256

SCHEMA = "whip.fwadapter.manifest.v1"
ALWAYS_BLOCKED = "never booted on hardware"
OPEN_PHYSICAL_GATES = (
    "boot, advertising and GATT acceptance on the ring",
    "25 Hz delivered rate on this firmware version",
    "fresh motion (distinct XYZ) with no stale-sample freeze on a worn ring",
    "A1 04 enters Gesture; A1 05 then A1 02 returns to Health (optical restart, steps, sleep)",
    "UART/DFU/DIS/HID service availability on the ring",
    "helper stack and interrupt headroom",
    "rollback installer acceptance and restore",
    "battery impact",
)
REQUIRED_KEYS = ("schema", "adapter", "input", "addressing", "facts", "sitemap", "protected",
                 "recipe", "edits", "output", "fingerprint", "proofs", "rollback",
                 "runtime_contract", "known_static_findings", "open_physical_gates",
                 "flash_blockers", "tier", "physically_validated")


def finalise(body: Mapping) -> dict:
    """Return the manifest with ``physically_validated`` forced False and its self-hash."""
    doc = json.loads(json.dumps(dict(body), sort_keys=True))
    doc["schema"] = SCHEMA
    doc["physically_validated"] = False
    blockers = list(doc.get("flash_blockers") or [])
    if ALWAYS_BLOCKED not in blockers:
        blockers.insert(0, ALWAYS_BLOCKED)
    doc["flash_blockers"] = blockers
    doc.pop("manifest_sha256", None)
    missing = [k for k in REQUIRED_KEYS if k not in doc]
    if missing:
        raise ValueError(f"manifest lacks {missing}")
    doc["manifest_sha256"] = canonical_sha256(doc)
    return doc


def verify(doc: Mapping) -> list[str]:
    problems = []
    body = dict(doc)
    claimed = body.pop("manifest_sha256", None)
    if claimed != canonical_sha256(body):
        problems.append("manifest self-hash mismatch")
    if doc.get("physically_validated") is not False:
        problems.append("physically_validated must be false")
    if doc.get("schema") != SCHEMA:
        problems.append("unexpected schema")
    if ALWAYS_BLOCKED not in (doc.get("flash_blockers") or []):
        problems.append("flash_blockers lacks the offline blocker")
    for k in REQUIRED_KEYS:
        if k not in doc:
            problems.append(f"missing {k}")
    return problems


def dumps(doc: Mapping) -> str:
    return json.dumps(doc, sort_keys=True, indent=1) + "\n"
