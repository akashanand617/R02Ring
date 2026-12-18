"""Families, content-hash ledger, deny-lists and the oracle row table.

Offline data only. The ledger (``ledger.json``) holds hashes, never offsets.
Rows are keyed by payload SHA-256 (a partition dump and an OTA file of one build
share it) with the whole-file SHA-256 as a second key. Nothing here registers an
image automatically: only a human edit of ``ledger.json`` sets ``reviewed_by``,
and a forward build on an unreviewed base is capped at ``ANALYSIS_ONLY``.

Deny-lists: ``REVOKED_SHA256`` (contract) blocks analysis and output.
``DO_NOT_FLASH`` blocks tier ``OFFLINE_PROVEN`` for an output hash.
"""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from whip.fwadapter.contracts import REVOKED_SHA256

LEDGER_PATH = Path(__file__).with_name("ledger.json")


@dataclass(frozen=True)
class FamilyInfo:
    name: str
    hardware: str
    dis_prefix: str
    warnings: tuple[str, ...]


FAMILIES: Mapping[str, FamilyInfo] = {
    "RT02CR_V3.1": FamilyInfo(
        "rt02cr", "RT02CR_V3.1", "RT02CR_",
        ("no non-BLE recovery route is known for RT02CR_V3.1",),
    ),
    "RT12COL_V1.0": FamilyInfo(
        "rt12col", "RT12COL_V1.0", "RT12COL_",
        ("RT12COL rollback restores the application only",),
    ),
}

# Payload SHA-256 (bytes 0x450..EOF) of every revoked image. The file hashes are
# in contracts.REVOKED_SHA256; these catch the same payload under a different
# wrapper string or nested-header state (e.g. a partition dump of a ring that
# holds it, re-wrapped with the ring's DIS string). Revoked images are never
# ledger rows: I0 refuses them before any lookup. Adding a constant needs no
# read of the revoked file at runtime; a test re-derives each payload hash by
# hashing only.
REVOKED_PAYLOAD_SHA256 = frozenset({
    "15a5bf85d999f1067f99b093c2b79cbd3cfa94d6cac4d56468ed9f98a130205c",  # RT02CR unified V1 (b1070bed...)
    "a8b28eed03309439eb26180f997f0d15803f1a1741aa530d23bed815ff861e23",  # RT12COL V3
    "8b776d23a4a34093c170d3d60e64d80120d95996719b467c73344ac5a26d626e",  # RT12COL V4-LP2
    "99f11a6ef85c000b714f199a9d7df700c0cd37f5e17e83064857ace6dd2c99b7",  # RT12COL V5-LP1
})

# Output hashes that may never reach OFFLINE_PROVEN (design 6.3).
DO_NOT_FLASH = frozenset({
    "27fdfa741407da90def1a1124f8f551503d519d8ef730d30e61fa195476339ef",  # RT12COL V9
    "7e04ae9973341233d2dbbe06fc6eb4c228aab625b1c3687462416edbe7d21ce2",  # RT12COL V10
    "7e2b3e2e61906031f5b79262ca39022fc34518ab421f814a586f9e49f8691243",  # compact FEE7 candidate (never booted)
    # optical-off V1: 47 payload bytes changed vs the 25 Hz base (superseded,
    # never flashed). NOT the one-halfword ``--no-optical`` build: that build
    # is not archived and its hash is not derived here (safety-gates-r2).
    "f862e5bb1b65ff43d6133524d20fd82bcbc072bd8a1245a9927367993a213f27",
})

# DIS firmware identities a forward stamp may never take, by family
# (safety-gates-r2-stamp): revoked builds can never be ledger rows, so the
# ledger-based "impersonates a known image" check cannot see them, and
# strings the app or ``whip/flashing.py`` recognises without a ledger row.
RESERVED_DIS: Mapping[str, Mapping[str, str]] = {
    "rt12col": {
        "RT12COL_1.00.03_260927": "revoked RT12COL V3 (recognised by the iOS app)",
        "RT12COL_1.00.04_260927": "revoked RT12COL V4-LP2",
        "RT12COL_1.00.05_260927": "revoked RT12COL V5-LP1",
    },
    "rt02cr": {
        "RT02CR_3.12.00_251205": "recognised by whip/flashing.py as a gesture image; no ledger row",
        # Phase 2 (E2, F2-7): ``RT02CR_3.12.92_260428`` was listed here as
        # "vendor stock" of the D507 ring. It is this repository's accel-only
        # build of factory 3.12.01 (``whip.fwrt02cr_d507.ACCEL_ONLY_VERSION``)
        # and is now ledger row ``rt02cr/d507-accel-3.12.92``; the ledger's
        # "impersonates a known image" refusal blocks forward stamps to it
        # (safety-gates-r3-02 still holds, through the ledger).
    },
}


# Rollback container variants onboarding deliberately does NOT write, by
# session authentication tier (acquisition-safety-r1-03, -r2-02): a dual-read
# session's normalised container carries a fresh 'ready' SHA computed over
# bytes two equal reads cannot authenticate. A manifest may never pin one.
ROLLBACK_WITHHELD = frozenset({("normalised", "dual-read")})


def rollback_withheld(variant: str | None, auth: str | None) -> bool:
    return (variant, auth) in ROLLBACK_WITHHELD


def family_for_hardware(hardware: str) -> FamilyInfo | None:
    return FAMILIES.get(hardware)


class Ledger:
    """Content-hash ledger. Immutable; ``without``/``with_rows`` return copies."""

    def __init__(self, rows: list[Mapping], *, source_sha256: str, extra_denied: frozenset[str] = frozenset()):
        self._rows = [dict(r) for r in rows]
        self.source_sha256 = source_sha256
        self._denied = frozenset(REVOKED_SHA256) | REVOKED_PAYLOAD_SHA256 | extra_denied
        by_payload: dict[str, dict] = {}
        by_file: dict[str, dict] = {}
        for row in self._rows:
            for key, index in (("payload_sha256", by_payload), ("file_sha256", by_file)):
                value = row.get(key)
                if value is None:
                    continue
                if value in index:
                    raise ValueError(f"duplicate ledger {key} {value}")
                if value in REVOKED_SHA256 or value in REVOKED_PAYLOAD_SHA256:
                    raise ValueError(f"ledger row {row.get('id')} uses a revoked hash")
                index[value] = row
        self._by_payload, self._by_file = by_payload, by_file

    @classmethod
    def load_default(cls) -> "Ledger":
        raw = LEDGER_PATH.read_bytes()
        doc = json.loads(raw)
        if doc.get("schema") != "whip.fwadapter.ledger.v1":
            raise ValueError("unexpected ledger schema")
        return cls(doc["rows"], source_sha256=hashlib.sha256(raw).hexdigest())

    @property
    def rows(self) -> tuple[Mapping, ...]:
        return tuple(copy.deepcopy(self._rows))

    def lookup(self, *, file_sha256: str, payload_sha256: str) -> Mapping | None:
        row = self._by_payload.get(payload_sha256)
        if row is None:
            row = self._by_file.get(file_sha256)
        return copy.deepcopy(row) if row is not None else None

    def row(self, row_id: str) -> Mapping | None:
        for r in self._rows:
            if r.get("id") == row_id:
                return copy.deepcopy(r)
        return None

    def without(self, *shas: str) -> "Ledger":
        """Copy without rows matching any given file or payload hash (stand-in masking)."""
        drop = set(shas)
        rows = [r for r in self._rows
                if r.get("file_sha256") not in drop and r.get("payload_sha256") not in drop]
        return Ledger(rows, source_sha256=self.source_sha256 + ":without", extra_denied=self._denied - REVOKED_SHA256)

    def with_rows(self, *rows: Mapping) -> "Ledger":
        """Test-only registration; returns a copy, never touches ledger.json."""
        return Ledger(self._rows + [dict(r) for r in rows],
                      source_sha256=self.source_sha256 + ":with_rows",
                      extra_denied=self._denied - REVOKED_SHA256)

    def with_denied(self, *shas: str) -> "Ledger":
        """Copy with extra denied hashes (mutation self-test D6)."""
        return Ledger(self._rows, source_sha256=self.source_sha256 + ":with_denied",
                      extra_denied=(self._denied - REVOKED_SHA256) | frozenset(shas))

    def is_denied(self, sha256: str) -> bool:
        return sha256 in self._denied

    @staticmethod
    def is_reviewed(row: Mapping | None) -> bool:
        return bool(row) and bool(row.get("reviewed_by"))
