"""Oracle tier: the twelve pinned rows wrapping the existing exact-SHA builders.

Compared in memory only (tier REPRODUCTION_ONLY); nothing here writes a file.
These builders contain hard-coded offsets, so they are reachable ONLY through
``reproduce``/``reproduce_digest`` and tests, never from a forward build.
``fwrt12col_unified.build()`` (which defaults to revoked V4) is never called.

Rows whose pinned output is revoked (RT12COL V3, V4-LP2, V5-LP1) are reproduced
by digest only: ``reproduce`` refuses ``DENY_REVOKED`` rather than return their
bytes. The revoked RT02CR unified V1 is not a row and is never constructed.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable

from whip.fwadapter.contracts import PAYLOAD_START, REVOKED_SHA256, Refusal, RefusalCode
from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256

R = RefusalCode


@dataclass(frozen=True)
class OracleRow:
    row_id: str
    base_row: str
    builder: str              # "module:function"
    pin: str                  # pinned SHA-256, or the builder-module attribute holding it
    archive: str | None       # firmware/ file name listed in SHA256SUMS, if any
    recipe: str | None = None       # adapter recipe that must agree (tier agreement)
    placement: str | None = None


ROWS: tuple[OracleRow, ...] = (
    OracleRow("rt02cr/compact-fee7", "rt02cr/25hz", "whip.fwoptical_unified:build",
              "7e2b3e2e61906031f5b79262ca39022fc34518ab421f814a586f9e49f8691243", None,
              "stk_core", "fee7-db"),
    OracleRow("rt02cr/optical-off-v2", "rt02cr/25hz", "whip.fwoptical:build",
              "0d18a0fa860d58ab8f984b5f542f45dac105241f47bf1c2af41321eb0431e14c",
              "rt02cr-25hz-optical-off-v2-experimental.bin"),
    OracleRow("rt12col/v1", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v1",
              "LEGACY_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v1-experimental.bin",
              "rt12col_v1", "x48-branch"),
    OracleRow("rt12col/v2", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v2",
              "V2_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v2-experimental.bin"),
    OracleRow("rt12col/v3", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v3",
              "V3_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v3-experimental.bin"),
    OracleRow("rt12col/v4-lp2", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_lp2",
              "LP2_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v4-lp2-experimental.bin"),
    OracleRow("rt12col/v5-lp1", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_lp1",
              "LP1_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v5-lp1-experimental.bin"),
    OracleRow("rt12col/v6", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v6",
              "V6_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v6-sleep-fix-experimental.bin"),
    OracleRow("rt12col/v7", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v7",
              "V7_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v7-100hz-comparison-experimental.bin"),
    OracleRow("rt12col/v8", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v8_hid",
              "V8_HID_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v8-hid-experimental.bin"),
    OracleRow("rt12col/v9", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v9_hid",
              "V9_HID_CANDIDATE_SHA256", "rt12col-25hz-health-default-gesture-v9-hid-experimental.bin"),
    OracleRow("rt12col/v10", "rt12col/stock-1.00.00", "whip.fwrt12col_unified:build_v10_hid",
              "V10_HID_CANDIDATE_SHA256",
              "rt12col-25hz-health-default-gesture-v10-hid-keyboard-primary-experimental.bin"),
)
ROW_IDS = tuple(r.row_id for r in ROWS)
FORBIDDEN_BUILDERS = frozenset({"whip.fwrt12col_unified:build"})


def row(row_id: str) -> OracleRow:
    for r in ROWS:
        if r.row_id == row_id:
            return r
    raise Refusal(R.RECIPE_NONE, "reproduce", {"row": row_id, "reason": "unknown oracle row"})


def _builder(spec: str) -> Callable[[bytes], bytes]:
    if spec in FORBIDDEN_BUILDERS:
        raise Refusal(R.RECIPE_NONE, "reproduce", {"builder": spec, "reason": "defaults to revoked V4"})
    mod_name, fn = spec.split(":")
    import importlib
    return getattr(importlib.import_module(mod_name), fn)


def pinned_sha256(r: OracleRow) -> str:
    """The pinned digest: a literal hash, or read from the builder module."""
    if len(r.pin) == 64 and all(ch in "0123456789abcdef" for ch in r.pin):
        return r.pin
    import whip.fwrt12col_unified as m
    return getattr(m, r.pin)


def _run(r: OracleRow, base: bytes) -> bytes:
    return _builder(r.builder)(base)


def reproduce_digest(row_id: str, base: bytes) -> str:
    """SHA-256 of the oracle output, computed in memory (bytes discarded)."""
    return hashlib.sha256(_run(row(row_id), base)).hexdigest()


def reproduce(row_id: str, base: bytes) -> bytes:
    """Oracle bytes in memory. Refuses rows whose output is revoked."""
    r = row(row_id)
    out = _run(r, base)
    digest = hashlib.sha256(out).hexdigest()
    payload = hashlib.sha256(out[PAYLOAD_START:]).hexdigest()
    if digest in REVOKED_SHA256 or payload in REVOKED_PAYLOAD_SHA256:
        raise Refusal(R.DENY_REVOKED, "reproduce", {"row": row_id, "sha256": digest},
                      not_done="the revoked bytes were hashed in memory and discarded")
    return out


def for_recipe(base_sha256_row: str | None, recipe: str, placement: str) -> OracleRow | None:
    """The oracle row that must agree with a portable build, if one exists."""
    for r in ROWS:
        if r.base_row == base_sha256_row and r.recipe == recipe and r.placement == placement:
            return r
    return None
