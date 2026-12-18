"""Unified firmware adapter (docs/UNIFIED_ADAPTER.md): public API, offline only.

One forward build path for Colmi R02-type images: identify the container,
locate every site by structural signature (no hard-coded offsets), plan the
Health-default / temporary-Gesture recipe, build in memory, prove statically
(and via C's emulation runner), and emit only ``OFFLINE_PROVEN`` images. The
adapter REFUSES with a typed ``Refusal`` whenever a signature is missing,
ambiguous, below its margin, already patched or unsafe.

Safety limits: no module in this package imports ``bleak`` or ``whip.capture``;
nothing here connects to, reads from or flashes a ring; ``emit`` and every other
writer refuse ``firmware/``, ``data/`` and ``ios/`` by filesystem identity
(``paths``: case-insensitive volume and symlinks included), and only ``emit``
writes image bytes, only for an ``OFFLINE_PROVEN`` manifest.
``physically_validated`` is always false. The existing exact-SHA builders are
reachable only as oracles (``reproduce``). Nothing is known about an image the
adapter has not seen.
"""
from __future__ import annotations

from whip.fwadapter.contracts import Refusal, RefusalCode
from whip.fwadapter.identify import identify
from whip.fwadapter.locate import locate, locate_report
from whip.fwadapter.pipeline import (
    build, classify_fingerprint, emit, fingerprint_plan, materialise, plan, prove, reproduce,
)
from whip.fwadapter.plan import BuildPlan, BuildResult, Edit, VersionStamp
from whip.fwadapter.registry import Ledger

__all__ = [
    "identify", "locate", "locate_report", "plan", "build", "emit", "prove", "reproduce",
    "fingerprint_plan", "classify_fingerprint", "materialise",
    "VersionStamp", "Edit", "BuildPlan", "BuildResult", "Ledger", "Refusal", "RefusalCode",
]
