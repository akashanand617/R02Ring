"""D507 lineage as features (docs/UNIFIED_ADAPTER_PHASE2.md 5, 7.2): views of ``rate25``.

The D507 proof-of-concept ring (factory ``RT02CR_3.12.01_260428``, application
partition read twice over CD01 on 2026-10-10) has two archived derived images,
built by ``whip.fwrt02cr_d507`` with hard-coded offsets:

* ``3.12.91`` (``hz25_ota``): raw producer period immediate #125 -> #4;
* ``3.12.92`` (``accel_only_ota``): that, plus the A1 subtype 1, 2 and 5 raw
  notify calls replaced by ``nop``; only the subtype-3 (accel) call stays.

Here both are expressed ONCE, family-neutrally, as role-filtered views of the
reviewed ``rate25`` stage (no edit logic is written twice):

=====================  =============================================  ==================
feature                rate25 roles kept                               extra precondition
=====================  =============================================  ==================
``raw_rate_25hz``      ``raw_timer_imm``                               none
``accel_only_notify``  ``notify_call_1``, ``notify_call_2``,           exactly one subtype-3
                       ``notify_call_5``                               ``bl``; every dropped call
                                                                      targets the same function
=====================  =============================================  ==================

Both conflict with ``rate25`` (their edits are a subset of its edits). The
removed-call liveness check is the existing P7 rule. Profiles ``d507_rate`` and
``d507_accel`` are REPRODUCTION_ONLY with a fixed release stamp (``3.12.91_`` /
``3.12.92_``); the feature-path reproductions must equal the SHA256SUMS pins
AND the ``whip.fwrt02cr_d507`` oracle builders on the archived partition.

What this does NOT show: that 25 Hz is delivered on this ring without the host
``3B`` hold (``whip/ring_profile.py``: 3.12.91 froze when still without it), or
anything else physical. No offsets live in this module (rule L1); the
oracle-builder wrappers read the archived partition by repository path only.
"""
from __future__ import annotations

import hashlib

from whip.fwadapter import thumb
from whip.fwadapter.contracts import Refusal, RefusalCode
from whip.fwadapter.features import Feature
from whip.fwadapter.plan import VersionStamp
from whip.fwadapter.recipes import REPO_ROOT, RUNTIME_RATE, RUNTIME_STK, FeatureReproduction, Recipe, StageOut
from whip.fwadapter.recipes import rate25
from whip.fwadapter.signatures import CHIP_ID_STK8321

R = RefusalCode

RAW_RATE_ROLES = ("raw_timer_imm",)
CONN_PARAM_ROLES = ("conn_param_call",)
ACCEL_ONLY_ROLES = tuple(f"notify_call_{s}" for s in rate25.SUPPRESSED_SUBTYPES)
KEPT_SUBTYPE = 3

# Archived inputs of the reproductions (read-only).
RESTORE_FILE = "firmware/rt02cr-d507-stock-3.12.01-restore.bin"
RESTORE_SHA256 = "e68515bf4f010bb7b6a386f8ce78fd9f315a33a8dc6f1cd22f6ba109e8cdd38b"
PARTITION_FILE = "firmware/research/2026-10-10/rt02cr-d507-read/rt02cr-installed-partition.bin"
RATE_PIN = "98e7d0485e4494040a9dd2e9ff14931fefd6bbf6ab270f25b451546d3ccd5dc6"
ACCEL_PIN = "eb7a540d94cd01a2bab454a199ab6b1d5292be8fff5787ece1c8a43ef3c7232c"
RATE_STAMP = VersionStamp(date=None, wrapper=True, release="3.12.91_")
ACCEL_STAMP = VersionStamp(date=None, wrapper=True, release="3.12.92_")


def _view(ctx, roles: tuple[str, ...]) -> StageOut:
    """The reviewed ``rate25`` stage, keeping only the edits whose role is in ``roles``."""
    full = rate25.stage(ctx)
    out = StageOut()
    out.edits = [e for e in full.edits if e.role in roles]
    keep = {e.offset for e in out.edits}
    out.bl_targets = {k: v for k, v in full.bl_targets.items() if k in keep}
    return out


def raw_rate_stage(ctx) -> StageOut:
    out = _view(ctx, RAW_RATE_ROLES)
    if out.edits:
        out.notes.append("raw immediate also sets PPG raw-arm periods sharing the A1 tail")
    return out


def accel_only_stage(ctx) -> StageOut:
    """Drop the A1 subtype 1/2/5 raw notify calls; subtype 3 (accel) must stay a ``bl``.

    Preconditions (``FORM_UNKNOWN`` at P6): exactly one located notify call has
    subtype 3 and kind ``bl``; every call this stage removes targets the same
    function as that subtype-3 call (so only notifications of one sender are
    removed, never a call into anything else).
    """
    d, sm = ctx.data, ctx.sitemap
    kept = [(slot, sub, kind) for slot, sub, kind in sm.notify_calls if sub == KEPT_SUBTYPE]
    if len(kept) != 1 or kept[0][2] != "bl":
        raise Refusal(R.FORM_UNKNOWN, "P6", {"feature": "accel_only_notify",
                                             "reason": "need exactly one subtype-3 notify call of kind bl",
                                             "subtype3": [(hex(s), k) for s, _, k in kept]})
    target = thumb.bl_target(d, kept[0][0])
    out = _view(ctx, ACCEL_ONLY_ROLES)
    for e in out.edits:
        if thumb.bl_target(d, e.offset) != target:
            raise Refusal(R.FORM_UNKNOWN, "P6", {"feature": "accel_only_notify", "role": e.role,
                                                 "reason": "a dropped notify call targets another function"})
    return out


def no_conn_param_stage(ctx) -> StageOut:
    """``rate25``'s ``nop`` of the connection-parameter request call, and nothing else.

    On D507 3.12.01 the call (``0x93f4`` -> ``0x159fc``) sends a connection
    update through the stack gateway and restarts a 5 s timer that repeats it.
    D507 3.12.92 streamed ~24 Hz then ~15 Hz from ~20 s, in pairs ~120 ms apart
    (data/raw/d507-392-*.jsonl, 2026-12-17); the upstream 25 Hz lineage removes
    this call and held 25.00 Hz. Removing it on D507 is unmeasured.
    """
    return _view(ctx, CONN_PARAM_ROLES)


FEATURES = (
    Feature(name="no_conn_param_request",
            summary="the ring stops requesting connection-parameter updates (rate25's conn_param_call nop only)",
            stage=no_conn_param_stage, requires_symbols=frozenset({"conn_param_call"}),
            conflicts=frozenset({"rate25"}), ran_on=rate25.RAN_ON),
    Feature(name="raw_rate_25hz",
            summary="raw motion producer period immediate 4 (25 Hz measured on the 3.12.00/07 lineage; "
                    "25.1 Hz on D507 3.12.91 with the host 3B hold, whip/ring_profile.py); nothing else",
            stage=raw_rate_stage, requires_symbols=frozenset({"raw_timer_imm"}),
            runtime={"rate_hz": 25}, conflicts=frozenset({"rate25"})),
    Feature(name="accel_only_notify",
            summary="raw stream carries A1 subtype 3 (accel) only: subtype 1/2/5 notify calls removed",
            stage=accel_only_stage, conflicts=frozenset({"rate25"})),
)

PROFILES = (
    Recipe("d507_rate", ("raw_rate_25hz",), "rate25", False, True,
           frozenset({CHIP_ID_STK8321}), frozenset({"A", "B"}), RUNTIME_RATE,
           features=("raw_rate_25hz",), stamp=RATE_STAMP),
    Recipe("d507_accel", ("raw_rate_25hz", "accel_only_notify"), "rate25", False, True,
           frozenset({CHIP_ID_STK8321}), frozenset({"A", "B"}), RUNTIME_RATE,
           features=("raw_rate_25hz", "accel_only_notify"), stamp=ACCEL_STAMP),
    # The Health-default / temporary-Gesture build carrying ONLY rate edits that
    # already ran on the D507 body (3.12.92's four), not rate25's queue-retry,
    # connection-parameter and maintenance edits (rate25.RAN_ON).
    Recipe("d507_gesture_lean", ("raw_rate_25hz", "accel_only_notify", "stk_core"), "stk_core", True, False,
           frozenset({CHIP_ID_STK8321}), frozenset({"A", "B"}), RUNTIME_STK,
           features=("raw_rate_25hz", "accel_only_notify", "gesture_core")),
    # Lean plus the connection-parameter nop: the one never-ran edit the D507
    # baseline points at. Still no queue-retry or maintenance edits.
    Recipe("d507_gesture_conn", ("raw_rate_25hz", "accel_only_notify", "no_conn_param_request", "stk_core"),
           "stk_core", True, False, frozenset({CHIP_ID_STK8321}), frozenset({"A", "B"}), RUNTIME_STK,
           features=("raw_rate_25hz", "accel_only_notify", "no_conn_param_request", "gesture_core")),
)


# ------------------------------------------------------ oracle builders --
def _archived_partition(base: bytes) -> bytes:
    """The twice-read D507 partition, checked to be exactly what ``base`` wraps."""
    from whip import fwrt02cr_d507 as oracle
    if hashlib.sha256(base).hexdigest() != RESTORE_SHA256:
        raise Refusal(R.DIGEST_DRIFT, "reproduce", {"reason": "base is not the D507 3.12.01 restore image"})
    part = (REPO_ROOT / PARTITION_FILE).read_bytes()
    if oracle.stock_ota(part) != base:
        raise Refusal(R.DIGEST_DRIFT, "reproduce", {"reason": "stock_ota(archived partition) differs from the base"})
    return part


def oracle_rate(base: bytes) -> bytes:
    """``whip.fwrt02cr_d507.hz25_ota`` of the partition the restore image wraps."""
    from whip import fwrt02cr_d507 as oracle
    return oracle.hz25_ota(_archived_partition(base))


def oracle_accel(base: bytes) -> bytes:
    """``whip.fwrt02cr_d507.accel_only_ota`` of the partition the restore image wraps."""
    from whip import fwrt02cr_d507 as oracle
    return oracle.accel_only_ota(_archived_partition(base))


REPRODUCTIONS = (
    FeatureReproduction(
        row_id="rt02cr/d507-25hz-3.12.91", base_file=RESTORE_FILE, base_sha256=RESTORE_SHA256,
        profile="d507_rate", chip_id=CHIP_ID_STK8321, placement="x48-branch",
        pin=RATE_PIN, pin_source="firmware/SHA256SUMS",
        oracle_builder="whip.fwadapter.recipes.rt02cr_d507:oracle_rate"),
    FeatureReproduction(
        row_id="rt02cr/d507-accel-3.12.92", base_file=RESTORE_FILE, base_sha256=RESTORE_SHA256,
        profile="d507_accel", chip_id=CHIP_ID_STK8321, placement="x48-branch",
        pin=ACCEL_PIN, pin_source="firmware/SHA256SUMS",
        oracle_builder="whip.fwadapter.recipes.rt02cr_d507:oracle_accel"),
)
