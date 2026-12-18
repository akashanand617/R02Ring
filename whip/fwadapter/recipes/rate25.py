"""``rate25``: the five low-latency edits shared by both families (design 6.7).

Located sites only. Each edit is emitted only where the site is still in its
vendor form; sites already in upstream form produce no edit (the 25 Hz base
therefore yields an empty stage). The raw immediate also sets the PPG raw-arm
periods that share the tail.

Physical provenance (``RAN_ON``; phase-2 review d507-candidate-02/04): on
vendor bases this stage emits edits only where a site is still in vendor form.
The full edit set ran on RT12COL V1..V7 (built from rt12col/stock-1.00.00);
the 3.12.07/3.12.00 lineage images already carry the upstream forms, so the
stage emits nothing there. On the D507 factory 3.12.01 body only four roles
ran on a ring: ``raw_timer_imm`` (3.12.91 and 3.12.92) and
``notify_call_1/2/5`` (3.12.92). The UART and DFU-service notify-queue retry
bytes (20 -> 2), the connection-parameter-request NOP and the maintenance
period literal (60000 -> 600000) never ran on that body, and nothing of this
stage has run on stock 3.12.02 code; a plan emitting them there is capped at
ANALYSIS_ONLY with a named tier reason.
"""
from __future__ import annotations

from whip.fwadapter import thumb
from whip.fwadapter.plan import Edit
from whip.fwadapter.recipes import StageOut

RAW_PERIOD_IMM = 4               # delivered 25 Hz (N x 10 ms measured on one lineage)
RETRY_LIMIT = 2
RETRY_DELAY_ARG = 2
MAINTENANCE_MS = 600_000
SUPPRESSED_SUBTYPES = (1, 2, 5)
# The four located queue bytes (boot-services-r2-04), in located order:
# block A drains the UART notify queue, block B the DFU-service queue of
# 0xBC-framed packets (sent by the DFU notify sender). In each block the first
# byte is the retry LIMIT compare and the second the r0 argument of the ROM call
# after the limit (a delay argument, not a limit). DFU command replies (START..
# END) bypass that queue and are not affected.
QUEUE_ROLES = (
    ("queue_retry_uart_limit", "UART notify queue retry limit"),
    ("queue_retry_uart_delay", "UART notify queue: r0 argument of the ROM call after the limit"),
    ("queue_retry_dfu_limit", "DFU-service 0xBC notification queue retry limit"),
    ("queue_retry_dfu_delay", "DFU-service 0xBC notification queue: r0 argument of the ROM call after the limit"),
)
CLOSED_SETS = {"raw_timer_imm": {RAW_PERIOD_IMM}, "queue_retry_limit": {RETRY_LIMIT},
               "queue_retry_delay": {RETRY_DELAY_ARG}, "maintenance_literal": {MAINTENANCE_MS}}
DFU_QUEUE_NOTE = ("rate25 on a vendor base changes the DFU-service 0xBC notification queue's retry limit and the "
                  "r0 argument after it (20 -> 2), not only the UART queue; DFU command replies bypass that queue")


def closed_set_key(role: str) -> str:
    """CLOSED_SETS key of an edit role (queue roles by limit/delay kind)."""
    if role.startswith("queue_retry"):
        return "queue_retry_limit" if role.endswith("_limit") else "queue_retry_delay"
    return role


def stage(ctx) -> StageOut:
    d, sm = ctx.data, ctx.sitemap
    out = StageOut()
    for slot, sub, kind in sm.notify_calls:
        if sub in SUPPRESSED_SUBTYPES and kind == "bl":
            out.edits.append(Edit(slot, d[slot:slot + 4], thumb.NOP2, "nop", f"notify_call_{sub}",
                                  f"suppress A1 subtype {sub} notification"))
    queue_changed = False
    for (role, reason), off in zip(QUEUE_ROLES, sm.queue_retry_limits):
        want = RETRY_LIMIT if role.endswith("_limit") else RETRY_DELAY_ARG
        if d[off] != want:
            out.edits.append(Edit(off, d[off:off + 1], bytes([want]), "imm", role, reason))
            queue_changed |= "_dfu_" in role
    if queue_changed:
        out.notes.append(DFU_QUEUE_NOTE)
    conn = sm.symbols["conn_param_call"]
    if d[conn:conn + 4] != thumb.NOP2:
        out.edits.append(Edit(conn, d[conn:conn + 4], thumb.NOP2, "nop", "conn_param_call",
                              "skip the connection-parameter request"))
    lit = sm.symbols["maintenance_literal"]
    if int.from_bytes(d[lit:lit + 4], "little") != MAINTENANCE_MS:
        out.edits.append(Edit(lit, d[lit:lit + 4], MAINTENANCE_MS.to_bytes(4, "little"), "literal",
                              "maintenance_literal", "maintenance timer period"))
    imm = sm.symbols["raw_timer_imm"]
    if d[imm] != RAW_PERIOD_IMM:
        out.edits.append(Edit(imm, d[imm:imm + 1], bytes([RAW_PERIOD_IMM]), "imm", "raw_timer_imm",
                              "raw producer period immediate (25 Hz)"))
    out.notes.append("raw immediate also sets PPG raw-arm periods sharing the A1 tail")
    return out


# ------------------------------------------------- phase-2 declarations --
# Discovered by ``whip.fwadapter.features``; the stage above is unchanged.
from whip.fwadapter.features import Feature  # noqa: E402
from whip.fwadapter.recipes import RUNTIME_RATE, Recipe  # noqa: E402
from whip.fwadapter.signatures import CHIP_ID_LIS2DW12, CHIP_ID_STK8321  # noqa: E402

_ALL_ROLES = ("raw_timer_imm", "notify_call_1", "notify_call_2", "notify_call_5", "conn_param_call",
              "maintenance_literal") + tuple(r for r, _ in QUEUE_ROLES)
_RT12COL_STOCK = "rt12col/stock-1.00.00"          # RT12COL V1..V7 ran the full set
_D507_STOCK = "rt02cr/d507-stock-3.12.01"         # D507 3.12.91 / 3.12.92 ran these four only
RAN_ON = {role: frozenset({_RT12COL_STOCK} | ({_D507_STOCK} if role in
                                              ("raw_timer_imm", "notify_call_1", "notify_call_2",
                                               "notify_call_5") else set()))
          for role in _ALL_ROLES}

FEATURES = (
    Feature(name="rate25",
            summary="25 Hz raw motion stream: raw period immediate 4, A1 subtypes 1/2/5 suppressed, "
                    "queue retries 2, no connection-parameter request, 600 s maintenance period",
            stage=stage,
            requires_symbols=frozenset({"conn_param_call", "maintenance_literal", "raw_timer_imm"}),
            runtime={"rate_hz": 25}, ran_on=RAN_ON),
)

PROFILES = (
    Recipe("rate25", ("rate25",), "rate25", False, False,
           frozenset({CHIP_ID_STK8321, CHIP_ID_LIS2DW12}), frozenset({"A", "B"}), RUNTIME_RATE,
           features=("rate25",)),
)
