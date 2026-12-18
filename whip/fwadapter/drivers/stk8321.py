"""STK8321 sensor driver (phase 2, 4.4): the two part-specific gesture hooks.

Moved unchanged out of ``recipes.stk_core.stage`` (golden-pinned in content and
order by ``tests/data/fwadapter_split_golden.json``):

=================  =====================  =========================================
edit               site                   bytes
=================  =====================  =========================================
idle guard         ``idle_site`` 4 B      BL idle_guard (template export)
raw start          ``raw_start`` 8 B      ``movs r0,#4; strb r0,[mode]`` + BL accel_wake
=================  =====================  =========================================

The driver locates nothing of its own yet (``locate=None``); it consumes the
SiteMap symbols listed in ``consumes``. Part facts: STK8321 on I2C slave 0x1f,
chip-ID value 0x23 (CLAUDE.md "The ring"; ``signatures.CHIP_ID_STK8321``).
The hooks show what application code is asked to do; they do not show that the
STK8321 delivers fresh samples on a ring (physical gate).

Phase 2 (E2): the driver requires ``E-IDLE-HOLD`` (``whip.fwadapter.emu.idle_hold``)
for every profile whose features call these hooks: the idle state machine,
driven from ``idle_site`` to its return, must not take its low-power path while
raw mode is 4 and the link is connected, and must equal the base otherwise.
"""
from __future__ import annotations

from whip.fwadapter import helpers
from whip.fwadapter.drivers import SensorDriver
from whip.fwadapter.plan import Edit
from whip.fwadapter.signatures import CHIP_ID_STK8321

RAW_MODE_GESTURE = 4
PART = "STK8321"


def raw_start_prefix(layout: str) -> bytes:
    # movs r0,#4; strb r0,[r7] (layout A) or strb r0,[r7,#1] (layout B mode byte)
    return bytes([RAW_MODE_GESTURE, 0x20]) + (bytes.fromhex("3870") if layout == "A" else bytes.fromhex("7870"))


def hooks(ctx, exports):
    """The idle-guard and raw-start edits, in that order, as a ``StageOut``."""
    from whip.fwadapter.recipes import StageOut
    d, sm = ctx.data, ctx.sitemap
    out = StageOut()
    idle = sm.symbols["idle_site"]
    out.edits.append(Edit(idle, d[idle:idle + 4], helpers.call_hook(idle, exports["idle_guard"]), "hook",
                          "idle_site", "hold the STK awake while mode 4 and connected"))
    out.bl_targets[idle] = (exports["idle_guard"], "idle_guard", "bl")
    rs = sm.symbols["raw_start"]
    wake = sm.symbols["accel_wake"]
    out.edits.append(Edit(rs, d[rs:rs + 8], raw_start_prefix(sm.layout) + helpers.call_hook(rs + 4, wake),
                          "hook", "raw_start", "store mode 4 before requesting the accelerometer wake"))
    out.bl_targets[rs + 4] = (wake, "accel_wake", "bl")
    return out


DRIVER = SensorDriver(
    part=PART, chip_id=CHIP_ID_STK8321, bus="I2C 0x1f", status="ported",
    evidence="CLAUDE.md 'The ring' (STK8321, I2C0 slave 0x1f, INT P2_6); chip-ID value 0x23 "
             "(signatures.CHIP_ID_STK8321, attested by attest.parse_chip_id)",
    locate=None, hooks=hooks,
    templates={"A": "stk_compact_a", "B": "stk_gesture_b"},
    default_profile="stk_core", emu_proofs=("E-IDLE-HOLD",), runtime={"motion_hold": True},   # d507-candidate-01
    dead_branch_role="x48",
    consumes=("idle_site", "raw_start", "accel_wake", "accel_driver_base_ram", "chip_selector"),
)
