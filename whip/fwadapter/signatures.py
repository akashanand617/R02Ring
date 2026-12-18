"""Declarative signature catalogue for the unified adapter (design 6.5).

Data only. Every signature is a token string compiled by ``sigdsl.compile`` from
ONE fixed masking table; no signature carries a hand-typed mask and no entry
here carries a file offset. Offsets for the three known code maps live only in
``tests/data/fwadapter_golden.json`` (rule L1).

Kinds:

* ``ANCHORS`` are searched over the whole payload (rule E1) and accepted only
  with exactly ``expect`` hits and the pinned decoy margin (rule E2).
* ``SHAPES`` are never searched globally; ``locate`` evaluates them only inside
  a window derived from an anchor (raw timer, queue retry block A, optical
  return tail, notify slots).
* ``PATCHED_FORMS`` are known edited forms of an anchor or derived site. When
  the vendor/upstream form is absent and a patched form is present, the role
  refuses ``ALREADY_PATCHED`` instead of ``SIG_MISSING`` (rule E6).
* ``CALLEE_SIGNATURES`` validate a decoded BL target (``TARGET_SIG``): a masked
  BL alone cannot see retargeting.

The signatures were derived from the stock 3.12.02, 3.12.07-lineage and
RT12COL 1.00.00 images. Matching on three maps of one codebase does not bound a
fourth image; an unseen image may refuse, which is the intended outcome.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Anchor:
    text: str
    expect: int = 1
    align: int = 2


# --------------------------------------------------------------- anchors ----
ANCHORS: dict[str, Anchor] = {
    # Service setup: server_init(5) then five service add calls (52 bytes).
    "service_setup": Anchor(
        "10b50520 <bl> ..48 <bl> ..4c a41f 2070 ..48 <bl> 6070 ..48 <bl> "
        "a070 ..48 <bl> e070 ..48 <bl> 2071"),
    # DFU reassembly timer: the immediate (never patched) is at +6.
    "dfu_timer": Anchor("2078 c007 ..d1 7d21 c900 e01c <bl>"),
    # UART receive prelude (runs before every command except 0x43/0x48).
    "rx_prelude": Anchor(
        "10b5 <bl> 0028 09d0 0228 01d0 0328 05d1 fff7e3ff 0021 0846 <bl> "
        "..49 0120 491e 0870 10bd"),
    # CD handler prologue through the op-1 dispatch (cd216a461170 at +12).
    "cd_handler": Anchor(
        "1fb5 0021 0091 0191 0291 0391 cd21 6a46 1170 0279 c378 1102 1943 "
        "49ba 0b04 4179 8278 0902 0b43 8179 0b43 4178 0129 ..d0 0229"),
    # Legacy-command gate in front of the fast UART dispatcher.
    "legacy_gate": Anchor("..4a 1278 012a 02d0 1029 00d1 ..e6 7047"),
    # A1 handler entry; ``..4f`` at +20 loads the raw-state base + 0x20.
    "a1_handler": Anchor(
        "f0b589b0 0026 0546 0096 0196 0296 0396 <bl> ..4f ff21 203f 0028 "
        "..d1 6878 ..4c"),
    # Raw producer (timer callback) entry, exact.
    "producer": Anchor("f0b589b000206c4620700190029003900490a1202071"),
    # Raw optical arm inside the hub-side sensor-enable function.
    "optical_arm": Anchor("c821 402c ..d0 0120 c002 8442 ..d1 ..48"),
    # VC30F control (register 0x7b) with only its final BL masked.
    "chip_control": Anchor(
        "08b500216a461170002805d0012805d0022805d0012008bd117003e05a2000e0"
        "a5201070012269467b20 <bl> 08bd"),
    # Idle-request consumer ``ldrb r0,[r4,#6]; cmp r0,#0`` at +2.
    "idle": Anchor("f8bd a079 0028 ..d0 <bl> <bl> 0028 ..d0"),
    # Accelerometer wake request.
    "accel_wake": Anchor(
        "70b5 ..4c 2078 0028 03d1 <bl> 0028 06d0 ..4c 0125 3034 a078 0028 "
        "..d0 ..e0 6079 0a28 ..d2"),
    # Chip-ID selector: beq 0x23 (STK8321), 0x44 (LIS2DW12), 0x48; b return.
    "chip_selector": Anchor("232821d0442824d048283fd0ade0"),
    # Disconnect handler: link state stored, then BL to the cleanup at +8.
    "disc_hook": Anchor("1421 7976 b876 7874 <bl> 2046 ff38 1438"),
    # UART notify queue retry block B (limits at +6 and +10).
    "queue_retry_b": Anchor("0128 ..d0 7078 ..28 ..d2 ..20 <bl> 7078 401c 7070"),
    # Connection-parameter request prefix; the call slot is at +40.
    "conn_param": Anchor(
        "feb5 ..4c ff23 6068 f533 c278 ..4d 5100 891e 8eb2 8178 0296 4f00 "
        "bf1e bfb2 0197 0093 0378 ..48 807c"),
    # Maintenance timer function; ``ldr r0`` at +24 loads the period literal.
    "maintenance": Anchor(
        "10b5 ..4c 607a 0028 ..d0 1e28 ..d9 0120 6072 <bl> 627a ..48 0023 "
        "4243 ..49 ..48 <bl> 10bd"),
    # Mode-4 lease tail: body at +6 (BL to a ``bx lr`` stub), epilogue at +16.
    "lease": Anchor("0028 ..d0 ..e0 ff21 f531 6420 <bl> 09b0 f0bd"),
    # HID senders (each ends in a BL to the GATT notify wrapper).
    "hid_mouse_sender": Anchor(
        "1fb5 ..4c 2478 002c 14d0 6c46 2072 6172 0812 a072 e272 1012 2073 "
        "6373 0121 0620 0191 0090 ..48 ..49 807c 02ab 0422 0978 <bl>"),
    "hid_consumer_press": Anchor(
        "0eb5 ..49 0978 0029 0ed0 0122 1146 8140 0320 0192 0291 0090 ..48 "
        "..49 807c 02ab 1822 0978 <bl> 0ebd"),
    "hid_consumer_release": Anchor(
        "0eb5 ..48 0078 0028 0dd0 0020 0290 0121 0320 0191 0090 ..48 ..49 "
        "807c 02ab 1822 0978 <bl> 0ebd"),
    # DFU INIT command handler (boot-services-r2-02): ``ldr r3,=S; subs r3,#0x18;
    # ldr r2,[r3,#0x14]`` (reply callback), ``cmp r1,#9`` (frame length), init
    # type 1 or 4. Its sole caller's function is the BC-frame command dispatcher.
    "dfu_init_handler": Anchor(
        "70b5 ..4b 183b 5a69 0929 01d0 0121 ..e0 0178 0129 01d0 0429 ..d1 "
        "c178 8578 0c04 0179 4678"),
}

# Byte offsets of the located item inside each anchor.
ANCHOR_SITE = {
    "dfu_timer": 6,           # 1-byte immediate 0x7d
    "idle": 2,                # 4-byte ldrb/cmp
    "disc_hook": 8,           # 4-byte BL to the cleanup
    "disc_link_store": 6,     # ``strb r0,[r7,#0x11]`` (vendor link-state store)
    "conn_param": 40,         # 4-byte call slot
    "lease": 6,               # 10-byte lease body
    "a1_state_literal": 20,   # ``ldr r7`` inside the A1 entry
    "a1_after_state": 26,     # first instruction after ``subs r7,#0x20``
    "accel_wake_ldr": (2, 18),  # both ``ldr r4`` of the wake anchor
    "maintenance_ldr": 24,    # ``ldr r0`` of the period literal
    "queue_retry_b": (6, 10),
    "dfu_state_literal": 2,   # ``ldr r3,=S`` inside the DFU INIT handler anchor
}
# Masked ``<bl>`` positions (byte offsets inside an anchor) whose target the
# owning locator group decodes and types itself with a more specific refusal
# (TARGET_SIG / ALREADY_PATCHED); every other ``<bl>`` of a matched anchor is
# typed generically (rule E4).
ANCHOR_OPERAND_SITES = {"disc_hook": (8,)}

# ----------------------------------------------------------------- shapes ----
SHAPES: dict[str, str] = {
    # Raw timer: movs r2,#period; movs r3,#1; lsls r2,r2,#3; ldr r1,=cb;
    # subs r0,#0x10; bl timer_create. Two hits per handler; the decoy keeps 125.
    "raw_timer": "..22 0123 d200 ..49 1038 <bl>",
    # Queue retry block A (limits at +6 and +14); margin too low for an anchor.
    "queue_retry_a": "0128 ..d0 7078 ..28 ..d2 401c 7070 ..20 <bl>",
    # Hub-side sensor-enable return tail, within 0x80 before the optical arm.
    "optical_return_tail": "2888 2043 2880 f8bd",
    # sensor_enable entry: push {r3-r7,lr}; mov r4,r0; bl indicator_cancel.
    "sensor_enable_entry": "f8b5 0446 <bl>",
    # A1 arm 04 bodies; a third form refuses FORM_UNKNOWN.
    "arm04_layout_A": "..48 <bl> 0120 c002 <bl> 0420 ..e0",
    "arm04_layout_B": "..48 <bl> 0120 c002 <bl> 0420 7870 0120 3870 ..e0",
    # Arm 05 stop: subs r0,#0x10; bl timer_stop_delete.
    "arm05_stop": "1038 <bl>",
    # Producer notify slot prefix: strb rX,[rN,#0x13]; add r0,sp,#4.
    "notify_slot_add": "01a8",
    # Second-route shapes (rule E5): each is evaluated only inside a domain
    # derived from DIFFERENT evidence than the role's anchor.
    # Arm 04 owner-0x800 call: movs r0,#1; lsls r0,r0,#11; bl owner_request.
    "owner_0x800_call": "0120 c002 <bl>",
    # DFU reassembly period inside the DFU closure: movs r1,#0x7d; lsls r1,#3; adds r0,r3,#2; bl.
    "dfu_timer_period": "7d21 c900 e01c <bl>",
    # Idle-request consumer in an accelerometer-base function: ldrb r0,[r4,#6]; cmp r0,#0.
    "idle_consumer": "a079 0028",
    # UART notify retry limit compare: ldrb r0,[r6,#1]; cmp r0,#L; bhs.
    "queue_limit_cmp": "7078 ..28 ..d2",
    # Retry limit argument: movs r0,#L; bl.
    "queue_limit_movs": "..20 <bl>",
    # Lease epilogue: add sp,#0x24; pop {r4-r7,pc}.
    "lease_epilogue": "09b0 f0bd",
}
# VC30F control function content (route 2 for chip_control): movs r0,#0x7b
# (register), movs r0,#0x5a (RUN) and movs r0,#0xa5 (STOP) in ONE function.
CHIP_CONTROL_IMMEDIATES = ("7b20", "5a20", "a520")
LINK_COMPARE_WINDOW = 3             # instructions between ``ldr rB`` and ``ldrb rN,[rB,#0x11]``
LINK_CONNECTED = 2                  # BLE link state compared against: connected
LEASE_STUB = "7047"                 # the lease body's BL target: ``bx lr``
RAW_TIMER_IMM_FORMS = {0x7D: "vendor", 0x02: "upstream", 0x03: "upstream", 0x04: "upstream"}
RETRY_LIMIT_FORMS = {0x14: "vendor", 0x02: "upstream"}
MAINTENANCE_FORMS = {60_000: "vendor", 600_000: "upstream"}
A1_LADDER_ARMS = 8

# --------------------------------------------------------- patched forms ----
PATCHED_FORMS: dict[str, tuple[str, ...]] = {
    "service_setup": (
        # FEE7 (or any) add call replaced by ``movs r0,#0xff; nop``.
        "10b50520 <bl> ..48 <bl> ..4c a41f 2070 ..48 <bl> 6070 ..48 <bl> "
        "a070 ..48 ff2000bf e070 ..48 <bl> 2071",
        "10b50520 <bl> ..48 ff2000bf ..4c a41f 2070 ..48 <bl> 6070 ..48 <bl> "
        "a070 ..48 <bl> e070 ..48 <bl> 2071",
    ),
    "idle": ("f8bd <bl> ..d0 <bl> <bl> 0028 ..d0",),
    "chip_control": (
        "7346 <bl> 1170 0028 05d0 0128 05d0 0228 05d0 0120 08bd 1170 03e0 "
        "5a20 00e0 a520 1070 0122 6946 7b20 <bl> 08bd",
        "08b500216a461170002805d0012805d0022805d0012008bd117003e00020 00e0"
        "a5201070012269467b20 <bl> 08bd",
    ),
    "chip_selector": (
        "232821d0442824d048281cd0ade0",
        "2328 00bf 4428 24d0 4828 1cd0 ade0",
    ),
    "optical_arm": ("c821 402c ..d0 0120 c002 8442 ..d1 <b>",),
    "arm04": (
        "..48 <bl> 0420 3870 <bl> 0420 ..e0",                 # stk_core layout A
        "..48 <bl> 0420 7870 <bl> 0420 7870 0120 3870 ..e0",  # stk_core layout B
        "..48 <bl> 4020 00bf <bl> 0420 7870 0120 3870 ..e0",  # RT12COL V1 owner 0x40
        "3878 0128 04d1 7878 0428 01d1 3e71 <b> <bl> <b>",    # RT12COL V4+ entry gate
    ),
    "sensor_enable": ("7346 <bl>", "7047"),
    "lease": ("0028 ..d0 ..e0 <bl> <b> 00bf 00bf 09b0 f0bd",),
}

# ------------------------------------------ extended (phase 2/3) anchors ----
# Diagnostic only (``locate.locate_extended``): the LIS2DW12, 3B and HID sites
# the RT12COL V2..V10 oracle builders hard-code. They are NOT SiteMap symbols
# and no forward recipe uses them until a phase-2/3 recipe is admitted.
EXTENDED_ANCHORS: dict[str, Anchor] = {
    "dispatch_3b": Anchor("0019 0179 001d 3b29 ..d0 ..dc 1529 ..d0"),
    "reset_selector": Anchor(
        "10b5 3220 <bl> <bl> ..48 0078 4828 ..d0 4428 ..d0 3328 ..d0 1528 ..d0 1128 ..d0 "
        "2328 ..d0 2828 ..d0 0020 10bd"),
    "stk_init": Anchor(
        "10b5 b621 1420 <bl> ..49 3220 0968 8847 0521 0f20 <bl> 5e20 c021 <bl> 3420 0421 <bl> "
        "2020 0521 <bl> 1a20 0221 <bl> 1720 4021 <bl> 3d20 2021 <bl> <bl> 10bd"),
    "stk_active": Anchor("10b5 1120 7421 <bl> 1020 0f21 <bl> 3e20 c821 <bl> 10bd"),
    "motion_setter": Anchor(
        "0121 4156 ..4a 4b1e 121d 0a2b 00d3 0121 5170 1378 0178 8b42 01d1 0120 7047 1170 "
        "8078 9070 0020 7047"),
    "hid_swipe_scheduler": Anchor("10b5 ..4b 0124 ..33 1c57 002c ..dc 1c46 ..3c 1a71 022a ..d0 0d22 0029 ..da ..48"),
}
EXTENDED_SITE = {"dispatch_3b_hook": 6, "dispatch_3b_beq": 8, "stk_reset_branch": 38,
                 "lis_ctrl1_write": 0x20, "stk_init_size": 80}
LIS_CTRL1_WRITE = "3221 2020 <bl>"          # movs r1,#0x32 (25 Hz LP3); movs r0,#0x20 (CTRL1); bl writer
# Byte-identical HID report maps (iPhone: Mouse + Consumer; touch: Digitizer + Consumer).
HID_CONSUMER_DESCRIPTOR = (
    "050c0901a10185041500250175019518"
    "09b509b609b709cd09e2093009e509e709e909ea"
    "0a52010a53010a54010a55010a83010a8a010a92010a9401"
    "0a21020a23020a24020a25020a26020a27028102c0")
HID_MOUSE_PREFIX = (
    "05010902a10185010901a10005091901290515002501950575018102"
    "9501750381010501093009311601f826ff0775109502810609381581"
    "257f750895018106c0c0")
HID_TOUCH_PREFIX = (
    "050d0904a10185010922a10209421500250175019501810209328102"
    "950681037508095195018102050126ff0f7510550e65330930360000"
    "46b50495018102468a0309318102c0050d0954750895018102c0")


# ------------------------------------------------------ callee signatures ----
CALLEE_SIGNATURES: dict[str, str] = {
    # Original disconnect cleanup (one caller: the disconnect hook).
    "disc_cleanup": "10b5 ..49 0020 0870 ..49 0870 <bl> 0028 02d1 0120 <bl> 10bd",
    # Null-safe timer stop/delete wrapper.
    "timer_stop_delete": "10b5 0446 0068 0028 05d0 2046 <bl> 2046 <bl> 10bd",
    # Connection-parameter request (vendor form of the conn_param call slot):
    # push {r4-r7,lr}; sub sp,#0x1c; ...; stm r7!,{r1,r2,r6}; mov r1,r0; ldr r0,=X;
    # str r3,[sp]; mov r3,r4; mov r2,r5; adds r0,#0xe.
    "conn_param_request": "f0b5 87b0 1446 0d46 0caf 46cf 05af 0497 01af 46c7 0146 ..48 0093 2346 2a46 0e30",
}

# ------------------------------------------------------ service contents ----
# Primary-service row 0: flags (0x0802 inline 16-bit UUID / 0x0800 pointer to a
# 128-bit UUID), type 0x2800. 128-bit UUIDs are stored little-endian.
SERVICE_UUID16 = {"DIS": 0x180A, "FEE7": 0xFEE7, "HID": 0x1812}
SERVICE_UUID128 = {
    "UART": "6e40fff0-b5a3-f393-e0a9-e50e24dcca9e",
    "DFU": "de5bf728-d711-4e47-af26-65e3012a5dc7",
}
SERVICE_KINDS = ("UART", "DFU", "DIS", "FEE7", "HID")
ROW_SIZE = 28                       # Realtek T_ATTRIB_APPL row: flags, type/value[16], len@18, ptr@20, perm@24
ROW_VALUE_LEN = 18
ROW_VALUE_PTR = 20
SERVICE_SEARCH_SPAN = 0x300         # literal search window past a database start

# ----------------------------------------------------------- ROM imports ----
# Runtime ROM addresses (below the image; allowlisted by the offset lint).
# The ROM call right after the DFU reassembly timer period in ``dfu_timer_fn``.
# It RESTARTS the existing timer handle (os_timer_restart); the timer is
# CREATED elsewhere (ROM 0x13634, in the lifecycle located by
# ``locate._dfu_timer_lifecycle``). The old name ROM_TIMER_CREATE_DEFAULT was
# wrong (boot-services-r3-01) and is kept only as an alias.
ROM_TIMER_RESTART = 0x13694
ROM_TIMER_CREATE_DEFAULT = ROM_TIMER_RESTART

# ------------------------------------------------------------- constants ----
CRC16_MODBUS_POLY = 0xA001
CHIP_ID_STK8321 = 0x23
CHIP_ID_LIS2DW12 = 0x44
CHIP_ID_X48 = 0x48
RAW_STATE_LITERAL_ADJUST = 0x20     # A1 entry: ldr r7,=X; subs r7,#0x20
TIMER_SLOT_ADJUST = 0x10            # ldr r0,=X; subs r0,#0x10 -> timer slot
LINK_STATE_ADJUST = 0x11            # disconnect: strb r0,[r7,#0x11]
OPTICAL_TAIL_WINDOW = 0x80
SENSOR_ENTRY_WINDOW = 0x80
RAW_TIMER_WINDOW = 0x20
SENSOR_RESUME_ADJUST = 8            # helper resumes after push/mov/bl
LEASE_EPILOGUE_ADJUST = 10          # epilogue = lease body + 10
DFU_STATE_ADJUST = 0x18             # DFU INIT handler: ldr r3,=S; subs r3,#0x18 -> DFU state struct
DFU_REPLY_FIELD = 0x14              # DFU state struct field holding the reply callback (``blx``)


def crc16_modbus_table() -> bytes:
    """The 512-byte CRC-16/Modbus lookup table (u16 little-endian entries)."""
    out = bytearray()
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ CRC16_MODBUS_POLY if crc & 1 else crc >> 1
        out += crc.to_bytes(2, "little")
    return bytes(out)


def catalogue_items() -> dict:
    """Canonical content of the catalogue (hashed into every manifest)."""
    return {
        "anchors": {k: [a.text, a.expect, a.align] for k, a in sorted(ANCHORS.items())},
        "anchor_site": {k: list(v) if isinstance(v, tuple) else v for k, v in ANCHOR_SITE.items()},
        "anchor_operand_sites": {k: list(v) for k, v in sorted(ANCHOR_OPERAND_SITES.items())},
        "dfu_state": [DFU_STATE_ADJUST, DFU_REPLY_FIELD],
        "shapes": dict(sorted(SHAPES.items())),
        "patched": {k: list(v) for k, v in sorted(PATCHED_FORMS.items())},
        "callees": dict(sorted(CALLEE_SIGNATURES.items())),
        "uuid16": SERVICE_UUID16, "uuid128": SERVICE_UUID128,
        "raw_imm_forms": {str(k): v for k, v in RAW_TIMER_IMM_FORMS.items()},
        "retry_forms": {str(k): v for k, v in RETRY_LIMIT_FORMS.items()},
        "maintenance_forms": {str(k): v for k, v in MAINTENANCE_FORMS.items()},
        "chip_control_immediates": list(CHIP_CONTROL_IMMEDIATES),
        "link_compare": [LINK_COMPARE_WINDOW, LINK_CONNECTED],
    }
