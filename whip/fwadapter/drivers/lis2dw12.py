"""LIS2DW12 sensor driver (phase 2, 4.4 and 7.3; E4).

Part facts: LIS2DW12 on RT12COL, chip-ID value 0x44 (``signatures.CHIP_ID_LIS2DW12``;
CLAUDE.md RT12COL sections). The register writer below addresses I2C slave
0x19 (``movs r0,#0x19`` before its bus call), the LIS2DW12 address with SA0
high, read from the code, not assumed.

``locate`` finds, by structure, the part-specific symbols the V6 Gesture
session (``recipes.lis2dw12_core.lis_gesture_session``) needs and the
``SiteMap`` does not hold. None of them is added to the SiteMap.

=====================  =========================================================  ==========
symbol                 signature (all offsets derived, none typed)                RT12COL
=====================  =========================================================  ==========
``lis_write``          the ONE common target of the ``movs r1,#v; movs r0,#reg;   0xbce4
                       bl W`` triples of the SiteMap ``lis_branch`` (>= 5 triples,
                       CTRL1 0x20 and CTRL6 0x25 among them); W is a function
                       whose first 0x40 bytes pass slave 0x19 to a bus call
``lis_active_odr``     the unique triple of that block writing CTRL1 0x20 = 0x32  0xc04a
                       (stock 25 Hz LP3); site, 8 bytes
``raw_oneshot_call``   the unique instruction-aligned ``bl producer`` that is     0x22ea
                       preceded by ``movs r0,#0`` and followed by
                       ``b lease_epilogue``; site, 4 bytes
``a1_handler_exit``    that ``b lease_epilogue`` (= ``raw_oneshot_call + 4``)      0x22ee
``raw_timer_path``     target of the ``b`` that ends the SiteMap ``arm04``        0x2240
                       window; ``raw_timer_imm`` must be its second byte and a
                       ``bl timer_create`` must follow within 0x10 bytes
``motion_state_set``   the 3B motion-state setter: exact body (one literal        0xd408
                       offset wildcard), unique; >= 1 caller followed by
                       ``cmp r0,#0; bne``
``motion_release``     route 1: the unique body that compares the chip byte with  0xc61c
                       0x23 and 0x44 and calls ``lis_write`` (0x23, 0) and
                       (0x3f, 0); route 2: the ``movs r0,#1; bl`` in the SiteMap
                       ``disc_cleanup``; both routes must agree
=====================  =========================================================  ==========

Family gate: the stock driver code of the shared SDK (LIS2DW12 and STK8321
paths behind the ``chip_selector``) is present in every RT02CR image too, so
every signature above ALSO matches on RT02CR images (``scan`` reports it).
``locate`` therefore claims sites only on an image whose hardware family
documents a LIS2DW12 (``families.row(...).accel_parts``); on any other family
it returns an empty ``DriverSites`` (0 hits) and every LIS feature refuses
for missing symbols. A signature that misses or is ambiguous on a LIS family
is likewise left out (never guessed); the feature that needs it refuses.

No I/O, no BLE, no emulator import.
"""
from __future__ import annotations

import hashlib
import re

from whip.fwadapter import thumb
from whip.fwadapter.contracts import PAYLOAD_START, Site
from whip.fwadapter.drivers import SensorDriver, make_sites
from whip.fwadapter.signatures import CHIP_ID_LIS2DW12

PART = "LIS2DW12"
I2C_SLAVE = 0x19
CTRL1, CTRL6, WAKE_UP_THS = 0x20, 0x25, 0x34
STOCK_CTRL1 = 0x32
SYMBOLS = ("lis_write", "lis_active_odr", "raw_oneshot_call", "a1_handler_exit", "raw_timer_path",
           "motion_state_set", "motion_release")
SITE_LENGTHS = {"lis_active_odr": 8, "raw_oneshot_call": 4}
CONSUMES = ("lis_branch", "x48_start", "producer", "lease_epilogue", "arm04", "raw_timer_imm", "timer_create",
            "disc_cleanup", "owner_release", "owner_request", "timer_stop_delete", "state_base_ram")

# movs r1,#1; ldrsb r1,[r0,r1]; ldr r2,[pc,#?]; subs r3,r1,#1; adds r2,#4; cmp r3,#10; blo +0;
# movs r1,#1; strb r1,[r2,#1]; ldrb r3,[r2]; ldrb r1,[r0]; cmp r3,r1; bne +2; movs r0,#1; bx lr;
# strb r1,[r2]; ldrb r0,[r0,#2]; strb r0,[r2,#2]; movs r0,#0; bx lr
MOTION_SET_RE = re.compile(
    re.escape(bytes.fromhex("01214156")) + b".\x4a"
    + re.escape(bytes.fromhex("4b1e121d0a2b00d30121517013780178" "8b4201d101207047117080789070" "00207047")),
    re.S)
# push {r4,lr}; ldr r1,[pc,#?]; ldrb r1,[r1,#1]; cmp r1,#0; beq; ldr r1,[pc,#?]; subs r1,#0x30;
# ldrb r1,[r1]; cmp r1,#0x23; beq; cmp r1,#0x44; bne; cmp r0,#0; beq; movs r1,#0; movs r0,#0x23; bl;
# movs r1,#0; movs r0,#0x3f; bl
MOTION_RELEASE_RE = re.compile(
    re.escape(bytes.fromhex("10b5")) + b".\x49" + re.escape(bytes.fromhex("49780029")) + b".\xd0.\x49"
    + re.escape(bytes.fromhex("303909782329")) + b".\xd0" + re.escape(bytes.fromhex("4429")) + b".\xd1"
    + re.escape(bytes.fromhex("0028")) + b".\xd0" + re.escape(bytes.fromhex("00212320")) + b"...."
    + re.escape(bytes.fromhex("00213f20")) + b"....",
    re.S)
MOTION_RELEASE_WRITES = ((0x1C, 0x23), (0x24, 0x3F))   # (offset of the movs r1 pair, register)


class _Miss(Exception):
    def __init__(self, why: str, hits: int = 0):
        super().__init__(why)
        self.why, self.hits = why, hits


def _triples(data: bytes, lo: int, hi: int) -> list[tuple[int, int, int, int]]:
    """(offset, register, value, bl target) of each ``movs r1,#v; movs r0,#reg; bl`` in [lo, hi)."""
    out, o = [], lo
    while o + 8 <= hi:
        t = thumb.bl_target(data, o + 4)
        if data[o + 1] == 0x21 and data[o + 3] == 0x20 and t is not None:
            out.append((o, data[o + 2], data[o], t))
            o += 8
        else:
            o += 2
    return out


def _writer_block(data: bytes, sm) -> list[tuple[int, int, int, int]]:
    s = sm.symbols
    tr = _triples(data, s["lis_branch"], s["x48_start"])
    if len(tr) < 5 or not {CTRL1, CTRL6} <= {t[1] for t in tr}:
        raise _Miss("lis_branch holds no LIS2DW12 register-write block", len(tr))
    return tr


def _lis_write(data: bytes, sm, cm) -> int:
    tr = _writer_block(data, sm)
    targets = {t[3] for t in tr}
    if len(targets) != 1:
        raise _Miss("lis_branch writes go to more than one function", len(targets))
    w = targets.pop()
    if not cm.is_entry(w):
        raise _Miss("writer is not a CodeMap function entry")
    body = data[w:w + 0x40]
    slave = [i for i in range(0, len(body) - 6, 2)
             if body[i:i + 2] == bytes([I2C_SLAVE, 0x20]) and thumb.bl_target(data, w + i + 2) is not None]
    if len(slave) != 1:
        raise _Miss("writer does not pass I2C slave 0x19 to exactly one bus call", len(slave))
    return w


def _active_odr(data: bytes, sm, cm) -> int:
    hits = [t[0] for t in _writer_block(data, sm) if t[1] == CTRL1 and t[2] == STOCK_CTRL1]
    if len(hits) != 1:
        raise _Miss("no unique CTRL1 = 0x32 write in lis_branch", len(hits))
    return hits[0]


def _oneshot(data: bytes, sm, cm) -> int:
    s = sm.symbols
    callers = [o for o in cm.bl_callers.get(s["producer"], ()) if cm.is_insn(o)
               and data[o - 2:o] == bytes.fromhex("0020") and thumb.b_target(data, o + 4) == s["lease_epilogue"]]
    if len(callers) != 1:
        raise _Miss("no unique 'movs r0,#0; bl producer; b lease_epilogue'", len(callers))
    return callers[0]


def _timer_path(data: bytes, sm, cm) -> int:
    s = sm.symbols
    arm = sm.sites.get("arm04")
    if arm is None or arm.length < 4:
        raise _Miss("arm04 window not located")
    t = thumb.b_target(data, arm.offset + arm.length - 2)
    if t is None or t != s["raw_timer_imm"] - 2:
        raise _Miss("arm04 does not end in b <raw timer setup>")
    if not any(thumb.bl_target(data, t + i) == s["timer_create"] for i in range(0, 0x10, 2)):
        raise _Miss("no bl timer_create after the raw timer setup")
    return t


def _unique_body(data: bytes, regex: re.Pattern, cm, why: str) -> int:
    hits = [m.start() for m in regex.finditer(data, PAYLOAD_START) if cm.is_insn(m.start())]
    if len(hits) != 1:
        raise _Miss(why, len(hits))
    return hits[0]


def _motion_set(data: bytes, sm, cm) -> int:
    f = _unique_body(data, MOTION_SET_RE, cm, "3B motion-state setter body not unique")
    good = [o for o in cm.bl_callers.get(f, ())
            if data[o + 4:o + 6] == bytes.fromhex("0028") and data[o + 7] == 0xD1]
    if not good:
        raise _Miss("3B motion-state setter has no caller testing its result")
    return f


def _motion_release(data: bytes, sm, cm, writer: int | None) -> tuple[int, tuple]:
    f = _unique_body(data, MOTION_RELEASE_RE, cm, "motion-release body not unique")
    if writer is None:
        raise _Miss("motion release needs lis_write")
    for off, reg in MOTION_RELEASE_WRITES:
        if data[f + off + 2] != reg or thumb.bl_target(data, f + off + 4) != writer:
            raise _Miss("motion release does not write LIS2DW12 registers through lis_write")
    dc = sm.symbols["disc_cleanup"]
    route2 = [thumb.bl_target(data, dc + i + 2) for i in range(0, 0x40, 2)
              if data[dc + i:dc + i + 2] == bytes.fromhex("0120") and thumb.bl_target(data, dc + i + 2) is not None]
    if route2[:1] != [f]:
        raise _Miss("disc_cleanup's 'movs r0,#1; bl' does not reach the motion release")
    return f, (("body", f), ("disc_cleanup", route2[0]))


def scan(data: bytes, sm, cm) -> dict[str, dict]:
    """Structural result per symbol on ANY image: ``{"offset", "hits", "why", "routes"}``.

    No family gate: this is the evidence that the shared-SDK LIS2DW12 code
    also exists in RT02CR images. ``locate`` applies the gate.
    """
    out: dict[str, dict] = {}

    def run(name, fn):
        try:
            r = fn()
            off, routes = r if isinstance(r, tuple) else (r, ((name, r),))
            out[name] = {"offset": off, "hits": 1, "why": None, "routes": routes}
        except _Miss as m:
            out[name] = {"offset": None, "hits": m.hits, "why": m.why, "routes": ()}
        except KeyError as exc:
            out[name] = {"offset": None, "hits": 0, "why": f"SiteMap lacks {exc}", "routes": ()}

    run("lis_write", lambda: _lis_write(data, sm, cm))
    run("lis_active_odr", lambda: _active_odr(data, sm, cm))
    run("raw_oneshot_call", lambda: _oneshot(data, sm, cm))
    if out["raw_oneshot_call"]["offset"] is not None:
        o = out["raw_oneshot_call"]["offset"] + 4
        out["a1_handler_exit"] = {"offset": o, "hits": 1, "why": None, "routes": (("raw_oneshot_call+4", o),)}
    else:
        out["a1_handler_exit"] = {"offset": None, "hits": 0, "why": "raw_oneshot_call not located", "routes": ()}
    run("raw_timer_path", lambda: _timer_path(data, sm, cm))
    run("motion_state_set", lambda: _motion_set(data, sm, cm))
    run("motion_release", lambda: _motion_release(data, sm, cm, out["lis_write"]["offset"]))
    return out


def family_documents_part(data: bytes) -> tuple[bool, str]:
    """(whether the image's hardware family documents a LIS2DW12, hardware string)."""
    from whip.fwadapter import container, families
    try:
        hw = container.hardware_string(data)
    except Exception:  # noqa: BLE001 - an unreadable header documents nothing
        return False, "?"
    r = families.row(hw)
    return bool(r is not None and PART in r.accel_parts), hw


def locate(data: bytes, sitemap, cm):
    """``DriverSites`` of the symbols located uniquely on a LIS2DW12 family (see module doc)."""
    ok, _hw = family_documents_part(data)
    if not ok:
        return make_sites(PART, {}, {})
    found = scan(data, sitemap, cm)
    symbols, sites = {}, {}
    for name in SYMBOLS:
        r = found[name]
        if r["offset"] is None:
            continue
        symbols[name] = r["offset"]
        if name in SITE_LENGTHS:
            n = SITE_LENGTHS[name]
            sites[name] = Site(role=name, offset=r["offset"], length=n, form="vendor",
                               routes=tuple(r["routes"]), hits=1, margin=None,
                               evidence_sha256=hashlib.sha256(data[r["offset"]:r["offset"] + n]).hexdigest())
    return make_sites(PART, symbols, sites)


DRIVER = SensorDriver(
    part=PART, chip_id=CHIP_ID_LIS2DW12, bus="I2C 0x19", status="ported",
    evidence="repo RT12COL work (CLAUDE.md RT12COL sections; whip/fwrt12col_unified.py); chip-ID value 0x44 "
             "(signatures.CHIP_ID_LIS2DW12); I2C slave 0x19 read from the located register writer",
    locate=locate, hooks=None, templates={"B": "lis2dw12_v6"}, default_profile="lis2dw12_core",
    emu_proofs=("E-LIS",), runtime={"motion_hold": True, "lease_s": 10, "lease_renewal": "lease-only"},
    dead_branch_role="x48", consumes=CONSUMES,
)
