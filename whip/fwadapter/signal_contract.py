"""Gesture signal contract, checked per image (docs/UNIFIED_ADAPTER_PHASE2.md 4.10).

docs/GESTURE_SIGNAL_CONTRACT.md fixes what the model may assume about the
delivered stream: 25 Hz subtype-3 frames, +/-4 g at 8005 counts/g, one axis
order and encoding, and a sensor that keeps producing fresh samples while the
wearer is still. This module checks the part of that contract that is decided
by firmware bytes, for one image, offline. Four named checks:

* C1 rate: the located raw producer period immediate equals 4. The delivered
  25 Hz is a MEASUREMENT on the RT02CR 3.12.00/07 lineage (imm * 10 ms), not
  derived from the instruction; this check only says the image carries the
  value that measurement used.
* C2 range: STK8321: the register write to RANGESEL, found as a member of the
  run of ``movs; movs; bl helper`` register-write triples that contains the
  documented soft reset write; LIS2DW12: every CTRL6 value written through the
  driver's located writer has full-scale bits [5:4] == 01 (+/-4 g). Plus
  ``whip.accel.COUNTS_PER_G == 8005``.
* C3 frame: the byte span from the end of the subtype-2 notify call to the end
  of the subtype-3 notify call (the delivery-queue retry immediates and the embedded version-record
  strings inside it are masked: rate25 and a version stamp change them on purpose), and the instruction bodies of the function
  that supplies the sample (the first call inside that span), are identical to
  a reference base. This pins the axis order and ``signed16_be`` encoding to
  the reviewed code; ``whip.ring_profile`` supplies the rotation.
* C4 hold: whether the host must send the volatile 3B wake/hold. False only
  when both E-IDLE-HOLD and E-GESTURE passed on this image (STK8321) AND the
  image's SHA-256 is in ``HOLD_FREE_MEASURED``, a hand-reviewed record of a
  hardware measurement of a still ring streaming fresh samples without the
  hold (d507-candidate-01: emulation alone never drops the hold; the only
  physical D507 measurement, 3.12.91, froze when still without it). The
  registry is empty today, so every image keeps the hold. The LIS2DW12 driver
  runtime keeps the host hold.

Limits, stated: these are static byte checks and emulator results already
produced by the pipeline. They do not show that any ring delivers 25 Hz, fresh
or correctly scaled samples; the reference-base comparison proves only that
bytes did not change relative to that base. No offsets live here: every
location comes from the SiteMap, the CodeMap or the driver locator. No I/O, no
BLE.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from whip.fwadapter import drivers, thumb
from whip.fwadapter.contracts import PAYLOAD_START, Refusal, RefusalCode

R = RefusalCode

RAW_PERIOD_CONTRACT = 4              # imm * 10 ms measured delivered period -> 25 Hz
COUNTS_PER_G_CONTRACT = int("8005")      # corpus contract (a scale, not an offset)
RANGE_REGISTER_STK = 0x0F            # STK8321 RANGESEL
SOFT_RESET_WRITE = (0x14, 0xB6)      # STK832x SWRST, the run anchor
STK_RANGE_G = {0x03: 2, 0x05: 4, 0x08: 8, 0x0C: 16}
CTRL6_LIS = 0x25
LIS_FS_G = {0: 2, 1: 4, 2: 8, 3: 16}
CONTRACT_RANGE_G = 4
MIN_RUN = 4
PREFIX_PARTS = ("STK8321", "LIS2DW12")
HOLD_PROOFS = frozenset({"E-IDLE-HOLD", "E-GESTURE"})
# Image file SHA-256 -> reference to a HARDWARE measurement showing a still ring
# keeps streaming fresh (distinct) subtype-3 samples without the host 3B hold.
# Only a human reviewer adds a row; the adapter never infers one (no emulated
# proof qualifies). Empty: no STK8321 image has such a measurement.
HOLD_FREE_MEASURED: dict[str, str] = {}


@dataclass(frozen=True)
class SignalReport:
    image_sha256: str
    part: str
    raw_period_immediate: int                  # C1
    range_register: tuple[int, int] | None     # C2: (register, value) written at init
    full_scale_g: int | None
    frame_span: tuple[int, int]                # C3: [start, end) of the subtype-3 frame block
    frame_unchanged: bool                      # vs the reference base
    sample_getter_unchanged: bool
    host_hold_required: bool                   # C4
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems

    def as_json(self) -> dict:
        return {"image_sha256": self.image_sha256, "part": self.part,
                "raw_period_immediate": self.raw_period_immediate,
                "range_register": None if self.range_register is None else list(self.range_register),
                "full_scale_g": self.full_scale_g, "frame_span": list(self.frame_span),
                "frame_unchanged": self.frame_unchanged,
                "sample_getter_unchanged": self.sample_getter_unchanged,
                "host_hold_required": self.host_hold_required, "problems": list(self.problems)}


def _movs_imm(data: bytes, off: int):
    """(rd, imm8) of a Thumb ``movs rd, #imm8`` at ``off``, else None."""
    h = thumb.hw(data, off)
    if h & 0xF800 != 0x2000:
        return None
    return (h >> 8) & 7, h & 0xFF


def register_write_triples(data: bytes) -> dict[int, list[tuple[int, int, int]]]:
    """``{callee: [(offset, register, value), ...]}`` for every ``movs; movs; bl``.

    r0 carries the register and r1 the value, in either load order; any other
    destination pair is not a register write and is skipped.
    """
    out: dict[int, list[tuple[int, int, int]]] = {}
    end = len(data) - 8
    off = PAYLOAD_START
    while off <= end:
        a = _movs_imm(data, off)
        b = _movs_imm(data, off + 2) if a else None
        if a and b and {a[0], b[0]} == {0, 1} and thumb.is_32bit(thumb.hw(data, off + 4)):
            t = thumb.bl_target(data, off + 4)
            if t is not None:
                reg, val = (a[1], b[1]) if a[0] == 0 else (b[1], a[1])
                out.setdefault(t, []).append((off, reg, val))
                off += 8
                continue
        off += 2
    return out


def _stk_range(data: bytes, problems: list[str]):
    runs = [ws for ws in register_write_triples(data).values() if len(ws) >= MIN_RUN
            and any((r, v) == SOFT_RESET_WRITE for _, r, v in ws)]
    if len(runs) != 1:
        problems.append(f"C2: expected exactly one STK register-write run containing the soft-reset write, "
                        f"found {len(runs)}")
        return None
    writes = [(r, v) for _, r, v in runs[0] if r == RANGE_REGISTER_STK]
    if len(writes) != 1:
        problems.append(f"C2: expected exactly one RANGESEL write in the STK init run, found {len(writes)}")
        return None
    return writes[0]


def _init_extent(sm, cm) -> tuple[int, int] | None:
    """[lo, hi) covered by the function that owns the chip-selector site (the sensor init)."""
    site = sm.sites.get("chip_selector")
    owners = cm.owners(site.offset) if site is not None else ()
    if len(owners) != 1 or owners[0] not in cm.functions:
        return None
    offs = cm.functions[owners[0]]
    return min(offs), max(offs) + 4


def _lis_range(data: bytes, base: bytes, sm, cm, problems: list[str]):
    """CTRL6 values the sensor-init function writes (stock and the Gesture helper) in ``data``.

    The writer and the init function come from the REFERENCE BASE (the image
    the adapter can locate); the writes are read from ``data`` inside that
    function's extent, so a helper written into the retired branch is covered.
    Other CTRL6 writes (low-power and power-down paths) are not the sampling range.
    """
    driver = drivers.by_part("LIS2DW12")
    sites = drivers.locate_driver(driver, base, sm, cm)
    writer = None if sites is None else sites.symbols.get("lis_write")
    extent = _init_extent(sm, cm)
    if writer is None or extent is None:
        problems.append("C2: LIS2DW12 register writer or sensor-init function not located")
        return None
    vals = sorted({v for o, r, v in register_write_triples(data).get(writer, ())
                   if r == CTRL6_LIS and extent[0] <= o < extent[1]})
    if not vals:
        problems.append("C2: no CTRL6 write through the located LIS2DW12 writer")
        return None
    bad = [v for v in vals if (v >> 4) & 3 != 1]
    if bad:
        problems.append("C2: CTRL6 full-scale bits are not +/-4 g for values " + ", ".join(hex(v) for v in bad))
    return CTRL6_LIS, vals[0]


def _body(data: bytes, cm, entry: int) -> bytes | None:
    offs = cm.functions.get(entry)
    if not offs:
        return None
    out = bytearray()
    for o in sorted(offs):
        n = cm.insns[o].length if o in cm.insns else 2
        out += o.to_bytes(4, "little") + data[o:o + n]
    return bytes(out)


def check(image: bytes, *, reference_base: bytes, part: str,
          emu_results: Sequence = ()) -> SignalReport:
    """Run C1..C4 on ``image``.

    ``reference_base`` is the locatable image of the same lineage (for a forward
    build or an archived derived image, its own base; sites come from it and are
    read in ``image`` at the same offsets, so ``image`` may carry patches the
    locator would refuse). ``part`` is the sensor
    part name (``"STK8321"`` or ``"LIS2DW12"``). ``emu_results`` are the
    pipeline's ``ProofResult``s for this image (only C4 reads them). Locator
    refusals propagate: an image the adapter cannot locate has no signal report.
    """
    from whip import accel
    from whip.fwadapter.identify import identify
    from whip.fwadapter.locate import _Ctx, locate

    ident = identify(image)
    sm = locate(reference_base, identity=identify(reference_base))     # the reference is the locatable image
    cm = _Ctx(reference_base).cm
    problems: list[str] = []

    if len(reference_base) != len(image):
        problems.append("reference base has a different size; sites of the reference do not apply to this image")
        return SignalReport(image_sha256=ident.file_sha256, part=part, raw_period_immediate=-1,
                            range_register=None, full_scale_g=None, frame_span=(0, 0), frame_unchanged=False,
                            sample_getter_unchanged=False, host_hold_required=True, problems=tuple(problems))
    imm_site = sm.symbols["raw_timer_imm"]                                       # C1
    imm = image[imm_site]
    if imm != RAW_PERIOD_CONTRACT:
        problems.append(f"C1: raw period immediate is {imm}, not {RAW_PERIOD_CONTRACT} "
                        f"(not the 25 Hz training contract)")

    if part == "STK8321":                                                        # C2
        rng = _stk_range(image, problems)
        full_scale = None if rng is None else STK_RANGE_G.get(rng[1])
    elif part == "LIS2DW12":
        rng = _lis_range(image, reference_base, sm, cm, problems)
        full_scale = None if rng is None else LIS_FS_G.get((rng[1] >> 4) & 3)
    else:
        rng, full_scale = None, None
        problems.append(f"C2: no range check for part {part!r}")
    if rng is not None and full_scale != CONTRACT_RANGE_G:
        problems.append(f"C2: full scale is {full_scale} g, not +/-{CONTRACT_RANGE_G} g")
    if accel.COUNTS_PER_G != COUNTS_PER_G_CONTRACT:
        problems.append(f"C2: whip.accel.COUNTS_PER_G is {accel.COUNTS_PER_G}, not {COUNTS_PER_G_CONTRACT}")

    span, frame_ok, getter_ok = (0, 0), False, False                             # C3
    by_sub = {sub: slot for slot, sub, _ in sm.notify_calls if sub is not None}
    if 2 not in by_sub or 3 not in by_sub:
        problems.append("C3: subtype-2 and subtype-3 notify calls are not both located")
    else:
        slot3 = by_sub[3]
        lo, hi = by_sub[2] + 4, slot3 + 4
        span = (lo, hi)
        is_call = thumb.is_32bit(thumb.hw(image, slot3)) and thumb.bl_target(image, slot3) is not None
        if not is_call:
            problems.append("C3: the subtype-3 notify call is not a bl in this image")
        # Queue retry immediates and version strings sit inside the block; rate25 and a stamp change
        # them on purpose (not frame content), so they are masked out of the comparison.
        masked = set(sm.queue_retry_limits)
        for rel, date in sm.version_records:       # the version strings are embedded in this region too
            masked |= set(range(rel, rel + 8)) | set(range(date, date + 6))
        same = all(image[i] == reference_base[i] for i in range(lo, hi) if i not in masked)
        frame_ok = is_call and same
        if is_call and not frame_ok:
            problems.append("C3: the frame block differs from the reference base")
        callees, o = [], lo
        while o < slot3:
            step = 4 if thumb.is_32bit(thumb.hw(reference_base, o)) else 2
            t = thumb.bl_target(reference_base, o) if step == 4 else None
            if t is not None:
                callees.append(t)
            o += step
        getter = _body(image, cm, callees[0]) if callees else None
        if getter is None:
            problems.append("C3: the sample getter (first call in the frame block) is not a located function")
        else:
            getter_ok = _body(reference_base, cm, callees[0]) == getter
            if not getter_ok:
                problems.append("C3: the sample getter body differs from the reference base")

    passed = {p.id for p in emu_results if getattr(p, "passed", False)}         # C4
    if part == "STK8321":
        hold = not (HOLD_PROOFS <= passed and ident.file_sha256 in HOLD_FREE_MEASURED)
    else:
        try:
            hold = bool(drivers.by_part(part).runtime.get("motion_hold", True))
        except Refusal:
            hold = True
    return SignalReport(image_sha256=ident.file_sha256, part=part, raw_period_immediate=imm,
                        range_register=rng, full_scale_g=full_scale, frame_span=span,
                        frame_unchanged=frame_ok, sample_getter_unchanged=getter_ok,
                        host_hold_required=hold, problems=tuple(problems))
