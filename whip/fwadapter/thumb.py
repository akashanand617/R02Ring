"""ARMv6-M (Thumb-1 plus BL) decoders and encoders for the unified adapter.

Pure functions over bytes; no I/O and no capstone/unicorn. Every offset here is
a FILE offset into the OTA container. PC-relative instructions are position
independent, so a branch decoded at file offset ``o`` targets file offset
``o + 4 + displacement`` regardless of the load bias; only absolute ROM targets
(below the image) need the bias to be expressed as a runtime address.

Encoders refuse (``ValueError``) out-of-range or misaligned displacements and
every encoding is re-decoded before it is returned. Decoders return ``None``
for anything that is not exactly the requested instruction form.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

COND_NAMES = ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
              "hi", "ls", "ge", "lt", "gt", "le")

NOP = bytes.fromhex("00bf")
NOP2 = bytes.fromhex("00bf00bf")


def hw(data: bytes, off: int) -> int:
    return data[off] | (data[off + 1] << 8)


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def is_32bit(first: int) -> bool:
    """True when the halfword starts a 32-bit Thumb-2 encoding (BL, MRS, ...)."""
    return (first & 0xF800) in (0xE800, 0xF000, 0xF800)


# --------------------------------------------------------------------- BL ----
def bl_disp(data: bytes, off: int) -> int | None:
    """Return the BL displacement (relative to off + 4), or None."""
    if off < 0 or off + 4 > len(data):
        return None
    hi, lo = hw(data, off), hw(data, off + 2)
    if hi & 0xF800 != 0xF000 or lo & 0xD000 != 0xD000:
        return None
    s = (hi >> 10) & 1
    j1, j2 = (lo >> 13) & 1, (lo >> 11) & 1
    i1, i2 = 1 ^ j1 ^ s, 1 ^ j2 ^ s
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hi & 0x3FF) << 12) | ((lo & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    return imm


def bl_target(data: bytes, off: int) -> int | None:
    """File offset targeted by a BL at ``off`` (negative or tiny for ROM)."""
    disp = bl_disp(data, off)
    return None if disp is None else off + 4 + disp


def encode_bl(source: int, target: int) -> bytes:
    """Encode ``bl`` from file offset ``source`` to file offset ``target``."""
    if source & 1 or target & 1:
        raise ValueError("BL source and target must be halfword aligned")
    disp = target - (source + 4)
    if not -(1 << 24) <= disp < (1 << 24):
        raise ValueError(f"BL displacement {disp:#x} out of range")
    bits = disp & 0x1FFFFFF
    sign, i1, i2 = (bits >> 24) & 1, (bits >> 23) & 1, (bits >> 22) & 1
    hi = 0xF000 | (sign << 10) | ((bits >> 12) & 0x3FF)
    lo = 0xD000 | ((1 ^ i1 ^ sign) << 13) | ((1 ^ i2 ^ sign) << 11) | ((bits >> 1) & 0x7FF)
    out = struct.pack("<HH", hi, lo)
    if bl_target(out + b"", 0) is None or bl_disp(out, 0) != disp:
        raise ValueError("BL encoding failed to re-decode")
    return out


# ----------------------------------------------------------- B and B<cc> ----
def b_target(data: bytes, off: int) -> int | None:
    """Target of an unconditional 16-bit ``b`` (T2) at ``off``, else None."""
    if off < 0 or off + 2 > len(data):
        return None
    h = hw(data, off)
    if h & 0xF800 != 0xE000:
        return None
    d = h & 0x7FF
    if d & 0x400:
        d -= 0x800
    return off + 4 + 2 * d


def bcc(data: bytes, off: int) -> tuple[int, int] | None:
    """(condition, target) of a 16-bit conditional branch at ``off``, else None."""
    if off < 0 or off + 2 > len(data):
        return None
    h = hw(data, off)
    if h & 0xF000 != 0xD000:
        return None
    cond = (h >> 8) & 0xF
    if cond >= 0xE:
        return None
    d = h & 0xFF
    if d & 0x80:
        d -= 0x100
    return cond, off + 4 + 2 * d


def encode_b(source: int, target: int) -> bytes:
    disp = target - (source + 4)
    if disp & 1 or not -2048 <= disp <= 2046:
        raise ValueError("Thumb-1 B target is out of range or unaligned")
    out = (0xE000 | ((disp >> 1) & 0x7FF)).to_bytes(2, "little")
    if b_target(out, 0) != disp + 4:
        raise ValueError("B encoding failed to re-decode")
    return out


def encode_bcc(cond: int, source: int, target: int) -> bytes:
    if not 0 <= cond < 0xE:
        raise ValueError("invalid branch condition")
    disp = target - (source + 4)
    if disp & 1 or not -256 <= disp <= 254:
        raise ValueError("Thumb-1 B<cc> target is out of range or unaligned")
    out = (0xD000 | (cond << 8) | ((disp >> 1) & 0xFF)).to_bytes(2, "little")
    if bcc(out, 0) != (cond, disp + 4):
        raise ValueError("B<cc> encoding failed to re-decode")
    return out


# ------------------------------------------------------------ LDR literal ----
def ldr_literal(data: bytes, off: int) -> tuple[int, int, int] | None:
    """(rd, literal file offset, literal value) for ``ldr rd,[pc,#imm]``."""
    if off < 0 or off + 2 > len(data):
        return None
    h = hw(data, off)
    if h & 0xF800 != 0x4800:
        return None
    rd, imm = (h >> 8) & 7, (h & 0xFF) * 4
    lit = ((off + 4) & ~3) + imm
    if lit + 4 > len(data):
        return None
    return rd, lit, u32(data, lit)


def adr_target(data: bytes, off: int) -> tuple[int, int] | None:
    """(rd, file offset) for ``add rd, pc, #imm`` (ADR)."""
    h = hw(data, off)
    if h & 0xF800 != 0xA000:
        return None
    return (h >> 8) & 7, ((off + 4) & ~3) + (h & 0xFF) * 4


# ------------------------------------------------------- classification ----
@dataclass(frozen=True)
class Insn:
    off: int
    length: int
    kind: str              # see classify()
    target: int | None = None    # file offset for bl/b/bcc; literal offset for ldr_lit
    cond: int | None = None
    reg: int | None = None


def classify(data: bytes, off: int) -> Insn:
    """Classify one instruction for control-flow purposes.

    Kinds: ``bl``, ``b``, ``bcc``, ``bx``, ``blx``, ``pop_pc``, ``mov_pc``,
    ``ldr_lit``, ``adr``, ``udf``, ``svc``, ``bkpt``, ``wide`` (other 32-bit),
    ``invalid`` (not an ARMv6-M encoding), ``other``.
    """
    h = hw(data, off)
    if is_32bit(h):
        if off + 4 > len(data):
            return Insn(off, 2, "invalid")
        t = bl_target(data, off)
        if t is not None:
            return Insn(off, 4, "bl", t)
        h2 = hw(data, off + 2)
        # ARMv6-M 32-bit: MSR (f38x 88xx), MRS (f3ef 8xxx), DSB/DMB/ISB (f3bf 8f4x/5x/6x)
        if (h & 0xFFF0) == 0xF380 and (h2 & 0xFF00) == 0x8800:
            return Insn(off, 4, "wide")
        if h == 0xF3EF and (h2 & 0xF000) == 0x8000:
            return Insn(off, 4, "wide")
        if h == 0xF3BF and (h2 & 0xFFF0) in (0x8F40, 0x8F50, 0x8F60):
            return Insn(off, 4, "wide")
        return Insn(off, 2, "invalid")
    t = b_target(data, off)
    if t is not None:
        return Insn(off, 2, "b", t)
    c = bcc(data, off)
    if c is not None:
        return Insn(off, 2, "bcc", c[1], cond=c[0])
    if h & 0xFF00 == 0xDE00:
        return Insn(off, 2, "udf")
    if h & 0xFF00 == 0xDF00:
        return Insn(off, 2, "svc")
    if h & 0xFF00 == 0xBE00:
        return Insn(off, 2, "bkpt")
    if h & 0xFF87 == 0x4700:
        return Insn(off, 2, "bx", reg=(h >> 3) & 0xF)
    if h & 0xFF87 == 0x4780:
        return Insn(off, 2, "blx", reg=(h >> 3) & 0xF)
    if h & 0xFF00 == 0xBD00:
        return Insn(off, 2, "pop_pc")
    if h & 0xFF87 == 0x4687:          # mov pc, rm
        return Insn(off, 2, "mov_pc", reg=(h >> 3) & 0xF)
    lit = ldr_literal(data, off)
    if lit is not None:
        return Insn(off, 2, "ldr_lit", lit[1], reg=lit[0])
    a = adr_target(data, off)
    if a is not None:
        return Insn(off, 2, "adr", a[1], reg=a[0])
    if h & 0xFF00 == 0x4400 and (h & 0x87) == 0x87:   # add pc, rm
        return Insn(off, 2, "mov_pc", reg=(h >> 3) & 0xF)
    if _undefined16(h):
        return Insn(off, 2, "invalid")
    return Insn(off, 2, "other")


ISA_REJECT_KINDS = frozenset({"invalid", "udf", "svc", "bkpt"})


def isa_problems(code: bytes, start: int = 0, end: int | None = None,
                 skip=frozenset()) -> list[tuple[int, str, str]]:
    """(offset, bytes hex, kind) for every encoding in ``code[start:end]`` that a
    Cortex-M0+ helper or hook must not contain (thumb-correctness-r2-03).

    Linear decode; halfword positions in ``skip`` (literal slots) are data.
    Rejected: anything ``classify`` marks ``invalid`` (ARMv7-M-only encodings
    such as ``cbz``, ``IT``, ``ldr.w``, ``add.w``), ``udf``, ``svc``, ``bkpt``,
    and any 32-bit form other than BL/MSR/MRS/DSB/DMB/ISB. A rejected
    32-bit prefix resynchronises at the next halfword.
    """
    end = len(code) if end is None else end
    out = []
    o = start
    while o + 2 <= end:
        if o in skip:
            o += 2
            continue
        ins = classify(code, o)
        wide = is_32bit(hw(code, o))
        if ins.kind in ISA_REJECT_KINDS or (ins.length == 4 and ins.kind not in ("bl", "wide")):
            out.append((o, code[o:o + (4 if wide else 2)].hex(), ins.kind))
            o += 2
            continue
        if ins.length == 4 and o + 4 > end:
            out.append((o, code[o:end].hex(), "truncated 32-bit encoding"))
            break
        o += ins.length
    return out


def outbound_edges(code: bytes, skip=frozenset(), slots=frozenset()) -> list[tuple[int, str, int]]:
    """(offset, kind, relative target) of every position-dependent edge that
    leaves ``code`` (thumb-correctness-r3-02).

    Linear decode as ``isa_problems`` (halfwords in ``skip`` are data). A
    ``bl``/``b``/``bcc`` whose target, or an ``ldr`` literal / ``adr`` whose
    word, lies outside ``[0, len(code))`` is reported unless its offset is in
    ``slots`` (declared relocation slots, bound at instantiation).
    """
    out = []
    o = 0
    while o + 2 <= len(code):
        if o in skip:
            o += 2
            continue
        ins = classify(code, o)
        if ins.kind in ("bl", "b", "bcc", "ldr_lit", "adr") and o not in slots and ins.target is not None:
            hi = len(code) - (4 if ins.kind in ("ldr_lit", "adr") else 2)
            if not 0 <= ins.target <= hi:
                out.append((o, ins.kind, ins.target))
        o += ins.length if ins.kind not in ISA_REJECT_KINDS else 2
    return out


def _undefined16(h: int) -> bool:
    """16-bit encodings that are UNDEFINED or unpredictable on ARMv6-M."""
    top = h >> 8
    if top in (0xB1, 0xB3, 0xB9, 0xBB, 0xB7, 0xB8):   # cbz/cbnz (v7-M) and unallocated
        return True
    if top == 0xB6:                                   # only cpsie i / cpsid i exist
        return h not in (0xB662, 0xB672)
    if top == 0xBA:                                   # rev, rev16, revsh; 0xBA80.. undefined
        return (h >> 6) & 3 == 2
    if top == 0xBF:                                   # hints only; IT is v7-M
        return h & 0x0F != 0 or (h >> 4) & 0xF > 4
    return False


# ------------------------------------------------- register definitions ----
def writes_regs(data: bytes, off: int) -> frozenset[int]:
    """Low/high registers a 16-bit instruction may write (conservative).

    Unknown or multi-register forms over-approximate (return every register they
    could touch) so a provenance check built on this never misses a definition.
    """
    h = hw(data, off)
    if is_32bit(h):
        if bl_target(data, off) is not None:
            return frozenset({0, 1, 2, 3, 12, 14})  # AAPCS caller-clobbered + LR
        return frozenset(range(16))
    top5 = h >> 11
    if top5 in (0x00, 0x01, 0x02):                 # lsl/lsr/asr imm
        return frozenset({h & 7})
    if top5 == 0x03:                               # add/sub reg/imm3
        return frozenset({h & 7})
    if top5 in (0x04, 0x06, 0x07):                 # movs/adds/subs imm8
        return frozenset({(h >> 8) & 7})
    if top5 == 0x05:                               # cmp imm8
        return frozenset()
    if (h & 0xFC00) == 0x4000:                     # data processing
        op = (h >> 6) & 0xF
        if op in (0x8, 0xA, 0xB):                  # tst, cmp, cmn
            return frozenset()
        return frozenset({h & 7})
    if (h & 0xFC00) == 0x4400:                     # hi-reg ops / bx / blx
        op = (h >> 8) & 3
        rd = (h & 7) | ((h >> 4) & 8)
        if op == 1:                                # cmp
            return frozenset()
        if op == 3:                                # bx / blx
            return frozenset({0, 1, 2, 3, 12, 14}) if h & 0x80 else frozenset()
        return frozenset({rd})
    if top5 == 0x09:                               # ldr literal
        return frozenset({(h >> 8) & 7})
    if (h & 0xF000) == 0x5000:                     # ldr/str register offset
        op = (h >> 9) & 7
        return frozenset() if op in (0, 1, 2) else frozenset({h & 7})
    if (h & 0xE000) == 0x6000 or (h & 0xF000) == 0x8000:   # ldr/str imm
        return frozenset({h & 7}) if h & 0x0800 else frozenset()
    if (h & 0xF000) == 0x9000:                     # ldr/str sp
        return frozenset({(h >> 8) & 7}) if h & 0x0800 else frozenset()
    if (h & 0xF000) == 0xA000:                     # adr / add rd, sp
        return frozenset({(h >> 8) & 7})
    if (h & 0xFF00) == 0xB000:                     # add/sub sp
        return frozenset({13})
    if (h & 0xFF00) in (0xB200,):                  # sxth/sxtb/uxth/uxtb
        return frozenset({h & 7})
    if (h & 0xFF00) == 0xBA00:                     # rev
        return frozenset({h & 7})
    if (h & 0xFE00) == 0xB400:                     # push
        return frozenset({13})
    if (h & 0xFE00) == 0xBC00:                     # pop
        regs = {r for r in range(8) if h & (1 << r)}
        regs.add(13)
        if h & 0x100:
            regs.add(15)
        return frozenset(regs)
    if (h & 0xF000) == 0xC000:                     # stm/ldm
        rn = (h >> 8) & 7
        if h & 0x0800:
            return frozenset({rn} | {r for r in range(8) if h & (1 << r)})
        return frozenset({rn})
    if (h & 0xF000) == 0xD000 or (h & 0xF800) == 0xE000:
        return frozenset()
    return frozenset(range(16))
