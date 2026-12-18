"""ARMv6-M decode/encode against capstone and the existing BL encoder (design 10)."""
from __future__ import annotations

import random
import re
from functools import lru_cache
from pathlib import Path

import capstone
import pytest

from whip.fwadapter import codemap, container, thumb
from whip.fwoptical_io import _bl

FW = Path(__file__).resolve().parents[1] / "firmware"
MAPS = ("rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin")
_md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)


@lru_cache(maxsize=None)
def mapped(name: str):
    d = (FW / name).read_bytes()
    c = container.parse(d)
    return d, c.bias, codemap.build(d, c.bias, c.tail.ram_image_src)


def _cap(d: bytes, off: int, bias: int):
    ins = next(_md.disasm(d[off:off + 4], off + bias), None)
    return ins


@pytest.mark.parametrize("name", MAPS)
def test_branch_and_literal_decoders_agree_with_capstone(name):
    d, bias, cm = mapped(name)
    counts = {"bl": 0, "b": 0, "bcc": 0, "ldr_lit": 0}
    for off, ins in cm.insns.items():
        if ins.kind not in counts:
            continue
        cap = _cap(d, off, bias)
        assert cap is not None, hex(off)
        if ins.kind == "ldr_lit":
            m = re.search(r"\[pc(?:, #(0x[0-9a-f]+|\d+))?\]", cap.op_str)
            assert cap.mnemonic == "ldr" and m, cap.op_str
            lit = ((off + 4) & ~3) + (int(m.group(1), 0) if m.group(1) else 0)
            assert lit == ins.target
        else:
            target = int(re.search(r"#(-?(?:0x[0-9a-f]+|\d+))", cap.op_str).group(1), 0) & 0xFFFFFFFF
            assert (ins.target + bias) & 0xFFFFFFFF == target, (hex(off), cap.mnemonic, cap.op_str)
        counts[ins.kind] += 1
    assert all(v > 100 for v in counts.values()), counts


def test_rom_target_bls_decode_with_j_bits_not_both_set():
    d, bias, cm = mapped("rt02cr-stock-3.12.02.bin")
    rom = [o for o, i in cm.insns.items() if i.kind == "bl" and i.target + bias < 0x200000]
    assert rom
    j_not_both = [o for o in rom if (thumb.hw(d, o + 2) & 0x2800) != 0x2800]
    assert j_not_both, "expected ROM calls whose J1/J2 are not both 1"
    for o in j_not_both[:50]:
        cap = _cap(d, o, bias)
        target = int(re.search(r"#(-?0x[0-9a-f]+)", cap.op_str).group(1), 16) & 0xFFFFFFFF
        assert thumb.bl_target(d, o) + bias == target


def test_encode_bl_parity_with_fwoptical_io():
    rng = random.Random(1234)
    bias = 0x825FB0
    for _ in range(2000):
        src = rng.randrange(0x450, 0x24000, 2)
        tgt = rng.randrange(0x450, 0x24000, 2)
        assert thumb.encode_bl(src, tgt) == _bl(bias + src, (bias + tgt) | 1)
        assert thumb.bl_target(thumb.encode_bl(src, tgt), 0) + src == tgt


def test_encoders_refuse_out_of_range_and_round_trip():
    with pytest.raises(ValueError):
        thumb.encode_bl(0x450, 0x450 + (1 << 25))
    with pytest.raises(ValueError):
        thumb.encode_bl(0x451, 0x460)
    assert thumb.b_target(thumb.encode_b(0x1000, 0x1100), 0) + 0x1000 == 0x1100
    with pytest.raises(ValueError):
        thumb.encode_b(0x1000, 0x1000 + 4096)
    enc = thumb.encode_bcc(0, 0xBFE2, 0xC01E)
    assert enc == bytes.fromhex("1cd0")                   # the RT12COL selector redirect
    assert thumb.bcc(enc, 0) == (0, 0xC01E - 0xBFE2)
    with pytest.raises(ValueError):
        thumb.encode_bcc(0, 0x1000, 0x1200)
    with pytest.raises(ValueError):
        thumb.encode_bcc(0xE, 0x1000, 0x1010)


def test_classify_terminators_and_invalid():
    assert thumb.classify(bytes.fromhex("7047"), 0).kind == "bx"
    assert thumb.classify(bytes.fromhex("10bd"), 0).kind == "pop_pc"
    assert thumb.classify(bytes.fromhex("00bf"), 0).kind == "other"
    assert thumb.classify(bytes.fromhex("00b1"), 0).kind == "invalid"     # cbz is v7-M only
    assert 7 in thumb.writes_regs(bytes.fromhex("203f"), 0)               # subs r7,#0x20
    assert 7 not in thumb.writes_regs(bytes.fromhex("3870"), 0)           # strb r0,[r7]
