"""OTA images for Abhay's RT02CR ring (R02_D507, factory RT02CR_3.12.01_260428).

No vendor download exists for 3.12.01, so the source is the installed
application partition read twice over CD01 (2026-10-10) with identical SHA.
Two outputs, both built from exactly that body:

* ``stock_ota``  -- the factory firmware in a QRing wrapper: the restore image.
* ``hz25_ota``   -- the same firmware with ONLY the raw-motion producer period
                    changed from #125 (1000 ms) to #4 (32 ms, measured 25 Hz on
                    3.12.00), plus the version text 3.12.01 -> 3.12.91 so the
                    app can tell the two apart. Health code is untouched.

Every edit asserts its original bytes and instruction context first. Nothing
here talks to a ring.
"""

from __future__ import annotations

import hashlib

from whip import fwbuild


HARDWARE = "RT02CR_V3.1"
STOCK_VERSION = "RT02CR_3.12.01_260428"
HZ25_VERSION = "RT02CR_3.12.91_260428"
QRING_MAGIC = bytes.fromhex("e5c3bd81")
OUTER_HEADER_SIZE = 0x50
NESTED_HEADER_SIZE = 0x400

# The verified installed partition (nested header + payload) and its payload.
PARTITION_SHA256 = "764da64eb02b56b090a8e9f4372a5e1f6f4c7ff13107513eaa7543a1abca58d9"
PAYLOAD_SHA256 = "2260bc4a46050f791101cffcaa214230cfa8b77cff0c8e91a3609336f4f9cabd"

# File offsets (QRing OTA layout, payload at 0x450).
RAW_PERIOD_OFFSET = 0x2246
# ldr r0,[pc,#0xf0]; movs r2,#0x7d; movs r3,#1; lsls r2,r2,#3; ldr r1,[pc,#0xf8]; subs r0,#0x10
RAW_PERIOD_CONTEXT = bytes.fromhex("3c48" "7d22" "0123" "d200" "3e49" "1038")
RAW_PERIOD_CONTEXT_START = 0x2244
STOCK_PERIOD_IMM = 0x7D
HZ25_PERIOD_IMM = 0x04
VERSION_TEXT_OFFSETS = (0x1EFC, 0x773C, 0x90B4)
STOCK_VERSION_TEXT = b"3.12.01_"
HZ25_VERSION_TEXT = b"3.12.91_"

# 3.12.91 on the ring (2026-10-11): 852 packets in 30 s, split evenly over
# A1 subtypes 1/2/3/5, so accel arrived at only 7 Hz. The published 3.12.00
# 25 Hz image NOPs the notify call for subtypes 1, 2 and 5 in the raw producer
# and keeps only subtype 3 (accel). These are the same three calls here. Each
# is `bl` to the notify routine at file 0x7c04, and the following instruction
# never reads its result.
ACCEL_ONLY_VERSION = "RT02CR_3.12.92_260428"
ACCEL_ONLY_VERSION_TEXT = b"3.12.92_"
NOTIFY_TARGET = 0x7C04
DROPPED_NOTIFY_CALLS = {0x1E50: 1, 0x1EAA: 2, 0x1F68: 5}  # file offset -> A1 subtype
KEPT_NOTIFY_CALL = 0x1F26                                 # subtype 3, accel
THUMB_NOP_PAIR = bytes.fromhex("00bf00bf")


def _bl_target(image: bytes, offset: int) -> int | None:
    """Target file offset of a 32-bit Thumb BL at offset, else None."""
    hi = int.from_bytes(image[offset:offset + 2], "little")
    lo = int.from_bytes(image[offset + 2:offset + 4], "little")
    if (hi & 0xF800) != 0xF000 or (lo & 0xF800) != 0xF800:
        return None
    s = (hi >> 10) & 1
    imm10, imm11 = hi & 0x3FF, lo & 0x7FF
    j1, j2 = (lo >> 13) & 1, (lo >> 11) & 1
    i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
    value = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        value -= 1 << 25
    return offset + 4 + value


def _ascii_field(value: str) -> bytes:
    raw = value.encode("ascii")
    if len(raw) >= 0x20:
        raise ValueError("identity field too long")
    return raw + bytes(0x20 - len(raw))


def _wrap(body: bytes, version: str) -> bytes:
    """QRing wrapper around a nested header + payload; derived fields refreshed."""
    image = bytearray(OUTER_HEADER_SIZE) + bytearray(body)
    image[0:4] = QRING_MAGIC
    image[4:8] = len(body).to_bytes(4, "little")
    image[8:12] = len(body).to_bytes(4, "little")
    image[0x10:0x30] = _ascii_field(version)
    image[0x30:0x50] = _ascii_field(HARDWARE)
    return fwbuild.refresh(bytes(image))


def _check_partition(partition: bytes) -> None:
    if hashlib.sha256(partition).hexdigest() != PARTITION_SHA256:
        raise ValueError("not the verified R02_D507 3.12.01 partition")
    if hashlib.sha256(partition[NESTED_HEADER_SIZE:]).hexdigest() != PAYLOAD_SHA256:
        raise ValueError("payload SHA differs from the twice-read value")


def stock_ota(partition: bytes) -> bytes:
    _check_partition(partition)
    image = _wrap(partition, STOCK_VERSION)
    problems = verify(image, STOCK_VERSION)
    if problems:
        raise ValueError("; ".join(problems))
    return image


def hz25_ota(partition: bytes) -> bytes:
    stock = bytearray(stock_ota(partition))
    start = RAW_PERIOD_CONTEXT_START
    if bytes(stock[start:start + len(RAW_PERIOD_CONTEXT)]) != RAW_PERIOD_CONTEXT:
        raise ValueError("raw-motion period instruction context differs")
    if stock[RAW_PERIOD_OFFSET] != STOCK_PERIOD_IMM:
        raise ValueError("raw-motion period immediate is not the stock #125")
    stock[RAW_PERIOD_OFFSET] = HZ25_PERIOD_IMM
    for offset in VERSION_TEXT_OFFSETS:
        end = offset + len(STOCK_VERSION_TEXT)
        if bytes(stock[offset:end]) != STOCK_VERSION_TEXT:
            raise ValueError(f"version text at {offset:#x} differs")
        stock[offset:end] = HZ25_VERSION_TEXT
    stock[0x10:0x30] = _ascii_field(HZ25_VERSION)
    image = fwbuild.refresh(bytes(stock))
    problems = verify(image, HZ25_VERSION)
    if problems:
        raise ValueError("; ".join(problems))
    return image


def accel_only_ota(partition: bytes) -> bytes:
    """3.12.91 plus the three non-accel raw notifications removed."""
    image = bytearray(hz25_ota(partition))
    for offset in VERSION_TEXT_OFFSETS:
        end = offset + len(HZ25_VERSION_TEXT)
        if bytes(image[offset:end]) != HZ25_VERSION_TEXT:
            raise ValueError(f"version text at {offset:#x} differs")
        image[offset:end] = ACCEL_ONLY_VERSION_TEXT
    if _bl_target(bytes(image), KEPT_NOTIFY_CALL) != NOTIFY_TARGET:
        raise ValueError("accel notify call is not where expected")
    for offset, subtype in DROPPED_NOTIFY_CALLS.items():
        if _bl_target(bytes(image), offset) != NOTIFY_TARGET:
            raise ValueError(f"subtype {subtype} notify call at {offset:#x} differs")
        image[offset:offset + 4] = THUMB_NOP_PAIR
    image[0x10:0x30] = _ascii_field(ACCEL_ONLY_VERSION)
    result = fwbuild.refresh(bytes(image))
    problems = verify(result, ACCEL_ONLY_VERSION)
    if problems:
        raise ValueError("; ".join(problems))
    return result


def verify(image: bytes, version: str) -> list[str]:
    problems = list(fwbuild.verify(image))
    if image[0:4] != QRING_MAGIC:
        problems.append("wrong wrapper magic")
    body = len(image) - OUTER_HEADER_SIZE
    for offset in (4, 8):
        if int.from_bytes(image[offset:offset + 4], "little") != body:
            problems.append(f"outer body length at {offset:#x} is stale")
    if image[0x10:0x30] != _ascii_field(version):
        problems.append("outer firmware identity differs")
    if image[0x30:0x50] != _ascii_field(HARDWARE):
        problems.append("outer hardware identity differs")
    return problems


def changed_payload_offsets(a: bytes, b: bytes) -> list[int]:
    if len(a) != len(b):
        raise ValueError("images differ in length")
    return [i for i in range(fwbuild.PAYLOAD_START, len(a)) if a[i] != b[i]]
