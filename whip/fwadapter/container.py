"""OTA container parsing, verification and refresh for the unified adapter.

Offline only: bytes in, typed facts or ``Refusal`` out. This module never opens
a file, never writes one and never talks to a ring. It recognises only the
``e5c3bd81`` RT02CR/RT12COL QRing wrapper around a Realtek application image;
the foreign ``78563412`` (R02_V3.0 lineage) container is detected and refused.

Every check here is structural. A container that passes is internally
consistent, which says nothing about whether it boots on hardware.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Literal

from whip.fwadapter.contracts import (
    APP_PARTITION_ADDRESS, APP_PAYLOAD_ADDRESS, APP_PARTITION_SIZE, FOREIGN_MAGIC,
    HEADER_UUID, MAX_PAYLOAD_LENGTH, NOT_READY_BIT, OTA_MAGIC,
    PAYLOAD_START, RAM_WINDOW, WRAPPER_SIZE, Refusal, RefusalCode,
)

BODY_SUM_OFFSET = 0x0C
WRAPPER_FIRMWARE_OFFSET = 0x10
WRAPPER_HARDWARE_OFFSET = 0x30
FLAGS_OFFSET = WRAPPER_SIZE + 0x02
PAYLOAD_LENGTH_OFFSET = WRAPPER_SIZE + 0x08
UUID_OFFSET = WRAPPER_SIZE + 0x0C
LOAD_ADDRESS_OFFSETS = (WRAPPER_SIZE + 0x1C, WRAPPER_SIZE + 0x20)
PARTITION_ADDRESS_OFFSET = WRAPPER_SIZE + 0x28
SHA256_OFFSET = WRAPPER_SIZE + 0x174
SHA256_LEN = 32
NESTED_MAGIC = bytes.fromhex("0c00")
NESTED_ID = bytes.fromhex("93270000")
ENTRY_STUB = bytes.fromhex("00480047")      # ldr r0,[pc,#0]; bx r0
OVERLAY_SIZE = 0xC8
MIN_SIZE = PAYLOAD_START + 16
BSS_SLACK = 0x10000                 # BSS may extend one 64 KiB bank past RAM_WINDOW (emulator maps 0x220000)
MAX_SIZE = WRAPPER_SIZE + APP_PARTITION_SIZE

# Derived fields a size-preserving rebuild may change (P-DIFF).
DERIVED_RANGES = (
    (BODY_SUM_OFFSET, BODY_SUM_OFFSET + 4),
    (FLAGS_OFFSET, FLAGS_OFFSET + 2),
    (SHA256_OFFSET, SHA256_OFFSET + SHA256_LEN),
)
WRAPPER_STRING_RANGE = (WRAPPER_FIRMWARE_OFFSET, WRAPPER_HARDWARE_OFFSET)

# Stored-SHA schemes (UNIFIED_ADAPTER_PHASE2.md F2-4, 7.1). Vendor-shipped
# images store SHA-256 over three regions of the nested header + payload,
# offsets relative to the nested header at file 0x50; ``None`` = to EOF. The
# gaps it leaves out are nested [0x00,0x0c) (magic, flags, type, length),
# [0x174,0x194) (the SHA field itself) and [0x2f0,0x3f0). Rebuilt images
# (``refresh``) store the payload scheme, SHA-256 of file 0x450..EOF. Both
# schemes cover every payload byte. Verified on three archived files only;
# nothing here writes the vendor scheme.
VENDOR_SHA_REGIONS = ((0x0C, 0x174), (0x194, 0x2F0), (0x3F0, None))
SHA_SCHEMES = ("payload", "vendor-3region")
ShaScheme = Literal["payload", "vendor-3region"]


def vendor_digest(header_and_payload: bytes) -> bytes:
    """SHA-256 of the vendor three regions of ``header_and_payload`` (nested header first)."""
    h = hashlib.sha256()
    for start, end in VENDOR_SHA_REGIONS:
        h.update(header_and_payload[start:end])
    return h.digest()


def partition_sha_scheme(partition: bytes) -> ShaScheme | None:
    """Scheme under which a nested header + payload's stored SHA verifies, or None.

    ``partition`` starts at the nested header (file 0x50). The payload scheme is
    checked first, so an image valid under both reports ``payload``.
    """
    partition = bytes(partition)
    nested_sha = SHA256_OFFSET - WRAPPER_SIZE
    nested_payload = PAYLOAD_START - WRAPPER_SIZE
    if len(partition) <= nested_payload:
        return None
    stored = partition[nested_sha:nested_sha + SHA256_LEN]
    if stored == hashlib.sha256(partition[nested_payload:]).digest():
        return "payload"
    if stored == vendor_digest(partition):
        return "vendor-3region"
    return None


def sha_scheme(data: bytes) -> ShaScheme | None:
    """Scheme under which a full OTA container's stored SHA verifies, or None."""
    return partition_sha_scheme(bytes(data)[WRAPPER_SIZE:])


VERSION_RECORD = re.compile(rb"(\d\.\d\d\.\d\d_)\x00{4}(\d{6})")


@dataclass(frozen=True)
class TailChain:
    reset_pool: int                 # file offset of the 8-word reset pool
    ram_image_src: int              # file offset of the first copied block (RAM code + data)
    ram_image_len: int
    ram_image_dst: int              # AbsAddr
    init_src: int                   # file offset of the second copied block
    init_len: int
    init_dst: int                   # AbsAddr
    bss_start: int                  # AbsAddr
    bss_len: int
    overlay_descriptor: int         # file offset
    overlay_load: int               # file offset of the relocated overlay (last 0xC8 bytes)

    @property
    def ram_data_range(self) -> tuple[int, int]:
        """[start, end) AbsAddr of every RAM byte the image initialises or zeroes."""
        return self.ram_image_dst, self.bss_start + self.bss_len


@dataclass(frozen=True)
class Container:
    size: int
    file_sha256: str
    payload_sha256: str
    flags: int
    stored_sha256: str
    header_sha_valid: bool          # stored SHA verifies under either scheme
    not_ready: bool
    wrapper_firmware: str
    hardware: str
    bias: int
    entry: int                      # file offset of the application entry function
    tail: TailChain
    version_records: tuple[tuple[int, int], ...]
    embedded_release: str
    embedded_date: str
    sha_scheme: ShaScheme | None = None

    @property
    def header_state(self) -> str:
        if self.header_sha_valid and not self.not_ready:
            return "ready"
        return "vendor"


def _ascii(data: bytes, off: int) -> str:
    raw = data[off:off + 0x20].split(b"\0", 1)[0]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"field": hex(off), "error": str(exc)}) from exc


def file_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_magic(data: bytes) -> None:
    """I1: wrapper magic; the R02_V3.0 container is a distinct, refused format."""
    if data[:4] == FOREIGN_MAGIC:
        raise Refusal(RefusalCode.CONTAINER_FOREIGN, "I1", {"magic": data[:4].hex()})
    if data[:4] != OTA_MAGIC:
        raise Refusal(RefusalCode.CONTAINER, "I1", {"magic": data[:4].hex()})


def check_structure(data: bytes) -> None:
    """I2: lengths, body sum, nested header template, load addresses."""
    n = len(data)
    if not MIN_SIZE <= n <= MAX_SIZE:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"size": n})
    body = n - WRAPPER_SIZE
    for off in (4, 8):
        if struct.unpack_from("<I", data, off)[0] != body:
            raise Refusal(RefusalCode.CONTAINER, "I2", {"outer_length_at": hex(off)})
    if struct.unpack_from("<I", data, BODY_SUM_OFFSET)[0] != sum(data[WRAPPER_SIZE:]) & 0xFFFFFFFF:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"body_sum": "stale"})
    if data[WRAPPER_SIZE:WRAPPER_SIZE + 2] != NESTED_MAGIC:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"nested_magic": data[0x50:0x52].hex()})
    if data[WRAPPER_SIZE + 4:WRAPPER_SIZE + 8] != NESTED_ID:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"nested_id": data[0x54:0x58].hex()})
    if data[UUID_OFFSET:UUID_OFFSET + 16] != HEADER_UUID:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"uuid": data[UUID_OFFSET:UUID_OFFSET + 16].hex()})
    length = struct.unpack_from("<I", data, PAYLOAD_LENGTH_OFFSET)[0]
    if length != n - PAYLOAD_START or length > MAX_PAYLOAD_LENGTH:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"payload_length": length})
    for off in LOAD_ADDRESS_OFFSETS:
        if struct.unpack_from("<I", data, off)[0] != APP_PAYLOAD_ADDRESS:
            raise Refusal(RefusalCode.CONTAINER, "I2", {"load_address_at": hex(off)})
    if struct.unpack_from("<I", data, PARTITION_ADDRESS_OFFSET)[0] != APP_PARTITION_ADDRESS:
        raise Refusal(RefusalCode.CONTAINER, "I2", {"partition_address": "unexpected"})


def header_state(data: bytes) -> tuple[int, str, bool, bool]:
    """I3: (flags, stored SHA, SHA valid, not_ready). Recorded, never repaired.

    "valid" means the stored SHA verifies under either scheme (``sha_scheme``).
    """
    flags = struct.unpack_from("<H", data, FLAGS_OFFSET)[0]
    stored = data[SHA256_OFFSET:SHA256_OFFSET + SHA256_LEN].hex()
    valid = sha_scheme(data) is not None
    return flags, stored, valid, bool(flags & NOT_READY_BIT)


def entry_vector(data: bytes) -> tuple[int, int]:
    """I4: (bias, entry file offset) from the header load address and entry stub."""
    bias = APP_PAYLOAD_ADDRESS - PAYLOAD_START
    if data[PAYLOAD_START:PAYLOAD_START + 4] != ENTRY_STUB:
        raise Refusal(RefusalCode.ENTRY_VECTOR, "I4", {"stub": data[PAYLOAD_START:PAYLOAD_START + 4].hex()})
    word = struct.unpack_from("<I", data, PAYLOAD_START + 4)[0]
    if not word & 1:
        raise Refusal(RefusalCode.ENTRY_VECTOR, "I4", {"entry_word": hex(word), "thumb": False})
    entry = (word - 1) - bias
    if not PAYLOAD_START + 8 <= entry < len(data) - 2 or entry & 1:
        raise Refusal(RefusalCode.ENTRY_VECTOR, "I4", {"entry": hex(entry)})
    if data[entry + 1] & 0xFE != 0xB4:
        raise Refusal(RefusalCode.ENTRY_VECTOR, "I4", {"entry": hex(entry), "push": False})
    return bias, entry


def tail_chain(data: bytes, bias: int) -> TailChain:
    """I5: exactly one reset pool and one overlay descriptor closing the chain."""
    n = len(data)
    end_abs = n + bias
    descs = []
    for o in range(PAYLOAD_START, n - 36 + 1, 4):
        w = struct.unpack_from("<9I", data, o)
        if w[6] == OVERLAY_SIZE and w[7] == 0 and w[8] == 0 \
                and w[1] + OVERLAY_SIZE == end_abs and w[2] == end_abs:
            descs.append(o)
    if len(descs) != 1:
        raise Refusal(RefusalCode.TAIL_CHAIN, "I5", {"overlay_descriptors": [hex(d) for d in descs]})
    desc = descs[0]
    overlay_load_abs = struct.unpack_from("<I", data, desc + 4)[0]
    pools = []
    lo_ram, hi_ram = RAM_WINDOW
    for o in range(PAYLOAD_START, n - 32 + 1, 4):
        l1, s1, d1, l2, s2, d2, bl, bs = struct.unpack_from("<8I", data, o)
        if not (s1 + l1 == s2 and s2 + l2 == overlay_load_abs and s2 - bias == desc):
            continue
        if not (lo_ram <= d1 and d1 + l1 == d2 and d2 + l2 == bs and bs + bl <= hi_ram + BSS_SLACK):
            continue
        if not (PAYLOAD_START + bias < s1 < end_abs):
            continue
        pools.append(o)
    if len(pools) != 1:
        raise Refusal(RefusalCode.TAIL_CHAIN, "I5", {"reset_pools": [hex(p) for p in pools]})
    l1, s1, d1, l2, s2, d2, bl, bs = struct.unpack_from("<8I", data, pools[0])
    return TailChain(
        reset_pool=pools[0], ram_image_src=s1 - bias, ram_image_len=l1, ram_image_dst=d1,
        init_src=s2 - bias, init_len=l2, init_dst=d2, bss_start=bs, bss_len=bl,
        overlay_descriptor=desc, overlay_load=overlay_load_abs - bias,
    )


def version_records(data: bytes, hardware: str) -> tuple[tuple[tuple[int, int], ...], str, str]:
    """I7: exactly three equal records; the first is followed by ``00 00`` + hardware."""
    matches = list(VERSION_RECORD.finditer(data, PAYLOAD_START))
    if len(matches) != 3:
        raise Refusal(RefusalCode.VERSION_RECORD, "I7", {"records": len(matches)})
    values = {(m.group(1), m.group(2)) for m in matches}
    if len(values) != 1:
        raise Refusal(RefusalCode.VERSION_RECORD, "I7", {"records": "unequal"})
    first = matches[0]
    follow = b"\x00\x00" + hardware.encode("ascii") + b"\x00"
    if data[first.end():first.end() + len(follow)] != follow:
        raise Refusal(RefusalCode.VERSION_RECORD, "I7", {"first_record": "not followed by hardware"})
    release, date = values.pop()
    return (tuple((m.start(1), m.start(2)) for m in matches),
            release.decode("ascii"), date.decode("ascii"))


def hardware_string(data: bytes) -> str:
    return _ascii(data, WRAPPER_HARDWARE_OFFSET)


def parse(data: bytes) -> Container:
    """I1..I5 and I7 (I6, the family table, lives in identify)."""
    check_magic(data)
    check_structure(data)
    flags, stored, valid, not_ready = header_state(data)
    bias, entry = entry_vector(data)
    tail = tail_chain(data, bias)
    hardware = _ascii(data, WRAPPER_HARDWARE_OFFSET)
    records, release, date = version_records(data, hardware)
    return Container(
        size=len(data), file_sha256=file_sha256(data),
        payload_sha256=hashlib.sha256(data[PAYLOAD_START:]).hexdigest(),
        flags=flags, stored_sha256=stored, header_sha_valid=valid, not_ready=not_ready,
        wrapper_firmware=_ascii(data, WRAPPER_FIRMWARE_OFFSET), hardware=hardware,
        bias=bias, entry=entry, tail=tail, version_records=records,
        embedded_release=release, embedded_date=date, sha_scheme=sha_scheme(data),
    )


def verify(data: bytes, *, require_ready: bool = True) -> list[str]:
    """Every structural problem; empty means internally consistent (not bootable)."""
    problems: list[str] = []
    try:
        check_magic(data)
        check_structure(data)
    except Refusal as exc:
        return [str(exc)]
    flags, _stored, valid, not_ready = header_state(data)
    if not valid:                   # neither the payload nor the vendor scheme verifies
        problems.append("payload SHA-256 stale")
    if require_ready and not_ready:
        problems.append(f"not_ready set in flags {flags:#06x}")
    return problems


def ascii_field(value: str) -> bytes:
    encoded = value.encode("ascii")
    if not 1 <= len(encoded) <= 0x1F:
        raise ValueError("wrapper string must be 1..31 ASCII bytes")
    return encoded + bytes(0x20 - len(encoded))


def refresh(data: bytes, *, wrapper_firmware: str | None = None) -> bytes:
    """Recompute derived fields: SHA, clear not_ready, outer lengths, body sum last."""
    out = bytearray(data)
    if wrapper_firmware is not None:
        out[WRAPPER_FIRMWARE_OFFSET:WRAPPER_HARDWARE_OFFSET] = ascii_field(wrapper_firmware)
    out[SHA256_OFFSET:SHA256_OFFSET + SHA256_LEN] = hashlib.sha256(bytes(out[PAYLOAD_START:])).digest()
    flags = struct.unpack_from("<H", out, FLAGS_OFFSET)[0] & ~NOT_READY_BIT
    struct.pack_into("<H", out, FLAGS_OFFSET, flags)
    struct.pack_into("<II", out, 4, len(out) - WRAPPER_SIZE, len(out) - WRAPPER_SIZE)
    struct.pack_into("<I", out, BODY_SUM_OFFSET, sum(out[WRAPPER_SIZE:]) & 0xFFFFFFFF)
    return bytes(out)


def dfu_dry_run(data: bytes, init_type: int = 0x04) -> dict:
    """Offline DFU framing dry run (whip.dfu, no transport): frame every chunk,
    re-assemble the payloads and require byte equality with the image."""
    from whip import dfu
    count = dfu.chunk_count(len(data))
    rebuilt = bytearray()
    for index in range(count):
        frame = dfu.data_frame(data, index)
        if dfu.crc16_modbus(frame.payload) != frame.payload_crc16:
            raise ValueError("DFU frame CRC mismatch")
        if int.from_bytes(frame.payload[:2], "little") != index + 1:
            raise ValueError("DFU frame index mismatch")
        rebuilt += frame.payload[2:]
    init = dfu.init_frame(data, init_type)
    return {"chunks": count, "crc16": dfu.crc16_modbus(data), "sum16": dfu.checksum16(data),
            "init_type": init_type, "size": len(data), "init_frame_sha256":
            hashlib.sha256(init.bytes).hexdigest(), "reassembled_equal": bytes(rebuilt) == data}
