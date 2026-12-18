"""Fixed-plan CD01 acquisition: pure, transport injected (engineer B).

Design: docs/UNIFIED_ADAPTER.md sections 7.1, 7.2 and 7.5.

Safety limits, stated plainly:

* This module never imports bleak or ``whip.capture``, never scans, connects or
  disconnects, and never chooses a ring. The caller injects a connected client
  exposing ``write_gatt_char(uuid, packet, response=False)``; only
  ``probe/fwadapter_acquire.py`` may supply a real one, inside device
  subcommands run by the orchestrator with the user's explicit confirmation.
* The only packet this reader can build is ``CD 01 <len> <address BE32>`` (memory
  read, op 1). No other CD operation, no ``BF``/``CE``, no sensor, settings,
  flash-write or DFU command exists here. ``BatteryReader`` sends exactly one
  ``03`` battery query and nothing else.
* CD01 is not side-effect free: on the known builds every command first runs a
  stateful receive prelude, and on an unseen build (3.12.92) the first packet
  reaches unread code. Nothing here can make that safe; sessions must be idle and
  exclusive.
* CD replies carry no request identifier. Association is FIFO order on one
  connection only. Any timeout, malformed, unsolicited, late or foreign packet
  poisons the session: no further request, no retry, no reconnect, no resume.
  Integrity is finally established by equal repeated reads and payload SHA-256,
  never by the transport.
* Every readable (address, length) is fixed before the first write
  (``allow``); returned data can only select a subset, never widen it, and never
  becomes an address. A request budget is fixed before the first write and can
  only shrink.
* Unsolicited packets are logged as redacted metadata only
  (``protocol.notification_metadata``). Status quarantine is empty by default;
  quarantining a checksum-valid ``0x73`` subtype is an explicit caller decision.

Nothing here is physical validation; the fake ring in the tests is a model.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
import functools
import hashlib
import json
import math
import time
from typing import Callable, Iterable, Mapping

from whip import protocol
from whip.fwadapter import contracts as c
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import (
    PartitionDump,
    ReadPlan,
    ReadResult,
    Refusal,
    RefusalCode,
    RingIdentity,
)
from whip.fwadapter.partition import partition_budget  # re-exported API (7.1)

CD_COMMAND = 0xCD
CD_READ_OP = 0x01
BATTERY_COMMAND = protocol.CMD_BATTERY
STATUS_COMMAND = 0x73
PACKET_SIZE = protocol.PACKET_SIZE
MAX_BATCH = 8
MAX_QUARANTINE = 64
MAX_PLAN_READS = 128
MAX_PLAN_RAM_READS = 4
PROGRESS_EVERY_CHUNKS = 512
TRANSCRIPT_SCHEMA = "whip.fwadapter.transcript.v1"
READ_PLAN_SCHEMA = "whip.fwadapter.readplan.v1"
READ_RESULT_SCHEMA = "whip.fwadapter.readresult.v1"
PURPOSES = ("chip-id-attestation", "post-flash-fingerprint", "base-fingerprint")


def chunks(address: int, length: int) -> tuple[tuple[int, int], ...]:
    """Consecutive CD01 reads of at most 14 bytes covering [address, address+length)."""
    if type(address) is not int or type(length) is not int or address < 0 or length < 1:
        raise ValueError("chunks needs a non-negative int address and a positive int length")
    step = c.CD01_MAX_READ
    return tuple((address + offset, min(step, length - offset)) for offset in range(0, length, step))


HEADER_CHUNKS: tuple[tuple[int, int], ...] = chunks(c.APP_PARTITION_ADDRESS, c.NESTED_HEADER_SIZE)
FIRST_REQUEST = HEADER_CHUNKS[0]
HEADER_PASS_REQUESTS = len(HEADER_CHUNKS)
MAX_PARTITION_BUDGET = partition_budget(c.MAX_PAYLOAD_LENGTH)


@functools.lru_cache(maxsize=1)
def partition_ceiling() -> frozenset[tuple[int, int]]:
    """Every read a partition session could ever admit, fixed before the first write.

    The header chunks, plus, on the 14-byte grid from APP_PAYLOAD_ADDRESS, every
    read of 1..14 bytes ending inside the maximum payload. The header-declared
    length later selects the exact payload chunks, which are always a subset.
    """
    reads = set(HEADER_CHUNKS)
    step = c.CD01_MAX_READ
    for start in range(0, c.MAX_PAYLOAD_LENGTH, step):
        for length in range(1, min(step, c.MAX_PAYLOAD_LENGTH - start) + 1):
            reads.add((c.APP_PAYLOAD_ADDRESS + start, length))
    return frozenset(reads)


def read_packet(address: int, length: int) -> bytes:
    """The one request this module can build: ``CD 01 <len> <address BE32>``."""
    if type(address) is not int or type(length) is not int:
        raise ValueError("CD01 address and length must be int")
    if not 1 <= length <= c.CD01_MAX_READ or not 0 <= address <= 0xFFFFFFFF:
        raise ValueError("CD01 read must be 1..14 bytes at a 32-bit address")
    return bytes(protocol.make_packet(CD_COMMAND, bytes([CD_READ_OP, length]) + address.to_bytes(4, "big")))


def check_header_prefix(first14: bytes) -> int:
    """Validate the first reply: ``0c 00 ?? ?? 93 27 00 00 <L LE32> f9 4c``; return L.

    All-zero data is what the known handler returns for a non-read operation;
    it means a handler answered but did not copy memory. Stop, never adapt.
    """
    data = bytes(first14) if isinstance(first14, (bytes, bytearray)) else b""
    stage = "check_header_prefix"
    if len(data) != c.CD01_MAX_READ:
        raise Refusal(RefusalCode.ACQ_TEMPLATE, stage, {"problem": "first reply is not 14 bytes"})
    if not any(data):
        raise Refusal(RefusalCode.ACQ_TEMPLATE, stage,
                      {"problem": "all-zero data: a CD handler answered but op 1 did not copy memory"},
                      not_done="no further request was sent")
    problems = []
    if data[:2] != part.HEADER_MAGIC:
        problems.append("bytes 0..1 are not 0c 00")
    if data[part.HEADER_TYPE_OFFSET:part.HEADER_TYPE_OFFSET + 4] != part.HEADER_TYPE:
        problems.append("bytes 4..7 are not 93 27 00 00")
    if data[part.HEADER_UUID_OFFSET:c.CD01_MAX_READ] != c.HEADER_UUID[:2]:
        problems.append("bytes 12..13 are not the first two UUID bytes f9 4c")
    length = int.from_bytes(data[part.HEADER_LENGTH_OFFSET:part.HEADER_LENGTH_OFFSET + 4], "little")
    if not part.MIN_PAYLOAD_LENGTH <= length <= c.MAX_PAYLOAD_LENGTH:
        problems.append(f"declared payload length {length:#x} is outside "
                        f"{part.MIN_PAYLOAD_LENGTH:#x}..{c.MAX_PAYLOAD_LENGTH:#x}")
    if problems:
        raise Refusal(RefusalCode.ACQ_TEMPLATE, stage, {"problems": problems, "data": data.hex()},
                      not_done="no further request was sent")
    return length


def check_header(header: bytes) -> int:
    """Full nested-header template (UUID, load/partition words, L bound); return L."""
    return part.check_header_template(header, stage="check_header")


def check_identity(*, address: str, name_suffix: str, hardware: str, firmware: str,
                   observed) -> RingIdentity:
    """The identity gate, applied before any UART write or notification subscription.

    ``observed`` needs ``address``, ``name``, ``hardware`` and ``firmware``
    attributes (``capture.DeviceInfo``). Exact address, exact name suffix, exact
    DIS hardware and firmware strings. A missing field fails closed. No prefix
    matching, no ``protocol.EXPECTED_RING``.
    """
    expected = {"address": address, "name_suffix": name_suffix, "hardware": hardware,
                "firmware": firmware}
    for key, value in expected.items():
        if not isinstance(value, str) or not value or value != value.strip():
            raise Refusal(RefusalCode.ACQ_IDENTITY, "check_identity",
                          {"problem": f"expected {key} must be a non-empty exact string"})
    got = {key: getattr(observed, key, None) for key in ("address", "name", "hardware", "firmware")}
    mismatches = []
    if got["address"] != address:
        mismatches.append("address")
    if not isinstance(got["name"], str) or not got["name"].endswith(name_suffix):
        mismatches.append("name")
    if got["hardware"] != hardware:
        mismatches.append("dis_hardware")
    if got["firmware"] != firmware:
        mismatches.append("dis_firmware")
    if mismatches:
        raise Refusal(RefusalCode.ACQ_IDENTITY, "check_identity",
                      {"mismatches": mismatches, "observed": got, "expected": expected},
                      not_done="no UART command was sent and no notification was subscribed")
    return RingIdentity(address=address, name=got["name"], dis_hardware=hardware, dis_firmware=firmware)


def canonical_line(row: Mapping) -> str:
    return json.dumps(row, sort_keys=True, separators=(",", ":"))


class Transcript:
    """Hash-chained JSONL transcript.

    Each row gets ``seq`` and ``prev_sha256``; the chain head is the SHA-256 of
    the latest canonical line. ``sink`` receives every finished row (a dict);
    writers must serialise it with ``canonical_line``.
    """

    def __init__(self, sink: Callable[[dict], object] | None = None):
        self._sink = sink
        self.head = hashlib.sha256(TRANSCRIPT_SCHEMA.encode()).hexdigest()
        self.rows = 0
        self.genesis: str | None = None     # head after the FIRST row: identifies the session

    def __call__(self, item: Mapping) -> dict:
        return self.append(item)

    def append(self, item: Mapping) -> dict:
        row = dict(item)
        if "seq" in row or "prev_sha256" in row:
            raise ValueError("transcript rows may not carry seq/prev_sha256 themselves")
        row["seq"], row["prev_sha256"] = self.rows, self.head
        self.head = hashlib.sha256(canonical_line(row).encode()).hexdigest()
        if self.rows == 0:
            self.genesis = self.head
        self.rows += 1
        if self._sink is not None:
            self._sink(row)
        return row


def verify_transcript(lines: Iterable[str | bytes]) -> tuple[str, ...]:
    """Replay a written transcript; return every chain head. Raises ValueError."""
    head = hashlib.sha256(TRANSCRIPT_SCHEMA.encode()).hexdigest()
    heads = []
    for index, line in enumerate(x for x in lines if x.strip()):
        try:
            row = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"transcript row {index} is not JSON") from exc
        if row.get("seq") != index or row.get("prev_sha256") != head:
            raise ValueError(f"transcript hash chain broken at row {index}")
        head = hashlib.sha256(canonical_line(row).encode()).hexdigest()
        heads.append(head)
    return tuple(heads)


def _as_transcript(emit) -> Transcript:
    if isinstance(emit, Transcript):
        return emit
    if emit is None or callable(emit):
        return Transcript(emit)
    raise ValueError("emit must be a Transcript or a callable")


class Cd01Reader:
    """FIFO-ordered CD01 reader with a fixed allowlist, budget and poison rule.

    One deadline per batch (``timeout`` x batch length) covers the writes and the
    replies. After each batch the reader waits ``spacing`` seconds; any traffic
    in that window poisons it. Poison is terminal.
    """

    def __init__(self, client, emit, *, timeout: float = 3.0, spacing: float = 0.1,
                 batch_size: int = 1, quarantine: frozenset[int] = frozenset(),
                 max_quarantine: int = MAX_QUARANTINE):
        if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a finite positive number")
        if not isinstance(spacing, (int, float)) or not math.isfinite(spacing) or spacing < 0:
            raise ValueError("spacing must be a finite non-negative number")
        if type(batch_size) is not int or not 1 <= batch_size <= MAX_BATCH:
            raise ValueError(f"batch size must be 1..{MAX_BATCH}")
        if not isinstance(quarantine, frozenset) or any(
                type(s) is not int or not 0 <= s <= 0xFF for s in quarantine):
            raise ValueError("quarantine must be a frozenset of 0x73 subtype bytes")
        if type(max_quarantine) is not int or not 0 <= max_quarantine <= MAX_QUARANTINE:
            raise ValueError(f"max_quarantine must be 0..{MAX_QUARANTINE}")
        self.client = client
        self._transcript = _as_transcript(emit)
        self.timeout, self.spacing = float(timeout), float(spacing)
        self.batch_size = batch_size
        self.quarantine = quarantine
        self.max_quarantine = max_quarantine
        self.poisoned = False
        self.closed = False
        self.requests_sent = 0
        self.quarantined = 0
        self.unexpected = 0
        self._allowed: frozenset[tuple[int, int]] = frozenset()
        self._ceiling: frozenset[tuple[int, int]] | None = None
        self._budget: int | None = None
        self._pending: deque = deque()
        self._busy = False
        self.poison_reason: str | None = None

    # -- transcript -----------------------------------------------------
    @property
    def transcript_sha256(self) -> str:
        return self._transcript.head

    @property
    def budget(self) -> int | None:
        return self._budget

    def emit(self, item: Mapping) -> dict:
        return self._transcript.append(item)

    # -- plan -----------------------------------------------------------
    def allowed_reads(self) -> frozenset[tuple[int, int]]:
        return frozenset() if self.closed or self.poisoned else self._allowed

    def allow(self, reads: frozenset[tuple[int, int]]) -> None:
        """Replace the active allowlist.

        The first call, which must precede the first write, fixes the session
        ceiling; every later allowlist must be a subset of it, so after the
        first write the set of admissible reads only ever shrinks.
        """
        if not isinstance(reads, frozenset):
            raise ValueError("allow() needs a frozenset of (address, length)")
        if self.closed or self.poisoned:
            raise self._refuse(RefusalCode.ACQ_POISON, "allow", {"problem": "session closed"})
        for entry in reads:
            if (not isinstance(entry, tuple) or len(entry) != 2
                    or type(entry[0]) is not int or type(entry[1]) is not int
                    or not 1 <= entry[1] <= c.CD01_MAX_READ or entry[0] < 0):
                raise self._refuse(RefusalCode.ACQ_PLAN, "allow", {"problem": f"bad read {entry!r}"})
        if self._ceiling is None:
            if self.requests_sent:
                raise self._refuse(RefusalCode.ACQ_PLAN, "allow",
                                   {"problem": "allowlist fixed after the first write"})
            self._ceiling = reads
        elif not reads <= self._ceiling:
            raise self._refuse(RefusalCode.ACQ_PLAN, "allow",
                               {"problem": "allowlist may not grow beyond the session ceiling",
                                "outside": len(reads - self._ceiling)})
        self._allowed = reads

    def limit(self, max_requests: int) -> None:
        """Fix (before the first write) or shrink the request budget."""
        if type(max_requests) is not int or max_requests < 0:
            raise ValueError("request budget must be a non-negative int")
        if self._budget is None:
            if self.requests_sent:
                raise self._refuse(RefusalCode.ACQ_BUDGET, "limit",
                                   {"problem": "budget fixed after the first write"})
        elif max_requests > self._budget:
            raise self._refuse(RefusalCode.ACQ_BUDGET, "limit",
                               {"problem": "request budget may only shrink",
                                "budget": self._budget, "requested": max_requests})
        if max_requests < self.requests_sent:
            raise self._refuse(RefusalCode.ACQ_BUDGET, "limit",
                               {"problem": "budget below requests already sent"})
        self._budget = max_requests

    def close(self) -> None:
        """No further request in this session, ever."""
        self.closed = True
        self._allowed = frozenset()

    # -- poison ---------------------------------------------------------
    def _refuse(self, code: RefusalCode, stage: str, detail: Mapping) -> Refusal:
        self._poison(f"{code.value}: {dict(detail)}")
        return Refusal(code, stage, detail, not_done="no further request was sent; no retry")

    def _poison(self, reason: str, exc: BaseException | None = None) -> None:
        if not self.poisoned:
            self.poison_reason = reason
        self.poisoned = True
        error = exc or Refusal(RefusalCode.ACQ_POISON, "notify", {"reason": reason},
                               not_done="no further request was sent; no retry")
        while self._pending:
            _, _, future = self._pending.popleft()
            if not future.done():
                future.set_exception(error)

    # -- notifications --------------------------------------------------
    def notify(self, _sender, raw) -> None:
        packet = bytes(raw) if raw is not None else b""
        metadata = protocol.notification_metadata(packet)
        now = time.monotonic()
        if (metadata["command"] == STATUS_COMMAND and metadata["checksum_valid"]
                and metadata["status_subtype"] in self.quarantine):
            self.quarantined += 1
            self.emit({"kind": "quarantined_status", **metadata, "monotonic": now,
                       "read_slot_consumed": False})
            if self.quarantined > self.max_quarantine:
                self._poison("status-notification quarantine budget exceeded")
            return
        if not packet or packet[0] != CD_COMMAND:
            self.unexpected += 1
            self.emit({"kind": "unexpected_notification", **metadata, "monotonic": now})
            self._poison("foreign packet on the UART notify characteristic")
            return
        if not self._pending:
            self.unexpected += 1
            self.emit({"kind": "unsolicited_reply", **metadata, "monotonic": now,
                       "closed": self.closed})
            self._poison("CD reply with nothing pending (late, duplicate or unsolicited)")
            return
        if not metadata["checksum_valid"]:
            self.unexpected += 1
            self.emit({"kind": "invalid_reply", **metadata, "monotonic": now})
            self._poison("CD reply with bad length or checksum")
            return
        address, length, future = self._pending[0]
        if any(packet[1 + length:PACKET_SIZE - 1]):
            self.unexpected += 1
            self.emit({"kind": "invalid_reply", **metadata, "monotonic": now,
                       "problem": "nonzero padding beyond the requested length"})
            self._poison("CD reply padding is not zero: not a reply of the requested length")
            return
        self._pending.popleft()
        self.emit({"kind": "reply", "address": address, "length": length,
                   "packet": packet.hex(), "monotonic": now})
        if not future.done():
            future.set_result(packet[1:1 + length])

    # -- requests -------------------------------------------------------
    async def read_batch(self, requests) -> tuple[bytes, ...]:
        requests = tuple(requests)
        stage = "read_batch"
        if self.closed or self.poisoned or self._busy or self._pending:
            raise self._refuse(RefusalCode.ACQ_POISON, stage,
                               {"problem": "session closed, poisoned or busy"})
        if not requests or len(requests) > self.batch_size:
            raise self._refuse(RefusalCode.ACQ_PLAN, stage,
                               {"problem": f"batch must hold 1..{self.batch_size} requests"})
        for entry in requests:
            if (not isinstance(entry, tuple) or len(entry) != 2
                    or type(entry[0]) is not int or type(entry[1]) is not int
                    or entry not in self._allowed):
                raise self._refuse(RefusalCode.ACQ_PLAN, stage,
                                   {"problem": "request outside the fixed read plan",
                                    "request": repr(entry)})
        if self._budget is None:
            raise self._refuse(RefusalCode.ACQ_BUDGET, stage,
                               {"problem": "no request budget fixed before the first write"})
        if self.requests_sent + len(requests) > self._budget:
            raise self._refuse(RefusalCode.ACQ_BUDGET, stage,
                               {"budget": self._budget, "sent": self.requests_sent,
                                "requested": len(requests)})
        loop = asyncio.get_running_loop()
        futures = []
        self._busy = True
        try:
            async with asyncio.timeout(self.timeout * len(requests)):
                for address, length in requests:
                    if self.poisoned:
                        raise Refusal(RefusalCode.ACQ_POISON, stage,
                                      {"reason": self.poison_reason},
                                      not_done="no further request was sent; no retry")
                    packet = read_packet(address, length)
                    future = loop.create_future()
                    futures.append(future)
                    self._pending.append((address, length, future))
                    self.requests_sent += 1
                    self.emit({"kind": "request", "address": address, "length": length,
                               "packet": packet.hex(), "batch_size": len(requests),
                               "request_index": self.requests_sent - 1,
                               "monotonic": time.monotonic()})
                    await self.client.write_gatt_char(protocol.UART_RX_CHAR_UUID, packet,
                                                      response=False)
                result = await asyncio.gather(*futures)
            await asyncio.sleep(self.spacing)
            if self.poisoned or self._pending:
                raise Refusal(RefusalCode.ACQ_POISON, stage,
                              {"reason": self.poison_reason or "incomplete batch"},
                              not_done="no further request was sent; no retry")
            return tuple(result)
        except Refusal as exc:
            self._poison(str(exc), exc)
            raise
        except TimeoutError as exc:
            unanswered = sum(1 for future in futures if future.cancelled() or not future.done())
            self._poison("reply deadline exceeded")
            self.emit({"kind": "timeout", "unanswered": unanswered, "batch": len(futures),
                       "monotonic": time.monotonic()})
            raise Refusal(RefusalCode.ACQ_POISON, stage,
                          {"reason": "reply deadline exceeded", "timeout_s": self.timeout},
                          not_done="no further request was sent; no retry") from exc
        except Exception as exc:
            self._poison(f"transport error: {type(exc).__name__}")
            self.emit({"kind": "transport_error", "error": type(exc).__name__,
                       "monotonic": time.monotonic()})
            raise Refusal(RefusalCode.ACQ_POISON, stage,
                          {"reason": f"transport error: {type(exc).__name__}: {exc}"},
                          not_done="no further request was sent; no retry") from exc
        except BaseException:
            self._poison("cancelled")
            raise
        finally:
            self._busy = False
            for future in futures:
                if not future.done():
                    future.cancel()

    async def window(self, address: int, length: int, *, batch_size: int | None = None) -> bytes:
        size = self.batch_size if batch_size is None else batch_size
        if type(size) is not int or not 1 <= size <= self.batch_size:
            raise ValueError("window batch size must be 1..reader batch size")
        requests = chunks(address, length)
        parts = []
        for index in range(0, len(requests), size):
            parts.extend(await self.read_batch(requests[index:index + size]))
        return b"".join(parts)


def _require_fresh(reader: Cd01Reader, stage: str) -> None:
    if not isinstance(reader, Cd01Reader):
        raise ValueError("a Cd01Reader is required")
    if reader.closed or reader.poisoned or reader.requests_sent or reader._ceiling is not None:
        raise Refusal(RefusalCode.ACQ_PLAN, stage, {"problem": "reader already used; one plan per session"},
                      not_done="no request was sent")


async def _read_header_twice(reader: Cd01Reader) -> bytes:
    """First request alone and prefix-validated, then pass 1 and pass 2 at batch 1."""
    reader.allow(frozenset((FIRST_REQUEST,)))
    (first14,) = await reader.read_batch((FIRST_REQUEST,))
    try:
        length = check_header_prefix(first14)
    except Refusal:
        reader._poison("first reply failed the header prefix template")
        raise
    reader.emit({"kind": "header_prefix_ok", "payload_length": length})
    reader.allow(frozenset(HEADER_CHUNKS))
    rest = [(await reader.read_batch((entry,)))[0] for entry in HEADER_CHUNKS[1:]]
    first = first14 + b"".join(rest)
    try:
        check_header(first)
    except Refusal:
        reader._poison("header failed the template")
        raise
    second = await reader.window(c.APP_PARTITION_ADDRESS, c.NESTED_HEADER_SIZE, batch_size=1)
    if second != first:
        raise reader._refuse(RefusalCode.ACQ_DISAGREE, "header",
                             {"problem": "nested header changed between pass 1 and pass 2"})
    return first


async def collect_header(reader: Cd01Reader) -> bytes:
    """Header-only session: 148 requests, batch 1, both passes equal. No payload."""
    _require_fresh(reader, "collect_header")
    try:
        reader.allow(frozenset(HEADER_CHUNKS))
        reader.limit(2 * HEADER_PASS_REQUESTS)
        header = await _read_header_twice(reader)
        reader.emit({"kind": "header_verified", "passes": 2, "requests": reader.requests_sent,
                     "header_sha256": hashlib.sha256(header).hexdigest(),
                     "payload_length": check_header(header),
                     "flags": int.from_bytes(header[part.HEADER_FLAGS_OFFSET:
                                                    part.HEADER_FLAGS_OFFSET + 2], "little")})
        return header
    except BaseException:
        reader._poison("collect_header aborted")
        raise
    finally:
        reader.close()


async def collect_partition(reader: Cd01Reader, *, ring: RingIdentity,
                            expected_header: bytes | None = None,
                            expected_header_sha256: str | None = None,
                            expected_payload_sha256: str | None = None) -> PartitionDump:
    """One complete fixed partition session (7.2); returns a PartitionDump.

    Header twice at batch 1 (first request alone, prefix-validated), optional
    comparison with an earlier session's header, payload at the reader's batch
    size, header a third time. Exactly ``partition_budget(L)`` requests. A
    stored header SHA that verifies under neither scheme (payload or vendor
    three-region) is not a failure here: the dump is returned and only
    ``partition.authenticate`` decides. An ``expected_payload_sha256`` mismatch
    (a second session disagreeing with the first) refuses with no dump.
    """
    _require_fresh(reader, "collect_partition")
    if not isinstance(ring, RingIdentity):
        raise ValueError("ring must be a RingIdentity")
    for value in (expected_header_sha256, expected_payload_sha256):
        if value is not None and not (isinstance(value, str) and len(value) == 64
                                      and all(ch in "0123456789abcdef" for ch in value)):
            raise ValueError("expected SHA-256 values must be 64 lowercase hex digits")
    try:
        reader.allow(partition_ceiling())
        reader.limit(MAX_PARTITION_BUDGET)
        header = await _read_header_twice(reader)
        header_sha = hashlib.sha256(header).hexdigest()
        if expected_header is not None and header != bytes(expected_header):
            raise reader._refuse(RefusalCode.ACQ_DISAGREE, "collect_partition",
                                 {"problem": "header differs from the expected earlier header"})
        if expected_header_sha256 is not None and header_sha != expected_header_sha256:
            raise reader._refuse(RefusalCode.ACQ_DISAGREE, "collect_partition",
                                 {"problem": "header SHA-256 differs from the expected value",
                                  "header_sha256": header_sha})
        length = check_header(header)
        budget = partition_budget(length)
        reader.limit(budget)
        payload_reads = chunks(c.APP_PAYLOAD_ADDRESS, length)
        reader.allow(frozenset(payload_reads))
        reader.emit({"kind": "payload_phase", "payload_length": length, "budget": budget,
                     "chunks": len(payload_reads), "batch_size": reader.batch_size})
        parts = []
        for index in range(0, len(payload_reads), reader.batch_size):
            batch = payload_reads[index:index + reader.batch_size]
            parts.extend(await reader.read_batch(batch))
            done = index + len(batch)
            if done // PROGRESS_EVERY_CHUNKS != index // PROGRESS_EVERY_CHUNKS or done == len(payload_reads):
                reader.emit({"kind": "progress", "chunks": done, "total_chunks": len(payload_reads)})
        payload = b"".join(parts)
        if len(payload) != length:
            raise reader._refuse(RefusalCode.ACQ_POISON, "collect_partition",
                                 {"problem": "payload byte count differs from the declared length"})
        reader.allow(frozenset(HEADER_CHUNKS))
        final = await reader.window(c.APP_PARTITION_ADDRESS, c.NESTED_HEADER_SIZE)
        if final != header:
            raise reader._refuse(RefusalCode.ACQ_DISAGREE, "collect_partition",
                                 {"problem": "nested header changed during payload acquisition"})
        if reader.requests_sent != budget:
            raise reader._refuse(RefusalCode.ACQ_BUDGET, "collect_partition",
                                 {"sent": reader.requests_sent, "budget": budget})
        fields = part.parse_partition(header + payload)
        if expected_payload_sha256 is not None and fields.payload_sha256 != expected_payload_sha256:
            raise reader._refuse(RefusalCode.ACQ_DISAGREE, "collect_partition",
                                 {"problem": "payload SHA-256 differs from the expected earlier read",
                                  "payload_sha256": fields.payload_sha256})
        reader.close()
        reader.emit({"kind": "partition_complete", "payload_length": length,
                     "requests": reader.requests_sent, "header_sha256": header_sha,
                     "payload_sha256": fields.payload_sha256,
                     "stored_header_sha256": fields.stored_header_sha256,
                     "header_sha_valid": fields.header_sha_valid, "sha_scheme": fields.sha_scheme,
                     "headers_equal": True, "quarantined": reader.quarantined, "flags": fields.flags,
                     "dfu": False, "sensor_commands": False, "settings_commands": False,
                     "retries": False})
        dump = PartitionDump(
            ring=ring, partition=header + payload, payload_length=length, flags=fields.flags,
            stored_header_sha256=fields.stored_header_sha256, payload_sha256=fields.payload_sha256,
            header_sha_valid=fields.header_sha_valid, headers_equal=True,
            requests=reader.requests_sent, batch_size=reader.batch_size,
            quarantined=reader.quarantined, transcript_sha256=reader.transcript_sha256)
        part.mark_session_verified(dump, genesis=reader._transcript.genesis,
                                   simulated=not is_device_client(reader.client))
        return dump
    except BaseException:
        reader._poison("collect_partition aborted")
        raise
    finally:
        reader.close()


def _hex_or_none(value, length: int) -> bool:
    if value is None:
        return True
    if not isinstance(value, str) or len(value) != 2 * length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def validate_read_plan(plan: ReadPlan) -> None:
    """Refuse (R-ACQ-PLAN) any plan outside the executor's rules (7.5).

    Every read is 1..14 bytes and lies wholly inside the application partition,
    or wholly inside RAM_WINDOW; RAM reads only for chip-ID attestation and at
    most 4; 1..128 reads; repeats 1 or 2; expectation vectors aligned with the
    reads; complete ring identity. Nothing else is ever admitted.
    """
    stage = "validate_read_plan"

    def refuse(problem: str, **extra):
        raise Refusal(RefusalCode.ACQ_PLAN, stage, {"problem": problem, **extra},
                      not_done="the plan was not executed; no request was sent")

    if not isinstance(plan, ReadPlan):
        refuse("not a ReadPlan")
    if plan.schema != READ_PLAN_SCHEMA:
        refuse(f"unknown schema {plan.schema!r}")
    if plan.purpose not in PURPOSES:
        refuse(f"unknown purpose {plan.purpose!r}")
    if type(plan.repeats) is not int or plan.repeats not in (1, 2):
        refuse("repeats must be 1 or 2")
    problems = part._ring_problems(plan.ring)
    if problems:
        refuse("incomplete ring identity", problems=problems)
    if not isinstance(plan.reads, tuple) or not 1 <= len(plan.reads) <= MAX_PLAN_READS:
        refuse(f"a plan holds 1..{MAX_PLAN_READS} reads")
    for vector in (plan.expect_target, plan.expect_base):
        if not isinstance(vector, tuple) or len(vector) != len(plan.reads):
            refuse("expectation vectors must be tuples aligned with the reads")
    flash = (c.APP_PARTITION_ADDRESS, c.APP_PARTITION_ADDRESS + c.APP_PARTITION_SIZE)
    ram_reads = 0
    for index, entry in enumerate(plan.reads):
        if (not isinstance(entry, tuple) or len(entry) != 2
                or type(entry[0]) is not int or type(entry[1]) is not int):
            refuse("each read must be an (int address, int length) tuple", index=index)
        address, length = entry
        if not 1 <= length <= c.CD01_MAX_READ:
            refuse("read length outside 1..14", index=index, length=length)
        end = address + length
        if flash[0] <= address and end <= flash[1]:
            pass
        elif c.RAM_WINDOW[0] <= address and end <= c.RAM_WINDOW[1]:
            if plan.purpose != "chip-id-attestation":
                refuse("RAM reads are allowed only for chip-ID attestation", index=index)
            ram_reads += 1
        else:
            refuse("read outside the application partition and RAM window", index=index,
                   address=address)
        for vector in (plan.expect_target, plan.expect_base):
            if not _hex_or_none(vector[index], length):
                refuse("expectation must be None or lowercase hex of the read length", index=index)
    if ram_reads > MAX_PLAN_RAM_READS:
        refuse(f"at most {MAX_PLAN_RAM_READS} RAM reads", ram_reads=ram_reads)
    built = plan.installed_build
    if built is not None:
        if plan.purpose != "chip-id-attestation":
            refuse("an installed derived build is recorded only by a chip-ID attestation plan")
        if (not isinstance(built, tuple) or len(built) != 3 or not all(isinstance(x, str) for x in built)
                or not all(_hex_or_none(x, 32) and x is not None for x in built[1:])):
            refuse("installed_build must be (ledger row id, file SHA-256, payload SHA-256)")


SENTINEL_READS = 1          # one trailing re-read of the plan's first read (association check)


async def execute_read_plan(reader: Cd01Reader, plan: ReadPlan) -> ReadResult:
    """Run a validated plan once per repeat; replies in plan order (K9).

    With ``repeats=2`` both passes must be byte-equal or the result is refused.
    CD replies carry no address, so FIFO association is the only link between
    a reply and its request. After the plan, the FIRST read is requested once
    more as a sentinel and must equal the first reply: a late duplicate that
    shifted every later reply by one slot leaves the sentinel holding the
    previous read's bytes and refuses ``ACQ_DISAGREE`` (it cannot be caught
    only when the last and first reads happen to hold equal bytes). The
    sentinel reply is in the transcript, not in ``ReadResult.replies``.
    ``disconnect_confirmed`` is False here; the session owner sets it with
    ``finish_session`` after disconnecting.
    """
    validate_read_plan(plan)
    _require_fresh(reader, "execute_read_plan")
    try:
        reader.allow(frozenset(plan.reads))
        reader.limit(plan.max_requests() + SENTINEL_READS)
        reader.emit({"kind": "read_plan", "plan_sha256": plan.sha256(), "purpose": plan.purpose,
                     "reads": len(plan.reads), "repeats": plan.repeats, "sentinel_reads": SENTINEL_READS})
        passes = []
        for _ in range(plan.repeats):
            replies = []
            for index in range(0, len(plan.reads), reader.batch_size):
                replies.extend(await reader.read_batch(plan.reads[index:index + reader.batch_size]))
            passes.append(tuple(replies))
        if plan.repeats == 2 and passes[0] != passes[1]:
            differing = [i for i, (a, b) in enumerate(zip(*passes)) if a != b]
            raise reader._refuse(RefusalCode.ACQ_DISAGREE, "execute_read_plan",
                                 {"problem": "the two passes differ", "reads": differing})
        (sentinel,) = await reader.read_batch((plan.reads[0],))
        if sentinel != passes[0][0]:
            raise reader._refuse(RefusalCode.ACQ_DISAGREE, "execute_read_plan",
                                 {"problem": "the trailing sentinel re-read differs from the first reply: "
                                             "replies may be shifted against their requests"})
        if reader.requests_sent != plan.max_requests() + SENTINEL_READS:
            raise reader._refuse(RefusalCode.ACQ_BUDGET, "execute_read_plan",
                                 {"sent": reader.requests_sent, "planned": plan.max_requests() + SENTINEL_READS})
        reader.close()
        replies = tuple(r for single in passes for r in single)
        reader.emit({"kind": "read_plan_complete", "plan_sha256": plan.sha256(),
                     "requests": reader.requests_sent})
        result = ReadResult(plan_sha256=plan.sha256(), replies=replies,
                            transcript_sha256=reader.transcript_sha256, disconnect_confirmed=False)
        _PENDING_RESULTS.add(_result_key(result))
        return result
    except BaseException:
        reader._poison("execute_read_plan aborted")
        raise
    finally:
        reader.close()


# Device evidence is OPT-IN (acquisition-safety-r3-02, test-quality-r3): only a
# client registered by the real BLE connector (``probe.fwadapter_acquire.
# ble_connector``) is a device. Every other client (the fake ring, any mock, a
# hand-assembled session) is SIMULATED, whatever attributes it declares. The
# CLI records the decision in the transcript's ``device`` row
# (``device_evidence``), from which ``load_read_result`` and
# ``partition.load_dump`` re-tag reloaded sessions.
_DEVICE_CLIENTS: dict[int, object] = {}


def register_device_client(client) -> None:
    """Mark ``client`` as a real BLE device connection (the BLE connector only)."""
    import weakref
    try:
        ref = weakref.ref(client)
    except TypeError:
        ref = (lambda c=client: c)
    _DEVICE_CLIENTS[id(client)] = ref


def is_device_client(client) -> bool:
    ref = _DEVICE_CLIENTS.get(id(client))
    return ref is not None and ref() is client


def transcript_device_evidence(rows) -> bool:
    """True only when the session's single ``device`` row records ``device_evidence: True``."""
    devices = [r for r in rows if r.get("kind") == "device"]
    return len(devices) == 1 and devices[0].get("device_evidence") is True


async def finish_session(client, result: ReadResult | None = None) -> ReadResult | None:
    """Disconnect and require ``client.is_connected`` to be False afterwards.

    Returns ``result`` with ``disconnect_confirmed=True``; refuses otherwise.
    The result is tagged simulated unless ``client`` was registered by the real
    BLE connector (``register_device_client``).
    """
    await client.disconnect()
    if getattr(client, "is_connected", True):
        raise Refusal(RefusalCode.ACQ_POISON, "finish_session",
                      {"problem": "disconnect not confirmed"},
                      not_done="success was not reported")
    if result is None:
        return None
    final = ReadResult(plan_sha256=result.plan_sha256, replies=result.replies,
                       transcript_sha256=result.transcript_sha256, disconnect_confirmed=True)
    key = _result_key(final)
    if key in _PENDING_RESULTS:
        # Produced by ``execute_read_plan`` in THIS process and now ended by a
        # confirmed disconnect: a verified session result.
        _PENDING_RESULTS.discard(key)
        _VERIFIED_RESULTS.add(key)
        if not is_device_client(client):
            # Any client the real BLE connector did not register (the test
            # fake ring, a mock): session-bound but NOT device evidence.
            _SIMULATED_RESULTS.add(key)
    return final


# Read-plan results bound to a session (acquisition-safety-r2-03): produced by
# ``execute_read_plan`` + ``finish_session`` in this process, or loaded by
# ``load_read_result`` with their transcript replayed. A ReadResult built from
# hand-written JSON (or a copy with edited fields) is in neither set.
_PENDING_RESULTS: set[tuple[str, str, str]] = set()
_VERIFIED_RESULTS: set[tuple[str, str, str]] = set()
_SIMULATED_RESULTS: set[tuple[str, str, str]] = set()


def result_simulated(result: ReadResult) -> bool:
    """True unless the result is session-bound to a REGISTERED device client
    (in this process) or to a transcript whose device row records device
    evidence. An unbound result is treated as simulated too."""
    if not isinstance(result, ReadResult):
        return True
    key = _result_key(result)
    return key in _SIMULATED_RESULTS or key not in _VERIFIED_RESULTS


def _result_key(result: ReadResult) -> tuple[str, str, str]:
    digest = hashlib.sha256()
    for r in result.replies:
        digest.update(len(r).to_bytes(2, "big") + bytes(r))
    return result.plan_sha256, result.transcript_sha256, digest.hexdigest()


def result_verified(result: ReadResult) -> bool:
    """True only for a confirmed-disconnect result of a verified session."""
    return (isinstance(result, ReadResult) and result.disconnect_confirmed is True
            and _result_key(result) in _VERIFIED_RESULTS)


def load_read_result(directory, plan: ReadPlan) -> ReadResult:
    """Load ``result.json`` written by the read-plan CLI and BIND it to its session.

    Mirrors ``partition.load_dump``: ``transcript.jsonl`` beside ``result.json``
    is REQUIRED and replayed; the result's ``transcript_sha256`` must be the head
    right after the unique ``read_plan_complete`` row; both plan rows carry
    ``plan``'s SHA-256; the session's identity rows name ``plan.ring``; the
    session recorded a confirmed disconnect and completion and no poison row;
    and the replies rebuilt from the transcript's reply rows (excluding the
    trailing sentinel) equal the result's. Refuses ``ACQ_UNAUTH`` otherwise.
    """
    from pathlib import Path
    stage = "load_read_result"
    directory = Path(directory)

    def refuse(problem: str, **extra):
        raise Refusal(RefusalCode.ACQ_UNAUTH, stage, {"problem": problem, **extra},
                      not_done="the read result was not loaded")

    try:
        obj = json.loads((directory / "result.json").read_text())
        lines = [x for x in (directory / "transcript.jsonl").read_text().splitlines() if x.strip()]
    except (OSError, json.JSONDecodeError) as exc:
        refuse(f"result.json or transcript.jsonl unreadable: {type(exc).__name__}")
    if not isinstance(obj, dict) or obj.get("schema") != READ_RESULT_SCHEMA:
        refuse("result.json has the wrong schema")
    try:
        heads = verify_transcript(lines)
    except ValueError as exc:
        refuse(f"transcript chain broken: {exc}")
    rows = [json.loads(x) for x in lines]
    kinds = [r.get("kind") for r in rows]
    if sorted({k for k in kinds if k in part.POISON_ROWS}):
        refuse("the transcript records poison", rows=sorted({k for k in kinds if k in part.POISON_ROWS}))
    starts = [i for i, k in enumerate(kinds) if k == "read_plan"]
    ends = [i for i, k in enumerate(kinds) if k == "read_plan_complete"]
    if len(starts) != 1 or len(ends) != 1 or not starts[0] < ends[0]:
        refuse("the transcript does not hold exactly one complete read plan")
    sha = plan.sha256()
    if rows[starts[0]].get("plan_sha256") != sha or rows[ends[0]].get("plan_sha256") != sha \
            or obj.get("plan_sha256") != sha:
        refuse("the transcript or result is for another plan")
    if obj.get("transcript_sha256") != heads[ends[0]]:
        refuse("result transcript_sha256 is not the head right after read_plan_complete")
    if not any(r.get("kind") == "disconnected" and r.get("confirmed") is True for r in rows[ends[0]:]) \
            or kinds[-1:] != ["completed"] or obj.get("disconnect_confirmed") is not True:
        refuse("the transcript does not record a confirmed disconnect and completion")
    _check_identity_rows(rows, plan.ring, refuse)
    replies = [bytes.fromhex(r["packet"])[1:1 + r["length"]] for r in rows[starts[0]:ends[0]]
               if r.get("kind") == "reply"]
    want = plan.max_requests() + SENTINEL_READS
    if len(replies) != want:
        refuse("reply rows do not match the plan", replies=len(replies), expected=want)
    try:
        claimed = tuple(bytes.fromhex(x) for x in obj.get("replies", ()))
    except (TypeError, ValueError):
        refuse("result.json replies are not hex")
    if claimed != tuple(replies[:-SENTINEL_READS]):
        refuse("result.json replies differ from the transcript's reply rows")
    result = ReadResult(plan_sha256=sha, replies=claimed, transcript_sha256=heads[ends[0]],
                        disconnect_confirmed=True)
    _VERIFIED_RESULTS.add(_result_key(result))
    if not transcript_device_evidence(rows):
        _SIMULATED_RESULTS.add(_result_key(result))
    else:
        _SIMULATED_RESULTS.discard(_result_key(result))
    return result


def _check_identity_rows(rows, ring: RingIdentity, refuse) -> None:
    """The session's header gates, observed device and passed identity gate name ``ring``."""
    headers = [r for r in rows if r.get("kind") == "header"]
    devices = [r for r in rows if r.get("kind") == "device"]
    gates = [r for r in rows if r.get("kind") == "identity_gate" and r.get("passed") is True]
    if len(headers) != 1 or len(devices) != 1 or len(gates) != 1:
        refuse("the transcript does not record one identity-gated device session")
    g, dv = headers[0].get("gates") or {}, devices[0]
    ok = (ring.address == g.get("address") == dv.get("address")
          and ring.name == dv.get("name") and isinstance(g.get("name_suffix"), str)
          and ring.name.endswith(g["name_suffix"])
          and ring.dis_hardware == g.get("hardware") == dv.get("hardware")
          and ring.dis_firmware == g.get("firmware") == dv.get("firmware"))
    if not ok:
        refuse("the ring identity differs from the transcript's identity rows",
               ring=dict(vars(ring)), gates=g, device={k: dv.get(k) for k in ("address", "name", "hardware",
                                                                              "firmware")})


def post_session_problem(reader) -> str | None:
    """Traffic a reader saw AFTER its collector returned (late, unsolicited or
    foreign packets during unsubscribe), or None. The session owner calls this
    after ``stop_notify`` and disconnect and refuses before writing anything."""
    if isinstance(reader, Cd01Reader):
        if reader.poisoned or reader.unexpected:
            return reader.poison_reason or f"{reader.unexpected} unexpected packet(s)"
    elif isinstance(reader, BatteryReader):
        if reader.poisoned:
            return "traffic after the battery reply"
    elif isinstance(reader, PassiveObserver):
        if reader.late:
            return f"{reader.late} notification(s) after the observation window"
    return None


def read_plan_to_json(plan: ReadPlan) -> dict:
    """JSON form of a ReadPlan (B's proposal; ``read_plan_from_json`` is its inverse)."""
    validate_read_plan(plan)
    return {"schema": plan.schema, "purpose": plan.purpose, "ring": dict(vars(plan.ring)),
            "reads": [list(r) for r in plan.reads], "repeats": plan.repeats,
            "expect_target": list(plan.expect_target), "expect_base": list(plan.expect_base),
            **({} if plan.installed_build is None else {"installed_build": list(plan.installed_build)}),
            "plan_sha256": plan.sha256()}


def read_plan_from_json(obj: Mapping) -> ReadPlan:
    """Strict parse; if the object carries ``plan_sha256`` it must match."""
    try:
        plan = ReadPlan(
            purpose=obj["purpose"], ring=RingIdentity(**obj["ring"]),
            reads=tuple(tuple(r) for r in obj["reads"]), repeats=obj["repeats"],
            expect_target=tuple(obj["expect_target"]), expect_base=tuple(obj["expect_base"]),
            schema=obj.get("schema", READ_PLAN_SCHEMA),
            installed_build=None if obj.get("installed_build") is None else tuple(obj["installed_build"]))
    except (KeyError, TypeError) as exc:
        raise Refusal(RefusalCode.ACQ_PLAN, "read_plan_from_json",
                      {"problem": f"malformed plan: {exc}"}) from exc
    validate_read_plan(plan)
    if "plan_sha256" in obj and obj["plan_sha256"] != plan.sha256():
        raise Refusal(RefusalCode.ACQ_PLAN, "read_plan_from_json",
                      {"problem": "embedded plan_sha256 does not match the plan"})
    return plan


def read_result_to_json(result: ReadResult) -> dict:
    return {"schema": READ_RESULT_SCHEMA, "plan_sha256": result.plan_sha256,
            "replies": [r.hex() for r in result.replies],
            "transcript_sha256": result.transcript_sha256,
            "disconnect_confirmed": result.disconnect_confirmed}


class BatteryReader:
    """Exactly one ``03`` battery query; exactly one checksum-valid ``03`` reply.

    Any other packet, a second reply or a timeout refuses. This is a status
    query, not a sensor, settings or flash command.
    """

    def __init__(self, client, emit, *, timeout: float = 3.0, spacing: float = 0.1):
        if not math.isfinite(timeout) or timeout <= 0 or not math.isfinite(spacing) or spacing < 0:
            raise ValueError("invalid battery timing")
        self.client, self._transcript = client, _as_transcript(emit)
        self.timeout, self.spacing = timeout, spacing
        self.sent = 0
        self.poisoned = False
        self._future = None

    @property
    def transcript_sha256(self) -> str:
        return self._transcript.head

    def notify(self, _sender, raw) -> None:
        packet = bytes(raw) if raw is not None else b""
        metadata = protocol.notification_metadata(packet)
        self._transcript.append({"kind": "notification_metadata", **metadata,
                                 "monotonic": time.monotonic()})
        if (self._future is None or self._future.done() or not metadata["checksum_valid"]
                or metadata["command"] != BATTERY_COMMAND):
            self.poisoned = True
            if self._future is not None and not self._future.done():
                self._future.set_exception(Refusal(RefusalCode.ACQ_POISON, "battery",
                                                   {"reason": "unexpected packet"}))
            return
        self._future.set_result(packet)

    async def read(self) -> tuple[int, bool]:
        if self.sent or self.poisoned:
            raise Refusal(RefusalCode.ACQ_PLAN, "battery", {"problem": "one battery query per session"})
        self._future = asyncio.get_running_loop().create_future()
        self.sent = 1
        self._transcript.append({"kind": "request", "command": BATTERY_COMMAND,
                                 "packet": protocol.BATTERY_PACKET.hex(), "monotonic": time.monotonic()})
        try:
            async with asyncio.timeout(self.timeout):
                await self.client.write_gatt_char(protocol.UART_RX_CHAR_UUID,
                                                  bytes(protocol.BATTERY_PACKET), response=False)
                packet = await self._future
            await asyncio.sleep(self.spacing)
        except TimeoutError as exc:
            self.poisoned = True
            raise Refusal(RefusalCode.ACQ_POISON, "battery", {"reason": "no reply"}) from exc
        except Refusal:
            self.poisoned = True
            raise
        if self.poisoned:
            raise Refusal(RefusalCode.ACQ_POISON, "battery", {"reason": "extra traffic after the reply"})
        percent, charging = protocol.parse_battery(packet)
        if not 0 <= percent <= 100:
            self.poisoned = True
            raise Refusal(RefusalCode.ACQ_POISON, "battery", {"reason": "battery percent out of range"})
        return percent, charging


@dataclass
class PassiveObserver:
    """Zero-write observation: redacted metadata of every notification.

    Stops early on an invalid checksum, ``A1``/``CD`` traffic (another client is
    streaming or reading) or ``max_notifications``. Not a proof that the ring is
    idle.
    """
    emit: Callable[[Mapping], object]
    max_notifications: int = 120

    def __post_init__(self):
        self._transcript = _as_transcript(self.emit)
        self.count = 0
        self.families: dict[str, int] = {}
        self.reason: str | None = None
        self.closed = False
        self.late = 0
        self._event: asyncio.Event | None = None

    def notify(self, _sender, raw) -> None:
        packet = bytes(raw) if raw is not None else b""
        metadata = protocol.notification_metadata(packet)
        if self.closed or self.reason is not None:
            # Still logged after the window (callbacks fire until the CCCD write
            # completes) and counted: the session owner refuses on ``late``.
            self.late += 1
            self._transcript.append({"kind": "late_notification", **metadata,
                                     "monotonic": time.monotonic()})
            return
        self.count += 1
        command = metadata["command"]
        label = "empty" if command is None else f"{command:02x}"
        if command == STATUS_COMMAND and metadata["status_subtype"] is not None:
            label += f"/{metadata['status_subtype']:02x}"
        self.families[label] = self.families.get(label, 0) + 1
        self._transcript.append({"kind": "notification_metadata", **metadata,
                                 "monotonic": time.monotonic()})
        if not metadata["checksum_valid"]:
            self.reason = "invalid UART notification"
        elif command in (protocol.CMD_RAW_SENSOR, CD_COMMAND):
            self.reason = "stream or diagnostic traffic: exclusive idle assumption not met"
        elif self.count >= self.max_notifications:
            self.reason = "notification budget reached"
        if self.reason is not None and self._event is not None:
            self._event.set()

    async def wait(self, seconds: float) -> dict:
        self._event = asyncio.Event()
        if self.reason is not None:
            self._event.set()
        try:
            await asyncio.wait_for(self._event.wait(), seconds)
        except TimeoutError:
            pass
        finally:
            self.closed = True
        if self.reason is not None:
            raise Refusal(RefusalCode.ACQ_POISON, "observe", {"reason": self.reason,
                                                               "families": dict(self.families)})
        return {"notifications": self.count, "families": dict(self.families),
                "observation_seconds": seconds, "uart_commands_sent": 0,
                "idle_proven": False, "payload_saved": False}
