"""Simulated CD01 ring transport with fault injection (docs/UNIFIED_ADAPTER.md 7.7).

Shared test fixture (engineer B; engineer C imports it for the stand-in build).
It is a model of the known CD01 handler, not of any real ring: it serves
``CD 01 <len> <addr BE32>`` from a sparse memory map, answers one ``03`` battery
query, exposes DIS strings, and records every write. Pure asyncio: it never
imports bleak, never scans and never touches a device. Passing a test against it
proves only that the host-side plan behaves as specified against this model.

Request indices in ``FaultPlan`` count CD01 writes from 0, in send order.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import subprocess
from types import MappingProxyType, SimpleNamespace
from typing import Awaitable, Callable, Mapping

import pytest

from whip import protocol
from whip.fwadapter import acquire
from whip.fwadapter import contracts as c
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import RingIdentity

D507 = RingIdentity(address="FAKE-D507-0000", name="COLMI R02_D507",
                    dis_hardware="RT02CR_V3.1", dis_firmware="RT02CR_3.12.92_260428")
UART_RX = protocol.UART_RX_CHAR_UUID.upper()
UART_TX = protocol.UART_TX_CHAR_UUID.upper()
REPO_ROOT = Path(__file__).resolve().parents[1]


PROTECTED_TREES = ("firmware", "data", "ios")


def protected_snapshot(root: Path = REPO_ROOT) -> tuple:
    """Every directory and file under firmware/, data/ and ios/ with size and
    mtime, INCLUDING git-ignored ones (``data/*`` is ignored, so git status
    cannot see a new or modified file there). Bytecode caches are excluded."""
    import os
    out = []
    for tree in PROTECTED_TREES:
        for dirpath, dirnames, filenames in os.walk(root / tree):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            rel = os.path.relpath(dirpath, root)
            out.append((rel, "dir"))
            for name in sorted(filenames):
                st = os.lstat(os.path.join(dirpath, name))
                out.append((os.path.join(rel, name), st.st_size, st.st_mtime_ns))
    return tuple(out)


def _protected_status() -> tuple:
    git = subprocess.run(["git", "status", "--porcelain", "--", *PROTECTED_TREES],
                         cwd=REPO_ROOT, capture_output=True, text=True).stdout
    return git, protected_snapshot()


@pytest.fixture(autouse=True, scope="module")
def protected_trees_unchanged():
    """Import into a test module: fails it if firmware/, data/ or ios/ changed (design 9.2),
    ignored files included."""
    before = _protected_status()
    yield
    assert _protected_status() == before, "a test changed firmware/, data/ or ios/"


class FakeRingViolation(RuntimeError):
    """The host sent something the fixed plans must never send."""


def _frozen(mapping: Mapping | None) -> Mapping:
    return MappingProxyType(dict(mapping or {}))


@dataclass(frozen=True)
class FaultPlan:
    drop: frozenset[int] = frozenset()                  # reply never sent
    duplicate: frozenset[int] = frozenset()             # reply sent twice, back to back
    swap: int | None = None                             # reply i held and sent after reply i+1
    flip_bit: tuple[int, int] | None = None             # (index, data bit); checksum recomputed
    bad_checksum: frozenset[int] = frozenset()          # reply's checksum byte corrupted
    status_73: tuple[tuple[int, int], ...] = ()         # (index, subtype) sent just before reply i
    foreign: tuple[tuple[int, bytes], ...] = ()         # arbitrary packet sent just before reply i
    all_zero: frozenset[int] = frozenset()              # reply carries 14 zero data bytes
    wrong_command: Mapping[int, int] = field(default_factory=dict)  # reply byte 0 replaced
    delay: Mapping[int, float] = field(default_factory=dict)        # reply i sent after seconds
    late_copy: Mapping[int, float] = field(default_factory=dict)    # extra copy of reply i after seconds
    header_change_pass: int | None = None               # from the Nth read at 0x826000 on ...
    header_change_offset: int = 0x100                   # ... this nested-header byte is flipped
    write_error: frozenset[int] = frozenset()           # write_gatt_char raises for index i
    on_subscribe: tuple[bytes, ...] = ()                # packets sent right after start_notify
    wrong_uuid: int | None = None                       # UUID byte (0..15) served flipped, every pass

    def __post_init__(self):
        object.__setattr__(self, "wrong_command", _frozen(self.wrong_command))
        object.__setattr__(self, "delay", _frozen(self.delay))
        object.__setattr__(self, "late_copy", _frozen(self.late_copy))


def status_packet(subtype: int) -> bytes:
    """A checksum-valid 0x73 status notification with health-like private bytes."""
    return bytes(protocol.make_packet(0x73, bytes([subtype, 0x41, 0x42, 0x43])))


class FakeRing:
    """A fake connected BLE client of one ring (the injected ``client``).

    Never registered as a device client (``acquire.register_device_client``):
    read-plan results and partition dumps of its sessions are session-bound
    but tagged simulated (``acquire.result_simulated``,
    ``partition.session_simulated``); ``emit`` refuses a build attested from
    them (acquisition-safety-r2-03/-r3-02). The ``simulated`` attribute is
    informational only; device evidence is opt-in."""

    simulated = True

    def __init__(self, memory: Mapping[int, bytes], *, faults: FaultPlan = FaultPlan(),
                 dis: RingIdentity = D507, battery: tuple[int, bool] = (77, False),
                 disconnect_confirms: bool = True):
        regions = sorted((int(address), bytes(data)) for address, data in memory.items())
        for (a, da), (b, _) in zip(regions, regions[1:]):
            if a + len(da) > b:
                raise ValueError("fake memory regions overlap")
        self.memory = regions
        self.faults = faults
        self.dis = dis
        self.battery = battery
        self.disconnect_confirms = disconnect_confirms
        self.is_connected = True
        self.writes: list[tuple[str, bytes]] = []
        self.cd_reads: list[tuple[int, int]] = []
        self.battery_queries = 0
        self.unmapped: list[tuple[int, int]] = []
        self.violations: list[str] = []
        self.delivered: list[bytes] = []
        self.undelivered: list[bytes] = []
        self.subscriptions: dict[str, Callable] = {}
        self.start_notify_calls: list[str] = []
        self.stop_notify_calls: list[str] = []
        self.disconnect_calls = 0
        self.header_reads = 0
        self.events: list[tuple[str, int]] = []   # ("write", CD index) / ("deliver", command)
        self._held: bytes | None = None

    # -- memory model ---------------------------------------------------
    def read_memory(self, address: int, length: int) -> bytes | None:
        for base, data in self.memory:
            if base <= address and address + length <= base + len(data):
                return data[address - base:address - base + length]
        return None

    def _served(self, address: int, length: int) -> bytes:
        data = self.read_memory(address, length)
        if data is None:
            self.unmapped.append((address, length))
            self.violations.append(f"unmapped read {address:#x}/{length}")
            return bytes(length)
        start = c.APP_PARTITION_ADDRESS
        if self.faults.wrong_uuid is not None:
            target = start + part.HEADER_UUID_OFFSET + self.faults.wrong_uuid
            if address <= target < address + length:
                changed = bytearray(data)
                changed[target - address] ^= 0xFF
                data = bytes(changed)
        if (self.faults.header_change_pass is not None
                and self.header_reads >= self.faults.header_change_pass):
            target = start + self.faults.header_change_offset
            if address <= target < address + length:
                changed = bytearray(data)
                changed[target - address] ^= 0x01
                data = bytes(changed)
        return data

    # -- delivery -------------------------------------------------------
    def _deliver(self, packet: bytes) -> None:
        callback = self.subscriptions.get(UART_TX)
        if not self.is_connected or callback is None:
            self.undelivered.append(packet)
            return
        self.delivered.append(packet)
        self.events.append(("deliver", packet[0] if packet else -1))
        callback(None, bytearray(packet))

    def _send(self, packet: bytes, delay: float = 0.0) -> None:
        loop = asyncio.get_running_loop()
        if delay > 0:
            loop.call_later(delay, self._deliver, packet)
        else:
            loop.call_soon(self._deliver, packet)

    # -- BLE client surface ----------------------------------------------
    async def start_notify(self, uuid, callback) -> None:
        key = str(uuid).upper()
        self.start_notify_calls.append(key)
        if key != UART_TX:
            self.violations.append(f"subscribed to {key}")
            raise FakeRingViolation(f"subscription to {key} is outside every fixed plan")
        self.subscriptions[key] = callback
        for packet in self.faults.on_subscribe:
            self._send(bytes(packet))

    async def stop_notify(self, uuid) -> None:
        key = str(uuid).upper()
        self.stop_notify_calls.append(key)
        self.subscriptions.pop(key, None)

    async def read_gatt_char(self, uuid) -> bytearray:
        key = str(uuid).upper()
        if key == protocol.DEVICE_FW_UUID.upper():
            return bytearray(self.dis.dis_firmware.encode())
        if key == protocol.DEVICE_HW_UUID.upper():
            return bytearray(self.dis.dis_hardware.encode())
        self.violations.append(f"read of {key}")
        raise FakeRingViolation(f"read of {key} is outside every fixed plan")

    async def disconnect(self) -> bool:
        self.disconnect_calls += 1
        if self.disconnect_confirms:
            self.is_connected = False
            self.subscriptions.clear()
        return True

    def device_info(self, **overrides) -> SimpleNamespace:
        """What ``capture.read_device_info`` would report (overridable per test)."""
        info = {"address": self.dis.address, "name": self.dis.name,
                "hardware": self.dis.dis_hardware, "firmware": self.dis.dis_firmware}
        info.update(overrides)
        return SimpleNamespace(**info)

    async def write_gatt_char(self, uuid, data, response=False) -> None:
        packet = bytes(data)
        key = str(uuid).upper()
        self.writes.append((key, packet))
        if not self.is_connected:
            self.violations.append("write after disconnect")
            raise FakeRingViolation("write after disconnect")
        if key != UART_RX or response is not False:
            self.violations.append(f"write to {key} response={response}")
            raise FakeRingViolation(f"write to {key} is outside every fixed plan")
        if len(packet) != protocol.PACKET_SIZE or protocol.checksum(packet[:-1]) != packet[-1]:
            self.violations.append("malformed packet")
            raise FakeRingViolation("malformed UART packet")
        if packet == bytes(protocol.BATTERY_PACKET):
            self.battery_queries += 1
            percent, charging = self.battery
            self._send(bytes(protocol.make_packet(protocol.CMD_BATTERY,
                                                  bytes([percent, int(charging)]))))
            return
        if not (packet[0] == 0xCD and packet[1] == 0x01 and 1 <= packet[2] <= c.CD01_MAX_READ
                and not any(packet[7:15])):
            self.violations.append(f"forbidden command {packet[:3].hex()}")
            raise FakeRingViolation(f"command {packet[:3].hex()} is outside every fixed plan")
        index = len(self.cd_reads)
        length = packet[2]
        address = int.from_bytes(packet[3:7], "big")
        self.cd_reads.append((address, length))
        self.events.append(("write", index))
        if address == c.APP_PARTITION_ADDRESS:
            self.header_reads += 1
        if index in self.faults.write_error:
            raise ConnectionError("injected transport failure")
        self._reply(index, self._served(address, length))

    def _reply(self, index: int, data: bytes) -> None:
        f = self.faults
        for at, subtype in f.status_73:
            if at == index:
                self._send(status_packet(subtype))
        for at, packet in f.foreign:
            if at == index:
                self._send(bytes(packet))
        if index in f.all_zero:
            data = bytes(c.CD01_MAX_READ)
        if f.flip_bit is not None and f.flip_bit[0] == index:
            changed = bytearray(data)
            bit = f.flip_bit[1] % (8 * len(changed))
            changed[bit // 8] ^= 1 << (bit % 8)
            data = bytes(changed)
        command = f.wrong_command.get(index, 0xCD)
        packet = bytearray(protocol.make_packet(command, data))
        if index in f.bad_checksum:
            packet[-1] ^= 0x01
        packet = bytes(packet)
        if index in f.drop:
            return
        if f.swap == index:
            self._held = packet
            return
        self._send(packet, f.delay.get(index, 0.0))
        if index in f.duplicate:
            self._send(packet)
        if index in f.late_copy:
            self._send(packet, f.late_copy[index])
        if self._held is not None and f.swap == index - 1:
            held, self._held = self._held, None
            self._send(held)

    # -- assertions helpers ---------------------------------------------
    def only_cd01_and_battery(self) -> bool:
        """Every write was a CD01 read or the one battery query, to UART RX."""
        for key, packet in self.writes:
            if key != UART_RX:
                return False
            if packet == bytes(protocol.BATTERY_PACKET):
                continue
            if packet[:2] != b"\xcd\x01" or any(packet[7:15]):
                return False
        return True


# -- memory / identity builders -------------------------------------------
def partition_memory(partition: bytes, extra: Mapping[int, bytes] | None = None) -> dict[int, bytes]:
    """A sparse memory map: the partition at APP_PARTITION_ADDRESS plus extra regions."""
    memory = {c.APP_PARTITION_ADDRESS: bytes(partition)}
    memory.update({int(k): bytes(v) for k, v in (extra or {}).items()})
    return memory


def container_memory(container: bytes, extra: Mapping[int, bytes] | None = None) -> dict[int, bytes]:
    """The partition a ring holding ``container`` would serve (revoked images refused).

    The container must pass ``partition.verify_container(require_ready=False)``;
    to serve deliberately broken bytes (a one-byte mutant), use
    ``partition_memory(container[0x50:])`` instead.
    """
    return partition_memory(part.container_partition(container), extra)


def synthetic_partition(payload: bytes = bytes(range(200)), *, flags: int = 0x0901,
                        sha_valid: bool = True, declared_length: int | None = None,
                        uuid: bytes = c.HEADER_UUID, sha_scheme: str = "payload") -> bytes:
    """A nested header following the archived template plus ``payload``.

    ``sha_scheme`` selects the stored SHA: ``payload`` (SHA-256 of the payload)
    or ``vendor-3region`` (the vendor three-region digest over header + payload);
    ``sha_valid=False`` inverts it so it verifies under neither scheme.
    """
    header = bytearray(c.NESTED_HEADER_SIZE)
    header[0:2] = part.HEADER_MAGIC
    header[part.HEADER_FLAGS_OFFSET:part.HEADER_FLAGS_OFFSET + 2] = flags.to_bytes(2, "little")
    header[part.HEADER_TYPE_OFFSET:part.HEADER_TYPE_OFFSET + 4] = part.HEADER_TYPE
    length = len(payload) if declared_length is None else declared_length
    header[part.HEADER_LENGTH_OFFSET:part.HEADER_LENGTH_OFFSET + 4] = length.to_bytes(4, "little")
    header[part.HEADER_UUID_OFFSET:part.HEADER_UUID_OFFSET + 16] = uuid
    for offset in part.HEADER_LOAD_OFFSETS:
        header[offset:offset + 4] = c.APP_PAYLOAD_ADDRESS.to_bytes(4, "little")
    header[part.HEADER_PARTITION_OFFSET:part.HEADER_PARTITION_OFFSET + 4] = (
        c.APP_PARTITION_ADDRESS.to_bytes(4, "little"))
    if sha_scheme == "payload":
        digest = hashlib.sha256(payload).digest()
    elif sha_scheme == "vendor-3region":
        from whip.fwadapter.container import vendor_digest
        digest = vendor_digest(bytes(header) + bytes(payload))   # SHA field excluded by the scheme
    else:
        raise ValueError(f"unknown sha_scheme {sha_scheme!r}")
    if not sha_valid:
        digest = bytes(b ^ 0xFF for b in digest)
    header[part.HEADER_SHA_OFFSET:part.HEADER_SHA_OFFSET + 32] = digest
    return bytes(header) + bytes(payload)


def neither_scheme_partition(container: bytes) -> bytes:
    """The partition of an archived ``container`` with its stored header SHA
    inverted, so it verifies under NEITHER the payload nor the vendor
    three-region scheme: the fixture that keeps the dual-read path covered
    now that vendor images authenticate from one session. Only the 32-byte
    SHA field differs from ``container[0x50:]``; served via ``partition_memory``.
    """
    from whip.fwadapter.container import partition_sha_scheme
    body = bytearray(container[c.WRAPPER_SIZE:])
    sha = slice(part.HEADER_SHA_OFFSET, part.HEADER_SHA_OFFSET + part.SHA_LENGTH)
    body[sha] = bytes(b ^ 0xFF for b in body[sha])
    if partition_sha_scheme(bytes(body)) is not None:
        raise AssertionError("neither-scheme fixture still verifies under a scheme")
    return bytes(body)


# -- sessions -------------------------------------------------------------
@dataclass
class SessionOutcome:
    reader: acquire.Cd01Reader
    rows: list
    result: object = None
    error: BaseException | None = None


def make_reader(ring: FakeRing, rows: list | None = None, **kwargs) -> acquire.Cd01Reader:
    rows = [] if rows is None else rows
    options = {"timeout": 0.25, "spacing": 0.0}
    options.update(kwargs)
    return acquire.Cd01Reader(ring, acquire.Transcript(rows.append), **options)


async def _session(ring: FakeRing, collect: Callable[[acquire.Cd01Reader], Awaitable],
                   reader_kwargs: Mapping) -> SessionOutcome:
    rows: list = []
    reader = make_reader(ring, rows, **reader_kwargs)
    await ring.start_notify(protocol.UART_TX_CHAR_UUID, reader.notify)
    outcome = SessionOutcome(reader=reader, rows=rows)
    try:
        outcome.result = await collect(reader)
    except Exception as exc:  # noqa: BLE001 - recorded for the test to inspect
        outcome.error = exc
    finally:
        await ring.stop_notify(protocol.UART_TX_CHAR_UUID)
    return outcome


def run_session(ring: FakeRing, collect: Callable[[acquire.Cd01Reader], Awaitable],
                **reader_kwargs) -> SessionOutcome:
    """Subscribe a fresh reader, run ``collect(reader)``, unsubscribe; never raises."""
    return asyncio.run(_session(ring, collect, reader_kwargs))


def partition_session(ring: FakeRing, *, ring_identity: RingIdentity | None = None,
                      **kwargs) -> SessionOutcome:
    """One complete ``collect_partition`` session against ``ring``."""
    collect_kwargs = {k: kwargs.pop(k) for k in
                      ("expected_header", "expected_header_sha256", "expected_payload_sha256")
                      if k in kwargs}
    identity = ring_identity or ring.dis
    return run_session(ring, lambda reader: acquire.collect_partition(
        reader, ring=identity, **collect_kwargs), **kwargs)


def fake_connector(ring: FakeRing, *, observed=None, calls: list | None = None):
    """A CLI connector yielding ``(ring, observed DIS)`` without any BLE stack."""

    @asynccontextmanager
    async def connect(args):
        if calls is not None:
            calls.append(args)
        try:
            yield ring, (observed if observed is not None else ring.device_info())
        finally:
            await ring.disconnect()

    return connect


# -- chip-ID attestation evidence --------------------------------------------------
def verified_result(plan, memory: Mapping[int, bytes], *, dis: RingIdentity | None = None,
                    disconnect_confirmed: bool = True, device_stand_in: bool = False):
    """Execute ``plan`` against a SIMULATED ring serving ``memory`` in this
    process (``execute_read_plan`` then, unless ``disconnect_confirmed`` is
    False, ``finish_session``). The result is session-bound
    (``acquire.result_verified``) exactly as a real in-process session's is,
    and tagged simulated (``acquire.result_simulated``) so ``emit`` refuses a
    build attested from it. Device evidence is opt-in
    (acquisition-safety-r3-02): only ``acquire.register_device_client`` (called
    by the real BLE connector) makes a client a device; a ``simulated``
    attribute changes nothing. ``device_stand_in=True`` registers THIS fake
    explicitly, ONLY so the emit success test can exercise ``emit`` itself.
    Never evidence about any ring."""
    ring = FakeRing(memory, dis=dis or plan.ring)
    if device_stand_in:
        acquire.register_device_client(ring)
    res = run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    if res.error is not None:
        raise res.error
    if not disconnect_confirmed:
        return res.result
    return asyncio.run(acquire.finish_session(ring, res.result))


def attested(base: bytes, *, chip: int = 0x23, ring: RingIdentity | None = None,
             header: bytes | None = None, disconnect_confirmed: bool = True, device_stand_in: bool = False):
    """(SensorAttestation, (ReadPlan, ReadResult)) for ``base`` from a SIMULATED
    execution of its chip-ID read plan against a fake ring that holds ``base``
    (header as given) and one chip-ID byte. The session runs in this process,
    so the result is session-bound like a real one (acquisition-safety-r2-03);
    it is a model of a device read, never evidence about any ring."""
    import whip.fwadapter as fa
    from whip.fwadapter import attest
    ident = fa.identify(base)
    sm = fa.locate(base, identity=ident)
    ring = ring or RingIdentity("AA:BB", "COLMI R02_TEST", ident.hardware, ident.dis_firmware)
    header = bytes(base[c.WRAPPER_SIZE:c.PAYLOAD_START] if header is None else header)
    plan = attest.plan_chip_id(ident, sm, ring, header=header, data=base)
    memory = partition_memory(header + bytes(base[c.PAYLOAD_START:]), {plan.reads[1][0]: bytes([chip])})
    result = verified_result(plan, memory, dis=ring, disconnect_confirmed=disconnect_confirmed,
                             device_stand_in=device_stand_in)
    if not disconnect_confirmed:
        return None, (plan, result)
    return attest.parse_chip_id(plan, result, identity=ident), (plan, result)
