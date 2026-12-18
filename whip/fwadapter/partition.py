"""Partition parsing, authentication and rollback reconstruction (engineer B).

Design: docs/UNIFIED_ADAPTER.md sections 7.1, 7.3 and 7.4.

Pure, offline and family-neutral. This module never imports bleak, capstone or
unicorn, never opens a connection, never writes a file and never flashes. It
turns an acquired application partition (the 0x400-byte nested Realtek header
followed by exactly the header-declared payload) into two OTA containers:

* ``as-installed``: the QRing 0x50-byte wrapper around the partition exactly as
  it was read, header verbatim (a vendor header may carry a stale SHA and the
  ``not_ready`` bit);
* ``normalised``: the header SHA field set to the computed payload SHA and
  ``not_ready`` cleared, then the wrapper.

Both carry ``install_approved=False``. A rollback container restores the
application only; it cannot recover a ring that stops advertising, and which
variant (and which DFU init type) a ring's installer accepts is unknown offline.

Authentication tiers (7.3): ``header-sha256`` when the header's stored SHA
verifies under either stored-SHA scheme (``payload``: SHA-256 of the payload;
``vendor-3region``: the vendor three-region digest, docs/UNIFIED_ADAPTER_PHASE2.md
7.1; both cover every payload byte) and the header was read three times with
equal bytes; ``dual-read`` when the stored SHA verifies under neither scheme and
a second, separately confirmed, complete session gave identical partition bytes. Anything else refuses (``R-ACQ-UNAUTH``); two
disagreeing reads refuse (``R-ACQ-DISAGREE``) and there is no best-of-three.

Nothing here is physical validation.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path

from whip.fwadapter import contracts as c
from whip.fwadapter.container import ShaScheme, partition_sha_scheme
from whip.fwadapter.contracts import (
    AuthenticatedPartition,
    PartitionDump,
    Refusal,
    RefusalCode,
    RingIdentity,
    RollbackContainer,
)

# Offsets inside the 0x400-byte nested header (file offset 0x50 + value).
HEADER_MAGIC = bytes.fromhex("0c00")             # nested +0x00
HEADER_FLAGS_OFFSET = 0x02
HEADER_TYPE_OFFSET = 0x04
HEADER_TYPE = bytes.fromhex("93270000")          # nested +0x04 on every archived image
HEADER_LENGTH_OFFSET = 0x08
HEADER_UUID_OFFSET = 0x0C
HEADER_LOAD_OFFSETS = (0x1C, 0x20)               # == APP_PAYLOAD_ADDRESS
HEADER_PARTITION_OFFSET = 0x28                   # == APP_PARTITION_ADDRESS
HEADER_SHA_OFFSET = 0x174
SHA_LENGTH = 32
MIN_PAYLOAD_LENGTH = 16

# QRing wrapper (file offsets 0x00..0x4F).
WRAPPER_LENGTH_OFFSETS = (0x04, 0x08)
WRAPPER_SUM_OFFSET = 0x0C
WRAPPER_FIRMWARE_OFFSET = 0x10
WRAPPER_HARDWARE_OFFSET = 0x30
WRAPPER_STRING_SIZE = 0x20

DUMP_SCHEMA = "whip.fwadapter.partition-dump.v1"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HARDWARE_FORM = re.compile(r"([A-Z0-9]+)_V\d+\.\d+")


@dataclass(frozen=True)
class PartitionFields:
    """Facts derived from partition bytes alone (no session context)."""
    header: bytes
    payload: bytes
    payload_length: int
    flags: int
    stored_header_sha256: str
    payload_sha256: str
    header_sha_valid: bool          # stored SHA verifies under either scheme
    partition_sha256: str
    sha_scheme: ShaScheme | None = None

    @property
    def not_ready(self) -> bool:
        return bool(self.flags & c.NOT_READY_BIT)


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def partition_budget(payload_length: int) -> int:
    """Exact CD01 request count of one complete fixed partition session.

    Header three times (74 reads each: 73 x 14 + 1 x 2) plus ceil(L / 14) payload
    reads. Refuses a length outside 16..MAX_PAYLOAD_LENGTH.
    """
    if type(payload_length) is not int or not (
            MIN_PAYLOAD_LENGTH <= payload_length <= c.MAX_PAYLOAD_LENGTH):
        raise Refusal(RefusalCode.ACQ_TEMPLATE, "partition_budget",
                      {"payload_length": payload_length,
                       "allowed": [MIN_PAYLOAD_LENGTH, c.MAX_PAYLOAD_LENGTH]})
    header_reads = math.ceil(c.NESTED_HEADER_SIZE / c.CD01_MAX_READ)
    return 3 * header_reads + math.ceil(payload_length / c.CD01_MAX_READ)


def header_problems(header: bytes) -> list[str]:
    """Every deviation of a nested header from the design template (7.1).

    Template, verified on every archived image of both families: ``0c 00``,
    flags, ``93 27 00 00``, payload length in 16..MAX_PAYLOAD_LENGTH, the
    Realtek UUID, both load words == APP_PAYLOAD_ADDRESS and the partition word
    == APP_PARTITION_ADDRESS. Flags are recorded, not constrained here.
    """
    if not isinstance(header, (bytes, bytearray)):
        return ["header is not bytes"]
    header = bytes(header)
    if len(header) != c.NESTED_HEADER_SIZE:
        return [f"nested header must be exactly {c.NESTED_HEADER_SIZE} bytes, got {len(header)}"]
    problems = []
    if header[:2] != HEADER_MAGIC:
        problems.append(f"nested header +0x00 is {header[:2].hex()}, expected {HEADER_MAGIC.hex()}")
    if header[HEADER_TYPE_OFFSET:HEADER_TYPE_OFFSET + 4] != HEADER_TYPE:
        problems.append("nested header +0x04 is not 93 27 00 00")
    length = _u32(header, HEADER_LENGTH_OFFSET)
    if not MIN_PAYLOAD_LENGTH <= length <= c.MAX_PAYLOAD_LENGTH:
        problems.append(f"declared payload length {length:#x} is outside "
                        f"{MIN_PAYLOAD_LENGTH:#x}..{c.MAX_PAYLOAD_LENGTH:#x}")
    if header[HEADER_UUID_OFFSET:HEADER_UUID_OFFSET + 16] != c.HEADER_UUID:
        problems.append("unexpected Realtek application UUID")
    for offset in HEADER_LOAD_OFFSETS:
        if _u32(header, offset) != c.APP_PAYLOAD_ADDRESS:
            problems.append(f"nested header +{offset:#x} is {_u32(header, offset):#x}, "
                            "not the application payload address")
    if _u32(header, HEADER_PARTITION_OFFSET) != c.APP_PARTITION_ADDRESS:
        problems.append(f"nested header +{HEADER_PARTITION_OFFSET:#x} is "
                        f"{_u32(header, HEADER_PARTITION_OFFSET):#x}, not the partition address")
    return problems


def check_header_template(header: bytes, *, stage: str = "check_header") -> int:
    """Refuse (R-ACQ-TEMPLATE) unless the header matches the template; return L."""
    problems = header_problems(header)
    if problems:
        raise Refusal(RefusalCode.ACQ_TEMPLATE, stage, {"problems": problems},
                      not_done="no payload byte was requested or accepted for this header")
    return _u32(header, HEADER_LENGTH_OFFSET)


def parse_partition(partition: bytes) -> PartitionFields:
    """Parse a header + exactly header-declared payload; refuse anything else."""
    if not isinstance(partition, (bytes, bytearray)):
        raise Refusal(RefusalCode.ACQ_TEMPLATE, "parse_partition", {"problem": "not bytes"})
    partition = bytes(partition)
    if len(partition) < c.NESTED_HEADER_SIZE:
        raise Refusal(RefusalCode.ACQ_TEMPLATE, "parse_partition",
                      {"problem": "truncated before the end of the nested header",
                       "bytes": len(partition)})
    header = partition[:c.NESTED_HEADER_SIZE]
    length = check_header_template(header, stage="parse_partition")
    if len(partition) != c.NESTED_HEADER_SIZE + length:
        raise Refusal(RefusalCode.ACQ_TEMPLATE, "parse_partition",
                      {"problem": "partition is not exactly header + declared payload",
                       "bytes": len(partition), "expected": c.NESTED_HEADER_SIZE + length})
    payload = partition[c.NESTED_HEADER_SIZE:]
    stored = header[HEADER_SHA_OFFSET:HEADER_SHA_OFFSET + SHA_LENGTH].hex()
    computed = hashlib.sha256(payload).hexdigest()
    scheme = partition_sha_scheme(partition)
    return PartitionFields(
        header=header,
        payload=payload,
        payload_length=length,
        flags=int.from_bytes(header[HEADER_FLAGS_OFFSET:HEADER_FLAGS_OFFSET + 2], "little"),
        stored_header_sha256=stored,
        payload_sha256=computed,
        header_sha_valid=scheme is not None,
        partition_sha256=hashlib.sha256(partition).hexdigest(),
        sha_scheme=scheme,
    )


def auth_scheme(auth: AuthenticatedPartition) -> str:
    """The stored-SHA scheme an ``AuthenticatedPartition`` rests on.

    ``payload`` or ``vendor-3region`` for the ``header-sha256`` tier (recomputed
    from the dump's bytes, never taken from a field); ``dual-read`` for that tier,
    whose stored SHA verifies under neither scheme. Refuses anything else.
    """
    fields = _require_authenticated(auth, "auth_scheme")
    if auth.auth == "dual-read":
        return "dual-read"
    return fields.sha_scheme


def _ring_problems(ring) -> list[str]:
    if not isinstance(ring, RingIdentity):
        return ["ring identity is not a RingIdentity"]
    return [f"ring identity field {name} is empty or not a string"
            for name in ("address", "name", "dis_hardware", "dis_firmware")
            if not isinstance(getattr(ring, name), str) or not getattr(ring, name)]


def dump_problems(dump: PartitionDump) -> list[str]:
    """Every inconsistency between a PartitionDump's fields and its own bytes."""
    if not isinstance(dump, PartitionDump):
        return ["not a PartitionDump"]
    problems = _ring_problems(dump.ring)
    try:
        fields = parse_partition(dump.partition)
    except Refusal as exc:
        return problems + [f"partition bytes refused: {exc}"]
    expected = {
        "payload_length": fields.payload_length,
        "flags": fields.flags,
        "stored_header_sha256": fields.stored_header_sha256,
        "payload_sha256": fields.payload_sha256,
        "header_sha_valid": fields.header_sha_valid,
        "requests": partition_budget(fields.payload_length),
    }
    for name, value in expected.items():
        if getattr(dump, name) != value or type(getattr(dump, name)) is not type(value):
            problems.append(f"dump field {name}={getattr(dump, name)!r} disagrees with the "
                            f"bytes / fixed plan ({value!r})")
    if dump.headers_equal is not True:
        problems.append("the header was not read three times with equal results")
    if type(dump.batch_size) is not int or not 1 <= dump.batch_size <= 8:
        problems.append("batch size outside 1..8")
    if type(dump.quarantined) is not int or dump.quarantined < 0:
        problems.append("quarantine count is invalid")
    if not isinstance(dump.transcript_sha256, str) or not _HEX64.fullmatch(dump.transcript_sha256):
        problems.append("transcript SHA-256 is not 64 lowercase hex digits")
    return problems


def _require_dump(dump: PartitionDump, stage: str) -> PartitionFields:
    problems = dump_problems(dump)
    if problems:
        raise Refusal(RefusalCode.ACQ_UNAUTH, stage, {"problems": problems},
                      not_done="the dump was not authenticated and no container was built")
    fields = parse_partition(dump.partition)
    # A revoked payload read back from a ring is refused at every entry point,
    # not only at reconstruct (safety-gates-r2-acquisition-writes-denied-payload).
    _deny("", stage, payload_sha256=fields.payload_sha256)
    return fields


# Sessions whose record was checked: a dump returned by ``collect_partition``
# in this process, or loaded by ``load_dump`` with its transcript replayed.
# Keyed by (transcript head, partition SHA-256). A dump constructed by hand
# (e.g. a copy with an edited ``transcript_sha256``) is not in it.
# The value is the session's GENESIS head (the transcript head after its first
# row): two dumps with one genesis are ONE session, whatever head each names
# (acquisition-safety-r2-01).
_VERIFIED_SESSIONS: dict[tuple[str, str], str | None] = {}


_SIMULATED_SESSIONS: set[tuple[str, str]] = set()


def mark_session_verified(dump: PartitionDump, *, genesis: str | None, simulated: bool = True) -> None:
    """Bind ``dump`` to its verified session. ``simulated`` defaults to True:
    only a session whose client the real BLE connector registered (in process)
    or whose transcript device row records device evidence is a device session
    (acquisition-safety-r3-02)."""
    key = (dump.transcript_sha256, hashlib.sha256(dump.partition).hexdigest())
    _VERIFIED_SESSIONS[key] = genesis
    if simulated:
        _SIMULATED_SESSIONS.add(key)
    else:
        _SIMULATED_SESSIONS.discard(key)


def session_verified(dump: PartitionDump) -> bool:
    return (dump.transcript_sha256, hashlib.sha256(dump.partition).hexdigest()) in _VERIFIED_SESSIONS


def session_simulated(dump: PartitionDump) -> bool:
    """True unless ``dump`` is bound to a verified DEVICE session (unbound counts as simulated)."""
    key = (dump.transcript_sha256, hashlib.sha256(dump.partition).hexdigest())
    return key not in _VERIFIED_SESSIONS or key in _SIMULATED_SESSIONS


def session_genesis(dump: PartitionDump) -> str | None:
    return _VERIFIED_SESSIONS.get((dump.transcript_sha256, hashlib.sha256(dump.partition).hexdigest()))


def authenticate(first: PartitionDump, second: PartitionDump | None = None) -> AuthenticatedPartition:
    """Assign an authentication tier, or refuse (7.3).

    A second dump, when given, must come from the same ring, from a different
    session transcript, and carry byte-identical partition bytes; otherwise
    both reads are discarded. With a valid header SHA the tier is
    ``header-sha256`` (the second transcript, if any, is recorded as an extra
    witness); "valid" means either stored-SHA scheme verifies, so a vendor
    image (three-region digest) authenticates from one session. Only when the
    stored SHA verifies under neither scheme can ``dual-read`` authenticate.
    """
    _require_dump(first, "authenticate")
    if second is not None:
        _require_dump(second, "authenticate")
    if second is not None:
        if second.ring != first.ring:
            raise Refusal(RefusalCode.ACQ_IDENTITY, "authenticate",
                          {"first": vars(first.ring), "second": vars(second.ring)},
                          not_done="both reads were discarded; nothing was authenticated")
        if second.transcript_sha256 == first.transcript_sha256:
            raise Refusal(RefusalCode.ACQ_UNAUTH, "authenticate",
                          {"problem": "the second dump is the same session as the first"},
                          not_done="nothing was authenticated")
        if second.partition != first.partition:
            first_header = first.partition[:c.NESTED_HEADER_SIZE]
            second_header = second.partition[:c.NESTED_HEADER_SIZE]
            raise Refusal(RefusalCode.ACQ_DISAGREE, "authenticate",
                          {"headers_equal": first_header == second_header,
                           "first_payload_sha256": first.payload_sha256,
                           "second_payload_sha256": second.payload_sha256},
                          not_done="both reads were discarded; there is no best-of-three")
    # Every tier needs a verified session (acquisition-safety-r3-01): a dump
    # built from archived bytes with a valid header SHA is not "acquired from
    # that ring". Verified = collect_partition in this process or load_dump
    # with its transcript replayed.
    unverified = [label for label, d in (("first", first), ("second", second))
                  if d is not None and not session_verified(d)]
    if unverified:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "authenticate",
                      {"problem": "every tier needs dumps bound to a verified session "
                                  "(collect_partition in this process, or load_dump)",
                       "unverified": unverified},
                      not_done="nothing was authenticated")
    if first.header_sha_valid:
        return AuthenticatedPartition(
            dump=first, auth="header-sha256",
            second_transcript_sha256=None if second is None else second.transcript_sha256)
    if second is None:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "authenticate",
                      {"problem": "header SHA-256 verifies under neither the payload nor the vendor "
                                  "three-region scheme; a second, separately confirmed, "
                                  "complete session is required",
                       "stored_header_sha256": first.stored_header_sha256,
                       "payload_sha256": first.payload_sha256},
                      not_done="no rollback container was produced")
    unverified = [label for label, d in (("first", first), ("second", second)) if not session_verified(d)]
    if unverified:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "authenticate",
                      {"problem": "dual-read needs two sessions whose transcripts were verified "
                                  "(collect_partition in this process, or load_dump)",
                       "unverified": unverified},
                      not_done="nothing was authenticated")
    g1, g2 = session_genesis(first), session_genesis(second)
    if g1 is None or g2 is None or g1 == g2:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "authenticate",
                      {"problem": "the two dumps come from ONE session (same transcript genesis): a copied "
                                  "acquisition directory is not a second session",
                       "first_genesis": g1, "second_genesis": g2},
                      not_done="nothing was authenticated")
    return AuthenticatedPartition(dump=first, auth="dual-read",
                                  second_transcript_sha256=second.transcript_sha256)


def _require_authenticated(auth: AuthenticatedPartition, stage: str) -> PartitionFields:
    if not isinstance(auth, AuthenticatedPartition):
        raise Refusal(RefusalCode.ACQ_UNAUTH, stage, {"problem": "not an AuthenticatedPartition"})
    fields = _require_dump(auth.dump, stage)
    if auth.auth == "header-sha256":
        if not fields.header_sha_valid:
            raise Refusal(RefusalCode.ACQ_UNAUTH, stage,
                          {"problem": "header-sha256 tier but the stored SHA verifies under neither scheme"})
    elif auth.auth == "dual-read":
        second = auth.second_transcript_sha256
        if not isinstance(second, str) or not _HEX64.fullmatch(second) \
                or second == auth.dump.transcript_sha256:
            raise Refusal(RefusalCode.ACQ_UNAUTH, stage,
                          {"problem": "dual-read tier without a distinct second transcript"})
    else:
        raise Refusal(RefusalCode.ACQ_UNAUTH, stage, {"problem": f"unknown tier {auth.auth!r}"})
    if auth.second_transcript_sha256 is not None and (
            not isinstance(auth.second_transcript_sha256, str)
            or not _HEX64.fullmatch(auth.second_transcript_sha256)):
        raise Refusal(RefusalCode.ACQ_UNAUTH, stage, {"problem": "malformed second transcript SHA"})
    return fields


def _wrapper_string(value: str, what: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{what} string must be str")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{what} string must be ASCII") from exc
    if not 1 <= len(encoded) < WRAPPER_STRING_SIZE:
        raise ValueError(f"{what} string must occupy 1..{WRAPPER_STRING_SIZE - 1} bytes")
    if any(b < 0x21 or b > 0x7E for b in encoded):
        raise ValueError(f"{what} string must be printable ASCII without spaces or NUL")
    return encoded + bytes(WRAPPER_STRING_SIZE - len(encoded))


def family_prefix(hardware_string: str) -> str:
    """``RT02CR_V3.1`` -> ``RT02CR_``; refuses a hardware string without that form."""
    match = _HARDWARE_FORM.fullmatch(hardware_string) if isinstance(hardware_string, str) else None
    if match is None:
        raise ValueError(f"hardware string {hardware_string!r} is not of the form FAMILY_Vn.n")
    return match.group(1) + "_"


def wrapper(body: bytes, firmware_string: str, hardware_string: str) -> bytes:
    """The 0x50-byte QRing wrapper for ``body`` (nested header + payload).

    Magic, body length twice, firmware and hardware strings (32-byte NUL-padded
    ASCII, 1..31 characters), and the body byte-sum computed last. These bytes
    are fully determined by their inputs on every archived image (F4).
    """
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("body must be bytes")
    body = bytes(body)
    firmware = _wrapper_string(firmware_string, "firmware")
    hardware = _wrapper_string(hardware_string, "hardware")
    if not firmware_string.startswith(family_prefix(hardware_string)):
        raise ValueError(f"firmware string {firmware_string!r} does not carry the family prefix "
                         f"of {hardware_string!r}")
    if not c.NESTED_HEADER_SIZE + MIN_PAYLOAD_LENGTH <= len(body) <= c.APP_PARTITION_SIZE:
        raise ValueError("body size is outside the application partition")
    out = bytearray(c.WRAPPER_SIZE)
    out[0:4] = c.OTA_MAGIC
    for offset in WRAPPER_LENGTH_OFFSETS:
        out[offset:offset + 4] = len(body).to_bytes(4, "little")
    out[WRAPPER_FIRMWARE_OFFSET:WRAPPER_FIRMWARE_OFFSET + WRAPPER_STRING_SIZE] = firmware
    out[WRAPPER_HARDWARE_OFFSET:WRAPPER_HARDWARE_OFFSET + WRAPPER_STRING_SIZE] = hardware
    out[WRAPPER_SUM_OFFSET:WRAPPER_SUM_OFFSET + 4] = (sum(body) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def _read_wrapper_string(data: bytes, offset: int) -> str | None:
    field = data[offset:offset + WRAPPER_STRING_SIZE]
    text, _, rest = field.partition(b"\0")
    if any(rest) or not text:
        return None
    try:
        decoded = text.decode("ascii")
    except UnicodeDecodeError:
        return None
    return decoded if all(0x21 <= b <= 0x7E for b in text) else None


def verify_container(data: bytes, *, require_ready: bool) -> list[str]:
    """Every structural problem of an OTA container; family-neutral.

    ``require_ready=False`` tolerates the vendor form (stale header SHA and/or
    ``not_ready`` set): it checks magic, both outer lengths, the body sum, both
    wrapper strings, the nested header template and the declared length.
    ``require_ready=True`` additionally requires a header SHA that verifies
    under either stored-SHA scheme and a clear ``not_ready`` bit. An empty list is offline structure only, never a
    statement that a ring would accept or boot the container.
    """
    if not isinstance(data, (bytes, bytearray)):
        return ["container is not bytes"]
    data = bytes(data)
    if data[:4] == c.FOREIGN_MAGIC:
        return ["foreign 78563412 container (R02_V3.0 lineage) is not supported"]
    if len(data) < c.PAYLOAD_START + MIN_PAYLOAD_LENGTH:
        return ["container is truncated"]
    problems = []
    if data[:4] != c.OTA_MAGIC:
        problems.append(f"wrong wrapper magic {data[:4].hex()}")
    if len(data) > c.WRAPPER_SIZE + c.APP_PARTITION_SIZE:
        problems.append("container is larger than the application partition plus wrapper")
    body_length = len(data) - c.WRAPPER_SIZE
    for offset in WRAPPER_LENGTH_OFFSETS:
        if _u32(data, offset) != body_length:
            problems.append(f"outer body length at {offset:#x} is stale")
    if _u32(data, WRAPPER_SUM_OFFSET) != sum(data[c.WRAPPER_SIZE:]) & 0xFFFFFFFF:
        problems.append("outer body sum is stale")
    firmware = _read_wrapper_string(data, WRAPPER_FIRMWARE_OFFSET)
    hardware = _read_wrapper_string(data, WRAPPER_HARDWARE_OFFSET)
    if firmware is None:
        problems.append("wrapper firmware string is not 1..31 printable ASCII bytes, NUL padded")
    if hardware is None:
        problems.append("wrapper hardware string is not 1..31 printable ASCII bytes, NUL padded")
    if firmware is not None and hardware is not None:
        try:
            if not firmware.startswith(family_prefix(hardware)):
                problems.append("wrapper firmware string lacks the hardware family prefix")
        except ValueError as exc:
            problems.append(str(exc))
    header = data[c.WRAPPER_SIZE:c.PAYLOAD_START]
    header_issues = header_problems(header)
    problems.extend(header_issues)
    if not header_issues:
        declared = _u32(header, HEADER_LENGTH_OFFSET)
        if declared != len(data) - c.PAYLOAD_START:
            problems.append("declared payload length does not equal the container size minus 0x450")
        elif require_ready:
            if partition_sha_scheme(data[c.WRAPPER_SIZE:]) is None:
                problems.append("nested header SHA-256 does not match the payload")
            flags = int.from_bytes(header[HEADER_FLAGS_OFFSET:HEADER_FLAGS_OFFSET + 2], "little")
            if flags & c.NOT_READY_BIT:
                problems.append("nested not_ready flag is set")
    return problems


def _deny(sha256: str, stage: str, *, payload_sha256: str | None = None) -> None:
    # Looked up at call time so a test can inject a hash without constructing
    # a revoked image. The payload hash catches a revoked payload re-wrapped
    # with another firmware string or header state (safety-gates-r1-01).
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    if sha256 in c.REVOKED_SHA256 or (payload_sha256 is not None and (
            payload_sha256 in REVOKED_PAYLOAD_SHA256 or payload_sha256 in c.REVOKED_SHA256)):
        raise Refusal(RefusalCode.DENY_REVOKED, stage, {"sha256": sha256, "payload_sha256": payload_sha256},
                      not_done="the revoked container was discarded in memory and not returned")


def reconstruct(auth: AuthenticatedPartition, *, firmware_string: str,
                hardware_string: str) -> tuple[RollbackContainer, RollbackContainer]:
    """Build ``(as-installed, normalised)`` rollback containers, in memory (7.4).

    ``hardware_string`` must equal the acquired ring's DIS hardware string. For an
    acquired vendor image ``firmware_string`` should be the DIS firmware string;
    the 25 Hz lineage archive uses its own wrapper string, which is why this is a
    parameter. Neither container is approved for installation.

    The wrapper firmware string is an INPUT, not acquired data: for an unseen
    image built from the ring's DIS string, ``as-installed`` is byte-identical
    to the vendor OTA file only if the vendor wrapped it with that same string
    (the 25 Hz lineage did not). Whether an installer reads that field is
    unknown offline.

    ``dual-read`` tier: two equal sessions cannot detect a deterministic misread
    by the CD handler. Containers are built only if the payload passes the
    container structure check and its embedded version record equals the
    ring's DIS firmware string; that is content evidence, not proof that every
    byte is the ring's flash.
    """
    fields = _require_authenticated(auth, "reconstruct")
    ring = auth.dump.ring
    if hardware_string != ring.dis_hardware:
        raise Refusal(RefusalCode.ACQ_IDENTITY, "reconstruct",
                      {"hardware_string": hardware_string, "dis_hardware": ring.dis_hardware},
                      not_done="no rollback container was built")
    installed_body = bytes(auth.dump.partition)
    normalised_body = bytearray(installed_body)
    normalised_body[HEADER_SHA_OFFSET:HEADER_SHA_OFFSET + SHA_LENGTH] = bytes.fromhex(
        fields.payload_sha256)
    normalised_body[HEADER_FLAGS_OFFSET:HEADER_FLAGS_OFFSET + 2] = (
        fields.flags & ~c.NOT_READY_BIT).to_bytes(2, "little")
    normalised_body = bytes(normalised_body)

    as_installed = wrapper(installed_body, firmware_string, hardware_string) + installed_body
    normalised = wrapper(normalised_body, firmware_string, hardware_string) + normalised_body

    if auth.auth in ("dual-read", "header-sha256"):
        # Two equal reads prove only that the handler repeats itself, not that
        # it returned flash content: a deterministic misread passes both
        # sessions, and the normalised SHA would then be computed over it.
        # Require independent CONTENT evidence before any container exists:
        # the payload's own structure (entry, reset pool, overlay chain) and its
        # embedded version record equal to the ring's DIS firmware string.
        # The header-sha256 tier needs the same version check
        # (acquisition-safety-r3-01): a valid header SHA says the payload is
        # self-consistent, not that it is the build the ring reports.
        from whip.fwadapter import container as container_mod
        try:
            parsed = container_mod.parse(as_installed)
        except Refusal as exc:
            raise Refusal(RefusalCode.ACQ_UNAUTH, "reconstruct",
                          {"problem": f"{auth.auth} payload fails the container structure check",
                           "cause": exc.code.value, **exc.detail},
                          not_done="no rollback container was built") from exc
        embedded = family_prefix(hardware_string) + parsed.embedded_release + parsed.embedded_date
        if embedded != ring.dis_firmware:
            raise Refusal(RefusalCode.ACQ_UNAUTH, "reconstruct",
                          {"problem": f"{auth.auth} payload's version record differs from the ring's DIS",
                           "embedded": embedded, "dis_firmware": ring.dis_firmware},
                          not_done="no rollback container was built")

    problems = {
        "as-installed": verify_container(as_installed, require_ready=False),
        "normalised": verify_container(normalised, require_ready=True),
    }
    if any(problems.values()):
        raise Refusal(RefusalCode.CONTAINER, "reconstruct", problems,
                      not_done="no rollback container was returned")
    for image in (as_installed, normalised):
        if image[c.PAYLOAD_START:] != fields.payload:
            raise Refusal(RefusalCode.CONTAINER, "reconstruct",
                          {"problem": "container payload differs from the authenticated payload"})
    changed = {i for i in range(c.NESTED_HEADER_SIZE) if installed_body[i] != normalised_body[i]}
    allowed = set(range(HEADER_SHA_OFFSET, HEADER_SHA_OFFSET + SHA_LENGTH))
    if fields.not_ready:
        allowed.add(HEADER_FLAGS_OFFSET)
    if not changed <= allowed:
        raise Refusal(RefusalCode.CONTAINER, "reconstruct",
                      {"problem": "variants differ outside the SHA field and not_ready bit",
                       "offsets": sorted(changed - allowed)})

    results = []
    for variant, image in (("as-installed", as_installed), ("normalised", normalised)):
        sha = hashlib.sha256(image).hexdigest()
        _deny(sha, "reconstruct", payload_sha256=fields.payload_sha256)
        results.append(RollbackContainer(
            variant=variant, data=image, sha256=sha, payload_sha256=fields.payload_sha256,
            firmware_string=firmware_string, hardware_string=hardware_string,
            install_approved=False))
    return results[0], results[1]


def dump_to_json(dump: PartitionDump) -> dict:
    """Canonical JSON form of a dump; the bytes themselves go to ``partition.bin``."""
    problems = dump_problems(dump)
    if problems:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "dump_to_json", {"problems": problems})
    return {
        "schema": DUMP_SCHEMA,
        "ring": dict(vars(dump.ring)),
        "partition_file": "partition.bin",
        "partition_bytes": len(dump.partition),
        "partition_sha256": hashlib.sha256(dump.partition).hexdigest(),
        "payload_length": dump.payload_length,
        "flags": dump.flags,
        "stored_header_sha256": dump.stored_header_sha256,
        "payload_sha256": dump.payload_sha256,
        "header_sha_valid": dump.header_sha_valid,
        "headers_equal": dump.headers_equal,
        "requests": dump.requests,
        "batch_size": dump.batch_size,
        "quarantined": dump.quarantined,
        "transcript_sha256": dump.transcript_sha256,
    }


def dump_from_json(obj: dict, partition: bytes) -> PartitionDump:
    """Strict inverse of ``dump_to_json``; every field is re-checked against the bytes."""
    if not isinstance(obj, dict) or obj.get("schema") != DUMP_SCHEMA:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "dump_from_json", {"problem": "wrong schema"})
    try:
        ring = RingIdentity(**obj["ring"])
        dump = PartitionDump(
            ring=ring, partition=bytes(partition), payload_length=obj["payload_length"],
            flags=obj["flags"], stored_header_sha256=obj["stored_header_sha256"],
            payload_sha256=obj["payload_sha256"], header_sha_valid=obj["header_sha_valid"],
            headers_equal=obj["headers_equal"], requests=obj["requests"],
            batch_size=obj["batch_size"], quarantined=obj["quarantined"],
            transcript_sha256=obj["transcript_sha256"])
    except (KeyError, TypeError) as exc:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "dump_from_json",
                      {"problem": f"malformed dump record: {exc}"}) from exc
    if obj.get("partition_sha256") != hashlib.sha256(dump.partition).hexdigest() \
            or obj.get("partition_bytes") != len(dump.partition):
        raise Refusal(RefusalCode.ACQ_UNAUTH, "dump_from_json",
                      {"problem": "partition bytes do not match the dump record"})
    problems = dump_problems(dump)
    if problems:
        raise Refusal(RefusalCode.ACQ_UNAUTH, "dump_from_json", {"problems": problems})
    return dump


POISON_ROWS = frozenset({"aborted", "unsolicited_reply", "invalid_reply", "unexpected_notification",
                         "late_notification", "timeout", "transport_error", "refused_after_session"})


def check_transcript(lines, dump: PartitionDump) -> None:
    """Refuse unless ``lines`` is the intact session transcript of ``dump``.

    The hash chain replays; ``dump.transcript_sha256`` is THE head right after
    the unique ``partition_complete`` row, whose recorded payload/header SHAs,
    length, flags, request and quarantine counts equal the dump's; the payload
    phase recorded the dump's batch size; the identity rows (header gates,
    observed device, passed identity gate) name ``dump.ring``; the session
    recorded a confirmed disconnect and completion; no poison row appears
    anywhere; and the partition bytes rebuilt from the transcript's own CD
    reply rows equal the dump's bytes. ``authenticate`` additionally refuses
    two dumps whose transcripts share a genesis (one copied session).
    """
    from whip.fwadapter import acquire
    stage = "load_dump"

    def refuse(problem: str, **extra):
        raise Refusal(RefusalCode.ACQ_UNAUTH, stage, {"problem": problem, **extra},
                      not_done="the dump was not loaded")

    lines = [x for x in lines if x.strip()]
    try:
        heads = acquire.verify_transcript(lines)
    except ValueError as exc:
        refuse(f"transcript chain broken: {exc}")
    rows = [json.loads(x) for x in lines]
    kinds = [r.get("kind") for r in rows]
    bad = sorted({k for k in kinds if k in POISON_ROWS})
    if bad:
        refuse("the transcript records poison", rows=bad)
    complete = [i for i, k in enumerate(kinds) if k == "partition_complete"]
    if len(complete) != 1:
        refuse("the transcript does not record this partition completing")
    # The dump names THE head right after its partition_complete row, not any
    # head of the chain (acquisition-safety-r2-01), and every value that row
    # recorded equals the dump's.
    if dump.transcript_sha256 != heads[complete[0]]:
        refuse("dump transcript_sha256 is not the head right after partition_complete")
    pc = rows[complete[0]]
    recorded = {"payload_sha256": dump.payload_sha256, "payload_length": dump.payload_length,
                "header_sha256": hashlib.sha256(dump.partition[:c.NESTED_HEADER_SIZE]).hexdigest(),
                "stored_header_sha256": dump.stored_header_sha256, "header_sha_valid": dump.header_sha_valid,
                "headers_equal": dump.headers_equal, "requests": dump.requests,
                "quarantined": dump.quarantined, "flags": dump.flags}
    differing = sorted(k for k, v in recorded.items() if pc.get(k) != v)
    # Rows written since the vendor-digest change also record the scheme; it
    # must equal the scheme recomputed from the dump's bytes.
    if "sha_scheme" in pc and pc["sha_scheme"] != partition_sha_scheme(dump.partition):
        differing.append("sha_scheme")
    if differing:
        refuse("the dump differs from its partition_complete row", fields=differing)
    phases = [r for r in rows if r.get("kind") == "payload_phase"]
    if len(phases) != 1 or phases[0].get("batch_size") != dump.batch_size:
        refuse("the dump's batch size differs from the session's payload phase")
    acquire._check_identity_rows(rows, dump.ring, refuse)
    if not any(r.get("kind") == "disconnected" and r.get("confirmed") is True for r in rows) \
            or kinds[-1:] != ["completed"]:
        refuse("the transcript does not record a confirmed disconnect and completion")
    image: dict[int, int] = {}
    for r in rows:
        if r.get("kind") != "reply":
            continue
        address, length = r["address"], r["length"]
        data = bytes.fromhex(r["packet"])[1:1 + length]
        for i, b in enumerate(data):
            image.setdefault(address + i, b)
    start = c.APP_PARTITION_ADDRESS
    if any(start + i not in image for i in range(len(dump.partition))) \
            or bytes(image[start + i] for i in range(len(dump.partition))) != dump.partition:
        refuse("partition bytes differ from the transcript's reply rows")


def load_dump(directory: Path) -> PartitionDump:
    """Load ``dump.json`` + ``partition.bin`` written by the acquisition CLI.

    Reads only; accepts the directory itself or its ``UNAUTHENTICATED`` child.
    The session's ``transcript.jsonl`` is REQUIRED and replayed
    (``check_transcript``): a dump is only as good as the session record that
    produced it.
    """
    directory = Path(directory)
    for candidate in (directory, directory / "UNAUTHENTICATED"):
        record = candidate / "dump.json"
        if record.is_file():
            obj = json.loads(record.read_text())
            dump = dump_from_json(obj, (candidate / obj.get("partition_file", "partition.bin")).read_bytes())
            transcript = candidate / "transcript.jsonl"
            if not transcript.is_file():
                raise Refusal(RefusalCode.ACQ_UNAUTH, "load_dump",
                              {"directory": str(candidate), "problem": "no transcript.jsonl beside dump.json"},
                              not_done="the dump was not loaded")
            _deny("", "load_dump", payload_sha256=dump.payload_sha256)
            lines = transcript.read_text().splitlines()
            check_transcript(lines, dump)
            from whip.fwadapter import acquire
            rows = [json.loads(x) for x in lines if x.strip()]
            mark_session_verified(dump, genesis=acquire_genesis(lines),
                                  simulated=not acquire.transcript_device_evidence(rows))
            return dump
    raise Refusal(RefusalCode.ACQ_UNAUTH, "load_dump", {"directory": str(directory),
                                                         "problem": "no dump.json found"})


def acquire_genesis(lines) -> str:
    from whip.fwadapter import acquire
    return acquire.verify_transcript([x for x in lines if x.strip()])[0]


def container_partition(container: bytes) -> bytes:
    """The partition bytes a ring would hold for an archived container (``data[0x50:]``).

    Used for simulation (fake ring, stand-in). Refuses a container that is not
    structurally valid in at least vendor form, and any revoked container.
    """
    _deny(hashlib.sha256(container).hexdigest(), "container_partition",
          payload_sha256=hashlib.sha256(container[c.PAYLOAD_START:]).hexdigest())
    problems = verify_container(container, require_ready=False)
    if problems:
        raise Refusal(RefusalCode.CONTAINER, "container_partition", {"problems": problems})
    return bytes(container[c.WRAPPER_SIZE:])
