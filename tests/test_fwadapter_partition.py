"""Partition parsing, authentication and rollback reconstruction (engineer B).

Offline only: archived containers are read from firmware/ (never written), the
revoked image is hashed and refused, never parsed or reconstructed. Every
acquisition here runs against tests/fwadapter_fake_ring.py, a model of the CD01
handler. Nothing here is physical validation or installation approval.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401
from whip.fwadapter import contracts as c
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import PartitionDump, Refusal, RefusalCode, RingIdentity

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE = ROOT / "firmware"
RT12_STALE_SHA = "19c302e821a80f9655a31db88edb342381f2ff3629242b618968450fa5ddfa92"
RT12_PARTITION_SHA = "234718fd22419f96de0f6789a5ed60eb0630205407171871c68e107b494574b7"
RT12_STOCK_SHA = "b180b27a3fddd24db8a49de7c6b0041b94621062187300ceeb79af3d7908c639"
STOCK_SHA = "b58fd30355d9c88ff7a8331c83e4c3d2808fa0463d8f03f27f4d7191a5b750b0"
HZ25_SHA = "f13e63d3fdef3b10aa20fd4e0672077b66f60bb19c689ef64053840e4d35d3d9"
REVOKED_RT02CR = "b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4"
STOCK_RING = RingIdentity("FAKE-STOCK", "COLMI R02_X302", "RT02CR_V3.1", "RT02CR_3.12.02_260824")
HZ_RING = RingIdentity("FAKE-CC07", "COLMI R02_CC07", "RT02CR_V3.1", "RT02CR_3.12.07_260514")
RT12_RING = RingIdentity("FAKE-DE07", "COLMI R02_DE07", "RT12COL_V1.0", "RT12COL_1.00.00_260520")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _archived(name: str) -> bytes:
    data = (FIRMWARE / name).read_bytes()
    assert _sha(data) not in c.REVOKED_SHA256
    return data


def _wrapper_string(data: bytes, offset: int) -> str:
    return data[offset:offset + 0x20].split(b"\0")[0].decode("ascii")


def _rt02cr_containers() -> list[tuple[str, str]]:
    """Every RT02CR container in firmware/, classified by whole-file SHA only."""
    out = []
    for path in sorted(FIRMWARE.glob("*.bin")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest in c.REVOKED_SHA256:
            out.append((path.name, "revoked"))
            continue
        data = path.read_bytes()
        if data[0x30:0x50].split(b"\0")[0] == b"RT02CR_V3.1":
            out.append((path.name, digest))
    return out


RT02CR_CONTAINERS = _rt02cr_containers()


def _dump(partition: bytes, ring: RingIdentity, transcript: str) -> PartitionDump:
    fields = part.parse_partition(partition)
    return PartitionDump(
        ring=ring, partition=partition, payload_length=fields.payload_length, flags=fields.flags,
        stored_header_sha256=fields.stored_header_sha256, payload_sha256=fields.payload_sha256,
        header_sha_valid=fields.header_sha_valid, headers_equal=True,
        requests=part.partition_budget(fields.payload_length), batch_size=1, quarantined=0,
        transcript_sha256=transcript)


def _acquire(memory_partition: bytes, ring: RingIdentity, **kwargs) -> PartitionDump:
    fake = fr.FakeRing(fr.partition_memory(memory_partition), dis=ring)
    outcome = fr.partition_session(fake, **kwargs)
    assert outcome.error is None, outcome.error
    assert fake.violations == [] and fake.only_cd01_and_battery()
    assert len(fake.cd_reads) == part.partition_budget(len(memory_partition) - 0x400)
    return outcome.result


# -- acceptance: container -> simulated partition -> reconstructed container ----------
def test_inventory_covers_the_known_rt02cr_containers():
    names = {name for name, _ in RT02CR_CONTAINERS}
    assert {"rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt02cr-33hz.bin",
            "rt02cr-low-latency.bin", "rt02cr-25hz-optical-off-v2-experimental.bin",
            "rt02cr-25hz-optical-off-experimental.bin"} <= names
    assert len([d for _, d in RT02CR_CONTAINERS if d != "revoked"]) >= 6


@pytest.mark.parametrize("name,digest", [(n, d) for n, d in RT02CR_CONTAINERS if d != "revoked"])
def test_every_rt02cr_container_round_trips_byte_identically_through_a_simulated_ring(name, digest):
    archived = _archived(name)
    assert _sha(archived) == digest
    firmware_string = _wrapper_string(archived, 0x10)
    hardware_string = _wrapper_string(archived, 0x30)
    assert hardware_string == "RT02CR_V3.1"
    # The ring reports its EMBEDDED version over DIS (acquisition-safety-r3-01:
    # reconstruct checks it for the header-sha256 tier too); the wrapper string
    # is only the container parameter.
    from whip.fwadapter import container as container_mod
    parsed = container_mod.parse(archived)
    ring = dataclasses.replace(HZ_RING, dis_firmware=part.family_prefix(hardware_string)
                               + parsed.embedded_release + parsed.embedded_date)
    first = _acquire(part.container_partition(archived), ring, batch_size=8)
    assert first.partition == archived[0x50:]
    if first.header_sha_valid:
        auth = part.authenticate(first)
        assert auth.auth == "header-sha256"
    else:
        with pytest.raises(Refusal) as unauth:
            part.authenticate(first)
        assert unauth.value.code is RefusalCode.ACQ_UNAUTH
        second = _acquire(part.container_partition(archived), ring, batch_size=1)
        assert second.transcript_sha256 != first.transcript_sha256
        auth = part.authenticate(first, second)
        assert auth.auth == "dual-read"
    installed, normalised = part.reconstruct(auth, firmware_string=firmware_string,
                                             hardware_string=hardware_string)
    assert installed.data == archived, name
    assert installed.sha256 == digest
    assert installed.install_approved is False and normalised.install_approved is False
    assert part.verify_container(normalised.data, require_ready=True) == []
    assert part.verify_container(installed.data, require_ready=False) == []
    assert installed.data[0x450:] == normalised.data[0x450:] == archived[0x450:]
    changed = [i for i in range(0x50, 0x450) if installed.data[i] != normalised.data[i]]
    allowed = set(range(0x50 + 0x174, 0x50 + 0x194)) | {0x50 + 0x02}
    assert set(changed) <= allowed
    if first.header_sha_valid and not (first.flags & c.NOT_READY_BIT):
        assert normalised.data == archived


def test_revoked_images_are_refused_by_hash_and_never_reconstructed():
    revoked = {name for name, digest in RT02CR_CONTAINERS if digest == "revoked"}
    seen = set()
    for path in sorted(FIRMWARE.glob("*.bin")):
        if path.name in revoked:
            data = path.read_bytes()
            digest = _sha(data)
            assert digest in c.REVOKED_SHA256
            seen.add(digest)
            with pytest.raises(Refusal) as refused:
                part.container_partition(data)
            assert refused.value.code is RefusalCode.DENY_REVOKED
            with pytest.raises(Refusal):
                fr.container_memory(data)
    if (FIRMWARE / "rt02cr-25hz-health-default-gesture-v1-experimental.bin").exists():
        assert REVOKED_RT02CR in seen


# -- golden vectors (7.4) ----------------------------------------------------------
def test_v_rt12_installed_partition_normalises_to_the_pinned_stock_container():
    archived = _archived("rt12col-stock-1.00.00.bin")
    installed = bytearray(archived[0x50:])
    installed[0x174:0x194] = bytes.fromhex(RT12_STALE_SHA)
    installed = bytes(installed)
    assert _sha(installed) == RT12_PARTITION_SHA
    # The installed stored SHA is the vendor three-region digest (F2-4): one
    # session authenticates it (it used to need dual-read as "stale").
    assert part.parse_partition(installed).sha_scheme == "vendor-3region"
    first = _acquire(installed, RT12_RING, batch_size=8)
    assert first.header_sha_valid is True and first.flags == 0x0901
    auth = part.authenticate(first)
    assert auth.auth == "header-sha256" and auth.second_transcript_sha256 is None
    assert part.auth_scheme(auth) == "vendor-3region"
    as_installed, normalised = part.reconstruct(
        auth, firmware_string="RT12COL_1.00.00_260520", hardware_string="RT12COL_V1.0")
    assert normalised.sha256 == RT12_STOCK_SHA and normalised.data == archived
    assert as_installed.data[0x50:] == installed
    diff = [i for i in range(len(archived)) if as_installed.data[i] != normalised.data[i]]
    assert set(diff) <= set(range(0x50 + 0x174, 0x50 + 0x194)) | set(range(0x0C, 0x10))


def test_v_stock_authenticates_in_one_session_and_as_installed_is_the_archived_vendor_file():
    archived = _archived("rt02cr-stock-3.12.02.bin")
    assert _sha(archived) == STOCK_SHA
    first = _acquire(archived[0x50:], STOCK_RING)
    assert first.flags == 0x0981 and first.header_sha_valid is True
    auth = part.authenticate(first)
    assert auth.auth == "header-sha256" and part.auth_scheme(auth) == "vendor-3region"
    as_installed, normalised = part.reconstruct(
        auth, firmware_string="RT02CR_3.12.02_260824", hardware_string="RT02CR_V3.1")
    assert as_installed.data == archived
    assert part.verify_container(normalised.data, require_ready=True) == []
    flags = int.from_bytes(normalised.data[0x52:0x54], "little")
    assert flags == 0x0901
    assert normalised.data[0x50 + 0x174:0x50 + 0x194] == hashlib.sha256(archived[0x450:]).digest()


def test_v_stock_with_a_neither_scheme_sha_still_needs_dual_read():
    archived = _archived("rt02cr-stock-3.12.02.bin")
    installed = fr.neither_scheme_partition(archived)
    first = _acquire(installed, STOCK_RING)
    assert first.flags == 0x0981 and first.header_sha_valid is False
    with pytest.raises(Refusal) as unauth:
        part.authenticate(first)
    assert unauth.value.code is RefusalCode.ACQ_UNAUTH and "neither" in unauth.value.detail["problem"]
    second = _acquire(installed, STOCK_RING, batch_size=8)
    auth = part.authenticate(first, second)
    assert auth.auth == "dual-read" and part.auth_scheme(auth) == "dual-read"
    as_installed, normalised = part.reconstruct(
        auth, firmware_string="RT02CR_3.12.02_260824", hardware_string="RT02CR_V3.1")
    assert as_installed.data[0x50:] == installed
    assert part.verify_container(normalised.data, require_ready=True) == []
    flags = int.from_bytes(normalised.data[0x52:0x54], "little")
    assert flags == 0x0901
    assert normalised.data[0x50 + 0x174:0x50 + 0x194] == hashlib.sha256(archived[0x450:]).digest()


def test_v_25_authenticates_in_one_pass_and_reproduces_the_archived_file():
    archived = _archived("rt02cr-25hz.bin")
    assert _sha(archived) == HZ25_SHA
    dump = _acquire(archived[0x50:], HZ_RING)
    auth = part.authenticate(dump)
    assert auth.auth == "header-sha256" and auth.second_transcript_sha256 is None
    as_installed, normalised = part.reconstruct(
        auth, firmware_string="RT02CR_3.12.00_251205", hardware_string="RT02CR_V3.1")
    assert as_installed.data == normalised.data == archived


@pytest.mark.parametrize("name", [
    "rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt02cr-33hz.bin", "rt02cr-low-latency.bin",
    "rt12col-stock-1.00.00.bin", "rt12col-25hz-health-default-gesture-v6-sleep-fix-experimental.bin",
])
def test_wrapper_is_fully_determined_by_body_and_strings(name):
    archived = _archived(name)
    rebuilt = part.wrapper(archived[0x50:], _wrapper_string(archived, 0x10),
                           _wrapper_string(archived, 0x30))
    assert rebuilt == archived[:0x50]


# -- authentication outcomes (7.3) ----------------------------------------------------
@pytest.fixture(scope="module")
def stale_partition() -> bytes:
    return fr.synthetic_partition(bytes(range(256)) * 2, flags=0x0981, sha_valid=False)


@pytest.fixture(scope="module")
def valid_partition() -> bytes:
    return fr.synthetic_partition(bytes(range(256)) * 2)


def test_valid_header_sha_authenticates_alone(valid_partition):
    auth = part.authenticate(_acquire(valid_partition, fr.D507))
    assert auth.auth == "header-sha256"


def test_stale_header_sha_alone_is_unauthenticated(stale_partition):
    with pytest.raises(Refusal) as refused:
        part.authenticate(_acquire(stale_partition, fr.D507))
    assert refused.value.code is RefusalCode.ACQ_UNAUTH
    assert "no rollback container" in refused.value.not_done


def _hz_partition() -> bytes:
    return part.container_partition(_archived("rt02cr-25hz.bin"))


def test_header_sha256_tier_needs_a_verified_session():
    """Regression (acquisition-safety-r3-01): a PartitionDump hand-built from an
    archived file's bytes, with a valid header SHA and any ring identity, used
    to authenticate as header-sha256 with no session at all and reach
    reconstruct/onboarding. Every tier now needs a verified session."""
    archived = _archived("rt02cr-25hz.bin")
    forged = _dump(part.container_partition(archived),
                   RingIdentity("NEVER-CONNECTED", "COLMI R02_D507", "RT02CR_V3.1", "RT02CR_3.12.07_260514"),
                   "0" * 64)
    assert forged.header_sha_valid and not part.session_verified(forged)
    with pytest.raises(Refusal) as refused:
        part.authenticate(forged)
    assert refused.value.code is RefusalCode.ACQ_UNAUTH and refused.value.detail["unverified"] == ["first"]
    from whip.fwadapter import onboard
    session = onboard.onboard_dumps([forged], ring=forged.ring)
    assert session.refusal is not None and session.refusal.code is RefusalCode.ACQ_UNAUTH
    assert session.rollback is None and session.record.state == "ACQUIRED"


def test_header_sha256_reconstruct_checks_the_embedded_version_against_dis():
    """Regression (acquisition-safety-r3-01): with a VERIFIED header-sha256 dump
    of the 3.12.07 build from a ring that reports 3.12.92 over DIS, reconstruct
    used to build an as-installed container labelled 3.12.92 (the version
    check ran only for dual-read). It now refuses for header-sha256 too."""
    dump = _acquire(_hz_partition(), fr.D507)                      # D507 reports RT02CR_3.12.92_260428
    auth = part.authenticate(dump)
    assert auth.auth == "header-sha256"
    with pytest.raises(Refusal) as refused:
        part.reconstruct(auth, firmware_string=fr.D507.dis_firmware, hardware_string="RT02CR_V3.1")
    assert refused.value.code is RefusalCode.ACQ_UNAUTH
    assert refused.value.detail["embedded"] == "RT02CR_3.12.07_260514"


def test_fake_ring_partition_sessions_are_simulated():
    """acquisition-safety-r3-02: a dump from a session whose client the real
    BLE connector did not register is session-bound but SIMULATED."""
    dump = _acquire(_hz_partition(), HZ_RING)
    assert part.session_verified(dump) and part.session_simulated(dump)


def test_stale_header_sha_with_equal_second_session_is_dual_read(stale_partition):
    first, second = _acquire(stale_partition, fr.D507), _acquire(stale_partition, fr.D507, batch_size=8)
    auth = part.authenticate(first, second)
    assert auth.auth == "dual-read" and auth.second_transcript_sha256 == second.transcript_sha256


def test_dual_read_refuses_a_copy_of_one_session_with_an_edited_transcript_field(stale_partition):
    """acquisition-safety-r1-04 / safety-gates-r1-06: dual-read used to rest on a
    self-reported transcript_sha256 string; a copy of ONE session with that one
    field edited authenticated as dual-read. Hand-made dumps are refused too."""
    first = _acquire(stale_partition, fr.D507)
    copy = dataclasses.replace(first, transcript_sha256="f" * 64)
    for a, b in ((first, copy), (_dump(stale_partition, fr.D507, "a" * 64), _dump(stale_partition, fr.D507, "b" * 64))):
        with pytest.raises(Refusal) as refused:
            part.authenticate(a, b)
        assert refused.value.code is RefusalCode.ACQ_UNAUTH and "verified" in refused.value.detail["problem"]


@pytest.mark.parametrize("where", [0x100, 0x174, 0x400, -1])
def test_disagreeing_second_read_discards_both(stale_partition, where):
    other = bytearray(stale_partition)
    other[where] ^= 0x40
    other = bytes(other)
    with pytest.raises(Refusal) as refused:
        part.authenticate(_dump(stale_partition, fr.D507, "a" * 64), _dump(other, fr.D507, "b" * 64))
    assert refused.value.code is RefusalCode.ACQ_DISAGREE
    assert "no best-of-three" in refused.value.not_done


def test_second_read_must_be_a_different_session_of_the_same_ring(stale_partition):
    first = _dump(stale_partition, fr.D507, "a" * 64)
    with pytest.raises(Refusal) as same:
        part.authenticate(first, _dump(stale_partition, fr.D507, "a" * 64))
    assert same.value.code is RefusalCode.ACQ_UNAUTH
    other_ring = dataclasses.replace(fr.D507, address="FAKE-OTHER")
    with pytest.raises(Refusal) as ring:
        part.authenticate(first, _dump(stale_partition, other_ring, "b" * 64))
    assert ring.value.code is RefusalCode.ACQ_IDENTITY


@pytest.mark.parametrize("field,value", [
    ("header_sha_valid", True), ("payload_sha256", "0" * 64), ("payload_length", 7),
    ("flags", 0x0901), ("requests", 1), ("headers_equal", False), ("batch_size", 9),
    ("quarantined", -1), ("transcript_sha256", "XYZ"),
])
def test_dump_fields_that_disagree_with_their_bytes_are_refused(stale_partition, field, value):
    dump = dataclasses.replace(_dump(stale_partition, fr.D507, "a" * 64), **{field: value})
    with pytest.raises(Refusal) as refused:
        part.authenticate(dump, _dump(stale_partition, fr.D507, "b" * 64))
    assert refused.value.code is RefusalCode.ACQ_UNAUTH


def test_incomplete_ring_identity_is_refused(valid_partition):
    dump = _dump(valid_partition, dataclasses.replace(fr.D507, dis_hardware=""), "a" * 64)
    with pytest.raises(Refusal) as refused:
        part.authenticate(dump)
    assert refused.value.code is RefusalCode.ACQ_UNAUTH


# -- reconstruction checks (7.4) --------------------------------------------------------
def test_reconstruct_requires_the_dis_hardware_and_never_approves():
    auth = part.authenticate(_acquire(_hz_partition(), HZ_RING))
    with pytest.raises(Refusal) as refused:
        part.reconstruct(auth, firmware_string="RT12COL_1.00.00_260520", hardware_string="RT12COL_V1.0")
    assert refused.value.code is RefusalCode.ACQ_IDENTITY
    installed, normalised = part.reconstruct(auth, firmware_string=HZ_RING.dis_firmware,
                                             hardware_string="RT02CR_V3.1")
    assert installed.variant == "as-installed" and normalised.variant == "normalised"
    assert not installed.install_approved and not normalised.install_approved
    assert installed.data[0x10:0x30].rstrip(b"\0") == b"RT02CR_3.12.07_260514"


def test_reconstruct_refuses_tampered_authentication_records(stale_partition, valid_partition):
    stale = _dump(stale_partition, fr.D507, "a" * 64)
    forged = c.AuthenticatedPartition(dump=stale, auth="header-sha256", second_transcript_sha256=None)
    with pytest.raises(Refusal) as refused:
        part.reconstruct(forged, firmware_string=fr.D507.dis_firmware, hardware_string="RT02CR_V3.1")
    assert refused.value.code is RefusalCode.ACQ_UNAUTH
    lonely = c.AuthenticatedPartition(dump=stale, auth="dual-read", second_transcript_sha256="a" * 64)
    with pytest.raises(Refusal):
        part.reconstruct(lonely, firmware_string=fr.D507.dis_firmware, hardware_string="RT02CR_V3.1")
    unknown = c.AuthenticatedPartition(dump=_dump(valid_partition, fr.D507, "a" * 64), auth="trusted",
                                       second_transcript_sha256=None)
    with pytest.raises(Refusal):
        part.reconstruct(unknown, firmware_string=fr.D507.dis_firmware, hardware_string="RT02CR_V3.1")


def test_reconstruct_refuses_an_injected_deny_listed_output(monkeypatch):
    auth = part.authenticate(_acquire(_hz_partition(), HZ_RING))
    installed, _ = part.reconstruct(auth, firmware_string=HZ_RING.dis_firmware,
                                    hardware_string="RT02CR_V3.1")
    monkeypatch.setattr(c, "REVOKED_SHA256", frozenset(c.REVOKED_SHA256 | {installed.sha256}))
    with pytest.raises(Refusal) as refused:
        part.reconstruct(auth, firmware_string=HZ_RING.dis_firmware, hardware_string="RT02CR_V3.1")
    assert refused.value.code is RefusalCode.DENY_REVOKED


@pytest.mark.parametrize("firmware,hardware", [
    ("", "RT02CR_V3.1"), ("RT02CR_" + "9" * 25, "RT02CR_V3.1"), ("RT02CR_3.12.92 260428", "RT02CR_V3.1"),
    ("RT02CR_3.12.92\x00", "RT02CR_V3.1"), ("RT02CR_3.12.92_26042é", "RT02CR_V3.1"),
    ("RT12COL_1.00.00_260520", "RT02CR_V3.1"), ("RT02CR_3.12.92_260428", "RT02CR"),
    ("RT02CR_3.12.92_260428", ""), ("RT02CR_3.12.92_260428", "rt02cr_v3.1"),
])
def test_wrapper_string_bounds_are_refused(valid_partition, firmware, hardware):
    with pytest.raises(ValueError):
        part.wrapper(valid_partition, firmware, hardware)


def test_wrapper_string_of_31_characters_is_the_longest_accepted(valid_partition):
    longest = "RT02CR_" + "9" * 24
    assert len(longest) == 31
    out = part.wrapper(valid_partition, longest, "RT02CR_V3.1")
    assert out[0x10:0x30] == longest.encode() + b"\0"
    assert int.from_bytes(out[0x0C:0x10], "little") == sum(valid_partition) & 0xFFFFFFFF


# -- container verification (family-neutral) --------------------------------------------
@pytest.mark.parametrize("fault,expected", [
    ("magic", "magic"), ("length4", "outer body length"), ("length8", "outer body length"),
    ("sum", "body sum"), ("uuid", "UUID"), ("declared", "payload length"),
    ("load", "payload address"), ("firmware", "firmware string"), ("sha", "SHA-256"),
    ("not_ready", "not_ready"),
])
def test_verify_container_names_each_structural_fault(fault, expected):
    archived = bytearray(_archived("rt02cr-25hz.bin"))
    if fault == "magic":
        archived[0] ^= 1
    elif fault == "length4":
        archived[4] ^= 1
    elif fault == "length8":
        archived[8] ^= 1
    elif fault == "sum":
        archived[0x0C] ^= 1
    elif fault == "uuid":
        archived[0x50 + 0x0C] ^= 1
    elif fault == "declared":
        archived[0x50 + 0x08] ^= 1
    elif fault == "load":
        archived[0x50 + 0x1C] ^= 1
    elif fault == "firmware":
        archived[0x10:0x30] = b"\0" * 0x20
    elif fault == "sha":
        archived[0x50 + 0x174] ^= 1
    elif fault == "not_ready":
        archived[0x52] |= 0x80
    if fault in ("uuid", "declared", "load", "sha", "not_ready"):
        body = archived[0x50:]
        archived[0x0C:0x10] = (sum(body) & 0xFFFFFFFF).to_bytes(4, "little")
    problems = part.verify_container(bytes(archived), require_ready=True)
    assert any(expected in problem for problem in problems), problems


def test_verify_container_tolerates_vendor_form_only_when_asked():
    stock = _archived("rt02cr-stock-3.12.02.bin")
    assert part.verify_container(stock, require_ready=False) == []
    problems = part.verify_container(stock, require_ready=True)
    # The vendor three-region SHA verifies; only not_ready keeps it from 'ready'.
    assert problems == ["nested not_ready flag is set"]
    broken = bytearray(stock)
    broken[0x50:] = fr.neither_scheme_partition(stock)
    broken[0x0C:0x10] = (sum(broken[0x50:]) & 0xFFFFFFFF).to_bytes(4, "little")
    assert part.verify_container(bytes(broken), require_ready=False) == []
    problems = part.verify_container(bytes(broken), require_ready=True)
    assert any("SHA-256" in p for p in problems) and any("not_ready" in p for p in problems)


def test_verify_container_refuses_foreign_and_truncated_containers():
    assert "foreign" in part.verify_container(bytes.fromhex("78563412") + bytes(0x500),
                                              require_ready=False)[0]
    assert part.verify_container(_archived("rt02cr-25hz.bin")[:0x400], require_ready=False)
    assert part.verify_container("not bytes", require_ready=False) == ["container is not bytes"]


# -- partition parsing ------------------------------------------------------------------
@pytest.mark.parametrize("mutate", ["oversized", "undersized", "uuid", "magic", "type",
                                    "load", "partition_word", "truncated", "extra"])
def test_parse_partition_refuses_anything_outside_the_template(valid_partition, mutate):
    data = bytearray(valid_partition)
    if mutate == "oversized":
        data[8:12] = (c.MAX_PAYLOAD_LENGTH + 1).to_bytes(4, "little")
    elif mutate == "undersized":
        data[8:12] = (15).to_bytes(4, "little")
    elif mutate == "uuid":
        data[0x0C + 15] ^= 1
    elif mutate == "magic":
        data[0] = 0x0D
    elif mutate == "type":
        data[4] = 0x91
    elif mutate == "load":
        data[0x20] ^= 1
    elif mutate == "partition_word":
        data[0x28] ^= 1
    elif mutate == "truncated":
        data = data[:-1]
    elif mutate == "extra":
        data += b"\0"
    with pytest.raises(Refusal) as refused:
        part.parse_partition(bytes(data))
    assert refused.value.code is RefusalCode.ACQ_TEMPLATE


def test_partition_budget_matches_the_design_arithmetic():
    assert part.partition_budget(136912) == 10002
    assert part.partition_budget(c.MAX_PAYLOAD_LENGTH) == 10682
    assert part.partition_budget(16) == 3 * 74 + 2
    for bad in (15, c.MAX_PAYLOAD_LENGTH + 1, -1, 16.0, True):
        with pytest.raises(Refusal):
            part.partition_budget(bad)


# -- dump persistence ----------------------------------------------------------------
def _cli_partition(tmp_path: Path, partition_bytes: bytes, name: str, *extra: str) -> Path:
    """One complete partition session through the acquisition CLI and a fake connector."""
    from probe import fwadapter_acquire as cli
    ring = fr.FakeRing(fr.partition_memory(partition_bytes), dis=fr.D507)
    out = tmp_path / name
    gates = ["--address", fr.D507.address, "--expected-name-suffix", "R02_D507",
             "--expected-hardware", "RT02CR_V3.1", "--expected-firmware", fr.D507.dis_firmware,
             "--accept-unread-cd-handler", fr.D507.dis_firmware, "--confirmed-idle-clients",
             "--reply-timeout", "2", "--spacing", "0", "--out", str(out)]   # success path: generous deadline
    cli.main(["partition", *gates, *extra], connector=fr.fake_connector(ring))
    return out


def test_dump_json_round_trip_and_tamper_detection(tmp_path, stale_partition):
    out = _cli_partition(tmp_path, stale_partition, "acq")
    directory = out / "UNAUTHENTICATED"
    dump = part.load_dump(out)
    assert dump.partition == stale_partition and part.session_verified(dump)
    original = (directory / "partition.bin").read_bytes()
    tampered = bytearray(original)
    tampered[-1] ^= 1
    (directory / "partition.bin").write_bytes(bytes(tampered))
    with pytest.raises(Refusal) as refused:
        part.load_dump(out)
    assert refused.value.code is RefusalCode.ACQ_UNAUTH
    (directory / "partition.bin").write_bytes(original)
    with pytest.raises(Refusal):
        part.load_dump(tmp_path / "missing")
    record = json.loads((directory / "dump.json").read_text())
    forged = dict(record, header_sha_valid=True)
    with pytest.raises(Refusal):
        part.dump_from_json(forged, dump.partition)


def test_load_dump_replays_the_transcript(tmp_path, stale_partition):
    """acquisition-safety-r1-04: load_dump never opened the transcript. It now
    requires it, replays the chain, requires the recorded transcript head, a
    completed partition, a confirmed disconnect, no poison row, and partition
    bytes equal to the transcript's own reply rows."""
    out = _cli_partition(tmp_path, stale_partition, "acq")
    directory = out / "UNAUTHENTICATED"
    assert part.load_dump(out)
    lines = (directory / "transcript.jsonl").read_text().splitlines()
    record = json.loads((directory / "dump.json").read_text())
    cases = {
        "edited transcript_sha256": (lines, dict(record, transcript_sha256="0" * 64)),
        "missing completion": (lines[:-1], record),
        "broken chain": (lines[:3] + lines[4:], record),
    }
    rows = [json.loads(x) for x in lines]
    from whip.fwadapter import acquire
    t = acquire.Transcript()
    rebuilt = []
    for r in rows:
        r = {k: v for k, v in r.items() if k not in ("seq", "prev_sha256")}
        if r["kind"] == "completed":
            rebuilt.append(acquire.canonical_line(t.append({"kind": "unsolicited_reply", "late": True})))
        rebuilt.append(acquire.canonical_line(t.append(r)))
    cases["poison row"] = (rebuilt, record)
    for label, (text, rec) in cases.items():
        d = tmp_path / label.replace(" ", "-")
        d.mkdir()
        (d / "partition.bin").write_bytes((directory / "partition.bin").read_bytes())
        (d / "dump.json").write_text(json.dumps(rec))
        (d / "transcript.jsonl").write_text("\n".join(text) + "\n")
        with pytest.raises(Refusal) as refused:
            part.load_dump(d)
        assert refused.value.code is RefusalCode.ACQ_UNAUTH, label
    d = tmp_path / "no-transcript"
    d.mkdir()
    (d / "partition.bin").write_bytes((directory / "partition.bin").read_bytes())
    (d / "dump.json").write_text(json.dumps(record))
    with pytest.raises(Refusal) as refused:
        part.load_dump(d)
    assert "transcript" in refused.value.detail["problem"]


def test_load_dump_refuses_partition_bytes_that_differ_from_the_reply_rows(tmp_path, stale_partition):
    """test-quality-r3: the 'partition bytes differ from the transcript's reply
    rows' clause had no killing case. Rebuild the chain with ONE payload reply
    row's data byte flipped, keep partition_complete, partition.bin and every
    dump.json field except the (consistently recomputed) transcript head."""
    from whip.fwadapter import acquire
    out = _cli_partition(tmp_path, stale_partition, "acq")
    directory = out / "UNAUTHENTICATED"
    rows = [json.loads(x) for x in (directory / "transcript.jsonl").read_text().splitlines() if x.strip()]
    record = json.loads((directory / "dump.json").read_text())
    target = next(i for i, r in enumerate(rows) if r["kind"] == "reply"
                  and r["address"] >= c.APP_PARTITION_ADDRESS + c.NESTED_HEADER_SIZE)
    t = acquire.Transcript()
    rebuilt, head_after_complete = [], None
    for i, r in enumerate(rows):
        r = {k: v for k, v in r.items() if k not in ("seq", "prev_sha256")}
        if i == target:
            packet = bytearray(bytes.fromhex(r["packet"]))
            packet[1] ^= 0x01
            r["packet"] = packet.hex()
        rebuilt.append(acquire.canonical_line(t.append(r)))
        if r["kind"] == "partition_complete":
            head_after_complete = t.head
    d = tmp_path / "reply-row-edited"
    d.mkdir()
    (d / "partition.bin").write_bytes((directory / "partition.bin").read_bytes())
    (d / "dump.json").write_text(json.dumps(dict(record, transcript_sha256=head_after_complete)))
    (d / "transcript.jsonl").write_text("\n".join(rebuilt) + "\n")
    with pytest.raises(Refusal) as refused:
        part.load_dump(d)
    assert refused.value.code is RefusalCode.ACQ_UNAUTH
    assert refused.value.detail["problem"] == "partition bytes differ from the transcript's reply rows"


def test_dual_read_cannot_launder_a_deterministic_misread(tmp_path):
    """acquisition-safety-r1-03: a handler that serves 0xFF for a payload window
    the same way in every session passed dual-read, and reconstruct wrote a
    fresh 'ready' SHA over the misread. reconstruct now requires the payload's
    own structure and version record to match the ring's DIS (the 0xFF window
    here covers the version record), and refuses."""
    stock = (FIRMWARE / "rt02cr-stock-3.12.02.bin").read_bytes()
    body = bytearray(stock[0x50:])
    rec = stock.find(b"3.12.02_", 0x450) - 0x50
    body[rec - 0x40:rec + 0xC0] = b"\xff" * 0x100
    ring = RingIdentity("FAKE-STOCK", "COLMI R02_X302", "RT02CR_V3.1", "RT02CR_3.12.02_260824")
    dumps = [_acquire(bytes(body), ring), _acquire(bytes(body), ring, batch_size=8)]
    auth = part.authenticate(*dumps)
    assert auth.auth == "dual-read"
    with pytest.raises(Refusal) as refused:
        part.reconstruct(auth, firmware_string=ring.dis_firmware, hardware_string=ring.dis_hardware)
    assert refused.value.code is RefusalCode.ACQ_UNAUTH