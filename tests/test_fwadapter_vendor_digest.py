"""Vendor three-region stored-SHA scheme (docs/UNIFIED_ADAPTER_PHASE2.md F2-4, 7.1; E3).

Vendor-shipped images store SHA-256 over three regions of nested header +
payload (offsets relative to file 0x50): [0x0c,0x174) + [0x194,0x2f0) +
[0x3f0,EOF). Rebuilt images store SHA-256 of file 0x450..EOF. The adapter
accepts either; only an image verifying under neither still needs dual-read.

Offline only: archived files are read (never written); the revoked image is
hashed and skipped, never parsed. Acquisitions run against the SIMULATED ring
of tests/fwadapter_fake_ring.py, a model of the CD01 handler, not a ring.
Nothing here is physical validation.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import acquire, container
from whip.fwadapter import partition as part
from whip.fwadapter.contracts import REVOKED_SHA256, Refusal, RefusalCode, RingIdentity

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
STOCK_NAME = "rt02cr-stock-3.12.02.bin"
STOCK = (FW / STOCK_NAME).read_bytes()
STOCK_RING = RingIdentity("FAKE-STOCK", "COLMI R02_X302", "RT02CR_V3.1", "RT02CR_3.12.02_260824")
# refresh() of stock 3.12.02, computed with the pre-change module: refresh is unchanged.
STOCK_REFRESH_SHA = "017cc100f5e8857b93ff258015589f29341ae2af0c786eb63f9241d137fd43e7"
D507_PARTITIONS = (
    ROOT / "firmware/research/2026-10-10/rt02cr-d507-read/rt02cr-installed-partition.bin",
    ROOT / "firmware/research/2026-10-10/rt02cr-d507-read-verify/rt02cr-installed-partition.bin",
)
RT12_DATA_PARTITION = ROOT / "data/rt12col-stock-acquisition-20260927-05/rt12col-installed-partition.bin"

# Nested-header offsets (relative to file 0x50).
SHA_FIELD = range(0x174, 0x194)
REGION_PROBES = {                      # one-byte corruption here must be DETECTED
    "region1-first": 0x0C, "region1-mid": 0x100, "region1-last": 0x173,
    "region2-first": 0x194, "region2-mid": 0x200, "region2-last": 0x2EF,
    "region3-header-first": 0x3F0, "region3-header-last": 0x3FF,
    "region3-payload-first": 0x400, "region3-payload-mid": 0x8000, "region3-payload-last": -1,
}
GAP_PROBES = {                         # outside the three regions: IGNORED by the scheme
    "gap0-flags-hi": 0x03, "gap0-last": 0x0B,
    "gap2-first": 0x2F0, "gap2-mid": 0x370, "gap2-last": 0x3EF,
}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _usable() -> list[str]:
    return [p.name for p in sorted(FW.glob("*.bin")) if _sha(p.read_bytes()) not in REVOKED_SHA256]


def _flip(partition: bytes, offset: int, mask: int = 0x01) -> bytes:
    out = bytearray(partition)
    out[offset] ^= mask
    return bytes(out)


def _acquire(memory_partition: bytes, ring: RingIdentity = STOCK_RING, **kwargs):
    fake = fr.FakeRing(fr.partition_memory(memory_partition), dis=ring)
    outcome = fr.partition_session(fake, **kwargs)
    assert outcome.error is None, outcome.error
    assert fake.violations == [] and fake.only_cd01_and_battery()
    assert len(fake.cd_reads) == part.partition_budget(len(memory_partition) - 0x400)   # one session
    return outcome.result


# -- the scheme itself ------------------------------------------------------------------
def test_regions_are_exactly_the_specified_constants():
    assert container.VENDOR_SHA_REGIONS == ((0x0C, 0x174), (0x194, 0x2F0), (0x3F0, None))
    # Every region bound lies below 0x450 and the SHA field is excluded.
    assert all(lo < 0x400 for lo, _ in container.VENDOR_SHA_REGIONS)
    assert container.SHA256_OFFSET - container.WRAPPER_SIZE == 0x174
    h = STOCK[0x50:]
    manual = hashlib.sha256(h[0x0C:0x174] + h[0x194:0x2F0] + h[0x3F0:]).digest()
    assert container.vendor_digest(h) == manual == h[0x174:0x194]


@pytest.mark.parametrize("name", _usable())
def test_every_archived_container_is_classified_as_f2_4_lists(name):
    data = (FW / name).read_bytes()
    expected = "vendor-3region" if name == STOCK_NAME else "payload"
    assert container.sha_scheme(data) == expected
    assert container.parse(data).sha_scheme == expected
    assert container.header_state(data)[2] is True
    assert "payload SHA-256 stale" not in container.verify(data, require_ready=False)
    # A vendor image is NOT also valid under the payload scheme (and vice versa).
    stored = data[container.SHA256_OFFSET:container.SHA256_OFFSET + 32]
    assert (stored == hashlib.sha256(data[0x450:]).digest()) is (expected == "payload")
    assert (stored == container.vendor_digest(data[0x50:])) is (expected == "vendor-3region")


@pytest.mark.parametrize("path", D507_PARTITIONS, ids=["d507-read", "d507-read-verify"])
def test_d507_installed_partitions_are_vendor_3region(path):
    data = path.read_bytes()
    assert container.partition_sha_scheme(data) == "vendor-3region"
    fields = part.parse_partition(data)
    assert fields.sha_scheme == "vendor-3region" and fields.header_sha_valid and fields.flags == 0x0901


def test_rt12col_installed_partition_in_data_is_vendor_3region():
    if not RT12_DATA_PARTITION.is_file():
        pytest.skip(f"{RT12_DATA_PARTITION.relative_to(ROOT)} is not present in this checkout")
    data = RT12_DATA_PARTITION.read_bytes()
    assert container.partition_sha_scheme(data) == "vendor-3region"
    assert part.parse_partition(data).header_sha_valid is True


# -- one-byte corruption: regions detected, gaps ignored -------------------------------
@pytest.mark.parametrize("label,offset", sorted(REGION_PROBES.items()))
def test_corruption_inside_each_vendor_region_is_detected(label, offset):
    h = STOCK[0x50:]
    off = offset % len(h)
    assert part.parse_partition(h).sha_scheme == "vendor-3region"
    bad = _flip(h, off)
    assert container.partition_sha_scheme(bad) is None, label
    if part.header_problems(bad[:0x400]):
        # e.g. the UUID at 0x0c: covered by the digest AND refused by the template.
        with pytest.raises(Refusal):
            part.parse_partition(bad)
        return
    fields = part.parse_partition(bad)
    assert fields.header_sha_valid is False and fields.sha_scheme is None
    wrapped = part.wrapper(bad, "RT02CR_3.12.02_260824", "RT02CR_V3.1") + bad
    assert "payload SHA-256 stale" in container.verify(wrapped, require_ready=False)


@pytest.mark.parametrize("label,offset", sorted(GAP_PROBES.items()))
def test_corruption_in_an_excluded_gap_is_ignored_by_the_scheme(label, offset):
    h = STOCK[0x50:]
    bad = _flip(h, offset, 0x10)
    assert bad != h
    assert container.partition_sha_scheme(bad) == "vendor-3region", label
    if part.header_problems(bad[:0x400]):
        # e.g. the declared length at 0x08..0x0b: not in the digest, but the
        # header template refuses it before any authentication.
        with pytest.raises(Refusal):
            part.parse_partition(bad)
        return
    assert part.parse_partition(bad).header_sha_valid is True


def test_a_corrupted_stored_sha_field_is_detected():
    h = STOCK[0x50:]
    for off in (SHA_FIELD.start, SHA_FIELD.stop - 1):
        assert container.partition_sha_scheme(_flip(h, off)) is None


def test_payload_scheme_covers_the_payload_and_ignores_the_header_except_its_sha_field():
    h = (FW / "rt02cr-25hz.bin").read_bytes()[0x50:]
    assert container.partition_sha_scheme(h) == "payload"
    for off in (0x400, 0x8000, len(h) - 1):
        assert container.partition_sha_scheme(_flip(h, off)) is None
    for off in (0x03, 0x100, 0x200, 0x300, 0x3F0):            # header bytes outside the SHA field
        assert container.partition_sha_scheme(_flip(h, off, 0x10)) == "payload"
    assert container.partition_sha_scheme(_flip(h, 0x174)) is None


def test_synthetic_vendor_partition_fixture_matches_the_scheme():
    good = fr.synthetic_partition(sha_scheme="vendor-3region")
    assert container.partition_sha_scheme(good) == "vendor-3region"
    assert container.partition_sha_scheme(fr.synthetic_partition(sha_scheme="vendor-3region",
                                                                  sha_valid=False)) is None
    assert container.partition_sha_scheme(fr.synthetic_partition()) == "payload"
    with pytest.raises(ValueError):
        fr.synthetic_partition(sha_scheme="crc32")


def test_neither_scheme_fixture_differs_only_in_the_sha_field():
    bad = fr.neither_scheme_partition(STOCK)
    diff = [i for i in range(len(bad)) if bad[i] != STOCK[0x50 + i]]
    assert diff and set(diff) <= set(SHA_FIELD)
    assert container.partition_sha_scheme(bad) is None


# -- authentication through simulated single reads --------------------------------------
def test_stock_authenticates_in_one_simulated_read_by_the_vendor_scheme():
    dump = _acquire(STOCK[0x50:])
    assert dump.header_sha_valid is True and dump.flags == 0x0981
    auth = part.authenticate(dump)
    assert auth.auth == "header-sha256" and auth.second_transcript_sha256 is None
    assert part.auth_scheme(auth) == "vendor-3region"
    installed, normalised = part.reconstruct(auth, firmware_string="RT02CR_3.12.02_260824",
                                             hardware_string="RT02CR_V3.1")
    assert installed.data == STOCK
    assert normalised.data == container.refresh(STOCK)
    assert container.sha_scheme(normalised.data) == "payload"          # refresh writes the payload scheme


@pytest.mark.parametrize("label", ["region1-mid", "region2-mid", "region3-payload-mid"])
def test_a_one_byte_region_corruption_read_once_is_refused(label):
    bad = _flip(STOCK[0x50:], REGION_PROBES[label])
    dump = _acquire(bad)
    assert dump.header_sha_valid is False
    with pytest.raises(Refusal) as exc:
        part.authenticate(dump)
    assert exc.value.code is RefusalCode.ACQ_UNAUTH and "neither" in exc.value.detail["problem"]


@pytest.mark.parametrize("label", ["gap0-flags-hi", "gap2-mid"])
def test_a_one_byte_gap_corruption_read_once_still_authenticates(label):
    """Exactly what the scheme implies: the gaps are not covered, so a changed
    gap byte is not detected by the digest (it still verifies)."""
    bad = _flip(STOCK[0x50:], GAP_PROBES[label], 0x10)
    auth = part.authenticate(_acquire(bad))
    assert auth.auth == "header-sha256" and part.auth_scheme(auth) == "vendor-3region"


def test_neither_scheme_partition_still_requires_dual_read():
    bad = fr.neither_scheme_partition(STOCK)
    first = _acquire(bad)
    with pytest.raises(Refusal) as exc:
        part.authenticate(first)
    assert exc.value.code is RefusalCode.ACQ_UNAUTH
    second = _acquire(bad, batch_size=8)
    auth = part.authenticate(first, second)
    assert auth.auth == "dual-read" and part.auth_scheme(auth) == "dual-read"


def test_header_sha256_tier_on_a_neither_scheme_dump_is_refused_downstream():
    bad = fr.neither_scheme_partition(STOCK)
    dump = _acquire(bad)
    forged = part.AuthenticatedPartition(dump=dump, auth="header-sha256", second_transcript_sha256=None)
    for call in (lambda: part.auth_scheme(forged),
                 lambda: part.reconstruct(forged, firmware_string="RT02CR_3.12.02_260824",
                                          hardware_string="RT02CR_V3.1")):
        with pytest.raises(Refusal) as exc:
            call()
        assert exc.value.code is RefusalCode.ACQ_UNAUTH


def test_the_session_transcript_records_the_scheme():
    fake = fr.FakeRing(fr.partition_memory(STOCK[0x50:]), dis=STOCK_RING)
    outcome = fr.run_session(fake, lambda reader: acquire.collect_partition(reader, ring=STOCK_RING))
    assert outcome.error is None
    complete = [r for r in outcome.rows if r.get("kind") == "partition_complete"]
    assert len(complete) == 1 and complete[0]["sha_scheme"] == "vendor-3region"
    assert complete[0]["header_sha_valid"] is True


# -- rebuilt images and refresh ---------------------------------------------------------
@pytest.mark.parametrize("name", _usable())
def test_refresh_output_is_unchanged_and_writes_the_payload_scheme(name):
    data = (FW / name).read_bytes()
    refreshed = container.refresh(data)
    assert container.sha_scheme(refreshed) == "payload"
    assert container.verify(refreshed) == []
    if name == STOCK_NAME:
        assert _sha(refreshed) == STOCK_REFRESH_SHA
    else:
        assert refreshed == data                      # rebuilt images are already in refresh form


def test_container_verify_flags_stale_only_when_neither_scheme_verifies():
    assert container.verify(STOCK) == ["not_ready set in flags 0x0981"]
    bad = bytearray(STOCK)
    bad[0x50:] = fr.neither_scheme_partition(STOCK)
    struct.pack_into("<I", bad, container.BODY_SUM_OFFSET, sum(bad[0x50:]) & 0xFFFFFFFF)
    assert container.verify(bytes(bad), require_ready=False) == ["payload SHA-256 stale"]
    assert container.header_state(bytes(bad))[2] is False
