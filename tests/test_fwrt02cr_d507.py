from pathlib import Path

import pytest

from whip import fwbuild, fwimage, fwrt02cr_d507 as d507

PARTITION = Path(__file__).resolve().parents[1] / (
    "firmware/research/2026-10-10/rt02cr-d507-read/rt02cr-installed-partition.bin"
)
VERIFY = PARTITION.parents[1] / "rt02cr-d507-read-verify/rt02cr-installed-partition.bin"


@pytest.fixture(scope="module")
def partition() -> bytes:
    return PARTITION.read_bytes()


def test_two_independent_reads_are_identical(partition):
    assert VERIFY.read_bytes() == partition


def test_stock_ota_wraps_the_exact_installed_body(partition):
    image = d507.stock_ota(partition)
    assert d507.verify(image, d507.STOCK_VERSION) == []
    assert image[fwbuild.PAYLOAD_START:] == partition[d507.NESTED_HEADER_SIZE:]
    # Only the derived SHA and not_ready flag differ from the installed header.
    header_diff = [i for i in range(0x50, 0x450) if image[i] != partition[i - 0x50]]
    assert all(0x1C4 <= i < 0x1E4 or i in (0x52, 0x53) for i in header_diff)


def test_25hz_changes_only_the_period_and_version_text(partition):
    stock = d507.stock_ota(partition)
    image = d507.hz25_ota(partition)
    assert d507.verify(image, d507.HZ25_VERSION) == []
    changed = d507.changed_payload_offsets(stock, image)
    expected = {d507.RAW_PERIOD_OFFSET}
    for offset in d507.VERSION_TEXT_OFFSETS:
        expected |= {offset + 5}  # "3.12.0" -> "3.12.9": one character each
    assert set(changed) == expected
    assert image[d507.RAW_PERIOD_OFFSET] == 0x04


def test_timer_locator_agrees(partition):
    stock = d507.stock_ota(partition)
    image = d507.hz25_ota(partition)
    period = {s.offset: s for s in fwimage.find_timer_sites(stock)}
    assert period[d507.RAW_PERIOD_OFFSET].period_ms == 1000
    period = {s.offset: s for s in fwimage.find_timer_sites(image)}
    assert period[d507.RAW_PERIOD_OFFSET].period_ms == 32


def test_refuses_other_inputs(partition):
    tampered = bytearray(partition)
    tampered[0x1000] ^= 1
    with pytest.raises(ValueError):
        d507.stock_ota(bytes(tampered))


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("ring_fw", ["RT02CR_3.12.01_260428", "RT02CR_3.12.91_260428"])
@pytest.mark.parametrize("image", [
    "firmware/rt02cr-25hz-optical-off-v2-experimental.bin",
    "firmware/rt02cr-stock-3.12.02.bin",
    "firmware/rt02cr-25hz.bin",
])
def test_d507_lineage_refuses_foreign_rt02cr_images(ring_fw, image, monkeypatch):
    import asyncio
    from whip import capture, flashing
    monkeypatch.chdir(ROOT)
    info = capture.DeviceInfo(address="x", name="COLMI R02_D507", firmware=ring_fw, hardware=d507.HARDWARE)
    with pytest.raises(flashing.FlashAborted, match="its own installed code"):
        asyncio.run(flashing.flash_connected(None, info, ROOT / image, init_type=4,
                                             allow_unpinned=True, progress=lambda *_, **__: None))


def test_d507_images_are_admitted_and_pinned():
    from whip import flashing, fwimage
    for name in ("rt02cr-d507-stock-3.12.01-restore.bin", "rt02cr-d507-25hz-3.12.91-experimental.bin"):
        image = fwimage.inspect(ROOT / "firmware" / name)
        assert image.sha256 in flashing.LINEAGE_LOCKED_IMAGES["RT02CR_3.12.01_260428"]
        assert flashing.load_catalogue_entry(image)["sha256"] == image.sha256


def test_accel_only_drops_exactly_the_three_non_accel_notifies(partition):
    hz25 = d507.hz25_ota(partition)
    image = d507.accel_only_ota(partition)
    assert d507.verify(image, d507.ACCEL_ONLY_VERSION) == []
    changed = set(d507.changed_payload_offsets(hz25, image))
    expected = {o + 6 for o in d507.VERSION_TEXT_OFFSETS}
    for offset in d507.DROPPED_NOTIFY_CALLS:
        expected |= {offset + i for i in range(4) if hz25[offset + i] != d507.THUMB_NOP_PAIR[i]}
    assert changed == expected
    for offset in d507.DROPPED_NOTIFY_CALLS:
        assert image[offset:offset + 4] == d507.THUMB_NOP_PAIR
    assert d507._bl_target(image, d507.KEPT_NOTIFY_CALL) == d507.NOTIFY_TARGET
    assert image[d507.RAW_PERIOD_OFFSET] == d507.HZ25_PERIOD_IMM


def test_reference_25hz_image_made_the_same_three_drops():
    # The proven 3.12.00 image: same producer, shifted by 8 bytes, notify at 0x7c0c.
    ref = (ROOT / "firmware/rt02cr-25hz.bin").read_bytes()
    for offset in (0x1E58, 0x1EB2, 0x1F74):
        assert ref[offset:offset + 4] == d507.THUMB_NOP_PAIR
    assert d507._bl_target(ref, 0x1F32) == 0x7C0C


def test_flash_lock_admits_exactly_the_approved_adapter_build():
    from whip import flashing
    lean = "3d5624dd485a1f0bc7b737b30cc80551e9ae937ff547ffd8761fd6bc8e0c2990"
    full = "8731b255a1650b2573475310d72ae0e8c18785441f6519373e78e6f745aa4760"   # never approved
    conn = "d6ffac6fbcf6ca398cecda99f0720f26d14a7f030075ad3b4a7f70cbadf56e1d"   # approved as a device trial
    for dis in ("RT02CR_3.12.92_260428", "RT02CR_3.12.94_260428", "RT02CR_3.12.95_260428",
                "RT02CR_3.12.01_260428"):
        locked = flashing.lineage_locked_images(dis)
        assert lean in locked and conn in locked and full not in locked
