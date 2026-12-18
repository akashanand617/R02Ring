"""Container parsing and identification stages I0..I8 (design 6.2, 10).

Offline: archived images are read from firmware/ and mutated in memory only.
The revoked RT02CR image is hashed and refused; it is never parsed.
"""
from __future__ import annotations

import hashlib
import importlib
import struct
from functools import lru_cache
from pathlib import Path

import pytest

from whip.fwadapter import container
from whip.fwadapter.contracts import REVOKED_SHA256, Refusal, RefusalCode
from whip.fwadapter.identify import identify
from whip.fwadapter.registry import Ledger

identify_module = importlib.import_module("whip.fwadapter.identify")
FW = Path(__file__).resolve().parents[1] / "firmware"
REVOKED_RT02CR = "b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4"


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


def usable_images() -> list[str]:
    out = []
    for p in sorted(FW.glob("*.bin")):
        if hashlib.sha256(p.read_bytes()).hexdigest() not in REVOKED_SHA256:
            out.append(p.name)
    return out


def refreshed(data: bytes) -> bytes:
    """Recompute only the body sum (keeps SHA/flags as they are)."""
    out = bytearray(data)
    struct.pack_into("<I", out, container.BODY_SUM_OFFSET, sum(out[container.WRAPPER_SIZE:]) & 0xFFFFFFFF)
    return bytes(out)


@pytest.mark.parametrize("name", usable_images())
def test_archived_images_parse_with_expected_header_state(name):
    c = container.parse(image(name))
    assert c.bias == container.APP_PAYLOAD_ADDRESS - container.PAYLOAD_START
    expected = "vendor" if name == "rt02cr-stock-3.12.02.bin" else "ready"
    assert c.header_state == expected
    assert c.flags == (0x0981 if expected == "vendor" else 0x0901)
    assert len(c.version_records) == 3
    assert c.tail.overlay_load + container.OVERLAY_SIZE == len(image(name))
    assert c.tail.init_src == c.tail.overlay_descriptor


def test_identify_known_images_and_ledger_status():
    st = identify(image("rt02cr-stock-3.12.02.bin"))
    assert (st.family, st.embedded_release, st.embedded_date) == ("rt02cr", "3.12.02_", "260824")
    assert st.dis_firmware == "RT02CR_3.12.02_260824" and st.ledger_status == "known-base"
    assert st.header_sha_valid                         # vendor three-region digest verifies
    hz = identify(image("rt02cr-25hz.bin"))
    assert hz.wrapper_firmware == "RT02CR_3.12.00_251205"          # wrapper is not identity
    assert hz.dis_firmware == "RT02CR_3.12.07_260514"
    rt = identify(image("rt12col-stock-1.00.00.bin"))
    assert rt.family == "rt12col" and rt.ledger_row == "rt12col/stock-1.00.00"
    v1 = identify(image("rt12col-25hz-health-default-gesture-v1-experimental.bin"))
    assert v1.ledger_status == "known-derived"


def test_unknown_version_is_a_state_not_a_refusal():
    led = Ledger.load_default()
    d = image("rt02cr-stock-3.12.02.bin")
    masked = led.without(hashlib.sha256(d).hexdigest(), hashlib.sha256(d[0x450:]).hexdigest())
    ident = identify(d, ledger=masked)
    assert ident.ledger_status == "unknown-version" and ident.ledger_row is None


def test_foreign_magic_refused():
    d = bytearray(image("rt02cr-25hz.bin"))
    d[:4] = bytes.fromhex("78563412")
    with pytest.raises(Refusal) as exc:
        identify(bytes(d))
    assert exc.value.code is RefusalCode.CONTAINER_FOREIGN


@pytest.mark.parametrize("mutate", ["truncate", "uuid", "length", "load_address", "body_sum"])
def test_structure_refusals(mutate):
    d = bytearray(image("rt02cr-25hz.bin"))
    if mutate == "truncate":
        d = d[:-4]
    elif mutate == "uuid":
        d[container.UUID_OFFSET] ^= 1
    elif mutate == "length":
        struct.pack_into("<I", d, 4, len(d))
    elif mutate == "load_address":
        struct.pack_into("<I", d, container.LOAD_ADDRESS_OFFSETS[0], container.APP_PAYLOAD_ADDRESS + 4)
    if mutate != "body_sum":
        d = bytearray(refreshed(bytes(d)))
    else:
        d[container.BODY_SUM_OFFSET] ^= 1
    with pytest.raises(Refusal) as exc:
        identify(bytes(d))
    assert exc.value.code is RefusalCode.CONTAINER


def test_entry_vector_refused():
    d = bytearray(image("rt02cr-25hz.bin"))
    d[container.PAYLOAD_START] ^= 0xFF
    with pytest.raises(Refusal) as exc:
        identify(refreshed(bytes(d)))
    assert exc.value.code is RefusalCode.ENTRY_VECTOR


def test_open_tail_chain_and_two_descriptors_refused():
    base = image("rt02cr-25hz.bin")
    c = container.parse(base)
    d = bytearray(base)
    d[c.tail.overlay_descriptor + 24] ^= 1             # words 6..8 = 0xC8, 0, 0 broken
    with pytest.raises(Refusal) as exc:
        identify(refreshed(bytes(d)))
    assert exc.value.code is RefusalCode.TAIL_CHAIN
    d = bytearray(base)
    desc = base[c.tail.overlay_descriptor:c.tail.overlay_descriptor + 36]
    d[c.tail.overlay_descriptor + 0x100:c.tail.overlay_descriptor + 0x124] = desc
    with pytest.raises(Refusal) as exc:
        identify(refreshed(bytes(d)))
    assert exc.value.code is RefusalCode.TAIL_CHAIN


def test_two_or_four_version_records_refused():
    base = image("rt02cr-25hz.bin")
    c = container.parse(base)
    d = bytearray(base)
    d[c.version_records[2][1]] = ord("x")                  # third copy no longer matches
    with pytest.raises(Refusal) as exc:
        identify(refreshed(bytes(d)))
    assert exc.value.code is RefusalCode.VERSION_RECORD
    d = bytearray(base)
    rel = c.version_records[0][0]
    record = base[rel:rel + 18]
    hole = base.find(bytes(40), c.tail.ram_image_src)
    assert hole > 0
    d[hole + 4:hole + 4 + 18] = record
    with pytest.raises(Refusal) as exc:
        identify(refreshed(bytes(d)))
    assert exc.value.code is RefusalCode.VERSION_RECORD


def test_unknown_hardware_family_refused_before_version_record():
    d = bytearray(image("rt02cr-25hz.bin"))
    d[container.WRAPPER_HARDWARE_OFFSET:container.WRAPPER_HARDWARE_OFFSET + 32] = container.ascii_field("RT02R_V3.1")
    with pytest.raises(Refusal) as exc:
        identify(refreshed(bytes(d)))
    assert exc.value.code is RefusalCode.FAMILY_UNKNOWN and exc.value.stage == "I6"


def test_injected_deny_hash_refuses_at_i0():
    d = image("rt02cr-25hz.bin")
    led = Ledger.load_default().with_denied(hashlib.sha256(d).hexdigest())
    with pytest.raises(Refusal) as exc:
        identify(d, ledger=led)
    assert exc.value.code is RefusalCode.DENY_REVOKED and exc.value.stage == "I0"


def test_revoked_file_refused_at_i0_before_any_parsing(monkeypatch):
    path = FW / "rt02cr-25hz-health-default-gesture-v1-experimental.bin"
    if not path.exists():
        pytest.skip("revoked artifact not present")
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == REVOKED_RT02CR

    def boom(*_a, **_k):
        raise AssertionError("revoked image was parsed")
    for name in ("check_magic", "check_structure", "parse", "entry_vector", "tail_chain"):
        monkeypatch.setattr(identify_module.container, name, boom)
    with pytest.raises(Refusal) as exc:
        identify(data)
    assert exc.value.code is RefusalCode.DENY_REVOKED and exc.value.stage == "I0"


def test_revoked_rt12col_payload_hash_denied_under_another_wrapper():
    """test-quality-r3: rewrap the revoked RT12COL V3 container (new wrapper
    firmware string, body sum refreshed) IN MEMORY, so its file hash is new and
    only its payload hash is revoked; identify, locate and plan all refuse
    DENY_REVOKED. (The flashing.preflight path is in test_fwadapter_review_r3.)"""
    import whip.fwadapter as fa
    v3 = image("rt12col-25hz-health-default-gesture-v3-experimental.bin")
    rewrapped = container.refresh(v3, wrapper_firmware="RT12COL_9.99.99_999999")
    assert hashlib.sha256(rewrapped).hexdigest() not in REVOKED_SHA256 and rewrapped[0x450:] == v3[0x450:]
    assert hashlib.sha256(rewrapped[0x450:]).hexdigest() == \
        "a8b28eed03309439eb26180f997f0d15803f1a1741aa530d23bed815ff861e23"
    assert Ledger.load_default().is_denied(hashlib.sha256(rewrapped[0x450:]).hexdigest())
    for call in (lambda: identify(rewrapped), lambda: fa.locate(rewrapped),
                 lambda: fa.plan(rewrapped, assume_chip_id=0x44, stamp=fa.VersionStamp(date="261216"))):
        with pytest.raises(Refusal) as exc:
            call()
        assert exc.value.code is RefusalCode.DENY_REVOKED


def test_refresh_order_and_dfu_dry_run():
    d = image("rt02cr-stock-3.12.02.bin")
    assert container.verify(d)                                # vendor header: stale SHA, not_ready
    r = container.refresh(d)
    assert container.verify(r) == [] and len(r) == len(d)
    assert r[container.PAYLOAD_START:] == d[container.PAYLOAD_START:]
    dry = container.dfu_dry_run(r)
    assert dry["reassembled_equal"] and dry["init_type"] == 4 and dry["size"] == len(r)
    with pytest.raises(ValueError):
        container.ascii_field("")
