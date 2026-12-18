"""Identification stages I0..I8 (docs/UNIFIED_ADAPTER.md 6.2).

Bytes in, ``Identity`` or ``Refusal`` out. Refuses at the first failure. The
revoked deny-list is checked on the whole-file hash BEFORE any parsing, so a
revoked image is never analysed past hashing. The wrapper firmware string is
recorded but is never identity: the 25 Hz lineage's wrapper says 3.12.00 while
its embedded record (what DIS reports) says 3.12.07.
"""
from __future__ import annotations

from whip.fwadapter import container
from whip.fwadapter.contracts import Identity, Refusal, RefusalCode
from whip.fwadapter.registry import Ledger, family_for_hardware


def identify(data: bytes, *, ledger: Ledger | None = None) -> Identity:
    ledger = ledger or Ledger.load_default()
    file_sha = container.file_sha256(data)
    if ledger.is_denied(file_sha):                                    # I0
        raise Refusal(RefusalCode.DENY_REVOKED, "I0", {"file_sha256": file_sha},
                      not_done="the image was hashed only; it was not parsed, built or written")
    container.check_magic(data)                                       # I1
    container.check_structure(data)                                   # I2
    payload_sha = container.file_sha256(data[container.PAYLOAD_START:])
    if ledger.is_denied(payload_sha):
        raise Refusal(RefusalCode.DENY_REVOKED, "I0", {"payload_sha256": payload_sha})
    container.header_state(data)                                      # I3 (recorded, never repaired)
    bias, _entry = container.entry_vector(data)                       # I4
    container.tail_chain(data, bias)                                  # I5
    hardware = container.hardware_string(data)
    fam = family_for_hardware(hardware)                               # I6
    if fam is None:
        raise Refusal(RefusalCode.FAMILY_UNKNOWN, "I6", {"hardware": hardware})
    parsed = container.parse(data)                                    # I7 (and the full record)
    row = ledger.lookup(file_sha256=file_sha, payload_sha256=parsed.payload_sha256)   # I8
    if row is None:
        status, row_id = "unknown-version", None
    else:
        if row.get("family") != fam.name:
            raise Refusal(RefusalCode.FAMILY_UNKNOWN, "I8",
                          {"ledger_family": row.get("family"), "hardware_family": fam.name})
        status = "known-base" if row.get("base_eligible") else "known-derived"
        row_id = row.get("id")
    return Identity(
        family=fam.name, hardware=parsed.hardware, wrapper_firmware=parsed.wrapper_firmware,
        embedded_release=parsed.embedded_release, embedded_date=parsed.embedded_date,
        dis_firmware=fam.dis_prefix + parsed.embedded_release + parsed.embedded_date,
        size=parsed.size, file_sha256=file_sha, payload_sha256=parsed.payload_sha256,
        flags=parsed.flags, header_sha_valid=parsed.header_sha_valid, bias=parsed.bias,
        ledger_status=status, ledger_row=row_id,
    )
