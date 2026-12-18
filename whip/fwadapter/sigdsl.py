"""Token signature compiler, masked search and decoy-margin metric.

Signatures are written as whitespace-separated tokens and compiled to a
``(pattern, mask)`` pair from ONE fixed masking table (design 6.4); no
signature is a hand-typed mask:

=================  =============  =============================================
token              mask           meaning
=================  =============  =============================================
``<bl>``           ``00f8 00d0``  any BL (J1/J2 free so ROM calls also match)
``<b>``            ``00f8``       any unconditional 16-bit B
``..XX`` (hex)     ``00 ff``      declared variable immediate / ldr literal index
``XXXX`` (hex)     exact          everything else
=================  =============  =============================================

``..`` inside a hex token is one fully masked byte. The margin of an anchor
with exactly one hit is the minimum, over every other offset at the pattern's
alignment in the payload, of the number of window bytes ``i`` with a non-zero
mask byte whose masked value differs from the pattern. An anchor is accepted
only when ``margin >= max(5, ceil(0.25 * bytes with any mask bit))``.

Pure computation over bytes; no I/O.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from whip.fwadapter.contracts import PAYLOAD_START

TOKEN_MASKS = {
    "<bl>": (bytes.fromhex("00f000d0"), bytes.fromhex("00f800d0")),
    "<b>": (bytes.fromhex("00e0"), bytes.fromhex("00f8")),
}
MARGIN_FLOOR = 5
MARGIN_FRACTION = 0.25


@dataclass(frozen=True)
class Signature:
    text: str
    pattern: bytes
    mask: bytes
    align: int = 2

    def __len__(self) -> int:
        return len(self.pattern)

    @property
    def masked_bytes(self) -> int:
        return sum(1 for m in self.mask if m)

    @property
    def required_margin(self) -> int:
        return max(MARGIN_FLOOR, math.ceil(MARGIN_FRACTION * self.masked_bytes))


def compile(text: str, *, align: int = 2) -> Signature:  # noqa: A001 (design name)
    pat, mask = bytearray(), bytearray()
    for tok in text.split():
        if tok in TOKEN_MASKS:
            p, m = TOKEN_MASKS[tok]
            pat += p
            mask += m
            continue
        if len(tok) % 2:
            raise ValueError(f"odd-length signature token {tok!r}")
        for i in range(0, len(tok), 2):
            pair = tok[i:i + 2]
            if pair == "..":
                pat.append(0)
                mask.append(0)
            else:
                pat.append(int(pair, 16))
                mask.append(0xFF)
    if not pat or not any(mask):
        raise ValueError("empty signature")
    return Signature(text, bytes(pat), bytes(mask), align)


def exact(blob: bytes, *, align: int = 1, text: str | None = None) -> Signature:
    return Signature(text or blob.hex(), bytes(blob), b"\xff" * len(blob), align)


def _offsets(n_data: int, length: int, start: int, end: int, align: int) -> np.ndarray:
    first = start + ((-start) % align)
    last = min(end, n_data) - length
    if last < first:
        return np.empty(0, dtype=np.int64)
    return np.arange(first, last + 1, align, dtype=np.int64)


def search(data: bytes, sig: Signature, *, start: int = PAYLOAD_START,
           end: int | None = None) -> list[int]:
    """Every offset in [start, end) at the signature's alignment that matches."""
    arr = np.frombuffer(data, dtype=np.uint8)
    offs = _offsets(len(data), len(sig), start, len(data) if end is None else end, sig.align)
    for i, (p, m) in enumerate(zip(sig.pattern, sig.mask)):
        if not m or offs.size == 0:
            continue
        offs = offs[(arr[offs + i] & m) == (p & m)]
    return [int(o) for o in offs]


def margin(data: bytes, sig: Signature, hit: int, *, start: int = PAYLOAD_START,
           end: int | None = None) -> int:
    """Pinned decoy-margin metric (module docstring) for a unique ``hit``."""
    arr = np.frombuffer(data, dtype=np.uint8)
    offs = _offsets(len(data), len(sig), start, len(data) if end is None else end, sig.align)
    offs = offs[offs != hit]
    if offs.size == 0:
        return len(sig)
    mism = np.zeros(offs.size, dtype=np.int32)
    for i, (p, m) in enumerate(zip(sig.pattern, sig.mask)):
        if m:
            mism += ((arr[offs + i] & m) != (p & m))
    return int(mism.min())


def matches_at(data: bytes, sig: Signature, off: int) -> bool:
    if off < 0 or off + len(sig) > len(data):
        return False
    return all((data[off + i] & m) == (p & m) for i, (p, m) in enumerate(zip(sig.pattern, sig.mask)))
