"""Alignment witness for an image of unknown version (design 8.3).

Relocation-insensitive whole-image alignment against reference images on disk:

* tokens: the payload is tokenised linearly by halfword; a BL into the image
  becomes ``bl``, a BL to ROM keeps its absolute ROM target, ``ldr rN,[pc]``
  becomes ``ldr rN``, branches keep only their condition, everything else is
  the exact halfword;
* anchors: 6-token n-grams unique in BOTH images; the longest chain increasing
  in both (LIS) is kept, then extended greedily over equal tokens;
* coverage: aligned tokens / candidate tokens (the known pairs align at
  92.5..93.6 % per the research notes; the floor 0.85 is a proposal with no
  data from a genuinely new image).

A located role passes when, in at least one reference, its offset falls on an
aligned token and maps onto THAT reference's located offset for the same role
(a literal-pool word is mapped through its ``ldr`` users: pools hold image-
specific addresses that never align as data).
The witness passes when every reference reaches the floor and no role is
unmatched; otherwise onboarding refuses ``NOVEL_CODE``. Limits: similarity is
evidence that the code is the same codebase, not proof of identical
behaviour; a novel function that happens to tokenise like an old one is not
detected. Pure, in memory; no I/O, no BLE.
"""
from __future__ import annotations

import bisect
import hashlib
from typing import Mapping

from whip.fwadapter import thumb
from whip.fwadapter.contracts import PAYLOAD_START, AlignmentReport, Refusal, RefusalCode, SiteMap

NGRAM = 6
DEFAULT_FLOOR = 0.85


def tokens(data: bytes, bias: int) -> tuple[list[int], list]:
    """(offsets, tokens) of the payload, tokenised linearly."""
    offs, toks = [], []
    o, end = PAYLOAD_START, len(data) - 1
    while o < end:
        t = thumb.bl_target(data, o) if o + 4 <= len(data) else None
        if t is not None:
            offs.append(o)
            toks.append(("bl",) if PAYLOAD_START <= t < len(data) else ("rom", t + bias))
            o += 4
            continue
        h = thumb.hw(data, o)
        if h & 0xF800 == 0x4800:
            tok = ("ldr", (h >> 8) & 7)
        elif h & 0xF000 == 0xD000 and (h >> 8) & 0xF < 0xE:
            tok = ("bcc", (h >> 8) & 0xF)
        elif h & 0xF800 == 0xE000:
            tok = ("b",)
        else:
            tok = h
        offs.append(o)
        toks.append(tok)
        o += 2
    return offs, toks


def _unique_grams(toks: list) -> dict:
    seen: dict = {}
    for i in range(len(toks) - NGRAM + 1):
        key = tuple(toks[i:i + NGRAM])
        seen[key] = -1 if key in seen else i
    return {k: v for k, v in seen.items() if v >= 0}


def align_tokens(ta: list, tb: list) -> dict[int, int]:
    """Token index map a -> b."""
    ga, gb = _unique_grams(ta), _unique_grams(tb)
    pairs = sorted((ia, gb[k]) for k, ia in ga.items() if k in gb)
    tails, tails_idx, prev = [], [], [-1] * len(pairs)
    for i, (_, b) in enumerate(pairs):
        j = bisect.bisect_left(tails, b)
        if j == len(tails):
            tails.append(b)
            tails_idx.append(i)
        else:
            tails[j] = b
            tails_idx[j] = i
        prev[i] = tails_idx[j - 1] if j else -1
    chain, i = [], tails_idx[-1] if tails_idx else -1
    while i != -1:
        chain.append(pairs[i])
        i = prev[i]
    chain.reverse()
    mapped: dict[int, int] = {}
    for ia, ib in chain:
        for k in range(NGRAM):
            mapped[ia + k] = ib + k
    used_b = set(mapped.values())
    for ia, ib in sorted(mapped.items()):
        for step in (1, -1):
            x, y = ia + step, ib + step
            while 0 <= x < len(ta) and 0 <= y < len(tb) and x not in mapped and y not in used_b \
                    and ta[x] == tb[y]:
                mapped[x] = y
                used_b.add(y)
                x += step
                y += step
    return mapped


SEGMENT_REACH = 8              # tokens searched on each side of an unaligned token


def _map_offset(offs_a: list[int], offs_b: list[int], mapped: dict[int, int], off: int) -> int | None:
    """Mapped byte offset; an unaligned token maps only if it sits inside a segment:
    the nearest aligned tokens on BOTH sides (within reach) share one byte delta."""
    i = bisect.bisect_right(offs_a, off) - 1
    if i < 0:
        return None
    if i in mapped:
        return offs_b[mapped[i]] + (off - offs_a[i])
    lo = next((j for j in range(i - 1, max(-1, i - SEGMENT_REACH - 1), -1) if j in mapped), None)
    hi = next((k for k in range(i + 1, min(len(offs_a), i + SEGMENT_REACH + 1)) if k in mapped), None)
    if lo is None or hi is None:
        return None
    d_lo, d_hi = offs_b[mapped[lo]] - offs_a[lo], offs_b[mapped[hi]] - offs_a[hi]
    return off + d_lo if d_lo == d_hi else None


def _map_role(data: bytes, cm, ref: bytes, rcm, offs, roffs, mapped, off: int) -> int | None:
    """Mapped offset of ``off``; a literal-pool word is mapped through its ``ldr`` users."""
    users = cm.literal_users.get(off)
    if users:
        hits = set()
        for u in users:
            ru = _map_offset(offs, roffs, mapped, u)
            r = thumb.ldr_literal(ref, ru) if ru is not None else None
            if r is not None and ru in rcm.insns:
                hits.add(r[1])
        return hits.pop() if len(hits) == 1 else None
    return _map_offset(offs, roffs, mapped, off)


def witness(data: bytes, sitemap: SiteMap, references: Mapping[str, bytes], *,
            floor: float = DEFAULT_FLOOR) -> AlignmentReport:
    """Alignment report of ``data`` (located as ``sitemap``) against each reference image."""
    from whip.fwadapter.emu.harness import code_map
    from whip.fwadapter.locate import locate, refuse_denied

    refuse_denied(data, "align")
    for ref in references.values():
        refuse_denied(ref, "align.reference")
    cm = code_map(data)

    if not references:
        raise Refusal(RefusalCode.NOVEL_CODE, "align", {"reason": "no reference images"})
    offs, toks = tokens(data, sitemap.bias)
    coverage: dict[str, float] = {}
    site_mapping: dict[str, dict[str, int | None]] = {role: {} for role in sitemap.sites}
    matched: set[str] = set()
    shas = []
    for _label, ref in sorted(references.items()):
        sha = hashlib.sha256(ref).hexdigest()
        if sha == hashlib.sha256(data).hexdigest():
            raise Refusal(RefusalCode.NOVEL_CODE, "align", {"reason": "candidate is its own reference"})
        shas.append(sha)
        ref_sm = locate(ref)
        rcm = code_map(ref)
        roffs, rtoks = tokens(ref, ref_sm.bias)
        mapped = align_tokens(toks, rtoks)
        coverage[sha] = round(len(mapped) / len(toks), 6) if toks else 0.0
        for role, site in sitemap.sites.items():
            got = _map_role(data, cm, ref, rcm, offs, roffs, mapped, site.offset)
            site_mapping[role][sha] = got
            want = ref_sm.sites.get(role)
            if got is not None and want is not None and got == want.offset:
                matched.add(role)
    unmatched = tuple(sorted(set(sitemap.sites) - matched))
    passed = all(v >= floor for v in coverage.values()) and not unmatched
    return AlignmentReport(reference_sha256s=tuple(shas), coverage=coverage, site_mapping=site_mapping,
                           unmatched_roles=unmatched, floor=floor, passed=passed)


def report_json(rep: AlignmentReport) -> dict:
    return {"reference_sha256s": list(rep.reference_sha256s), "coverage": dict(rep.coverage),
            "site_mapping": {r: {k: (None if v is None else v) for k, v in m.items()}
                             for r, m in rep.site_mapping.items()},
            "unmatched_roles": list(rep.unmatched_roles), "floor": rep.floor, "passed": rep.passed}
