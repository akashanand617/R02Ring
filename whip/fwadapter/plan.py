"""Build-plan types and the edit checks/apply stages (design 6.1, P7, P8).

Pure, in-memory. ``check_edits`` enforces P7 (old bytes re-read from the input,
no overlap, inside the payload, on instruction/literal/record boundaries, and
outside the protected set except typed carve-outs). ``apply`` performs P8:
edits, optional version stamp, then the container refresh in the order SHA ->
clear ``not_ready`` -> outer lengths -> body sum, with the size unchanged.

Nothing here writes a file or talks to a ring. A plan is not an image and an
image is not validated hardware.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, Mapping

from whip.fwadapter import codemap, container, protect, thumb
from whip.fwadapter.contracts import (
    PAYLOAD_START, Identity, Placement, ReadPlan, Refusal, RefusalCode, SiteMap, Tier,
)

R = RefusalCode
EditKind = Literal["hook", "imm", "nop", "literal", "helper", "redirect", "retire_call", "stamp"]
CODE_KINDS = frozenset({"hook", "nop", "redirect", "retire_call"})
_DATE = re.compile(r"\d{6}")
_RELEASE = re.compile(r"\d\.\d\d\.\d\d_")


@dataclass(frozen=True)
class VersionStamp:
    """Explicit version decision for every forward build (decision 12.2).

    ``date=None`` keeps every byte. A date replaces the three located 6-digit
    date copies; ``release`` (adapter extension, used by oracle-equivalent
    reproductions such as RT12COL V1) replaces the three ``N.NN.NN_`` copies.
    With ``wrapper=True`` the DIS-equivalent string is also written at 0x10.
    """
    date: str | None
    wrapper: bool = True
    release: str | None = None

    @staticmethod
    def none() -> "VersionStamp":
        return VersionStamp(date=None, wrapper=False, release=None)

    def is_none(self) -> bool:
        return self.date is None and self.release is None

    def as_json(self) -> dict:
        return {"date": self.date, "wrapper": self.wrapper, "release": self.release}


@dataclass(frozen=True)
class Edit:
    offset: int
    old: bytes
    new: bytes
    kind: EditKind
    role: str
    reason: str

    def as_json(self) -> dict:
        return {"offset": self.offset, "old": self.old.hex(), "new": self.new.hex(),
                "kind": self.kind, "role": self.role, "reason": self.reason}


@dataclass(frozen=True)
class BuildPlan:
    identity: Identity
    sitemap: SiteMap
    recipe: str
    placement: Placement
    template: str | None
    edits: tuple[Edit, ...]
    facts: Mapping                        # layout, chip_id, chip_id_source, stages, ...
    tier_ceiling: Tier
    stamp: VersionStamp = field(default_factory=VersionStamp.none)
    helper_exports: Mapping[str, int] = field(default_factory=dict)
    carve_kinds: frozenset[str] = frozenset()
    tier_reasons: tuple[str, ...] = ()
    base: bytes = field(default=b"", repr=False, compare=False)


@dataclass(frozen=True)
class BuildResult:
    plan: BuildPlan
    base: bytes
    image: bytes
    manifest: Mapping
    fingerprint: ReadPlan | None
    proofs: tuple
    tier: Tier


# --------------------------------------------------------------- checks ----
def edit_bytes(edits) -> dict[int, int]:
    out: dict[int, int] = {}
    for e in edits:
        for i, b in enumerate(e.new):
            out[e.offset + i] = b
    return out


def interior_edges(cm, offset: int, length: int) -> list[tuple[int, int, str]]:
    """(target, source, kind) of every static edge landing strictly INSIDE a code window.

    A branch, switch entry or code pointer into ``(offset, offset + length)``
    would, after the window is rewritten, execute the middle of a new
    instruction (e.g. the second half of a BL: undefined on Cortex-M0+).
    """
    return cm.edges_into(offset + 1, offset + length) if length > 2 else []


def check_edits(data: bytes, sitemap: SiteMap, edits, *, cm, carve_kinds=frozenset()) -> None:
    """P7. Refuses EDIT_OLD_MISMATCH / EDIT_OVERLAP / EDIT_BOUNDARY / EDIT_PROTECTED.

    A plan with no payload-changing edit refuses ``RECIPE_NONE`` (nothing to
    build). A code edit (hook, nop, redirect, retire_call) whose window has an
    inbound edge to its interior refuses ``EDIT_BOUNDARY``; so does a helper
    edit whose span holds data that live code outside it reads (an ``ldr``
    literal or ``adr`` target) or that RAM-executed code calls into
    (thumb-correctness-r2-01/-02).
    """
    edits = tuple(edits)
    spans = []
    records = {o for pair in sitemap.version_records for o in pair}
    for e in edits:
        n = len(e.new)
        if n == 0 or len(e.old) != n:
            raise Refusal(R.EDIT_OLD_MISMATCH, "P7", {"role": e.role, "reason": "length"})
        if not PAYLOAD_START <= e.offset or e.offset + n > len(data):
            raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "offset": hex(e.offset)})
        if data[e.offset:e.offset + n] != e.old:
            raise Refusal(R.EDIT_OLD_MISMATCH, "P7", {"role": e.role, "offset": hex(e.offset),
                                                      "have": data[e.offset:e.offset + n].hex(),
                                                      "planned_old": e.old.hex()})
        spans.append((e.offset, e.offset + n, e.role))
        # The protected set is checked first: an edit inside it refuses
        # EDIT_PROTECTED whatever else is wrong with it.
        hits = protect.protected_hit(sitemap.protected, e.offset, n)
        if hits:
            kind = _carve_kind(e)
            if not (kind in carve_kinds and protect.carve_allows(sitemap.carve_outs, kind, e.offset, n)):
                raise Refusal(R.EDIT_PROTECTED, "P7", {"role": e.role, "offset": hex(e.offset),
                                                       "protected": [(hex(a), hex(b), r) for a, b, r in hits]})
        _check_boundary(data, cm, e, records, resume={sitemap.symbols.get("sensor_enable_resume")})
        if e.kind in CODE_KINDS:
            inner = interior_edges(cm, e.offset, n)
            if inner:
                raise Refusal(R.EDIT_BOUNDARY, "P7", {
                    "role": e.role, "offset": hex(e.offset), "length": n,
                    "reason": "an inbound edge lands inside the rewritten window",
                    "edges": [(hex(t), hex(s), k) for t, s, k in inner[:8]]})
        if e.kind == "nop":
            _check_removed_calls(data, sitemap, e)
    spans.sort()
    for (a0, a1, ra), (b0, b1, rb) in zip(spans, spans[1:]):
        if b0 < a1:
            raise Refusal(R.EDIT_OVERLAP, "P7", {"edits": [ra, rb], "at": hex(b0)})
    if not any(data[e.offset:e.offset + len(e.new)] != e.new for e in edits):
        raise Refusal(R.RECIPE_NONE, "P7", {"reason": "the plan changes no payload byte", "edits": len(edits)},
                      not_done="nothing was planned, built or written")


def _check_removed_calls(data: bytes, sitemap: SiteMap, e: Edit) -> None:
    """A ``nop`` edit that removes a BL leaves r0..r3 and the flags holding the
    caller's values instead of the call's results (thumb-correctness-r3-01).
    Every path after the removed call must overwrite them before reading
    (``liveness.removed_call_problems``); otherwise refuse ``CONSTRAINT``."""
    from whip.fwadapter import liveness
    for o in range(e.offset, e.offset + len(e.old) - 3, 2):
        if thumb.bl_target(data, o) is None:
            continue
        problems = liveness.removed_call_problems(data, o + 4)
        if problems:
            raise Refusal(R.CONSTRAINT, "P7", {
                "role": e.role, "offset": hex(o),
                "reason": "the removed call's r0..r3/flags are read afterwards",
                "problems": problems[:8]})


def _carve_kind(e: Edit) -> str | None:
    if e.kind == "retire_call" and e.role == "fee7_call":
        return protect.CARVE_FEE7_CALL
    if e.kind == "helper" and e.role == "helper:fee7-db":
        return protect.CARVE_FEE7_DB
    if e.kind == "imm" and e.role.startswith("queue_retry"):
        return protect.CARVE_RETRY
    return None


def _check_boundary(data: bytes, cm, e: Edit, records: set[int], *, resume=frozenset()) -> None:
    """Edits start and end on instruction boundaries; an entry hook may end
    inside the displaced instruction only if that instruction ends exactly at a
    declared resume point (the helper skips the dead fragment)."""
    n = len(e.new)
    if e.kind in CODE_KINDS:
        cur = e.offset
        while cur < e.offset + n:
            ins = cm.insns.get(cur)
            if ins is None:
                raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "offset": hex(cur)})
            cur += ins.length
        if cur != e.offset + n and not (e.kind == "hook" and cur in resume):
            raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "end": hex(e.offset + n)})
    elif e.kind == "imm":
        if n != 1 or (e.offset & ~1) not in cm.insns:
            raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "offset": hex(e.offset)})
    elif e.kind == "literal":
        if e.offset % 4 or n != 4 or e.offset not in cm.literal_users:
            raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "offset": hex(e.offset)})
    elif e.kind == "helper":
        if e.offset % 4:
            raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "offset": hex(e.offset)})
        # Live code outside the helper span must not read data inside it
        # (thumb-correctness-r2-01): helper bytes would replace a live literal.
        reads = codemap.data_reads_into(cm, e.offset, e.offset + n)
        if reads:
            raise Refusal(R.EDIT_BOUNDARY, "P7", {
                "role": e.role, "offset": hex(e.offset), "length": n,
                "reason": "live code outside the helper reads data inside it",
                "reads": [(hex(u), k, hex(w)) for u, k, w in reads[:8]]})
        ram_in = cm.ram_edges_into(e.offset, e.offset + n)
        if ram_in:
            raise Refusal(R.EDIT_BOUNDARY, "P7", {
                "role": e.role, "offset": hex(e.offset), "reason": "RAM-executed BL into the helper span",
                "edges": [(hex(t), hex(s_)) for t, s_ in ram_in[:8]]})
    elif e.kind == "stamp":
        if e.offset not in records:
            raise Refusal(R.EDIT_BOUNDARY, "P7", {"role": e.role, "offset": hex(e.offset)})


# ---------------------------------------------------------------- stamp ----
def stamp_edits(data: bytes, sitemap: SiteMap, stamp: VersionStamp) -> tuple[Edit, ...]:
    if stamp.is_none():
        return ()
    out = []
    if stamp.release is not None:
        if not _RELEASE.fullmatch(stamp.release):
            raise Refusal(R.STAMP_UNDECIDED, "P8", {"release": stamp.release})
        for rel, _ in sitemap.version_records:
            out.append(Edit(rel, data[rel:rel + 8], stamp.release.encode(), "stamp", "version_release",
                            "embedded release record"))
    if stamp.date is not None:
        if not _DATE.fullmatch(stamp.date):
            raise Refusal(R.STAMP_UNDECIDED, "P8", {"date": stamp.date})
        for _, date in sitemap.version_records:
            out.append(Edit(date, data[date:date + 6], stamp.date.encode(), "stamp", "version_date",
                            "embedded date record"))
    return tuple(e for e in out if e.old != e.new)


def stamped_version(identity: Identity, stamp: VersionStamp, family_prefix: str) -> str | None:
    if stamp.is_none() or not stamp.wrapper:
        return None
    release = stamp.release or identity.embedded_release
    date = stamp.date or identity.embedded_date
    return f"{family_prefix}{release}{date}"


# ---------------------------------------------------------------- apply ----
def apply(data: bytes, edits, *, wrapper_firmware: str | None = None) -> bytes:
    """P8: apply edits (old bytes re-checked), then refresh derived fields."""
    out = bytearray(data)
    for e in edits:
        if bytes(out[e.offset:e.offset + len(e.old)]) != e.old:
            raise Refusal(R.EDIT_OLD_MISMATCH, "P8", {"role": e.role, "offset": hex(e.offset)})
        out[e.offset:e.offset + len(e.new)] = e.new
    image = container.refresh(bytes(out), wrapper_firmware=wrapper_firmware)
    if len(image) != len(data):
        raise Refusal(R.SIZE_CHANGE, "P8", {"before": len(data), "after": len(image)})
    return image


def nop_or_keep(data: bytes, off: int) -> bytes:
    return data[off:off + 4] if data[off:off + 4] == thumb.NOP2 else thumb.NOP2
