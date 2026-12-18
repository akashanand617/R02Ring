"""Post-flash fingerprint ``ReadPlan`` derived from the diff (design 6.10).

The plan reads every changed payload byte (coalesced, split into reads of at
most 14 bytes) plus guard ranges located on THIS image: the 52-byte service
setup window, the 16-byte DFU-timer window, the 12-byte raw-timer window, the
first version record, the 14-byte chip selector, and any unchanged remainder
of the helper host. Address = file offset + bias. ``expect_target`` comes from
the built image and ``expect_base`` from the base, or from the image the ring is known
to run now when ``installed`` is given (phase 2 V-1: the D507 ring runs
3.12.92 while builds start from the 3.12.01 restore container). With
``installed`` the reads also cover every payload byte where it differs from
the base, and at least one read must tell target from installed.

Classification is all-or-nothing: ``target`` when every reply equals the built
image, ``base`` when every reply equals the base, otherwise ``unknown``.
Stated limit: it authenticates sampled bytes only, a wrong byte as faithfully
as a right one, and executing it is a device action outside this module. The
nested-header SHA is deliberately not read: installers rewrite it.
"""
from __future__ import annotations

import json
from typing import Literal

from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import (
    CD01_MAX_READ, PAYLOAD_START, ReadPlan, ReadResult, RingIdentity,
)

PURPOSE = "post-flash-fingerprint"
BASE_PURPOSE = "base-fingerprint"
PURPOSES = (PURPOSE, BASE_PURPOSE)
SETUP_WINDOW = 52
DFU_WINDOW = 16
RAW_TIMER_WINDOW = 12
VERSION_RECORD_LEN = 18
SELECTOR_LEN = 14
MAX_READS = 128


def guard_ranges(sitemap, *, host: tuple[int, int] | None = None) -> list[tuple[int, int, str]]:
    sm = sitemap
    dfu_anchor = sm.symbols["dfu_timer_imm"] - S.ANCHOR_SITE["dfu_timer"]
    rel = sm.version_records[0][0]
    out = [
        (sm.symbols["service_setup"], SETUP_WINDOW, "service setup window"),
        (dfu_anchor, DFU_WINDOW, "DFU timer window"),
        (sm.symbols["raw_timer_imm"], RAW_TIMER_WINDOW, "raw timer window"),
        (rel, VERSION_RECORD_LEN, "first version record"),
        (sm.symbols["chip_selector"], SELECTOR_LEN, "chip selector"),
    ]
    if host is not None:
        out.append((host[0], host[1] - host[0], "helper host"))
    return out


def changed_payload(base: bytes, image: bytes) -> list[int]:
    return [i for i in range(PAYLOAD_START, len(base)) if base[i] != image[i]]


def _runs(offsets) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    for o in sorted(set(offsets)):
        if runs and runs[-1][1] == o:
            runs[-1] = (runs[-1][0], o + 1)
        else:
            runs.append((o, o + 1))
    return runs


def _check_installed(base: bytes, installed: bytes | None) -> None:
    if installed is None:
        return
    if len(installed) != len(base):
        raise ValueError(f"installed image is {len(installed)} bytes, base {len(base)}: offsets are not shared")
    if installed[PAYLOAD_START:PAYLOAD_START + 8] != base[PAYLOAD_START:PAYLOAD_START + 8]:
        raise ValueError("installed image's entry vector differs from the base's: addresses are not shared")


def _needed(base: bytes, image: bytes, sitemap, *, host=None, installed: bytes | None = None) -> set[int]:
    want = set(changed_payload(base, image))
    if installed is not None:
        want.update(changed_payload(base, installed))
    for start, length, _ in guard_ranges(sitemap, host=host):
        want.update(range(start, start + length))
    return want


def plan_reads(base: bytes, image: bytes, sitemap, *, host=None,
               installed: bytes | None = None) -> list[tuple[int, int]]:
    """File-offset (start, length) reads covering changes and guards."""
    _check_installed(base, installed)
    want = _needed(base, image, sitemap, host=host, installed=installed)
    reads = []
    for lo, hi in _runs(want):
        o = lo
        while o < hi:
            n = min(CD01_MAX_READ, hi - o)
            reads.append((o, n))
            o += n
    return reads


def build_plan(base: bytes, image: bytes, sitemap, ring: RingIdentity, *, host=None,
               installed: bytes | None = None, purpose: str = PURPOSE) -> ReadPlan:
    """The fingerprint ``ReadPlan``. ``installed`` (default: the base) supplies
    ``expect_base``; ``purpose`` is ``post-flash-fingerprint`` or
    ``base-fingerprint`` (a pre-flash check of the installed image)."""
    if purpose not in PURPOSES:
        raise ValueError(f"fingerprint purpose must be one of {PURPOSES}")
    reads = plan_reads(base, image, sitemap, host=host, installed=installed)
    if len(reads) > MAX_READS:
        raise ValueError(f"fingerprint needs {len(reads)} reads; the executor admits {MAX_READS}")
    expect_from = base if installed is None else installed
    if installed is not None and all(image[o:o + n] == installed[o:o + n] for o, n in reads):
        raise ValueError("no read tells the built image from the installed image")
    bias = sitemap.bias
    return ReadPlan(
        purpose=purpose, ring=ring,
        reads=tuple((o + bias, n) for o, n in reads), repeats=1,
        expect_target=tuple(image[o:o + n].hex() for o, n in reads),
        expect_base=tuple(expect_from[o:o + n].hex() for o, n in reads),
    )


def request_count(plan: ReadPlan) -> int:
    """CD01 requests the read-plan executor sends for ``plan``: every read once
    per repeat plus the trailing sentinel re-read (``acquire.SENTINEL_READS``).
    The one shared count for every CLI that prints it (phase 2 V-4)."""
    from whip.fwadapter.acquire import SENTINEL_READS
    return len(plan.reads) * plan.repeats + SENTINEL_READS


def covers(plan: ReadPlan, base: bytes, image: bytes, sitemap, *, host=None,
           installed: bytes | None = None) -> tuple[bool, dict]:
    """P-FP-COVER: every changed payload byte and every guard byte is read
    (with ``installed``: also every byte where it differs from the base, and
    ``expect_base`` must be the installed bytes)."""
    _check_installed(base, installed)
    bias = sitemap.bias
    read = set()
    for addr, n in plan.reads:
        read.update(range(addr - bias, addr - bias + n))
    need = _needed(base, image, sitemap, host=host, installed=installed)
    missing = sorted(need - read)
    expect_from = base if installed is None else installed
    expect_ok = all(plan.expect_target[i] == image[a - bias:a - bias + n].hex()
                    and plan.expect_base[i] == expect_from[a - bias:a - bias + n].hex()
                    for i, (a, n) in enumerate(plan.reads))
    rt = from_json(to_json(plan))
    ok = not missing and expect_ok and rt.sha256() == plan.sha256()
    return ok, {"missing": [hex(x) for x in missing[:16]], "missing_count": len(missing),
                "expectations_match": expect_ok, "json_round_trip": rt.sha256() == plan.sha256(),
                "reads": len(plan.reads), "bytes": sum(n for _, n in plan.reads)}


def to_json(plan: ReadPlan) -> dict:
    return {"schema": plan.schema, "purpose": plan.purpose, "ring": vars(plan.ring),
            "reads": [list(r) for r in plan.reads], "repeats": plan.repeats,
            "expect_target": list(plan.expect_target), "expect_base": list(plan.expect_base),
            "sha256": plan.sha256()}


def from_json(doc: dict) -> ReadPlan:
    plan = ReadPlan(purpose=doc["purpose"], ring=RingIdentity(**doc["ring"]),
                    reads=tuple(tuple(r) for r in doc["reads"]), repeats=doc["repeats"],
                    expect_target=tuple(doc["expect_target"]), expect_base=tuple(doc["expect_base"]),
                    schema=doc["schema"])
    if "sha256" in doc and doc["sha256"] != plan.sha256():
        raise ValueError("fingerprint plan JSON does not match its recorded sha256")
    return plan


def dumps(plan: ReadPlan) -> str:
    return json.dumps(to_json(plan), sort_keys=True, indent=1)


def classify(plan: ReadPlan, result: ReadResult) -> Literal["target", "base", "unknown"]:
    """All-or-nothing classification of executed replies.

    ``unknown`` unless the result is for this plan, complete, its session
    ended with a CONFIRMED disconnect, and it is BOUND to that session
    (acquisition-safety-r2-03): produced by ``execute_read_plan`` +
    ``finish_session`` in this process, or loaded by
    ``acquire.load_read_result`` with its transcript replayed. A ReadResult
    built from hand-written JSON classifies ``unknown``.
    """
    from whip.fwadapter import acquire
    if result.plan_sha256 != plan.sha256() or len(result.replies) != plan.max_requests() \
            or result.disconnect_confirmed is not True or not acquire.result_verified(result):
        return "unknown"
    per_pass = len(plan.reads)
    passes = [result.replies[i * per_pass:(i + 1) * per_pass] for i in range(plan.repeats)]
    for which, expect in (("target", plan.expect_target), ("base", plan.expect_base)):
        if all(len(r) == n and r.hex() == e
               for p in passes for r, (_, n), e in zip(p, plan.reads, expect)):
            return which
    return "unknown"
