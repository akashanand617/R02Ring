"""Static proofs P-* run by the pipeline (design 6.9).

Each proof is a pure function of (base, image, plan, fingerprint, ledger,
rollback reference) and returns a ``ProofResult`` with what it shows and what it
does NOT show. Nothing here executes firmware (emulated E-* proofs are C's),
writes a file or talks to a ring. A passing static proof is structural
evidence about bytes, never physical validation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from whip.fwadapter import codemap, container, fingerprint, helpers, thumb
from whip.fwadapter.locate import locate_report as _locate_report
from whip.fwadapter.contracts import NOT_READY_BIT, PAYLOAD_START, ProofResult
from whip.fwadapter.recipes import rate25

STATIC_PROOFS = ("P-CONTAINER", "P-DIFF", "P-PROTECT", "P-DFU", "P-SVC-STATIC", "P-BL-TARGETS",
                 "P-CLOSURE", "P-LITERALS", "P-TYPED-IMM", "P-RAM-NEUTRAL", "P-RELOCATE",
                 "P-FP-COVER", "P-DENY", "P-ROLLBACK")
LIMIT_STATIC = "static byte comparison only; says nothing about boot, timing, sensors or radio behaviour"


@dataclass
class ProofInput:
    base: bytes
    image: bytes
    plan: object                       # BuildPlan
    base_cm: object                    # CodeMap of the base
    fingerprint: object | None         # ReadPlan
    ledger: object
    rollback: dict | None
    template: object | None = None
    host: tuple[int, int] | None = None
    wrapper_stamped: bool = False
    cache: dict = field(default_factory=dict)


def _r(pid: str, ok: bool, detail: dict, limits: str = LIMIT_STATIC) -> ProofResult:
    return ProofResult(id=pid, passed=bool(ok), detail=detail, limits=limits)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def p_container(pi: ProofInput) -> ProofResult:
    problems = list(container.verify(pi.image))
    base_flags, out_flags = flags_pair(pi)
    if not flags_ok(pi):
        problems.append(f"flags {out_flags:#06x} != base {base_flags:#06x} with not_ready cleared")
    dry = container.dfu_dry_run(pi.image) if not problems else {}
    ok = not problems and len(pi.image) == len(pi.base) and dry.get("reassembled_equal")
    return _r("P-CONTAINER", ok, {"problems": problems, "size": len(pi.image), "dfu": dry,
                                  "flags": {"base": hex(base_flags), "output": hex(out_flags)}},
              "container consistency and offline DFU framing only; installer acceptance is physical")


def flags_pair(pi: ProofInput) -> tuple[int, int]:
    """(base, output) nested-header flags words."""
    f = container.FLAGS_OFFSET
    return int.from_bytes(pi.base[f:f + 2], "little"), int.from_bytes(pi.image[f:f + 2], "little")


def flags_ok(pi: ProofInput) -> bool:
    """The refresh may change ONLY the not_ready bit (safety-gates-r2): output == base & ~not_ready."""
    base, out = flags_pair(pi)
    return out == base & ~NOT_READY_BIT


def _derived(pi: ProofInput) -> set[int]:
    """Bytes a size-preserving refresh may change: body sum, nested SHA, the
    flags word ONLY when it differs from the base by the not_ready bit alone,
    and (when stamped) the wrapper firmware string."""
    out = set()
    for lo, hi in container.DERIVED_RANGES:
        if lo == container.FLAGS_OFFSET:
            if flags_ok(pi):
                out.update(range(lo, hi))
            continue
        out.update(range(lo, hi))
    if pi.wrapper_stamped:
        out.update(range(*container.WRAPPER_STRING_RANGE))
    return out


def p_diff(pi: ProofInput) -> ProofResult:
    planned: dict[int, int] = {}
    for e in pi.plan.edits:
        for i, b in enumerate(e.new):
            planned[e.offset + i] = b
    planned_diff = {o for o, b in planned.items() if pi.base[o] != b}
    changed = {i for i in range(len(pi.base)) if pi.base[i] != pi.image[i]}
    unplanned = sorted(changed - planned_diff - _derived(pi))
    missing = sorted(planned_diff - changed)
    wrong = sorted(o for o, b in planned.items() if pi.image[o] != b)
    flags = not flags_ok(pi)
    ok = not unplanned and not missing and not wrong and not flags
    clauses = [c for c, hit in (("unplanned", unplanned), ("missing", missing), ("wrong", wrong),
                                ("flags", flags)) if hit]
    return _r("P-DIFF", ok, {"changed": len(changed), "planned": len(planned_diff),
                             "unplanned": [hex(x) for x in unplanned[:16]], "missing": [hex(x) for x in missing[:16]],
                             "wrong": [hex(x) for x in wrong[:16]], "flags": [hex(x) for x in flags_pair(pi)],
                             "clauses": clauses})


def p_protect(pi: ProofInput) -> ProofResult:
    sm = pi.plan.sitemap
    masked = _derived(pi)
    for lo, hi, kind in sm.carve_outs:
        if kind in pi.plan.carve_kinds:
            masked.update(range(lo, hi))
    bad = []
    for lo, hi, reason in sm.protected:
        if pi.base[lo:hi] == pi.image[lo:hi]:
            continue
        if any(pi.base[i] != pi.image[i] and i not in masked for i in range(lo, hi)):
            bad.append((hex(lo), hex(hi), reason))
    return _r("P-PROTECT", not bad, {"ranges": len(sm.protected), "differing": bad[:16],
                                     "carve_kinds": sorted(pi.plan.carve_kinds)},
              "protects located ranges only; register-indirect and ROM references are not covered")


def p_dfu(pi: ProofInput) -> ProofResult:
    sm, cm = pi.plan.sitemap, pi.base_cm
    imm = sm.symbols["dfu_timer_imm"]
    bad = []
    if pi.base[imm] != pi.image[imm]:
        bad.append(("dfu_timer_imm", hex(imm)))
    for f in tuple(sm.dfu_closure) + (sm.symbols["dfu_timer_fn"],):
        for lo, hi in cm.spans(f):
            if pi.base[lo:hi] != pi.image[lo:hi]:
                bad.append(("closure", hex(f)))
                break
    return _r("P-DFU", not bad, {"closure_functions": len(sm.dfu_closure), "changed": bad},
              "DFU application code (callback closure and command state machine) unchanged; the state "
              "machine is not emulated; ROM/boot DFU paths and physical recovery are not shown")


def p_svc_static(pi: ProofInput) -> ProofResult:
    sm, cm = pi.plan.sitemap, pi.base_cm
    fee7_db = pi.plan.placement == "fee7-db" and "fee7_call" in {e.role for e in pi.plan.edits}
    bad = []
    for s in sm.services:
        call = pi.image[s.call_site:s.call_site + 4]
        if s.kind == "FEE7" and fee7_db:
            if call != bytes.fromhex("ff2000bf"):
                bad.append((s.kind, "retired call form"))
        else:
            if thumb.bl_target(pi.image, s.call_site) != s.add_fn:
                bad.append((s.kind, "call no longer reaches its add function"))
            if pi.image[s.database:s.database + s.size] != pi.base[s.database:s.database + s.size]:
                bad.append((s.kind, "database changed"))
            if s.callback_table is not None and \
                    pi.image[s.callback_table:s.callback_table + 12] != pi.base[s.callback_table:s.callback_table + 12]:
                bad.append((s.kind, "callback table changed"))
        for lo, hi in cm.spans(s.add_fn):
            if pi.image[lo:hi] != pi.base[lo:hi]:
                bad.append((s.kind, "add function changed"))
                break
    uart = [s for s in sm.services if s.kind == "UART"][0]
    if pi.image[uart.call_site:uart.call_site + 4] != pi.base[uart.call_site:uart.call_site + 4]:
        bad.append(("UART", "UART registration call changed"))
    setup_equal = all(pi.image[lo:hi] == pi.base[lo:hi] for lo, hi in cm.spans(sm.symbols["service_setup"]))
    if not fee7_db and not setup_equal:
        bad.append(("setup", "service setup changed"))
    # Boot call into service setup (boot-services-r2-01): main()'s one BL to
    # service setup must still decode to it in the output.
    boot_calls = cm.callers(sm.symbols["service_setup"])
    if len(boot_calls) != 1:
        bad.append(("boot", "service setup has no unique boot call in the base"))
    elif thumb.bl_target(pi.image, boot_calls[0]) != sm.symbols["service_setup"]:
        bad.append(("boot", "main() no longer calls service setup", hex(boot_calls[0])))
    kept = [s.kind for s in sm.services if not (s.kind == "FEE7" and fee7_db)]
    return _r("P-SVC-STATIC", not bad, {"problems": bad, "registered": kept, "setup_identical": setup_equal,
                                        "boot_call": [hex(x) for x in boot_calls],
                                        "clauses": sorted({b[0] for b in bad})},
              "static classification by table content; E-STARTUP (emulated) and the ring's upper stack "
              "decide what is actually registered")


def _decode(image: bytes, off: int, kind: str, bias: int) -> int | None:
    if kind == "bl":
        return thumb.bl_target(image, off)
    if kind == "bcc":
        b = thumb.bcc(image, off)
        return None if b is None else b[1]
    if kind == "b":
        return thumb.b_target(image, off)
    if kind == "lit_thumb":
        v = thumb.u32(image, off)
        return (v & ~1) - bias if v & 1 else None
    if kind == "lit_ram":
        return thumb.u32(image, off)
    return None


def p_bl_targets(pi: ProofInput) -> ProofResult:
    sm, cm = pi.plan.sitemap, pi.base_cm
    table = pi.plan.facts.get("bl_targets", {})
    exports = set(pi.plan.helper_exports.values())
    resume = {sm.symbols["sensor_enable_resume"]}
    bad, rows = [], []
    for off, (target, symbol, kind) in sorted(table.items()):
        got = _decode(pi.image, off, kind, sm.bias)
        rows.append((hex(off), kind, symbol, None if got is None else hex(got)))
        if got != target:
            bad.append((hex(off), symbol, "decoded target differs from plan"))
            continue
        if kind in ("bl", "lit_thumb"):
            # E4: an evidenced entry (not merely "some BL reaches it").
            if not (cm.is_evidenced_entry(got) or got in exports or got in resume):
                bad.append((hex(off), symbol, "not an entry, export or resume point"))
            elif cm.in_literal(got, 2):
                bad.append((hex(off), symbol, "into a literal pool"))
        elif kind in ("bcc", "b") and not cm.is_insn(got):
            bad.append((hex(off), symbol, "branch not to an instruction boundary"))
    inner = _interior_edges_in_image(pi)
    if inner:
        bad.append(("interior", inner[:8], "edge into the interior of a rewritten code window"))
    # Every new BL encoding in changed bytes must be in the planned table.
    stray = []
    changed = [i for i in range(PAYLOAD_START, len(pi.base) - 3) if pi.image[i] != pi.base[i]]
    seen = set()
    for i in changed:
        for o in (i & ~1, (i & ~1) - 2):
            if o in seen or o < PAYLOAD_START:
                continue
            seen.add(o)
            if thumb.bl_target(pi.image, o) is not None and pi.image[o:o + 4] != pi.base[o:o + 4] \
                    and o not in table and not _inside_helper_data(pi, o):
                stray.append(hex(o))
    if stray:
        bad.append(("stray", stray[:8], "unplanned BL encodings"))
    isa = isa_problems(pi)
    if isa:
        bad.append(("isa", isa[:8], "encoding that is not ARMv6-M (HardFault on Cortex-M0+)"))
    clauses = sorted({b[0] if b[0] in ("interior", "stray", "isa") else "table" for b in bad})
    return _r("P-BL-TARGETS", not bad, {"table": rows, "problems": bad, "isa_checked": True, "clauses": clauses})


def isa_problems(pi: ProofInput) -> list:
    """Every non-ARMv6-M encoding in the OUTPUT's planned code (thumb-correctness-r2-03).

    Code edits (hook, nop, redirect, retire_call) are decoded over their new
    bytes; a helper edit is decoded over the template's code span with its
    literal slots skipped. A helper edit with no template cannot be decoded and
    is reported.
    """
    out = []
    for e in pi.plan.edits:
        if e.kind in CODE_EDIT_KINDS:
            out += [(hex(e.offset + o), b, k, e.role) for o, b, k in thumb.isa_problems(e.new)]
        elif e.kind == "helper":
            tpl = pi.template
            if tpl is None or pi.host is None or e.offset != pi.host[0] or len(e.new) < len(tpl.code):
                out.append((hex(e.offset), "", "helper span without a matching template", e.role))
                continue
            skip = helpers.template_data_positions(tpl.slots, e.offset)
            out += [(hex(o), b, k, e.role)
                    for o, b, k in thumb.isa_problems(pi.image, e.offset, e.offset + len(tpl.code), skip=skip)]
    return out


CODE_EDIT_KINDS = ("hook", "nop", "redirect", "retire_call")


def _interior_edges_in_image(pi: ProofInput) -> list:
    """Edges in the OUTPUT that land strictly inside a planned code-edit window.

    Decodes every base instruction position outside the edits in the output,
    every switch-table entry and every aligned payload word (Thumb pointer).
    """
    sm, cm, image = pi.plan.sitemap, pi.base_cm, pi.image
    interior: dict[int, str] = {}
    edited: set[int] = set()
    for e in pi.plan.edits:
        edited.update(range(e.offset, e.offset + len(e.new)))
        if e.kind in CODE_EDIT_KINDS and len(e.new) > 2:
            for o in range(e.offset + 1, e.offset + len(e.new)):
                interior[o] = e.role
    if not interior:
        return []
    out = []
    for o in cm.insns:
        if o in edited:
            continue
        k = thumb.classify(image, o)
        if k.kind in ("b", "bcc", "bl") and k.target in interior:
            out.append((hex(o), k.kind, hex(k.target), interior[k.target]))
    for site, (_, _, targets) in cm.switch_tables.items():
        out += [(hex(site), "switch", hex(t), interior[t]) for t in targets if t in interior]
    for w in range(PAYLOAD_START + ((-PAYLOAD_START) % 4), len(image) - 3, 4):
        v = thumb.u32(image, w)
        t = (v & ~1) - sm.bias
        if v & 1 and t in interior:
            out.append((hex(w), "pointer", hex(t), interior[t]))
    # RAM-executed BLs, decoded from the OUTPUT's copied block (thumb-correctness-r2-02).
    for t, srcs in _ram_bls(pi, image).items():
        if t in interior:
            out += [(hex(s_), "ram", hex(t), interior[t]) for s_ in srcs]
    return out


def _ram_bls(pi: ProofInput, image: bytes) -> dict[int, tuple[int, ...]]:
    cm = pi.base_cm
    return codemap.ram_code_bls(image, pi.plan.sitemap.bias, cm.ram_code, cm.code_start, cm.code_end)


def _inside_helper_data(pi: ProofInput, off: int) -> bool:
    """True for offsets inside a helper blob (its code was pinned and slot-checked)."""
    for e in pi.plan.edits:
        if e.kind == "helper" and e.offset <= off < e.offset + len(e.new):
            return True
    return False


def p_closure(pi: ProofInput) -> ProofResult:
    if pi.host is None:
        return _r("P-CLOSURE", True, {"host": None, "note": "no helper host in this recipe"})
    sm, cm = pi.plan.sitemap, pi.base_cm
    lo, hi = pi.host
    table = pi.plan.facts.get("bl_targets", {})
    exports = set(pi.plan.helper_exports.values())
    bad = []
    if pi.plan.placement == "x48-branch":
        beq = sm.sites["x48_beq"].offset
        b = thumb.bcc(pi.image, beq)
        island = sm.symbols["x48_redirect_island"]
        if b is None or b[1] != island or thumb.b_target(pi.image, island) != sm.symbols["x48_end"]:
            bad.append("selector beq is not redirected to b shared_return")
        if thumb.b_target(pi.image, lo - 2) != sm.symbols["x48_end"]:
            bad.append("terminator before the host changed")
    inbound = []
    for o, ins in cm.insns.items():
        if lo <= o < hi:
            continue
        for pos in (o, o + 2):
            if pos in table:
                continue
            k = thumb.classify(pi.image, pos)
            if k.kind in ("bl", "b", "bcc") and k.target is not None and lo <= k.target < hi:
                inbound.append(hex(pos))
    if inbound:
        bad.append(("unplanned inbound edges", sorted(set(inbound))[:8]))
    for off, (target, _, kind) in table.items():
        if kind == "bl" and lo <= target < hi and target not in exports:
            bad.append(("planned edge not to an export", hex(off)))
    coinc = {w for w, _ in sm.coincidences}
    ptrs = []
    for w in range(PAYLOAD_START, len(pi.image) - 3, 4):
        if lo <= w < hi:
            continue
        v = (thumb.u32(pi.image, w) & ~1) - sm.bias
        if lo <= v < hi and w not in coinc and w not in table:
            ptrs.append(hex(w))
    if ptrs:
        bad.append(("pointer words into host", ptrs[:8]))
    # Live code outside the host reading data inside it (thumb-correctness-r2-01):
    # an ``ldr rX,[pc,#imm]`` or ``adr`` re-decoded in the OUTPUT at every base
    # instruction position outside the host.
    reads = codemap.data_reads_into(cm, lo, hi, image=pi.image)
    if reads:
        bad.append(("live data reads into host", [(hex(u), k, hex(w)) for u, k, w in reads[:8]]))
    # RAM-executed code calling into the host (thumb-correctness-r2-02).
    ram_in = sorted((hex(t), hex(s_)) for t, srcs in _ram_bls(pi, pi.image).items() if lo <= t < hi for s_ in srcs)
    if ram_in:
        bad.append(("RAM-executed BL into host", ram_in[:8]))
    # Edges LEAVING the helper (thumb-correctness-r3-02): the template code is
    # decoded linearly in the OUTPUT (literal slots skipped); every bl/b/bcc,
    # ldr literal or adr whose target lies outside the template must be a
    # planned slot. A raw position-dependent BL is right at one host only.
    tpl = pi.template
    if tpl is not None:
        skip = helpers.template_data_positions(tpl.slots)
        code = pi.image[lo:lo + len(tpl.code)]
        declared = frozenset(o - lo for o in table if lo <= o < lo + len(tpl.code))
        out = thumb.outbound_edges(code, skip=skip, slots=declared)
        if out:
            bad.append(("undeclared edges leaving the helper",
                        [(hex(lo + o), k, hex(lo + t)) for o, k, t in out[:8]]))
    clauses = sorted({b if isinstance(b, str) else b[0] for b in bad})
    return _r("P-CLOSURE", not bad, {"host": [hex(lo), hex(hi)], "problems": bad, "clauses": clauses,
                                     "coincidences": [hex(w) for w in sorted(coinc)]},
              "register-indirect, computed, ROM and upper-stack references are not covered; RAM-executed "
              "code is decoded linearly (its BLs into the host are checked), not by control flow")


def p_literals(pi: ProofInput) -> ProofResult:
    tpl = pi.template
    if tpl is None or pi.host is None:
        return _r("P-LITERALS", True, {"template": None})
    sm = pi.plan.sitemap
    blob = pi.image[pi.host[0]:pi.host[0] + len(tpl.code)]
    got = helpers.slot_values(tpl, blob, host=pi.host[0], bias=sm.bias)
    bad = []
    lo, hi = pi.cache["ram_range"]
    # Slots resolve through SiteMap symbols united with the selected driver's own
    # symbols (rebuilt from plan facts; a shared key refuses in features.symbols).
    from whip.fwadapter import features
    from whip.fwadapter.contracts import Refusal
    try:
        syms = features.symbols(sm, pi.plan.facts.get("driver_symbols") or {})
    except Refusal as exc:
        return _r("P-LITERALS", False, {"template": tpl.name, "problems": [("symbols", exc.detail)]})
    for s in tpl.slots:
        key = f"{s.offset:#x}:{s.symbol}"
        want = syms[s.symbol]
        if got[key] != want:
            bad.append((key, hex(got[key]), hex(want)))
        if s.kind == "lit_ram" and not lo <= got[key] < hi:
            bad.append((key, "RAM literal outside data/BSS"))
    try:
        helpers.check_requires(tpl, pi.plan.facts)
    except Exception as exc:  # noqa: BLE001 - reported as a failed proof
        bad.append(("requires", str(exc)))
    return _r("P-LITERALS", not bad, {"template": tpl.name, "slots": len(tpl.slots), "problems": bad})


CLOSED_SETS = {"raw_timer_imm": rate25.CLOSED_SETS["raw_timer_imm"],
               "maintenance_literal": rate25.CLOSED_SETS["maintenance_literal"]}


def p_typed_imm(pi: ProofInput) -> ProofResult:
    bad = []
    for e in pi.plan.edits:
        if e.kind == "imm":
            allowed = rate25.CLOSED_SETS.get(rate25.closed_set_key(e.role))
            value = e.new[0]
        elif e.kind == "literal":
            allowed = CLOSED_SETS.get(e.role)
            value = int.from_bytes(e.new, "little")
        else:
            continue
        if allowed is None or value not in allowed:
            bad.append((e.role, value, "closed-set"))
        if pi.image[e.offset:e.offset + len(e.new)] != e.new:
            bad.append((e.role, "image differs from the typed edit", "image-agreement"))
    return _r("P-TYPED-IMM", not bad, {"problems": bad, "clauses": sorted({b[2] for b in bad})})


def p_ram_neutral(pi: ProofInput) -> ProofResult:
    try:
        a, b = container.parse(pi.base).tail, container.parse(pi.image).tail
    except Exception as exc:  # noqa: BLE001
        return _r("P-RAM-NEUTRAL", False, {"error": str(exc)})
    bad = []
    if a != b:
        bad.append("reset pool / tail chain changed")
    for lo, n in ((a.ram_image_src, a.ram_image_len), (a.init_src, a.init_len)):
        if pi.base[lo:lo + n] != pi.image[lo:lo + n]:
            bad.append(f"copied block at {lo:#x} changed")
    ram_syms = {v for k, v in pi.plan.sitemap.symbols.items() if k.endswith("_ram")}
    if pi.template is not None and pi.host is not None:
        for s in pi.template.slots:
            if s.kind == "lit_ram":
                v = thumb.u32(pi.image, pi.host[0] + s.offset)
                if v not in ram_syms:
                    bad.append(f"new RAM address {v:#x}")
    return _r("P-RAM-NEUTRAL", not bad, {"problems": bad},
              "no static RAM growth; runtime stack/heap headroom is not shown")


def p_relocate(pi: ProofInput) -> ProofResult:
    base_rep = pi.cache.get("base_report") or _locate_report(pi.base)
    try:
        img_rep = _locate_report(pi.image)
    except Exception as exc:  # noqa: BLE001 - an output that cannot even be parsed fails the proof
        return _r("P-RELOCATE", False, {"error": f"{type(exc).__name__}: {exc}"[:300]})
    groups = base_rep["_site_groups"]
    edited_roles = {e.role for e in pi.plan.edits}
    hook_kinds = {"hook", "helper", "redirect", "retire_call"}
    hooked = {e.role for e in pi.plan.edits if e.kind in hook_kinds}
    form_roles = {"notify_call_1", "notify_call_2", "notify_call_5", "conn_param_call",
                  "maintenance_literal", "raw_timer_imm"} | {r for r, _ in rate25.QUEUE_ROLES}
    refused = {k[len("group:"):]: v for k, v in img_rep.items() if k.startswith("group:")}
    bad = []
    edited_groups = set()
    for e in pi.plan.edits:
        for role, grp in groups.items():
            site = base_rep.get(role)
            if site is not None and site.offset < e.offset + len(e.new) and e.offset < site.offset + site.length:
                edited_groups.add(grp)
    patched_groups = {g for g, r in refused.items() if r.code.value == "R-ALREADY-PATCHED"}
    for g in patched_groups - edited_groups:
        bad.append(("ALREADY_PATCHED without an edit", g))
    # Groups that locate no site (e.g. HID) are checked too: an unedited group
    # that located on the base must still locate on the output.
    base_refused = {k[len("group:"):] for k in base_rep if k.startswith("group:")}
    for g, r in refused.items():
        if g not in base_refused and g not in edited_groups and g not in patched_groups \
                and r.detail.get("dependency") is None and ("unedited group refused", g, r.code.value) not in bad:
            bad.append(("unedited group refused", g, r.code.value))
    for role, site in base_rep.items():
        if role.startswith(("group:", "_")):
            continue
        grp = groups.get(role)
        if grp in refused:
            if grp not in edited_groups and refused[grp].detail.get("dependency") is None:
                bad.append(("unedited group refused", grp, refused[grp].code.value))
            continue
        got = img_rep.get(role)
        if got is None or got.offset != site.offset:
            bad.append(("moved or missing", role))
            continue
        want_form = site.form
        if role in edited_roles & form_roles or (role == "queue_retry" and any(r.startswith("queue_retry") for r in edited_roles)):
            want_form = "upstream"
        if got.form != want_form:
            bad.append(("form", role, got.form, want_form))
    if hooked and not patched_groups:
        bad.append(("hooked build not detected as ALREADY_PATCHED",))
    return _r("P-RELOCATE", not bad, {"patched_groups": sorted(patched_groups),
                                      "edited_groups": sorted(edited_groups), "problems": bad[:16]})


def p_fp_cover(pi: ProofInput) -> ProofResult:
    if pi.fingerprint is None:
        return _r("P-FP-COVER", False, {"reason": "no fingerprint plan"})
    ok, detail = fingerprint.covers(pi.fingerprint, pi.base, pi.image, pi.plan.sitemap, host=pi.host)
    return _r("P-FP-COVER", ok, detail, "authenticates sampled bytes only; executing it is a device action")


def p_deny(pi: ProofInput) -> ProofResult:
    hashes = {"input": _sha(pi.base), "input_payload": _sha(pi.base[PAYLOAD_START:]),
              "output": _sha(pi.image), "output_payload": _sha(pi.image[PAYLOAD_START:])}
    denied = [k for k, v in hashes.items() if pi.ledger.is_denied(v)]
    return _r("P-DENY", not denied, {"denied": denied, **hashes})


def p_rollback(pi: ProofInput) -> ProofResult:
    from whip.fwadapter.registry import rollback_withheld
    rb = pi.rollback
    problems = []
    if rb is None:
        problems.append("no rollback reference")
    else:
        if rb.get("payload_sha256") != _sha(pi.base[PAYLOAD_START:]):
            problems.append("rollback is for another payload")
        if rollback_withheld(rb.get("variant"), rb.get("auth")):
            # The pinned container is one onboarding refuses to write for this
            # authentication tier (acquisition-safety-r2-02).
            problems.append(f"pinned variant {rb.get('variant')} is withheld for {rb.get('auth')} sessions")
    return _r("P-ROLLBACK", not problems, {"rollback": rb, "problems": problems},
              "a rollback reference exists; installer acceptance and restore success are physical")


def clauses(res: ProofResult) -> set[str]:
    """The named clauses a failed proof reports (``detail["clauses"]``)."""
    return set((res.detail or {}).get("clauses") or ())


PROOFS = {
    "P-CONTAINER": p_container, "P-DIFF": p_diff, "P-PROTECT": p_protect, "P-DFU": p_dfu,
    "P-SVC-STATIC": p_svc_static, "P-BL-TARGETS": p_bl_targets, "P-CLOSURE": p_closure,
    "P-LITERALS": p_literals, "P-TYPED-IMM": p_typed_imm, "P-RAM-NEUTRAL": p_ram_neutral,
    "P-RELOCATE": p_relocate, "P-FP-COVER": p_fp_cover, "P-DENY": p_deny, "P-ROLLBACK": p_rollback,
}


def run(pi: ProofInput, ids=STATIC_PROOFS) -> tuple[ProofResult, ...]:
    return tuple(PROOFS[i](pi) for i in ids)
