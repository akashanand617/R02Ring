"""Per-build mutation self-test (design 6.9, defect classes D1..D11).

Every real defect from repo history has an invariant, a proof and mutants that
must be refused. A mutant is a modified (image, plan, fingerprint, ledger or
rollback reference) fed to the named static proof; it is KILLED when that proof
fails. A surviving mutant blocks the build (``PROOF_WEAK``). Mutants are built
in memory only and are never refreshed into a valid container unless stated;
the D1 mutants are additionally asserted to hash (file AND payload) to no
revoked image.

D2 has two strengths. ``consistent`` mutants retarget the plan's own
``bl_targets`` table AND the image together, so the plan-versus-image
comparison agrees and ONLY the plan-independent rules (evidenced entry, export,
resume point, not a literal pool, instruction boundary) can kill them: this is
the V9/V10 defect shape (builder and image agree on a mid-function target).
``image-only`` mutants change the image alone and are the weaker check.

D11 guarantees that EVERY static proof id has at least one mutant it alone is
asked to kill (``COVERAGE``); ``run`` reports which ids were covered and the
pipeline refuses ``PROOF_WEAK`` when an applicable id has no killed mutant.

D12 (test-quality-r2) adds CLAUSE-level mutants: a mutant counts as killed
only when its proof fails with the named clause (``REQUIRED_CLAUSES``: the
stray-BL and ISA clauses of P-BL-TARGETS, the pointer-word and data-read
clauses of P-CLOSURE, the boot-call clause of P-SVC-STATIC, the closed-set
clause of P-TYPED-IMM, the flags clause of P-DIFF). D7 mutants are
CONSISTENT (plan edit and image agree) so only the closed-set rule can kill
them. The pipeline refuses ``PROOF_WEAK`` when an applicable clause has no
killed mutant.

D13 (E-ADV): the advertising-restart BL to the advertising-start wrapper
replaced by ``nop`` in the output must fail E-ADV (run only for plans that
require E-ADV, and only with the default emulation runner; otherwise
``not-run``).

D8 (a replayed instruction removed from a helper) and D9 (layout-A template on
a layout-B image, behaviourally) need C's emulated proofs; without the default
emulation runner they are reported as ``not-run`` and the build already refuses
``PROOF_MISSING``. D9 is also enforced statically by ``TEMPLATE_LAYOUT`` at plan
time, which this self-test exercises when the base is layout B.
"""
from __future__ import annotations

import dataclasses
import hashlib

from whip.fwadapter import container, helpers, sigdsl, signatures
from whip.fwadapter import proofs_static as P
from whip.fwadapter import thumb
from whip.fwadapter.contracts import PAYLOAD_START, REVOKED_SHA256, Refusal
from whip.fwadapter.plan import Edit
from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256

RETIRE = bytes.fromhex("ff2000bf")


def _with_image(pi: P.ProofInput, image: bytes) -> P.ProofInput:
    return dataclasses.replace(pi, image=image)


def _with_table(pi: P.ProofInput, image: bytes, table: dict) -> P.ProofInput:
    facts = dict(pi.plan.facts)
    facts["bl_targets"] = table
    return dataclasses.replace(pi, image=image, plan=dataclasses.replace(pi.plan, facts=facts))


def _killed(pi: P.ProofInput, proof: str) -> bool:
    return not P.PROOFS[proof](pi).passed


def _flip_bl(image: bytes, off: int, new_target: int) -> bytes:
    out = bytearray(image)
    out[off:off + 4] = thumb.encode_bl(off, new_target)
    return bytes(out)


def _put(image: bytes, off: int, blob: bytes) -> bytes:
    out = bytearray(image)
    out[off:off + len(blob)] = blob
    return bytes(out)


def revoked(image: bytes) -> bool:
    """True when a mutant's file OR payload hash is a revoked image's."""
    return (hashlib.sha256(image).hexdigest() in REVOKED_SHA256
            or hashlib.sha256(image[PAYLOAD_START:]).hexdigest() in (REVOKED_PAYLOAD_SHA256 | REVOKED_SHA256))


def not_applicable(pi: P.ProofInput) -> dict[str, str]:
    """Static proofs that are vacuous for this plan, with the reason (no mutant can exist)."""
    out = {}
    if pi.host is None:
        out["P-CLOSURE"] = "no helper host in this recipe"
    if pi.template is None or pi.host is None:
        out["P-LITERALS"] = "no helper template in this recipe"
    return out


def run(pi: P.ProofInput, *, emu_available: bool) -> tuple[list[dict], bool]:
    """(report rows, all killed). Each row: id, mutant, proof, killed."""
    rows: list[dict] = []
    sm, base, image, plan = pi.plan.sitemap, pi.base, pi.image, pi.plan
    cm = pi.base_cm

    def add(did: str, mutant: str, proof: str, killed: bool | None, note: str = "", *, clause: str = "") -> None:
        rows.append({"id": did, "mutant": mutant, "proof": proof,
                     "killed": killed, **({"note": note} if note else {}), **({"clause": clause} if clause else {})})

    planned: set[int] = set()
    for e in plan.edits:
        planned.update(range(e.offset, e.offset + len(e.new)))

    # D1: retirement stub at the wrong (non-FEE7) add call; helper over FEE7 with call intact.
    for s in sm.services:
        if s.kind == "FEE7":
            continue
        m = _put(image, s.call_site, RETIRE)
        bad = revoked(m)
        add("D1", f"stub at {s.kind} call", "P-SVC-STATIC",
            _killed(_with_image(pi, m), "P-SVC-STATIC") and not bad,
            "mutant file and payload hashes are not revoked" if not bad else "MUTANT EQUALS A REVOKED IMAGE")
    fee7 = [s for s in sm.services if s.kind == "FEE7"][0]
    m = bytearray(image)
    m[fee7.call_site:fee7.call_site + 4] = base[fee7.call_site:fee7.call_site + 4]
    m[fee7.database:fee7.database + 4] = bytes(4) if base[fee7.database:fee7.database + 4] != bytes(4) else b"\x01\x00\x00\x00"
    fee7_plan = dataclasses.replace(plan, placement="fee7-db")
    add("D1", "helper over FEE7 table, call intact", "P-SVC-STATIC",
        _killed(dataclasses.replace(pi, image=bytes(m), plan=fee7_plan), "P-SVC-STATIC"))

    # D2: planned edges retargeted. ``consistent``: plan table AND image agree
    # on the bad target (only the plan-independent rules can kill it).
    # ``image-only``: the image alone changes (the weaker plan-vs-image check).
    table = dict(plan.facts.get("bl_targets", {}))
    exports = set(plan.helper_exports.values())
    resume = {sm.symbols["sensor_enable_resume"]}
    lit_word = next(iter(sorted(cm.literal_users)))
    other_fn = sm.symbols["timer_create"]

    def legal(t: int, kind: str) -> bool:
        if kind in ("bl", "lit_thumb"):
            return (cm.is_evidenced_entry(t) or t in exports or t in resume) and not cm.in_literal(t, 2)
        return cm.is_insn(t)

    for off, (target, symbol, kind) in sorted(table.items()):
        if kind == "bl":
            candidates = (("+2", target + 2), ("+4", target + 4), ("literal pool", lit_word))
            for label, t in candidates:
                try:
                    mi = _flip_bl(image, off, t)
                except ValueError:
                    add("D2", f"{symbol} {label} (consistent)", "P-BL-TARGETS", True, "unencodable")
                    continue
                if legal(t, kind):
                    add("D2", f"{symbol} {label} (consistent)", "P-BL-TARGETS", None,
                        "mutant target is itself a legal target")
                    continue
                add("D2", f"{symbol} {label} (consistent)", "P-BL-TARGETS",
                    _killed(_with_table(pi, mi, {**table, off: (t, symbol, kind)}), "P-BL-TARGETS"))
            for label, t in (("+2", target + 2), ("another function",
                                                   other_fn if other_fn != target else sm.symbols["producer"])):
                try:
                    mi = _flip_bl(image, off, t)
                except ValueError:
                    add("D2", f"{symbol} {label} (image-only)", "P-BL-TARGETS", True, "unencodable")
                    continue
                add("D2", f"{symbol} {label} (image-only)", "P-BL-TARGETS",
                    _killed(_with_image(pi, mi), "P-BL-TARGETS"))
        elif kind == "bcc":
            cond = thumb.bcc(image, off)[0]
            in_reach = lambda o: abs(o - (off + 4)) < 0xF0      # noqa: E731 - Bcc reach
            lit_near = next((w for w in sorted(cm.literal_users, key=lambda w: abs(w - off)) if in_reach(w)), None)
            mid_near = next((o + 2 for o, i in sorted(cm.insns.items(), key=lambda x: abs(x[0] - off))
                             if i.length == 4 and in_reach(o + 2)), None)
            for label, t in (("literal pool", lit_near), ("mid-instruction", mid_near)):
                if t is None:
                    add("D2", f"{symbol} bcc {label} (consistent)", "P-BL-TARGETS", None, "no such target in reach")
                    continue
                mi = _put(image, off, thumb.encode_bcc(cond, off, t))
                if legal(t, kind):
                    add("D2", f"{symbol} bcc {label} (consistent)", "P-BL-TARGETS", None,
                        "mutant target is itself a legal target")
                    continue
                add("D2", f"{symbol} bcc {label} (consistent)", "P-BL-TARGETS",
                    _killed(_with_table(pi, mi, {**table, off: (t, symbol, kind)}), "P-BL-TARGETS"))
        elif kind == "lit_thumb":
            for label, t in (("+2", target + 2), ("literal pool", lit_word)):
                if legal(t, kind):
                    add("D2", f"{symbol} lit {label} (consistent)", "P-BL-TARGETS", None,
                        "mutant target is itself a legal target")
                    continue
                mi = _put(image, off, ((t + sm.bias) | 1).to_bytes(4, "little"))
                add("D2", f"{symbol} lit {label} (consistent)", "P-BL-TARGETS",
                    _killed(_with_table(pi, mi, {**table, off: (t, symbol, kind)}), "P-BL-TARGETS"))
    # D2 (thumb-correctness-r1-01): a code pointer into the INTERIOR of a hook window.
    windows = [e for e in plan.edits if e.kind in P.CODE_EDIT_KINDS and len(e.new) > 2]
    words = [w for w in sorted(cm.literal_users) if w not in planned and thumb.u32(base, w) & 1]
    if windows and words:
        e = windows[0]
        mi = _put(image, words[0], ((e.offset + 2 + sm.bias) | 1).to_bytes(4, "little"))
        add("D2", f"pointer into the interior of {e.role}", "P-BL-TARGETS",
            _killed(_with_image(pi, mi), "P-BL-TARGETS"))

    # D3: swap two slots of different kind; RAM literal -> another image's address.
    if pi.template is not None and pi.host is not None:
        slots = pi.template.slots
        ram = [s for s in slots if s.kind == "lit_ram"]
        code = [s for s in slots if s.kind == "lit_thumb"]
        if ram and code:
            a, b = pi.host[0] + ram[0].offset, pi.host[0] + code[0].offset
            m = bytearray(image)
            m[a:a + 4], m[b:b + 4] = image[b:b + 4], image[a:a + 4]
            add("D3", "swap lit_ram/lit_thumb slots", "P-LITERALS", _killed(_with_image(pi, bytes(m)), "P-LITERALS"))
        if ram:
            # Phase 2 (E4): needs only a lit_ram slot (the LIS2DW12 template has no lit_thumb slot).
            a = pi.host[0] + ram[0].offset
            m = bytearray(image)
            v = thumb.u32(image, a)
            m[a:a + 4] = (v + 0x24).to_bytes(4, "little")       # another code map's state base
            add("D3", "RAM literal -> other image's address", "P-LITERALS",
                _killed(_with_image(pi, bytes(m)), "P-LITERALS"))

    # D4: one byte inside each protected range.
    masked = P._derived(pi)
    for clo, chi, kind in sm.carve_outs:
        if kind in plan.carve_kinds:
            masked.update(range(clo, chi))
    for lo, hi, reason in sm.protected:
        o = next((x for x in range(lo, hi) if x not in masked), None)
        if o is None:
            add("D4", f"byte in {reason}", "P-PROTECT", None, "range wholly inside an allowed carve-out")
            continue
        m = bytearray(image)
        m[o] ^= 0x01
        add("D4", f"byte in {reason} @{o:#x}", "P-PROTECT", _killed(_with_image(pi, bytes(m)), "P-PROTECT"))

    # D5: drop one fingerprint read.
    fp = pi.fingerprint
    if fp is not None and len(fp.reads) > 1:
        for i in (0, len(fp.reads) // 2, len(fp.reads) - 1):
            short = dataclasses.replace(fp, reads=fp.reads[:i] + fp.reads[i + 1:],
                                        expect_target=fp.expect_target[:i] + fp.expect_target[i + 1:],
                                        expect_base=fp.expect_base[:i] + fp.expect_base[i + 1:])
            add("D5", f"drop read {i}", "P-FP-COVER",
                _killed(dataclasses.replace(pi, fingerprint=short), "P-FP-COVER"))

    # D6: input / output hash injected into the deny-list.
    for label, blob in (("input", base), ("output", image)):
        led = pi.ledger.with_denied(hashlib.sha256(blob).hexdigest())
        add("D6", f"{label} hash denied", "P-DENY", _killed(dataclasses.replace(pi, ledger=led), "P-DENY"))

    # D7: CONSISTENT out-of-set typed values (test-quality-r2): for each typed
    # role the plan edit AND the image carry the same out-of-set value, so the
    # "image differs from the typed edit" clause cannot kill it; only the
    # closed-set rule can.
    for role, site, kind, value in _typed_probes(sm):
        add("D7", f"consistent out-of-set {role}", "P-TYPED-IMM",
            _killed_by(_typed_mutant(pi, role, site, kind, value), "P-TYPED-IMM", "closed-set"),
            clause="closed-set")

    # D8 / D9: emulated (C). D9 statically via TEMPLATE_LAYOUT on layout B.
    add("D8", "remove a replayed instruction from a helper", "E-HOOK-EQUIV",
        None, "needs the default emulation runner" if not emu_available else "run by C's E-HOOK-EQUIV")
    _adv_mutant(pi, add, emu_available)
    if sm.layout == "B":
        from whip.fwadapter import helpers
        try:
            tpl_a, _ = helpers.load("stk_compact_a")
            helpers.check_requires(tpl_a, {"layout": "B", "chip_id": plan.facts.get("chip_id")})
            add("D9", "layout-A template on layout B", "TEMPLATE_LAYOUT", False)
        except Refusal as exc:
            add("D9", "layout-A template on layout B", "TEMPLATE_LAYOUT", exc.code.value == "R-TEMPLATE-LAYOUT")
    else:
        add("D9", "layout-A template on layout B", "TEMPLATE_LAYOUT", None, "base is layout A")

    # D10: the output fed back as a base must refuse ALREADY_PATCHED (hook recipes).
    hooked = any(e.kind in ("hook", "helper", "redirect", "retire_call") for e in plan.edits)
    if hooked:
        from whip.fwadapter.locate import locate as _locate
        try:
            _locate(image)
            add("D10", "output as base", "ALREADY_PATCHED", False)
        except Refusal as exc:
            add("D10", "output as base", "ALREADY_PATCHED", exc.code.value == "R-ALREADY-PATCHED")
    else:
        add("D10", "output as base", "ALREADY_PATCHED", None, "rate-only build locates in upstream form")

    # D11: one mutant per otherwise-uncovered static proof.
    _coverage_mutants(pi, add, planned)
    # D12: clause-level mutants for load-bearing clauses (test-quality-r2).
    _clause_mutants(pi, add, planned)

    all_killed = all(r["killed"] is not False for r in rows)
    return rows, all_killed


def _adv_mutant(pi: P.ProofInput, add, emu_available: bool) -> None:
    """D13 (E-ADV): the output's advertising-restart BL to the advertising-start
    wrapper replaced by ``nop``; E-ADV (without its own controls) must FAIL.
    Only for plans that require E-ADV; ``not-run`` without the default runner."""
    facts = pi.plan.facts
    from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS
    required = facts.get("required_emu") or REQUIRED_EMU_PROOFS.get(facts.get("emu_key"), ())
    if "E-ADV" not in required:
        return
    label = "advertising-start BL in the restart routine nop'd"
    if not emu_available:
        add("D13", label, "E-ADV", None, "needs the default emulation runner")
        return
    from whip.fwadapter.contracts import EmuContext
    from whip.fwadapter.emu import adv, harness
    try:
        st = adv.structure(pi.base, harness.code_map(pi.base))
    except Exception as exc:  # noqa: BLE001 - an unlocatable structure is a surviving mutant
        add("D13", label, "E-ADV", False, f"advertising structure unlocated: {exc}"[:200])
        return
    m = bytearray(pi.image)
    for s in st.start_bls:
        m[s:s + 4] = thumb.NOP2
    sm = pi.plan.sitemap
    ctx = EmuContext(recipe=facts.get("emu_key"), layout=sm.layout, base=pi.base, output=bytes(m),
                     base_sitemap=sm, helper_exports=dict(pi.plan.helper_exports), expected_services_out=(),
                     fingerprint=None, required=("E-ADV",),
                     adv_changes=tuple(facts.get("adv_changes") or ()))
    res = adv.prove(ctx, controls=False)
    add("D13", f"{label} @{', '.join(hex(s) for s in st.start_bls)}", "E-ADV", not res.passed)


TYPED_PROBE_VALUES = {"raw_timer_imm": 7, "queue_retry_uart_limit": 3, "queue_retry_uart_delay": 9,
                      "maintenance_literal": 1}


def _typed_probes(sm) -> list[tuple[str, int, str, int]]:
    """(role, site, edit kind, out-of-set value) for every typed role (D7)."""
    qr = sm.queue_retry_limits
    return [("raw_timer_imm", sm.symbols["raw_timer_imm"], "imm", TYPED_PROBE_VALUES["raw_timer_imm"]),
            ("queue_retry_uart_limit", qr[0], "imm", TYPED_PROBE_VALUES["queue_retry_uart_limit"]),
            ("queue_retry_uart_delay", qr[1], "imm", TYPED_PROBE_VALUES["queue_retry_uart_delay"]),
            ("maintenance_literal", sm.symbols["maintenance_literal"], "literal",
             TYPED_PROBE_VALUES["maintenance_literal"])]


def _typed_mutant(pi: P.ProofInput, role: str, site: int, kind: str, value: int) -> P.ProofInput:
    """Plan edit and image both carry ``value`` at ``site`` (consistent)."""
    new = bytes([value]) if kind == "imm" else value.to_bytes(4, "little")
    edits = [e for e in pi.plan.edits if not (e.offset < site + len(new) and site < e.offset + len(e.new))]
    edits.append(Edit(site, pi.base[site:site + len(new)], new, kind, role, "D7 consistent mutant"))
    plan = dataclasses.replace(pi.plan, edits=tuple(edits))
    return dataclasses.replace(pi, plan=plan, image=_put(pi.image, site, new))


def _killed_by(pi: P.ProofInput, proof: str, clause: str) -> bool:
    """KILLED only when ``proof`` fails AND reports ``clause`` among its problems."""
    res = P.PROOFS[proof](pi)
    if res.passed:
        return False
    return clause in P.clauses(res)


# Load-bearing clauses that must each have a KILLED clause-level mutant
# (test-quality-r2): one killed mutant per proof id (D11) cannot tell whether
# an individual clause still works.
REQUIRED_CLAUSES = (("P-BL-TARGETS", "stray"), ("P-BL-TARGETS", "isa"), ("P-CLOSURE", "pointer words into host"),
                    ("P-CLOSURE", "live data reads into host"),
                    ("P-CLOSURE", "undeclared edges leaving the helper"), ("P-SVC-STATIC", "boot"),
                    ("P-TYPED-IMM", "closed-set"), ("P-DIFF", "flags"))


def required_clauses(pi: P.ProofInput) -> list[tuple[str, str]]:
    vacuous = not_applicable(pi)
    out = []
    for proof, clause in REQUIRED_CLAUSES:
        if proof in vacuous:
            continue
        if (proof, clause) == ("P-BL-TARGETS", "isa") and not any(
                e.kind in P.CODE_EDIT_KINDS or e.kind == "helper" for e in pi.plan.edits):
            continue
        out.append((proof, clause))
    return out


def covered_clauses(rows) -> set[tuple[str, str]]:
    return {(r["proof"], r["clause"]) for r in rows if r["killed"] is True and r.get("clause")}


def clause_gaps(pi: P.ProofInput, rows) -> list[tuple[str, str]]:
    """Applicable required clauses with no KILLED clause mutant. A clause whose
    mutant could not be constructed on this image (every row ``killed=None``,
    with its reason in the row) is reported in the rows, not here."""
    covered = covered_clauses(rows)
    gaps = []
    for c in required_clauses(pi):
        mine = [r for r in rows if (r["proof"], r.get("clause")) == c]
        if c not in covered and not (mine and all(r["killed"] is None for r in mine)):
            gaps.append(c)
    return gaps


def _clause_mutants(pi: P.ProofInput, add, planned: set[int]) -> None:
    sm, base, image, cm, plan = pi.plan.sitemap, pi.base, pi.image, pi.base_cm, pi.plan
    table = plan.facts.get("bl_targets", {})
    host = pi.host or (0, 0)
    busy = planned | set(range(*host))
    # P-BL-TARGETS stray: a CONSISTENT unplanned BL (the plan edit exists, the
    # bl_targets table does not list it) to a LEGAL evidenced entry, so only
    # the stray clause can kill it.
    src = next((o for o, i in sorted(cm.insns.items()) if i.kind == "bl" and o not in table
                and not busy & set(range(o, o + 4)) and cm.is_evidenced_entry(i.target)
                and i.target != sm.symbols["timer_create"]), None)
    if src is not None:
        new = thumb.encode_bl(src, sm.symbols["timer_create"])
        mplan = dataclasses.replace(plan, edits=plan.edits + (Edit(src, base[src:src + 4], new, "hook", "mutant",
                                                                    "stray BL"),))
        add("D12", f"consistent stray BL @{src:#x}", "P-BL-TARGETS",
            _killed_by(dataclasses.replace(pi, plan=mplan, image=_put(image, src, new)), "P-BL-TARGETS", "stray"),
            clause="stray")
    # P-BL-TARGETS isa: a non-ARMv6-M encoding (``cbz``) in planned code.
    code = [e for e in plan.edits if e.kind in P.CODE_EDIT_KINDS]
    helper = [e for e in plan.edits if e.kind == "helper"]
    if code or helper:
        e = (helper or code)[0]
        at = e.offset
        mplan = dataclasses.replace(plan, edits=tuple(
            dataclasses.replace(x, new=x.new[:at - x.offset] + bytes.fromhex("08b1") + x.new[at - x.offset + 2:])
            if x is e else x for x in plan.edits))
        add("D12", f"ARMv7-M cbz in {e.role} @{at:#x}", "P-BL-TARGETS",
            _killed_by(dataclasses.replace(pi, plan=mplan, image=_put(image, at, bytes.fromhex("08b1"))),
                       "P-BL-TARGETS", "isa"), clause="isa")
    if pi.host is not None:
        hlo, hhi = pi.host
        # P-CLOSURE pointer words: a CONSISTENT literal word set to a Thumb
        # pointer into the host (planned as an edit).
        word = next((w for w in sorted(cm.literal_users) if not busy & set(range(w, w + 4))), None)
        if word is not None:
            ptr = ((hlo + 4 + sm.bias) | 1).to_bytes(4, "little")
            mplan = dataclasses.replace(plan, edits=plan.edits + (Edit(word, base[word:word + 4], ptr, "literal",
                                                                        "mutant", "host pointer"),))
            add("D12", f"consistent host pointer @{word:#x}", "P-CLOSURE",
                _killed_by(dataclasses.replace(pi, plan=mplan, image=_put(image, word, ptr)), "P-CLOSURE",
                           "pointer words into host"), clause="pointer words into host")
        # P-CLOSURE live data reads (thumb-correctness-r2-01): an ldr literal
        # OUTSIDE the host retargeted to a word INSIDE it.
        mut = _ldr_into(image, cm, hlo, hhi, busy)
        if mut is None:
            add("D12", "outside ldr into the host", "P-CLOSURE", None, "no pc-relative load can reach the host",
                clause="live data reads into host")
        else:
            add("D12", f"outside ldr @{mut[0]:#x} reads host word {mut[1]:#x}", "P-CLOSURE",
                _killed_by(dataclasses.replace(pi, image=mut[2]), "P-CLOSURE", "live data reads into host"),
                clause="live data reads into host")
        # P-CLOSURE outbound edges (thumb-correctness-r3-02): a raw BL inside
        # the helper code, outside any declared slot, to a located function.
        tpl = pi.template
        if tpl is None:
            add("D12", "raw BL leaving the helper", "P-CLOSURE", None, "no helper template",
                clause="undeclared edges leaving the helper")
        else:
            skip = helpers.template_data_positions(tpl.slots)
            at, o = None, 0
            while o + 4 <= len(tpl.code):
                if not {o, o + 2} & skip and thumb.classify(tpl.code, o).kind != "bl":
                    at = hlo + o
                    break
                o += 2
            if at is None:
                add("D12", "raw BL leaving the helper", "P-CLOSURE", None, "no 4-byte code position in the helper",
                    clause="undeclared edges leaving the helper")
            else:
                raw = thumb.encode_bl(at, sm.symbols["timer_create"])
                add("D12", f"raw BL leaving the helper @{at:#x}", "P-CLOSURE",
                    _killed_by(dataclasses.replace(pi, image=_put(image, at, raw)), "P-CLOSURE",
                               "undeclared edges leaving the helper"), clause="undeclared edges leaving the helper")
    # P-SVC-STATIC boot: main()'s call into service setup replaced by nops.
    calls = cm.callers(sm.symbols["service_setup"])
    if len(calls) == 1:
        add("D12", "boot call into service setup nop'd", "P-SVC-STATIC",
            _killed_by(dataclasses.replace(pi, image=_put(image, calls[0], thumb.NOP2)), "P-SVC-STATIC", "boot"),
            clause="boot")
    # P-DIFF flags: a nested-header flag bit other than not_ready flipped
    # (container refreshed so only the flag differs).
    f = container.FLAGS_OFFSET
    flipped = _put(image, f, (int.from_bytes(image[f:f + 2], "little") ^ 0x0800).to_bytes(2, "little"))
    add("D12", "non-not_ready flag bit flipped (refreshed)", "P-DIFF",
        _killed_by(dataclasses.replace(pi, image=container.refresh(flipped)), "P-DIFF", "flags"), clause="flags")


def _ldr_into(image: bytes, cm, lo: int, hi: int, busy: set[int]):
    """(user, word, mutant) with one outside ``ldr rX,[pc,#imm]`` re-encoded to read a word in [lo, hi)."""
    words = [w for w in range(lo + ((-lo) % 4), hi - 3, 4)]
    for o, ins in sorted(cm.insns.items()):
        if ins.kind != "ldr_lit" or lo <= o < hi or o in busy:
            continue
        base_pc = (o + 4) & ~3
        for w in words:
            if 0 <= w - base_pc <= 1020:
                h = (thumb.hw(image, o) & 0xFF00) | ((w - base_pc) // 4)
                return o, w, _put(image, o, h.to_bytes(2, "little"))
    return None


def _dfu_timer_create_call(sm, cm, image: bytes) -> int | None:
    closure = set(sm.dfu_closure)
    for f in sorted(closure):
        loads_cb = any((r := thumb.ldr_literal(image, o)) is not None and r[2] & 1
                       and ((r[2] & ~1) - sm.bias) in closure and ((r[2] & ~1) - sm.bias) != f
                       for o in cm.functions[f])
        if not loads_cb:
            continue
        for o in sorted(cm.functions[f]):
            t = thumb.bl_target(image, o)
            if t is not None and t + sm.bias < 0x200000 and t < PAYLOAD_START:
                return o
    return None


def _coverage_mutants(pi: P.ProofInput, add, planned: set[int]) -> None:
    sm, base, image, cm = pi.plan.sitemap, pi.base, pi.image, pi.base_cm
    derived = P._derived(pi)
    protected = set()
    for lo, hi, _ in sm.protected:
        protected.update(range(lo, hi))
    # P-DIFF: one unplanned byte in unprotected code.
    o = next(x for x in sorted(cm.insns) if x not in planned and x not in protected and x not in derived)
    add("D11", f"unplanned byte change @{o:#x}", "P-DIFF", _killed(_with_image(pi, _put(image, o, bytes([image[o] ^ 1]))),
                                                              "P-DIFF"))
    # P-DFU: one byte inside the DFU closure (P-PROTECT is not consulted).
    lo, _ = cm.spans(sm.dfu_closure[0])[0]
    add("D11", f"byte in DFU closure @{lo:#x}", "P-DFU",
        _killed(_with_image(pi, _put(image, lo, bytes([image[lo] ^ 1]))), "P-DFU"))
    # P-DFU (boot-services-r3-01): the DFU reassembly timer's ROM create call
    # nop'd. The creator is the closure function that loads a Thumb pointer to
    # another closure function (the timer callback) and calls ROM.
    creator_call = _dfu_timer_create_call(sm, cm, image)
    if creator_call is None:
        add("D11", "DFU timer-create BL nop'd", "P-DFU", None, "no DFU timer creator in the closure")
    else:
        add("D11", f"DFU timer-create BL nop'd @{creator_call:#x}", "P-DFU",
            _killed(_with_image(pi, _put(image, creator_call, thumb.NOP2)), "P-DFU"))
    # P-CONTAINER: stale outer body sum.
    s = container.BODY_SUM_OFFSET
    add("D11", "stale body sum", "P-CONTAINER",
        _killed(_with_image(pi, _put(image, s, bytes([image[s] ^ 1]))), "P-CONTAINER"))
    # P-RAM-NEUTRAL: a byte of the copied RAM-image block changes.
    tail = container.parse(base).tail
    r = tail.ram_image_src
    add("D11", "copied RAM block byte", "P-RAM-NEUTRAL",
        _killed(_with_image(pi, _put(image, r, bytes([image[r] ^ 1]))), "P-RAM-NEUTRAL"))
    # P-RELOCATE: an unedited protected group (the CD handler) no longer locates.
    # (the HID sender anchor: never edited by any recipe, no locator dependency)
    hid = sigdsl.search(base, sigdsl.compile(signatures.ANCHORS["hid_mouse_sender"].text))
    if len(hid) == 1 and hid[0] not in planned:
        add("D11", "HID sender anchor broken (container refreshed)", "P-RELOCATE",
            _killed(_with_image(pi, container.refresh(_put(image, hid[0], bytes([image[hid[0]] ^ 0xFF])))),
                    "P-RELOCATE"))
    # P-ROLLBACK: the rollback reference is for another payload.
    rb = dict(pi.rollback or {})
    rb["payload_sha256"] = "0" * 64
    add("D11", "rollback for another payload", "P-ROLLBACK", _killed(dataclasses.replace(pi, rollback=rb),
                                                                     "P-ROLLBACK"))
    # P-CLOSURE (helper host only): an unplanned BL into the host, and (x48)
    # the selector beq left pointing at the host.
    if pi.host is not None:
        hlo, hhi = pi.host
        table = pi.plan.facts.get("bl_targets", {})
        src = next(x for x, i in sorted(cm.insns.items())
                   if i.kind == "bl" and x not in planned and x not in table and not hlo <= x < hhi)
        add("D11", "unplanned BL into the helper host", "P-CLOSURE",
            _killed(_with_image(pi, _flip_bl(image, src, hlo)), "P-CLOSURE"))
        if pi.plan.placement == "x48-branch":
            beq = sm.sites["x48_beq"].offset
            add("D11", "selector beq not redirected", "P-CLOSURE",
                _killed(_with_image(pi, _put(image, beq, base[beq:beq + 2])), "P-CLOSURE"))
    # P-RAM-NEUTRAL (template): a lit_ram slot holding an unlisted RAM address.
    if pi.template is not None and pi.host is not None:
        ram = [s_ for s_ in pi.template.slots if s_.kind == "lit_ram"]
        if ram:
            a = pi.host[0] + ram[0].offset
            add("D11", "lit_ram slot -> unlisted RAM address", "P-RAM-NEUTRAL",
                _killed(_with_image(pi, _put(image, a, (thumb.u32(image, a) + 0x100).to_bytes(4, "little"))),
                        "P-RAM-NEUTRAL"))


def covered(rows) -> set[str]:
    """Static proof ids with at least one KILLED mutant."""
    return {r["proof"] for r in rows if r["killed"] is True}


def report_ok(rows) -> bool:
    return all(r["killed"] is not False for r in rows)
