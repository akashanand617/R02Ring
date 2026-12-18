"""Regressions for the 2026-12 review findings on the unified firmware adapter.

Each test builds the reviewer's failing input IN MEMORY from an archived image
(only the bytes named, then the outer body sum recomputed, the vendor header
form kept), and asserts the typed refusal or failed proof the fix adds. Before
the fixes every one of these inputs was accepted. Offsets are derived from the
located SiteMap or the CodeMap, never typed in (rule L1 spirit). Nothing here
writes a file, talks to a ring or flashes anything.
"""
from __future__ import annotations

import dataclasses
import hashlib
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import (
    container, mutation, onboard, proofs_static, registry, sigdsl, signatures as S, thumb,
)
from whip.fwadapter.contracts import PAYLOAD_START, REVOKED_SHA256, ProofResult, Refusal, RefusalCode as RC
from whip.fwadapter.locate import _Ctx, locate_report
from whip.fwadapter.plan import Edit, check_edits

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
NONE = fa.VersionStamp.none()
pipeline = __import__("whip.fwadapter.pipeline", fromlist=["x"])


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


STOCK, HZ25, RT12 = "rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin"


@lru_cache(maxsize=None)
def mapped(name: str):
    d = image(name)
    return d, fa.locate(d), _Ctx(d).cm


def resum(data: bytes) -> bytes:
    """Recompute ONLY the outer body sum (vendor header form untouched)."""
    out = bytearray(data)
    off = container.BODY_SUM_OFFSET
    out[off:off + 4] = (sum(out[container.WRAPPER_SIZE:]) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def put(data: bytes, off: int, blob: bytes) -> bytes:
    out = bytearray(data)
    out[off:off + len(blob)] = blob
    return bytes(out)


def fake_runner(ctx):
    from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS
    return tuple(ProofResult(i, True, {"fake": True}, "test-only") for i in (ctx.required or REQUIRED_EMU_PROOFS[ctx.recipe]))


# ------------------------------------------------ thumb-correctness-r1-01 ----
def _branch_into_idle_window(name: str) -> bytes:
    d, sm, cm = mapped(name)
    idle = sm.symbols["idle_site"]
    target = idle + 2                                    # the replayed ``cmp r0,#0`` inside the 4-byte hook
    near = sorted((o for o, i in cm.insns.items() if i.kind == "bcc" and not idle <= o < idle + 4
                   and abs(target - (o + 4)) < 0xF0 and cm.owners(o) == cm.owners(idle)),
                  key=lambda o: abs(o - idle))
    o = near[0]
    cond = thumb.bcc(d, o)[0]
    return resum(put(d, o, thumb.encode_bcc(cond, o, target)))


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_branch_into_a_hook_window_interior_is_refused_at_p7(name):
    """The reviewer's input: a beq retargeted to the replayed instruction inside
    the idle hook window. plan() emitted the hook and every proof passed; the
    patched image sent that beq into the second half of a BL (HardFault)."""
    mutant = _branch_into_idle_window(name)
    with pytest.raises(Refusal) as exc:
        fa.plan(mutant, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.EDIT_BOUNDARY and exc.value.detail["role"] == "idle_site"
    assert "inbound edge" in exc.value.detail["reason"]


def test_known_maps_have_no_edge_into_any_planned_code_window():
    for name in (STOCK, HZ25):
        p = fa.plan(image(name), recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
        cm = _Ctx(image(name)).cm
        for e in p.edits:
            if e.kind in ("hook", "nop", "redirect", "retire_call"):
                assert cm.edges_into(e.offset + 1, e.offset + len(e.new)) == [], (name, e.role)


def _proof_input(name: str, placement: str = "x48-branch"):
    p = fa.plan(image(name), recipe="stk_core", placement=placement, assume_chip_id=0x23, stamp=NONE)
    from whip.fwadapter.registry import Ledger
    return pipeline._proof_input(p, fa.materialise(p), ledger=Ledger.load_default(), rollback=None, ring=None)


def test_p_bl_targets_refuses_an_output_edge_into_a_window_interior():
    pi = _proof_input(HZ25)
    assert proofs_static.p_bl_targets(pi).passed
    cm, sm = pi.base_cm, pi.plan.sitemap
    idle = sm.symbols["idle_site"]
    o = sorted((x for x, i in cm.insns.items() if i.kind == "bcc" and not idle <= x < idle + 4
                and abs(idle + 2 - (x + 4)) < 0xF0), key=lambda x: abs(x - idle))[0]
    bad = put(pi.image, o, thumb.encode_bcc(thumb.bcc(pi.image, o)[0], o, idle + 2))
    res = proofs_static.p_bl_targets(dataclasses.replace(pi, image=bad))
    assert not res.passed and any(p[0] == "interior" for p in res.detail["problems"])


# ------------------------------------------------ thumb-correctness-r1-02 ----
def test_entry_hook_without_mov_r3_lr_fails_the_emulated_proofs():
    """Before: r3 was seeded equal to lr, so removing ``mov r3,lr`` from the entry
    hooks passed E-HOOK-EQUIV and E-GESTURE. Now r3 is a different canary and
    the proof carries its own handoff mutants."""
    from whip.fwadapter.emu import harness, hooks
    from whip.fwadapter.contracts import EmuContext
    for name in (STOCK, HZ25):
        p = fa.plan(image(name), recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
        out = fa.materialise(p)
        sm, cm = p.sitemap, harness.code_map(p.base)
        ctx = EmuContext("stk_core", sm.layout, p.base, out, sm, dict(p.helper_exports), (), None)
        eq = hooks.prove_equiv(ctx, cm)
        assert eq.passed and len(eq.detail["handoff"]) == 2 and all(h["killed"] for h in eq.detail["handoff"])
        for family in ("sensor_enable", "chip_control"):
            mut = put(out, sm.symbols[family], thumb.NOP)
            mctx = dataclasses.replace(ctx, output=mut)
            _, bad, _ = hooks.hook_equivalence(p.base, mut, sm, cm, families=(family,))
            assert bad, (name, family)
            assert not hooks.prove_gesture(mctx, cm).passed, (name, family)


# ------------------------------------------------ thumb-correctness-r1-03 ----
class _LaxMap:
    """A CodeMap whose entry/literal/boundary rules always pass (weakened checks)."""

    def __init__(self, cm):
        self._cm = cm

    def __getattr__(self, name):
        return getattr(self._cm, name)

    def is_entry(self, off):
        return True

    is_evidenced_entry = is_entry
    is_insn = is_entry

    def in_literal(self, off, length=1):
        return False


def test_consistent_d2_mutants_are_killed_only_by_the_plan_independent_rules():
    """Before: every D2 mutant changed the image but not the plan, so the circular
    plan-vs-image check killed it and a regressed entry rule went unnoticed.
    Now consistent mutants (plan table AND image) are killed with the real
    CodeMap and SURVIVE a lax one: they test the entry rule itself."""
    pi = _proof_input(HZ25)
    rows, ok = mutation.run(pi, emu_available=False)
    consistent = [r for r in rows if r["id"] == "D2" and "(consistent)" in r["mutant"] and r["killed"] is not None]
    assert ok and consistent and all(r["killed"] for r in consistent)
    # Weaken ONLY the proof's plan-independent rules (mutant selection keeps the real map).
    real = proofs_static.PROOFS["P-BL-TARGETS"]
    weak = dict(proofs_static.PROOFS)
    weak["P-BL-TARGETS"] = lambda x: real(dataclasses.replace(x, base_cm=_LaxMap(x.base_cm)))
    saved = proofs_static.PROOFS
    proofs_static.PROOFS = weak
    try:
        lax_rows, lax_ok = mutation.run(pi, emu_available=False)
    finally:
        proofs_static.PROOFS = saved
    lax = {r["mutant"]: r["killed"] for r in lax_rows if r["id"] == "D2" and r["killed"] is not None}
    assert not lax_ok
    assert all(v is False for k, v in lax.items() if "(consistent)" in k)       # only the entry rule kills them
    assert all(v is True for k, v in lax.items() if "(image-only)" in k)        # the circular check still kills these


def test_consistent_mid_function_bl_fails_only_by_the_entry_rule():
    pi = _proof_input(HZ25)
    table = dict(pi.plan.facts["bl_targets"])
    off = next(o for o, (t, sym, k) in table.items() if sym == "accel_wake")
    t = table[off][0] + 2
    img = put(pi.image, off, thumb.encode_bl(off, t))
    facts = dict(pi.plan.facts, bl_targets={**table, off: (t, "accel_wake", "bl")})
    mpi = dataclasses.replace(pi, image=img, plan=dataclasses.replace(pi.plan, facts=facts))
    res = proofs_static.p_bl_targets(mpi)
    assert not res.passed
    assert [p[2] for p in res.detail["problems"]] == ["not an entry, export or resume point"]


# ------------------------------------------------------ boot-services-r1-02 ----
def _bl_only_closure(name: str) -> set[int]:
    d, sm, cm = mapped(name)
    dfu = next(s for s in sm.services if s.kind == "DFU")
    return set(cm.forward_closure([(thumb.u32(d, dfu.callback_table + 4 * i) & ~1) - sm.bias for i in range(3)]))


def _callback_closure(name: str) -> set[int]:
    """The DFU GATT callbacks' complete closure (the DFU closure also holds the
    command state machine since boot-services-r2-02)."""
    from whip.fwadapter.locate import _run
    return set(_run(image(name)).extra["dfu_callback_closure"])


def test_dfu_timer_callback_stub_is_in_the_closure_and_protected():
    """Before: the DFU closure followed BL edges only; an edit to the timer
    callback stub (reached through timer_create's callback literal) passed
    P-DFU and P-PROTECT."""
    for name in (STOCK, HZ25, RT12):
        d, sm, cm = mapped(name)
        assert _callback_closure(name) <= set(sm.dfu_closure)
        stubs = sorted(_callback_closure(name) - _bl_only_closure(name))
        assert len(stubs) == 1, name
        lo, hi = cm.spans(stubs[0])[0]
        assert all(any(a <= o < b for a, b, _ in sm.protected) for o in range(lo, hi)), name
    d, sm, cm = mapped(HZ25)
    pi = _proof_input(HZ25)
    stub = sorted(_callback_closure(HZ25) - _bl_only_closure(HZ25))[0]
    edit = Edit(stub + 2, d[stub + 2:stub + 4], bytes([0, d[stub + 3]]), "nop", "mutant", "stub mutant")
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [edit], cm=cm)
    assert exc.value.code is RC.EDIT_PROTECTED
    bad = put(pi.image, stub + 2, bytes([0]))
    for proof in ("P-DFU", "P-PROTECT"):
        assert not proofs_static.PROOFS[proof](dataclasses.replace(pi, image=bad)).passed, proof


# ------------------------------------------------------ boot-services-r1-03 ----
def test_dis_callback_word_is_protected_and_checked():
    """Before: DIS registers [cb, 0, 0], so its table was dropped; retargeting the
    DIS read callback passed P-PROTECT and P-SVC-STATIC."""
    pi = _proof_input(HZ25)
    dis = next(s for s in pi.plan.sitemap.services if s.kind == "DIS")
    assert dis.callback_table == dis.database + dis.size
    uart_cb = next(s for s in pi.plan.sitemap.services if s.kind == "UART").callback_table
    bad = put(pi.image, dis.callback_table, pi.image[uart_cb:uart_cb + 4])
    for proof in ("P-PROTECT", "P-SVC-STATIC"):
        assert not proofs_static.PROOFS[proof](dataclasses.replace(pi, image=bad)).passed, proof
    d, sm, cm = mapped(HZ25)
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [Edit(dis.callback_table, d[dis.callback_table:dis.callback_table + 4],
                                 d[uart_cb:uart_cb + 4], "helper", "mutant", "mutant")], cm=cm)
    assert exc.value.code is RC.EDIT_PROTECTED


# ---------------------------------------------- signature-soundness-r1 ----
def test_conn_param_slot_must_call_the_connection_parameter_request():
    """Before: any BL at anchor+40 was accepted and rate25 NOPed it; retargeted to
    the UART notify enqueue it passed all 20 proofs."""
    d, sm, cm = mapped(STOCK)
    slot = sm.symbols["conn_param_call"]
    mutant = resum(put(d, slot, thumb.encode_bl(slot, sm.symbols["notify_enqueue"])))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code in (RC.TARGET_SIG, RC.BAD_OPERAND) and exc.value.stage == "locate.rate"
    callee = thumb.bl_target(d, slot)
    assert sigdsl.matches_at(d, sigdsl.compile(S.CALLEE_SIGNATURES["conn_param_request"]), callee)
    assert sigdsl.matches_at(image(RT12), sigdsl.compile(S.CALLEE_SIGNATURES["conn_param_request"]),
                             thumb.bl_target(image(RT12), fa.locate(image(RT12)).symbols["conn_param_call"]))


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_r7_redefined_before_the_link_state_store_is_refused(name):
    """Before: link_state_ram came from the nearest ``ldr r7`` with no provenance
    check; ``adds r7,#0x20`` between load and store was accepted and the idle
    guard was bound to the wrong RAM byte."""
    d, sm, cm = mapped(name)
    store = sm.symbols["disc_hook"] - S.ANCHOR_SITE["disc_hook"] + S.ANCHOR_SITE["disc_link_store"]
    fn = cm.enclosing(store)
    ldr7 = max(o for o in cm.functions[fn] if o < store and (r := thumb.ldr_literal(d, o)) and r[0] == 7)
    victim = next(o for o in sorted(cm.functions[fn]) if ldr7 < o < store - 6 and d[o:o + 2] == bytes.fromhex("7070"))
    mutant = resum(put(d, victim, bytes.fromhex("2037")))           # adds r7,#0x20
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code is RC.CONSTRAINT and "r7" in exc.value.detail["reason"]


def test_link_state_second_route_disagrees_when_the_compares_name_another_byte():
    d, sm, cm = mapped(STOCK)
    link = sm.symbols["link_state_ram"]
    base_word = (link - S.LINK_STATE_ADJUST).to_bytes(4, "little")
    words = sorted(w for w in cm.literal_users if d[w:w + 4] == base_word)
    # Retarget the literal of every connected-state compare site except the r7 store's.
    store = sm.symbols["disc_hook"] - S.ANCHOR_SITE["disc_hook"] + S.ANCHOR_SITE["disc_link_store"]
    keep = {thumb.ldr_literal(d, max(o for o in cm.functions[cm.enclosing(store)] if o < store
                                     and (r := thumb.ldr_literal(d, o)) and r[0] == 7))[1]}
    mutant = d
    for w in words:
        if w not in keep:
            mutant = put(mutant, w, (link - S.LINK_STATE_ADJUST + 0x40).to_bytes(4, "little"))
    with pytest.raises(Refusal) as exc:
        fa.locate(resum(mutant))
    assert exc.value.code is RC.ROUTE_DISAGREE and exc.value.detail["role"] == "link_state_ram"


def test_maintenance_literal_shared_with_another_load_is_refused():
    d, sm, cm = mapped(STOCK)
    lit = sm.symbols["maintenance_literal"]
    mfn = sm.symbols["maintenance_fn"]
    o = next(x for x, i in sorted(cm.insns.items()) if i.kind == "ldr_lit" and mfn not in cm.owners(x)
             and 0 <= lit - ((x + 4) & ~3) <= 1020 and i.target != lit)
    h = thumb.hw(d, o)
    new = (h & 0xFF00) | ((lit - ((o + 4) & ~3)) // 4)
    mutant = resum(put(d, o, new.to_bytes(2, "little")))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code is RC.CONSTRAINT and exc.value.detail["role"] == "maintenance_literal"


def test_notify_subtype_not_fed_by_movs_is_a_typed_refusal_not_a_typeerror():
    d, sm, cm = mapped(STOCK)
    slot = next(s for s, sub, _ in sm.notify_calls if sub == 1)
    prior = sorted(o for o in cm.functions[sm.symbols["producer"]] if o < slot)
    strb = max(o for o in prior if thumb.hw(d, o) & 0xFFC0 == 0x7140)
    reg = thumb.hw(d, strb) & 7
    movs = max(o for o in prior if o < strb and thumb.hw(d, o) & 0xF800 == 0x2000 and (thumb.hw(d, o) >> 8) & 7 == reg)
    h = thumb.hw(d, movs)
    mutant = resum(put(d, movs, ((h & ~0x0700) | (((reg ^ 1) & 7) << 8)).to_bytes(2, "little")))
    rep = locate_report(mutant)                                      # used to raise TypeError
    assert rep["group:notify"].code is RC.BAD_OPERAND
    with pytest.raises(Refusal):
        fa.locate(mutant)
    ring = fr.D507
    session = onboard.onboard_container(mutant, ring=ring)            # used to raise TypeError
    assert session.refusal is not None


@pytest.mark.parametrize("symbol,delta", [("chip_write", -2), ("indicator_cancel", 2), ("owner_release", 2)])
def test_bl_into_the_middle_or_epilogue_of_a_function_is_not_an_entry(symbol, delta):
    """Before: every in-code BL target became a CodeMap entry by construction, so
    E4 typing could not fail."""
    d, sm, cm = mapped(STOCK)
    t = sm.symbols[symbol]
    site = {"chip_write": sm.symbols["chip_control"] + len(sigdsl.compile(S.ANCHORS["chip_control"].text)) - 6,
            "indicator_cancel": sm.symbols["sensor_enable"] + 4, "owner_release": sm.symbols["arm04"] + 2}[symbol]
    assert thumb.bl_target(d, site) == t
    mutant = resum(put(d, site, thumb.encode_bl(site, t + delta)))
    mcm = _Ctx(mutant).cm
    assert mcm.is_entry(t + delta) and not mcm.is_evidenced_entry(t + delta)
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code in (RC.BAD_OPERAND, RC.PROTECT_UNLOCATED, RC.ROUTE_DISAGREE, RC.CONSTRAINT)


def test_service_add_call_past_the_prologue_is_refused():
    d, sm, cm = mapped(STOCK)
    dfu = next(s for s in sm.services if s.kind == "DFU")
    mutant = resum(put(d, dfu.call_site, thumb.encode_bl(dfu.call_site, dfu.add_fn + 2)))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code is RC.PROTECT_UNLOCATED


# --------------------------------- signature-soundness-r1-e5 (second routes) ----
def test_idle_site_second_route_disagrees_with_a_second_consumer():
    d, sm, cm = mapped(STOCK)
    idle = sm.symbols["idle_site"]
    fn = cm.enclosing(idle)
    o = next(x for x in sorted(cm.functions[fn]) if x > idle + 8 and cm.insns[x].length == 2
             and cm.insns.get(x + 2) is not None and cm.insns[x + 2].length == 2
             and cm.insns[x].kind not in ("b", "bcc", "pop_pc", "bx") and cm.insns[x + 2].kind not in ("b", "bcc"))
    mutant = resum(put(d, o, bytes.fromhex("a0790028")))
    rep = locate_report(mutant)
    assert rep["group:accel"].code is RC.ROUTE_DISAGREE and rep["group:accel"].detail["role"] == "idle_site"


def test_chip_control_second_route_disagrees_with_a_second_vc30f_writer():
    d, sm, cm = mapped(STOCK)
    fn = sm.symbols["accel_wake"]                       # any other function with three 2-byte slots
    slots = [x for x in sorted(cm.functions[fn]) if cm.insns[x].length == 2 and cm.insns[x].kind == "other"][3:6]
    mutant = d
    for o, imm in zip(slots, S.CHIP_CONTROL_IMMEDIATES):
        mutant = put(mutant, o, bytes.fromhex(imm))
    rep = locate_report(resum(mutant))
    assert rep["group:chip"].code is RC.ROUTE_DISAGREE


def test_queue_retry_second_route_disagrees_with_an_extra_limit_argument():
    d, sm, cm = mapped(STOCK)
    lim = sm.queue_retry_limits
    fn = cm.enclosing(lim[2])
    o = next(x for x in sorted(cm.functions[fn]) if not any(lo <= x <= lo + 1 for lo in lim)
             and cm.insns[x].length == 2 and thumb.bl_target(d, x + 2) is not None)
    mutant = resum(put(d, o, bytes([d[lim[1]], 0x20])))       # movs r0,#<limit>; bl ...
    rep = locate_report(mutant)
    assert rep["group:rate"].code is RC.ROUTE_DISAGREE and rep["group:rate"].detail["role"] == "queue_retry"


def test_maintenance_second_route_disagrees_with_a_second_period_literal():
    d, sm, cm = mapped(STOCK)
    mfn, lit = sm.symbols["maintenance_fn"], sm.symbols["maintenance_literal"]
    other = next(r[1] for o in sorted(cm.functions[mfn]) if (r := thumb.ldr_literal(d, o)) and r[1] != lit
                 and cm.literal_users[r[1]] == (o,))
    mutant = resum(put(d, other, d[lit:lit + 4]))
    rep = locate_report(mutant)
    assert rep["group:rate"].code is RC.ROUTE_DISAGREE


def test_conn_param_second_route_disagrees_when_the_tail_has_another_slot():
    d, sm, cm = mapped(STOCK)
    slot = sm.symbols["conn_param_call"]
    mutant = resum(put(d, slot + 4, thumb.NOP2))          # movs r0,#1; strb r0,[r4,#2] -> nop; nop
    rep = locate_report(mutant)
    assert rep["group:rate"].code is RC.ROUTE_DISAGREE and rep["group:rate"].detail["role"] == "conn_param_call"


def test_service_database_second_route_disagrees_with_the_add_argument():
    d, sm, cm = mapped(STOCK)
    fee7 = next(s for s in sm.services if s.kind == "FEE7")
    word = next(r[1] for o in sorted(cm.functions[fee7.add_fn]) if (r := thumb.ldr_literal(d, o))
                and fee7.database <= (r[2] & ~1) - sm.bias < fee7.database + 0x200)
    mutant = resum(put(d, word, (thumb.u32(d, word) + 4).to_bytes(4, "little")))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code is RC.PROTECT_UNLOCATED and exc.value.detail["cause"] == RC.ROUTE_DISAGREE.value


def test_every_patch_site_has_two_distinct_named_routes():
    """Updated by signature-soundness-r2-tautological-second-routes: raw_start,
    x48_beq and x48_region had a "second route" derived from the same evidence
    that could never disagree; they are now DECLARED single-route (see
    test_fwadapter_review_r2) and E5 is claimed only for the roles below."""
    from whip.fwadapter.locate import SINGLE_ROUTE_ROLES
    for name in (STOCK, HZ25, RT12):
        sm = mapped(name)[1]
        for role in ("conn_param_call", "maintenance_literal", "queue_retry", "raw_timer_imm",
                     "sensor_enable", "idle_site", "chip_control", "disc_hook",
                     "fee7_db", "dfu_timer_imm", "lease_body"):
            routes = sm.sites[role].routes
            assert len({n for n, _ in routes}) >= 2 and all(o == sm.sites[role].offset for _, o in routes), role
        for role in ("raw_start", "x48_beq", "x48_region"):
            assert role in SINGLE_ROUTE_ROLES and len(sm.sites[role].routes) == 1, role


# -------------------------------- test-quality-r1-unknown-image-guards ----
def test_low_margin_decoy_refuses():
    d, sm, cm = mapped(STOCK)
    sel = sm.symbols["chip_selector"]
    blob = bytearray(d[sel:sel + 14])
    blob[-1] ^= 0x01                                     # a near-copy one byte off
    mutant = resum(put(d, sm.symbols["x48_start"], bytes(blob)))
    rep = locate_report(mutant)
    assert rep["group:accel"].code is RC.SIG_LOW_MARGIN


def test_a_site_with_one_route_refuses_route_disagree():
    d, sm, cm = mapped(STOCK)
    gfn = cm.enclosing(sm.symbols["legacy_gate"])
    call = next(o for o in cm.callers(sm.symbols["rx_prelude"]) if gfn in cm.owners(o))
    mutant = resum(put(d, call, thumb.encode_bl(call, sm.symbols["timer_create"])))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    # signature-soundness-r2: the prelude-caller condition is a CONSTRAINT of
    # the (declared single-route) legacy gate, no longer a pseudo-route.
    assert exc.value.code is RC.PROTECT_UNLOCATED and exc.value.detail["cause"] == RC.CONSTRAINT.value
    assert exc.value.detail["role"] == "legacy_gate"


def test_a_second_edge_into_the_x48_region_refuses_constraint_8():
    d, sm, cm = mapped(STOCK)
    busy = {sm.symbols[k] for k in ("a1_handler", "maintenance_fn", "cd_handler", "producer")}
    src = next(o for o in cm.callers(sm.symbols["timer_create"]) if not set(cm.owners(o)) & busy
               and not set(cm.owners(o)) & set(sm.dfu_closure) and cm.enclosing(o) != cm.enclosing(
                   sm.symbols["conn_param_call"]))
    mutant = resum(put(d, src, thumb.encode_bl(src, sm.symbols["x48_start"] + 4)))
    rep = locate_report(mutant)
    assert rep["group:accel"].code is RC.CONSTRAINT and rep["group:accel"].detail["constraint"] == 8


def test_helper_larger_than_its_host_refuses_capacity(monkeypatch):
    from whip.fwadapter.recipes import stk_core
    real = stk_core.host_region
    monkeypatch.setattr(stk_core, "host_region", lambda ctx: (lambda lo, hi, role: (lo, lo + 16, role))(*real(ctx)))
    with pytest.raises(Refusal) as exc:
        fa.plan(image(HZ25), recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code is RC.HELPER_CAPACITY


# ------------------------------------------------- revoked payloads ----
def test_every_revoked_image_payload_is_denied_under_any_wrapper():
    """safety-gates-r1-01 / test-quality-r1: the RT02CR unified V1 payload was
    missing from the payload deny-list. Each revoked file present is HASHED
    ONLY (never parsed, rewrapped or written)."""
    led = registry.Ledger.load_default()
    seen = 0
    for path in sorted(FW.glob("*.bin")):
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() in REVOKED_SHA256:
            seen += 1
            payload = hashlib.sha256(data[PAYLOAD_START:]).hexdigest()
            assert payload in registry.REVOKED_PAYLOAD_SHA256 and led.is_denied(payload), path.name
            assert mutation.revoked(bytes(0x10) + data[0x10:]), path.name    # another wrapper string
    assert seen == 4


def test_flash_preflight_refuses_the_revoked_rt02cr_unified_v1():
    """safety-gates-r1-09 (pre-existing): the Python flash path accepted the
    revoked image as pinned. Preflight now refuses it (no radio involved)."""
    from whip import flashing, fwimage
    path = FW / "rt02cr-25hz-health-default-gesture-v1-experimental.bin"
    if not path.exists():
        pytest.skip("revoked artifact absent")
    assert "b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4" in flashing.REVOKED_IMAGE_REASONS
    with pytest.raises(flashing.FlashAborted, match="revoked"):
        flashing.preflight(fwimage.inspect(path), {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                                   "id": "x"}, allow_unpinned=False, progress=None)


def test_partition_reconstruct_denies_a_revoked_payload_under_a_ring_wrapper(monkeypatch):
    """A dump of a ring holding a revoked payload, rewrapped with the ring's DIS
    string, has a new file hash; the payload hash still refuses."""
    from whip.fwadapter import partition as part
    d = image(HZ25)
    payload = hashlib.sha256(d[PAYLOAD_START:]).hexdigest()
    dump = fr.partition_session(fr.FakeRing(fr.container_memory(d), dis=fr.D507)).result
    auth = part.authenticate(dump)
    monkeypatch.setattr(registry, "REVOKED_PAYLOAD_SHA256", registry.REVOKED_PAYLOAD_SHA256 | {payload})
    with pytest.raises(Refusal) as exc:
        part.reconstruct(auth, firmware_string="RT02CR_3.12.92_260428", hardware_string="RT02CR_V3.1")
    assert exc.value.code is RC.DENY_REVOKED


# ------------------------------------------------- mutation coverage ----
def test_every_static_proof_has_a_killed_mutant_and_the_build_requires_it(monkeypatch):
    """test-quality-r1-untested-static-proofs: seven static proofs had no failing
    case anywhere; each now has a mutant it alone must kill, and the build
    refuses PROOF_WEAK when an applicable proof has none."""
    pi = _proof_input(HZ25)
    rows, ok = mutation.run(pi, emu_available=False)
    assert ok and set(proofs_static.STATIC_PROOFS) <= mutation.covered(rows)
    for pid in ("P-DIFF", "P-DFU", "P-CLOSURE", "P-RAM-NEUTRAL", "P-RELOCATE", "P-CONTAINER", "P-ROLLBACK"):
        weak = dict(proofs_static.PROOFS)
        weak[pid] = lambda _pi, pid=pid: ProofResult(pid, True, {}, "weakened")
        monkeypatch.setattr(proofs_static, "PROOFS", weak)
        with pytest.raises(Refusal) as exc:
            fa.build(pi.plan, emu=fake_runner, determinism=False)
        assert exc.value.code is RC.PROOF_WEAK, pid
        monkeypatch.undo()


def test_p_diff_alone_catches_an_unplanned_byte_in_unprotected_code():
    pi = _proof_input(HZ25)
    sm, cm = pi.plan.sitemap, pi.base_cm
    planned = {o for e in pi.plan.edits for o in range(e.offset, e.offset + len(e.new))}
    protected = {o for lo, hi, _ in sm.protected for o in range(lo, hi)}
    o = next(x for x in sorted(cm.insns) if x not in planned and x not in protected and x > 0x1000)
    bad = put(pi.image, o, bytes([pi.image[o] ^ 1]))
    results = {r.id: r.passed for r in proofs_static.run(dataclasses.replace(pi, image=bad))}
    assert results["P-DIFF"] is False and results["P-PROTECT"] is True


def test_e_cd_fails_when_the_cd_handler_op1_path_changes():
    """test-quality-r1: E-CD had no failing case. A CD-handler change in the
    output (its op-1 compare) must fail it."""
    from whip.fwadapter.contracts import EmuContext
    from whip.fwadapter.emu import cdread, harness
    p = fa.plan(image(HZ25), recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    out = fa.materialise(p)
    pi = pipeline._proof_input(p, out, ledger=registry.Ledger.load_default(), rollback=None, ring=None)
    ctx = EmuContext("stk_core", p.sitemap.layout, p.base, out, p.sitemap, dict(p.helper_exports), (),
                     pi.fingerprint)
    cm = harness.code_map(p.base)
    assert cdread.prove(ctx, cm).passed
    cd = p.sitemap.symbols["cd_handler"]
    op1 = cd + S.ANCHORS["cd_handler"].text.replace(" ", "").index("0129") // 2
    bad = put(out, op1, bytes.fromhex("0229"))           # cmp r1,#1 -> cmp r1,#2
    assert not cdread.prove(dataclasses.replace(ctx, output=bad), cm).passed


def test_disc_hook_second_route_disagrees_with_a_second_cleanup_copy():
    d, sm, cm = mapped(STOCK)
    sig = sigdsl.compile(S.CALLEE_SIGNATURES["disc_cleanup"])
    cleanup = sm.symbols["disc_cleanup"]
    dst = sm.symbols["x48_start"] + 0x10
    mutant = resum(put(d, dst, d[cleanup:cleanup + len(sig)]))
    assert len(sigdsl.search(mutant, sig)) == 2
    rep = locate_report(mutant)
    assert rep["group:disconnect"].code is RC.ROUTE_DISAGREE and rep["group:disconnect"].detail["role"] == "disc_hook"


def test_dfu_timer_second_route_disagrees_with_a_second_period_in_the_closure():
    d, sm, cm = mapped(STOCK)
    imm = sm.symbols["dfu_timer_imm"]
    shape = sigdsl.compile(S.SHAPES["dfu_timer_period"])
    fn = next(f for f in sm.dfu_closure if f != sm.symbols["dfu_timer_fn"] and f != sm.symbols["rx_prelude"]
              and cm.spans(f)[0][1] - cm.spans(f)[0][0] >= 24)
    lo, _ = cm.spans(fn)[0]
    mutant = resum(put(d, lo + 4, d[imm:imm + len(shape)]))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code is RC.PROTECT_UNLOCATED and exc.value.detail["cause"] == RC.ROUTE_DISAGREE.value
    assert exc.value.detail["role"] == "dfu_timer_imm"
