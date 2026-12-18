"""Regressions for the second review round (r2) of the unified firmware adapter.

Each test builds the reviewer's failing input IN MEMORY from an archived image
(the named bytes changed, then only the outer body sum recomputed so the vendor
header form is kept) or drives the named entry point with it, and asserts the
typed refusal or failed proof the fix adds. Before the fixes every one of these
inputs was accepted. Offsets are derived from the located SiteMap, the CodeMap
or a helper template, never typed in. Nothing here writes outside ``tmp_path``,
talks to a ring or flashes anything; device sessions are SIMULATED by
``tests/fwadapter_fake_ring.py``.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import (
    acquire, codemap, container, helpers, mutation, onboard, partition as part, paths, proofs_static, thumb,
)
from whip.fwadapter import contracts
from whip.fwadapter import registry
from whip.fwadapter.contracts import EmuContext, ProofResult, ReadResult, Refusal, RefusalCode as RC, RingIdentity
from whip.fwadapter.emu import a1 as a1_mod
from whip.fwadapter.emu import hooks, startup
from whip.fwadapter.emu.harness import EmuFault, Machine
from whip.fwadapter.locate import SINGLE_ROUTE_ROLES, _Ctx, _run, locate_report
from whip.fwadapter.plan import Edit, check_edits
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
NONE = fa.VersionStamp.none()
DATED = fa.VersionStamp(date="261216")
pipeline = __import__("whip.fwadapter.pipeline", fromlist=["x"])
STOCK, HZ25, RT12 = "rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin"
NOP = thumb.NOP


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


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


@lru_cache(maxsize=None)
def x48(name: str):
    """(plan, output) of stk_core x48-branch on an archived image."""
    p = fa.plan(image(name), recipe="stk_core", placement="x48-branch", assume_chip_id=0x23, stamp=NONE)
    return p, fa.materialise(p)


def proof_input(name: str, image_override: bytes | None = None):
    p, out = x48(name)
    return pipeline._proof_input(p, image_override or out, ledger=Ledger.load_default(), rollback=None, ring=None)


def ctx_for(name: str, output: bytes) -> EmuContext:
    p, _ = x48(name)
    return EmuContext("stk_core", p.sitemap.layout, image(name), output, p.sitemap, dict(p.helper_exports),
                      tuple(s.kind for s in p.sitemap.services), None)


def fake_runner(ctx):
    from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS
    return tuple(ProofResult(i, True, {"fake": True}, "test-only") for i in (ctx.required or REQUIRED_EMU_PROOFS[ctx.recipe]))


# ====================================== thumb-correctness-r2-01 / x48 host data reads ====
def _pool_inside_host(name: str) -> tuple[bytes, int, int]:
    """Reviewer's Keil-style input: ``b`` over a 4-aligned pool inside the dead
    0x48 branch, holding the value a live selector ``ldr`` loads; that ``ldr``
    retargeted to the pool. Behaviour of the base is unchanged."""
    d, sm, cm = mapped(name)
    lo, hi = sm.symbols["x48_start"], sm.symbols["x48_end"]
    pool = lo + 4 + ((-(lo + 4)) % 4)
    sel_fn = cm.enclosing(sm.symbols["chip_selector"])
    user = next(o for o in sorted(cm.functions[sel_fn]) if cm.insns[o].kind == "ldr_lit" and not lo <= o < hi
                and 0 <= pool - ((o + 4) & ~3) <= 1020)
    value = thumb.ldr_literal(d, user)[2]
    out = put(d, lo, thumb.encode_b(lo, pool + 4))
    out = put(out, pool, value.to_bytes(4, "little"))
    h = (thumb.hw(d, user) & 0xFF00) | ((pool - ((user + 4) & ~3)) // 4)
    out = put(out, user, h.to_bytes(2, "little"))
    assert thumb.ldr_literal(out, user)[1:] == (pool, value)
    return resum(out), user, pool


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_live_literal_read_inside_the_x48_host_refuses_constraint_8(name):
    mutant, user, pool = _pool_inside_host(name)
    rep = locate_report(mutant)
    ref = rep["group:accel"]
    assert ref.code is RC.CONSTRAINT and ref.detail["constraint"] == 8
    assert ref.detail["reason"] == "live code reads data inside the region"
    assert (hex(user), "ldr_lit", hex(pool)) in [tuple(r) for r in ref.detail["reads"]]
    with pytest.raises(Refusal):
        fa.plan(mutant, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)


def test_adr_into_the_x48_host_refuses_constraint_8():
    d, sm, cm = mapped(HZ25)
    lo = sm.symbols["x48_start"]
    busy = {cm.enclosing(sm.symbols[k]) for k in ("chip_selector", "accel_wake", "idle_site")}
    user = max(o for o, i in cm.insns.items() if i.kind == "ldr_lit" and o < lo
               and not busy & set(cm.owners(o)) and 0 <= lo - ((o + 4) & ~3) <= 1020)
    reg = thumb.ldr_literal(d, user)[0]
    adr = (0xA000 | (reg << 8) | ((lo + ((-lo) % 4) - ((user + 4) & ~3)) // 4)).to_bytes(2, "little")
    rep = locate_report(resum(put(d, user, adr)))
    assert rep["group:accel"].code is RC.CONSTRAINT and "reads" in rep["group:accel"].detail


def test_p7_refuses_a_helper_over_a_live_literal():
    mutant, user, pool = _pool_inside_host(STOCK)
    d, sm, _ = mapped(STOCK)
    cm = _Ctx(mutant).cm
    p, out = x48(STOCK)
    e = next(e for e in p.edits if e.kind == "helper")
    edit = Edit(e.offset, mutant[e.offset:e.offset + len(e.new)], e.new, "helper", e.role, e.reason)
    with pytest.raises(Refusal) as exc:
        check_edits(mutant, sm, [edit], cm=cm)
    assert exc.value.code is RC.EDIT_BOUNDARY and "reads data inside it" in exc.value.detail["reason"]


def test_p_closure_refuses_an_output_ldr_retargeted_into_the_host():
    pi = proof_input(STOCK)
    assert proofs_static.p_closure(pi).passed
    lo, hi = pi.host
    user, word, mutant = mutation._ldr_into(pi.image, pi.base_cm, lo, hi, set())
    res = proofs_static.p_closure(dataclasses.replace(pi, image=mutant))
    assert not res.passed and "live data reads into host" in proofs_static.clauses(res)


# ============================================== thumb-correctness-r2-02 RAM code ====
@pytest.mark.parametrize("name", [STOCK, HZ25, RT12])
def test_ram_executed_bls_are_edges_of_the_codemap(name):
    """Before: CodeMap.callers() of the STK8321 ISR handler (called only from
    RAM-executed code) was empty and inbound_edges() had no entry for it."""
    d, sm, cm = mapped(name)
    assert cm.ram_code is not None and cm.ram_bl_callers
    isr = next(t for t, srcs in cm.ram_bl_callers.items() if cm.is_evidenced_entry(t))
    assert any(k == "ram" for _, k in cm.inbound_edges()[isr])
    t = container.parse(d).tail
    assert all(t.ram_image_src <= s < t.ram_image_src + t.ram_image_len for s in cm.ram_callers(isr))


def _retarget_ram_bl(name: str, target: int) -> bytes:
    d, sm, cm = mapped(name)
    t = container.parse(d).tail
    src = sorted(s for srcs in cm.ram_bl_callers.values() for s in srcs)[0]
    run = t.ram_image_dst + (src - t.ram_image_src)
    disp = (target + sm.bias) - (run + 4)
    blob = thumb.encode_bl(0, disp + 4)
    return resum(put(d, src, blob))


def test_ram_bl_into_the_x48_region_refuses_constraint_8():
    d, sm, cm = mapped(STOCK)
    target = next(o for o in sorted(cm.insns) if sm.symbols["x48_start"] + 8 <= o < sm.symbols["x48_end"])
    rep = locate_report(_retarget_ram_bl(STOCK, target))
    assert rep["group:accel"].code is RC.CONSTRAINT
    assert rep["group:accel"].detail["reason"] == "RAM-executed BL into the region"


def test_ram_bl_into_a_hook_window_interior_is_an_interior_edge_and_refuses():
    from whip.fwadapter.plan import interior_edges
    d, sm, cm = mapped(HZ25)
    se = sm.symbols["sensor_enable"]
    mutant = _retarget_ram_bl(HZ25, se + 2)
    assert any(k == "ram" for _, _, k in interior_edges(_Ctx(mutant).cm, se, 6))
    assert not interior_edges(cm, se, 6)
    with pytest.raises(Refusal) as exc:           # the locator already sees a second function in the window
        fa.plan(mutant, recipe="stk_core", assume_chip_id=0x23, stamp=NONE)
    assert exc.value.code in (RC.EDIT_BOUNDARY, RC.ROUTE_DISAGREE, RC.CONSTRAINT)


def test_ram_caller_of_a_uniqueness_subject_refuses():
    d, sm, cm = mapped(STOCK)
    rep = locate_report(_retarget_ram_bl(STOCK, sm.symbols["disc_cleanup"]))
    assert rep["group:disconnect"].code is RC.CONSTRAINT and rep["group:disconnect"].detail["ram_callers"]


# =============================================== thumb-correctness-r2-03 ISA/alignment ====
def _template_doc(name: str) -> dict:
    return json.loads((helpers.TEMPLATE_DIR / f"{name}.json").read_text())


def test_template_with_an_armv7m_encoding_is_refused_at_load():
    """The reviewer's template: disconnect_cleanup's ``mov r0,r4; adds r0,#0x10``
    (template B +0xa4) replaced by ``add.w r0,r4,#0x10``: same result, UNDEFINED
    on Cortex-M0+. Every proof passed with it."""
    doc = _template_doc("stk_gesture_b")
    code = bytearray(bytes.fromhex(doc["code"]))
    assert code[0xA4:0xA8] == bytes.fromhex("20461030")
    code[0xA4:0xA8] = bytes.fromhex("04f11000")
    doc["code"] = bytes(code).hex()
    with pytest.raises(ValueError, match="non-ARMv6-M"):
        helpers._from_doc(doc)
    for enc in ("08b1", "d1f80400", "4ff00100"):
        assert thumb.isa_problems(bytes.fromhex(enc)), enc


def test_p_bl_targets_refuses_an_armv7m_encoding_in_planned_code():
    pi = proof_input(STOCK)
    assert proofs_static.p_bl_targets(pi).passed
    lo = pi.host[0] + 0xA4
    res = proofs_static.p_bl_targets(dataclasses.replace(pi, image=put(pi.image, lo, bytes.fromhex("04f11000"))))
    assert not res.passed and "isa" in proofs_static.clauses(res)


def test_emulator_faults_on_an_executed_armv7m_encoding():
    p, out = x48(STOCK)
    mutant = put(out, p.facts["host"][0] + 0xA4, bytes.fromhex("04f11000"))
    res = hooks.prove_disconnect(ctx_for(STOCK, mutant), _Ctx(image(STOCK)).cm)
    assert not res.passed and res.detail.get("fault") == "isa-not-armv6m"


@pytest.mark.parametrize("pattern,size", [(0x6808, 4), (0x8808, 2)])     # ldr r0,[r1] / ldrh r0,[r1]
def test_emulator_faults_on_an_unaligned_access(pattern, size):
    d, sm, cm = mapped(STOCK)
    o = next(x for x in sorted(cm.insns) if thumb.hw(d, x) == pattern and cm.is_insn(x + 2))
    m = Machine(d)
    with pytest.raises(EmuFault) as exc:
        m.run(o, regs={"r1": 0x200001}, stop_at=o + 2)
    assert exc.value.reason == "unaligned-access" and exc.value.detail["size"] == size
    m.run(o, regs={"r1": 0x200000}, stop_at=o + 2)          # aligned: runs


# =================================================== boot-services-r2-01 boot call ====
@pytest.mark.parametrize("name", [HZ25, STOCK, RT12])
def test_nop_of_the_boot_call_into_setup_is_refused(name):
    d, sm, cm = mapped(name)
    call = cm.callers(sm.symbols["service_setup"])[0]
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [Edit(call, d[call:call + 4], thumb.NOP2, "nop", "mutant", "boot call")], cm=cm)
    assert exc.value.code is RC.EDIT_PROTECTED
    reasons = {r for _, _, r in exc.value.detail["protected"]}
    assert "main(): boot call into service setup" in reasons
    if name != RT12:
        pi = proof_input(name)
        bad = dataclasses.replace(pi, image=put(pi.image, call, thumb.NOP2))
        res = proofs_static.p_svc_static(bad)
        assert not res.passed and "boot" in proofs_static.clauses(res)
        assert not proofs_static.p_protect(bad).passed


def test_boot_chain_reaches_main_from_the_entry_vector():
    for name in (STOCK, HZ25, RT12):
        c = _run(image(name))
        boot = c.extra["boot"]
        assert boot["chain"][0] == c.symbols["entry"] and boot["chain"][-1] == boot["main"]
        assert c.symbols["service_setup"] in boot["init_callees"]


# ========================================== boot-services-r2-02 DFU state machine ====
@pytest.mark.parametrize("name", [HZ25, STOCK, RT12])
def test_dfu_init_type_check_edit_is_refused(name):
    """The reviewer's mutant: the INIT handler's ``cmp r1,#4`` (init type 4)
    changed to ``cmp r1,#5``. check_edits, P-PROTECT, P-DFU and E-STARTUP all
    accepted it."""
    d, sm, cm = mapped(name)
    init = _run(d).extra["dfu_machine"]["init_handler"]
    o = next(x for x in sorted(cm.functions[init]) if thumb.hw(d, x) == 0x2904)
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [Edit(o, d[o:o + 2], bytes([0x05, 0x29]), "nop", "mutant", "init type")], cm=cm)
    assert exc.value.code is RC.EDIT_PROTECTED
    if name != RT12:
        pi = proof_input(name)
        bad = dataclasses.replace(pi, image=put(pi.image, o, bytes([0x05, 0x29])))
        assert not proofs_static.p_dfu(bad).passed and not proofs_static.p_protect(bad).passed


def test_dfu_closure_holds_the_handlers_reply_path_and_their_flash_tables():
    for name in (STOCK, HZ25, RT12):
        d, sm, cm = mapped(name)
        m = _run(d).extra["dfu_machine"]
        disp = m["dispatcher"]
        handlers = {t for _, t in cm.function_bls(disp) if t in cm.functions}
        assert m["init_handler"] in handlers and handlers <= set(sm.dfu_closure)
        for f in (m["reply_callback"], m["reply_setter"], m["reply_registrar"]):
            assert f in sm.dfu_closure
        assert any(r == "flash data read by the DFU closure" for _, _, r in sm.protected)


# ======================================= boot-services-r2-03 setup buffers/closure ====
def _client_table(name: str) -> int:
    d, sm, _ = mapped(name)
    tr = startup.trace(d, sm.symbols["service_setup"])
    op = next(o for o in tr.other_ops if o[1] == 0x3202)
    return op[3] - sm.bias


def test_swapped_client_callbacks_are_refused_and_fail_e_startup():
    d, sm, cm = mapped(HZ25)
    table = _client_table(HZ25)
    a, b = table + 12, table + 16                        # the reviewer's pair (0x200a0 / 0x200a4 on 25 Hz)
    swapped = d[b:b + 4] + d[a:a + 4]
    with pytest.raises(Refusal) as exc:
        check_edits(d, sm, [Edit(a, d[a:a + 8], swapped, "literal", "mutant", "swap")], cm=cm)
    assert exc.value.code is RC.EDIT_PROTECTED
    p, out = x48(HZ25)
    res = startup.prove(ctx_for(HZ25, put(out, a, swapped)))
    assert not res.passed
    assert any("gateway argument buffer changed" in str(x) for x in res.detail["problems"])
    assert startup.prove(ctx_for(HZ25, out)).passed


def test_setup_closure_is_protected():
    for name in (STOCK, HZ25, RT12):
        d, sm, cm = mapped(name)
        c = _run(d)
        assert len(c.extra["setup_closure"]) >= 24
        for f in c.extra["setup_closure"]:
            for lo, hi in cm.spans(f):
                assert all(any(a <= o < b for a, b, _ in sm.protected) for o in range(lo, hi)), (name, hex(f))


# ================================================= boot-services-r2-04 rate25 roles ====
def test_rate25_names_the_dfu_queue_and_the_delay_arguments():
    p = fa.plan(image(STOCK), recipe="rate25", assume_chip_id=0x23, stamp=NONE)
    roles = {e.role: e.reason for e in p.edits if e.role.startswith("queue_retry")}
    assert set(roles) == {"queue_retry_uart_limit", "queue_retry_uart_delay",
                          "queue_retry_dfu_limit", "queue_retry_dfu_delay"}
    assert "DFU-service" in roles["queue_retry_dfu_limit"] and "argument" in roles["queue_retry_uart_delay"]
    from whip.fwadapter.recipes import rate25
    assert rate25.DFU_QUEUE_NOTE in p.facts["notes"]
    assert rate25.closed_set_key("queue_retry_dfu_delay") == "queue_retry_delay"
    assert rate25.closed_set_key("queue_retry_uart_limit") == "queue_retry_limit"


# ======================================= signature-soundness-r2 already-patched =====
def test_unpatched_sensor_enable_variant_is_sig_missing_not_already_patched():
    d, sm, cm = mapped(STOCK)
    se = sm.symbols["sensor_enable"]
    assert d[se:se + 2] == bytes.fromhex("f8b5")
    rep = locate_report(resum(put(d, se, bytes.fromhex("f0b5"))))
    assert rep["group:optical"].code is RC.SIG_MISSING


def test_altered_vendor_cleanup_is_target_sig_not_already_patched():
    d, sm, cm = mapped(STOCK)
    cleanup = sm.symbols["disc_cleanup"]
    o = next(x for x in sorted(cm.functions[cleanup]) if thumb.hw(d, x) == 0x2001)       # movs r0,#1
    rep = locate_report(resum(put(d, o, bytes([0x02, 0x20]))))
    assert rep["group:disconnect"].code is RC.TARGET_SIG


def test_already_patched_does_not_mask_protect_unlocated():
    p, out = x48(HZ25)
    with pytest.raises(Refusal) as exc:
        fa.locate(out)
    assert exc.value.code is RC.ALREADY_PATCHED
    cd = fa.locate(image(HZ25)).symbols["cd_handler"]
    broken = container.refresh(put(out, cd + 2, bytes([out[cd + 2] ^ 0xFF])))
    with pytest.raises(Refusal) as exc:
        fa.locate(broken)
    assert exc.value.code is RC.PROTECT_UNLOCATED and exc.value.detail["group"] == "cd"
    assert exc.value.detail["patched_groups"]


# ================================== signature-soundness-r2 anchor masked-BL typing =====
def _first_bl(role: str) -> int:
    from whip.fwadapter import sigdsl, signatures as S
    sig = sigdsl.compile(S.ANCHORS[role].text)
    return next(i for i in range(0, len(sig) - 3, 2) if sig.mask[i:i + 4] == bytes.fromhex("00f800d0"))


def test_rx_prelude_bl_retargeted_outside_the_image_refuses():
    d, sm, cm = mapped(HZ25)
    o = sm.symbols["rx_prelude"] + _first_bl("rx_prelude")
    mutant = resum(put(d, o, thumb.encode_bl(o, len(d) + 0x2000)))
    with pytest.raises(Refusal) as exc:
        fa.locate(mutant)
    assert exc.value.code is RC.PROTECT_UNLOCATED and exc.value.detail["cause"] == RC.BAD_OPERAND.value


def test_idle_anchor_bl_into_the_middle_of_a_function_refuses():
    d, sm, cm = mapped(HZ25)
    hit = sm.symbols["idle_site"] - 2
    o = hit + _first_bl("idle")
    target = thumb.bl_target(d, o) + 4
    rep = locate_report(resum(put(d, o, thumb.encode_bl(o, target))))
    assert rep["group:accel"].code is RC.BAD_OPERAND


# ============================ signature-soundness-r2 tautological second routes =====
def test_single_route_roles_are_declared_and_others_keep_two_routes():
    for name in (STOCK, HZ25, RT12):
        sm = mapped(name)[1]
        for role, site in sm.sites.items():
            if role in SINGLE_ROUTE_ROLES:
                assert len(site.routes) == 1, role
            else:
                assert len({n for n, _ in site.routes}) >= 2, role


def test_e5_still_refuses_a_one_route_site_that_is_not_declared():
    from whip.fwadapter.locate import _check_constraints
    c = _run(image(HZ25))
    site = c.sites["idle_site"]
    c.sites["idle_site"] = dataclasses.replace(site, routes=site.routes[:1])
    with pytest.raises(Refusal) as exc:
        _check_constraints(c)
    assert exc.value.code is RC.ROUTE_DISAGREE and exc.value.detail["role"] == "idle_site"


# =========================================================== acquisition-safety-r2 =====
def _cli(argv, ring):
    from probe import fwadapter_acquire as cli
    return cli.main(argv, connector=fr.fake_connector(ring))


STOCK_RING = RingIdentity(fr.D507.address, fr.D507.name, "RT02CR_V3.1", "RT02CR_3.12.02_260824")
STOCK_GATES = ["--address", STOCK_RING.address, "--expected-name-suffix", "R02_D507",
               "--expected-hardware", "RT02CR_V3.1", "--expected-firmware", STOCK_RING.dis_firmware,
               "--confirmed-idle-clients", "--reply-timeout", "2", "--spacing", "0"]


@pytest.fixture(scope="module")
def stale_session(tmp_path_factory):
    """ONE simulated partition session whose stored SHA verifies under NEITHER scheme.

    Phase 2 (E3): stock 3.12.02 stores the vendor three-region SHA and now
    authenticates from one session, so the unauthenticated single session is
    the neither-scheme fixture of stock 3.12.02 (only its stored SHA inverted)."""
    out = tmp_path_factory.mktemp("acq") / "first"
    ring = fr.FakeRing(fr.partition_memory(fr.neither_scheme_partition(image(STOCK))), dis=STOCK_RING)
    assert _cli(["partition", *STOCK_GATES, "--out", str(out)], ring) == 4
    return out


def _copy(src: Path, dst: Path, **dump_overrides) -> Path:
    d = src / "UNAUTHENTICATED"
    dst.mkdir()
    for name in ("partition.bin", "transcript.jsonl"):
        (dst / name).write_bytes((d / name).read_bytes())
    record = json.loads((d / "dump.json").read_text())
    record.update(dump_overrides)
    (dst / "dump.json").write_text(json.dumps(record))
    return dst


def test_a_copied_session_naming_another_head_is_not_a_second_session(stale_session, tmp_path):
    """The reviewer's input: one session copied, dump.json naming heads[-1] of
    the same chain. load_dump accepted it and authenticate gave dual-read."""
    first = part.load_dump(stale_session)
    heads = acquire.verify_transcript((stale_session / "UNAUTHENTICATED" / "transcript.jsonl")
                                      .read_text().splitlines())
    copy = _copy(stale_session, tmp_path / "copy", transcript_sha256=heads[-1])
    with pytest.raises(Refusal) as exc:
        part.load_dump(copy)
    assert exc.value.code is RC.ACQ_UNAUTH and "right after partition_complete" in exc.value.detail["problem"]
    # Same genesis, distinct (hand-registered) heads: still one session.
    twin = dataclasses.replace(first, transcript_sha256=heads[-1])
    part.mark_session_verified(twin, genesis=part.session_genesis(first))
    with pytest.raises(Refusal) as exc:
        part.authenticate(first, twin)
    assert exc.value.code is RC.ACQ_UNAUTH and "ONE session" in exc.value.detail["problem"]


def test_a_dump_whose_ring_differs_from_the_transcript_is_refused(stale_session, tmp_path):
    other = dict(vars(STOCK_RING), address="SOME-OTHER-RING")
    copy = _copy(stale_session, tmp_path / "ring", ring=other)
    with pytest.raises(Refusal) as exc:
        part.load_dump(copy)
    assert exc.value.code is RC.ACQ_UNAUTH and "identity" in exc.value.detail["problem"]


def test_a_dump_whose_counts_differ_from_partition_complete_is_refused(stale_session, tmp_path):
    record = json.loads((stale_session / "UNAUTHENTICATED" / "dump.json").read_text())
    copy = _copy(stale_session, tmp_path / "quar", quarantined=record["quarantined"] + 1)
    with pytest.raises(Refusal) as exc:
        part.load_dump(copy)
    assert exc.value.code is RC.ACQ_UNAUTH


def test_dual_read_build_pins_a_rollback_its_bundle_writes():
    from whip.fwadapter.contracts import RollbackContainer
    base = image(STOCK)
    installed, normalised = onboard.rollback_from_container(base)
    rec = contracts.OnboardingRecord(state="PROPOSED", ring=STOCK_RING, identity=None, auth="dual-read",
                                     rollback_sha256={}, sitemap_digest=None, alignment=None, attestation=None,
                                     proposed_ledger_row=None, refusals=())
    session = onboard.Session(record=rec, container=normalised.data, installed=installed.data,
                              rollback=(installed, normalised))
    assert onboard.pinned_rollback(session) is installed
    assert isinstance(installed, RollbackContainer)
    pi = proof_input(STOCK)
    for variant, auth, ok in (("normalised", "dual-read", False), ("as-installed", "dual-read", True),
                              ("normalised", "header-sha256", True)):
        rb = {"variant": variant, "auth": auth, "payload_sha256": hashlib.sha256(base[0x450:]).hexdigest(),
              "sha256": "0" * 64}
        assert proofs_static.p_rollback(dataclasses.replace(pi, rollback=rb)).passed is ok, (variant, auth)


def test_a_hand_written_read_result_cannot_attest():
    base = image(HZ25)
    att, (plan, result) = fr.attested(base)
    assert acquire.result_verified(result)
    forged = ReadResult(plan_sha256=result.plan_sha256, replies=result.replies,
                        transcript_sha256=result.transcript_sha256, disconnect_confirmed=True)
    assert not acquire.result_verified(dataclasses.replace(forged, transcript_sha256="1" * 64))
    with pytest.raises(Refusal) as exc:
        fa.plan(base, attestation=att, attestation_evidence=(plan, dataclasses.replace(
            forged, transcript_sha256="1" * 64)), stamp=NONE)
    assert exc.value.code is RC.ATTESTATION_MISMATCH and "verified session" in exc.value.detail["reason"]


def test_load_read_result_binds_a_cli_session_and_refuses_edits(tmp_path):
    base = image(HZ25)
    ident = fa.identify(base)
    ring = RingIdentity(fr.D507.address, fr.D507.name, ident.hardware, ident.dis_firmware)
    from whip.fwadapter import attest
    plan = attest.plan_chip_id(ident, fa.locate(base), ring, header=base[0x50:0x450], data=base)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(acquire.read_plan_to_json(plan)))
    memory = fr.partition_memory(base[0x50:], {plan.reads[1][0]: b"\x23"})
    out = tmp_path / "rp"
    gates = ["--address", ring.address, "--expected-name-suffix", "R02_D507", "--expected-hardware",
             ring.dis_hardware, "--expected-firmware", ring.dis_firmware, "--confirmed-idle-clients",
             "--reply-timeout", "2", "--spacing", "0"]
    assert _cli(["read-plan", *gates, "--out", str(out), "--plan", str(path),
                 "--confirm-plan-sha256", plan.sha256()], fr.FakeRing(memory, dis=ring)) == 0
    result = acquire.load_read_result(out, plan)
    assert acquire.result_verified(result)
    assert attest.parse_chip_id(plan, result, identity=ident).chip_id == 0x23
    doc = json.loads((out / "result.json").read_text())
    for field, value in (("transcript_sha256", "0" * 64), ("replies", [doc["replies"][0]] * 4)):
        bad = tmp_path / f"bad-{field}"
        bad.mkdir()
        (bad / "transcript.jsonl").write_bytes((out / "transcript.jsonl").read_bytes())
        (bad / "result.json").write_text(json.dumps(dict(doc, **{field: value})))
        with pytest.raises(Refusal) as exc:
            acquire.load_read_result(bad, plan)
        assert exc.value.code is RC.ACQ_UNAUTH, field
    nothing = tmp_path / "no-transcript"
    nothing.mkdir()
    (nothing / "result.json").write_text(json.dumps(doc))
    with pytest.raises(Refusal):
        acquire.load_read_result(nothing, plan)


def test_rt02cr_batching_needs_its_own_opt_in(tmp_path):
    calls = []
    from probe import fwadapter_acquire as cli
    gates = list(STOCK_GATES)
    code = cli.main(["partition", *gates, "--out", str(tmp_path / "b"), "--batch-size", "8"],
                    connector=fr.fake_connector(fr.FakeRing({}), calls=calls))
    assert code == cli.EXIT_REFUSED and calls == [] and not (tmp_path / "b").exists()


def test_the_standin_rehearses_one_request_at_a_time():
    src = (ROOT / "probe" / "fwadapter_onboard.py").read_text()
    assert '"--batch-size", "8"' not in src and '"--batch-size", "1"' in src


# ======================================================== test-quality-r2 (E-*) =====
def _gesture_bad(name: str, rel: int, blob: bytes) -> list[str]:
    p, out = x48(name)
    mutant = put(out, p.facts["host"][0] + rel, blob)
    res = hooks.prove_gesture(ctx_for(name, mutant), _Ctx(image(name)).cm)
    assert not res.passed
    return res.detail["problems"]


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_e_gesture_rejects_an_idle_guard_keyed_to_the_wrong_link_state(name):
    p, out = x48(name)
    host = p.facts["host"][0]
    assert out[host + 0x30:host + 0x32] == bytes.fromhex("0228") and out[host + 0x34:host + 0x36] == bytes.fromhex("0020")
    assert any("idle guard connected mode 4" in x for x in _gesture_bad(name, 0x30, bytes.fromhex("0328")))
    assert any("idle guard connected mode 4" in x for x in _gesture_bad(name, 0x34, bytes.fromhex("0120")))


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_e_gesture_rejects_a_chip_run_in_mode_4(name):
    p, out = x48(name)
    assert out[p.facts["host"][0] + 0x6E:p.facts["host"][0] + 0x70] == bytes.fromhex("0020")
    assert any("chip RUN in mode 4" in x for x in _gesture_bad(name, 0x6E, bytes.fromhex("5a20")))


def test_a_weakened_e_gesture_check_fails_its_self_test(monkeypatch):
    real = hooks._gesture_problems

    def weakened(*a, **k):
        bad, cases, stop, run = real(*a, **k)
        return [b for b in bad if b[0] != "chip RUN in mode 4"], cases, stop, run

    monkeypatch.setattr(hooks, "_gesture_problems", weakened)
    p, out = x48(STOCK)
    res = hooks.prove_gesture(ctx_for(STOCK, out), _Ctx(image(STOCK)).cm)
    assert not res.passed and any("self-test" in x for x in res.detail["problems"])


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_e_a1_ordering_checks_catch_their_hook_defects(name):
    p, out = x48(name)
    sm = p.sitemap
    raw = sm.symbols["raw_start"]
    no_mode = put(out, raw, NOP * 2)                 # the hook's early ``movs r0,#4; strb``
    res = a1_mod.prove(ctx_for(name, no_mode))
    assert not res.passed and any(x[1] == "mode before accel_wake" for x in res.detail["problems"] if len(x) > 1)
    release = sm.symbols["arm04"] + 2
    assert thumb.bl_target(out, release) == sm.symbols["owner_release"]
    no_release = put(out, release, thumb.NOP2)
    res = a1_mod.prove(ctx_for(name, no_release))
    assert not res.passed
    assert any(x[1] == "owner_release(0xFFFF) must precede accel_wake" for x in res.detail["problems"] if len(x) > 1)
    assert a1_mod.prove(ctx_for(name, out)).passed


def test_a_weakened_e_a1_ordering_check_fails_its_self_test(monkeypatch):
    real = a1_mod.check
    monkeypatch.setattr(a1_mod, "check", lambda *a, **k: [b for b in real(*a, **k)
                                                          if not (len(b) > 1 and b[1] == "mode before accel_wake")])
    p, out = x48(STOCK)
    res = a1_mod.prove(ctx_for(STOCK, out))
    assert not res.passed and any("self-test" in str(x) for x in res.detail["problems"])


def test_e_a1_refusal_check_fires_on_a_charging_run():
    """Before: the A1 FF check compared two hex characters with four and could
    never fire; the emulated handler then produced no reply at all."""
    p, out = x48(STOCK)
    runs = a1_mod.drive(out, p.sitemap, charging=True)
    assert all(r["replies"] and r["replies"][0].startswith("a1ff") for r in runs)
    assert any(x[1] == "refused with A1 FF" for x in a1_mod.check(out, p.sitemap, "stk_core", runs))


def test_d8_replay_mutants_change_behaviour_independently_of_the_proof():
    p, out = x48(STOCK)
    cm = _Ctx(image(STOCK)).cm
    mutants = hooks.replay_mutants(image(STOCK), out, p.sitemap, dict(p.helper_exports))
    assert mutants
    for label, family, mutant in mutants:
        _, bad, _ = hooks.hook_equivalence(image(STOCK), mutant, p.sitemap, cm, families=(family,))
        assert bad, label


# ==================================================== test-quality-r2 (mutation) =====
def test_d7_is_consistent_and_killed_only_by_the_closed_set_rule(monkeypatch):
    pi = proof_input(STOCK)
    rows, ok = mutation.run(pi, emu_available=False)
    d7 = [r for r in rows if r["id"] == "D7"]
    assert len(d7) == 4 and all(r["killed"] is True for r in d7)
    from whip.fwadapter.recipes import rate25
    widened = {k: set(v) | set(mutation.TYPED_PROBE_VALUES.values()) for k, v in rate25.CLOSED_SETS.items()}
    widened["maintenance_literal"].add(1)
    monkeypatch.setattr(rate25, "CLOSED_SETS", widened)
    monkeypatch.setattr(proofs_static, "CLOSED_SETS", {k: widened[k] for k in ("raw_timer_imm", "maintenance_literal")})
    rows, ok = mutation.run(pi, emu_available=False)
    assert not ok and all(r["killed"] is False for r in rows if r["id"] == "D7")


def test_clause_mutants_are_killed_by_their_clause_and_a_weakened_clause_is_a_gap(monkeypatch):
    pi = proof_input(STOCK)
    rows, ok = mutation.run(pi, emu_available=False)
    assert ok and mutation.clause_gaps(pi, rows) == []
    assert {("P-BL-TARGETS", "stray"), ("P-CLOSURE", "pointer words into host"),
            ("P-CLOSURE", "live data reads into host"), ("P-SVC-STATIC", "boot"),
            ("P-BL-TARGETS", "isa"), ("P-DIFF", "flags")} <= mutation.covered_clauses(rows)
    real = proofs_static.p_bl_targets

    def no_stray(p_):
        res = real(p_)
        bad = [b for b in res.detail["problems"] if b[0] != "stray"]
        return ProofResult("P-BL-TARGETS", not bad, {**res.detail, "problems": bad,
                                                    "clauses": [c for c in res.detail["clauses"] if c != "stray"]},
                           "weakened (test)")

    monkeypatch.setitem(proofs_static.PROOFS, "P-BL-TARGETS", no_stray)
    rows, _ = mutation.run(pi, emu_available=False)
    assert ("P-BL-TARGETS", "stray") in mutation.clause_gaps(pi, rows)


# ============================================================ safety-gates-r2 =====
def test_emit_refuses_a_re_finalised_manifest(tmp_path, monkeypatch):
    """The reviewer's input: a fake-runner, assumed-chip build whose manifest
    fields were edited and re-finalised passed every emit check."""
    from whip.fwadapter import manifest as manifest_mod
    base = image(HZ25)
    r = fa.build(fa.plan(base, recipe="stk_core", assume_chip_id=0x23, stamp=DATED), emu=fake_runner,
                 determinism=False)
    man = dict(r.manifest)
    man.update(tier="OFFLINE_PROVEN", tier_reasons=[], facts=dict(man["facts"], chip_id_source="attested"),
               proofs=dict(man["proofs"], emu_runner=pipeline.DEFAULT_RUNNER))
    forged = dataclasses.replace(r, manifest=manifest_mod.finalise(man), tier="OFFLINE_PROVEN")
    assert manifest_mod.verify(forged.manifest) == []
    with pytest.raises(Refusal) as exc:
        fa.emit(forged, tmp_path / "forged")
    assert exc.value.code is RC.IMAGE_UNREGISTERED and not (tmp_path / "forged").exists()
    assert any("not issued by build()" in x for x in exc.value.detail["manifest"])


def test_path_guard_resolves_a_symlink_before_dotdot(tmp_path):
    repo = tmp_path / "fakerepo"
    (repo / "firmware" / "research").mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(repo / "firmware" / "research", elsewhere / "lnk")
    sneaky = elsewhere / "lnk" / ".." / "NEW_ADAPTER_OUT"
    assert paths.forbidden_root(sneaky, repo_root=repo) == "firmware"
    assert paths.resolved(sneaky) == (repo / "firmware" / "NEW_ADAPTER_OUT").resolve()


def test_onboarding_cli_and_locator_refuse_a_denied_image(monkeypatch, capsys):
    data = image(HZ25)
    sha = hashlib.sha256(data).hexdigest()
    monkeypatch.setattr(contracts, "REVOKED_SHA256", frozenset(contracts.REVOKED_SHA256) | {sha})
    from probe import fwadapter_onboard as cli
    for sub in (["locate"], ["compare"]):
        assert cli.main([*sub, str(FW / HZ25)]) == 2, sub
    with pytest.raises(Refusal) as exc:
        fa.locate(data)
    assert exc.value.code is RC.DENY_REVOKED
    with pytest.raises(Refusal):
        locate_report(data)


@pytest.mark.parametrize("release", ["1.00.03_", "1.00.04_", "1.00.05_"])
def test_a_stamp_cannot_take_a_revoked_rt12col_identity(release):
    with pytest.raises(Refusal) as exc:
        fa.plan(image(RT12), recipe="rate25", assume_chip_id=0x44,
                stamp=fa.VersionStamp(date="260927", release=release))
    assert exc.value.code is RC.STAMP_UNDECIDED and "reserved" in exc.value.detail["reason"]


def test_acquisition_does_not_write_a_revoked_payload(tmp_path, monkeypatch):
    payload = bytes((i * 7 + 3) & 0xFF for i in range(300))
    partition_bytes = fr.synthetic_partition(payload)
    monkeypatch.setattr(registry, "REVOKED_PAYLOAD_SHA256",
                        registry.REVOKED_PAYLOAD_SHA256 | {hashlib.sha256(payload).hexdigest()})
    from probe import fwadapter_acquire as cli
    out = tmp_path / "acq"
    gates = ["--address", fr.D507.address, "--expected-name-suffix", "R02_D507", "--expected-hardware",
             "RT02CR_V3.1", "--expected-firmware", fr.D507.dis_firmware, "--accept-unread-cd-handler",
             fr.D507.dis_firmware, "--confirmed-idle-clients", "--reply-timeout", "2", "--spacing", "0"]
    code = cli.main(["partition", *gates, "--out", str(out)],
                    connector=fr.fake_connector(fr.FakeRing(fr.partition_memory(partition_bytes))))
    assert code == cli.EXIT_REFUSED
    files = {p.name for p in out.rglob("*") if p.is_file()}
    assert "partition.bin" not in files and "dump.json" not in files and "transcript.jsonl" in files
    report = json.loads((out / "report.json").read_text())
    assert report["partition"]["status"] == "revoked-payload"


def test_flags_word_change_beyond_not_ready_fails_p_diff_and_p_container():
    pi = proof_input(HZ25)
    assert proofs_static.p_diff(pi).passed
    f = container.FLAGS_OFFSET
    flipped = container.refresh(put(pi.image, f, (int.from_bytes(pi.image[f:f + 2], "little") ^ 0x0800)
                                    .to_bytes(2, "little")))
    bad = dataclasses.replace(pi, image=flipped)
    res = proofs_static.p_diff(bad)
    assert not res.passed and "flags" in proofs_static.clauses(res)
    assert not proofs_static.p_container(bad).passed


def test_materialise_rechecks_the_plan_and_denies_outputs(monkeypatch):
    base = image(HZ25)
    p = fa.plan(base, recipe="rate25", assume_chip_id=0x23, stamp=DATED, ledger=Ledger.load_default())
    uart = next(s for s in p.sitemap.services if s.kind == "UART")
    forged = dataclasses.replace(p, edits=p.edits + (Edit(uart.call_site, base[uart.call_site:uart.call_site + 4],
                                                          bytes.fromhex("ff2000bf"), "retire_call", "fee7_call",
                                                          "forged"),))
    with pytest.raises(Refusal) as exc:
        fa.materialise(forged)
    assert exc.value.code is RC.EDIT_PROTECTED
    other = dataclasses.replace(p, sitemap=fa.locate(image(STOCK)))
    with pytest.raises(Refusal) as exc:
        fa.materialise(other)
    assert exc.value.code is RC.LOCATE_REGRESSION
    out_sha = hashlib.sha256(fa.materialise(p)).hexdigest()
    monkeypatch.setattr(contracts, "REVOKED_SHA256", frozenset(contracts.REVOKED_SHA256) | {out_sha})
    with pytest.raises(Refusal) as exc:
        fa.materialise(p)
    assert exc.value.code is RC.DENY_REVOKED


def test_optical_off_v1_is_not_labelled_one_halfword():
    row = Ledger.load_default().row("rt02cr/optical-off-v1")
    assert "one-halfword optical-off" not in row["label"] and "47 payload bytes" in row["label"]
