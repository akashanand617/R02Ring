"""Regressions for the third review round (r3) of the unified firmware adapter.

Each test builds the reviewer's input IN MEMORY from an archived image (bytes
changed, container refreshed or only the body sum recomputed) or drives the
named entry point, and asserts the typed refusal or failed proof the fix adds.
Before the fixes every one of these inputs was accepted (or, for the test-
quality findings, a weakened check went unnoticed). Nothing here writes
outside ``tmp_path``, talks to a ring or flashes anything; device sessions are
SIMULATED by ``tests/fwadapter_fake_ring.py``. Offline evidence only.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
from functools import lru_cache
from pathlib import Path

import pytest

import whip.fwadapter as fa
from tests import fwadapter_fake_ring as fr
from tests.fwadapter_fake_ring import protected_trees_unchanged  # noqa: F401  (autouse)
from whip.fwadapter import acquire, container, helpers, liveness, mutation, partition as part, proofs_static, thumb
from whip.fwadapter.contracts import (
    REQUIRED_EMU_PROOFS, EmuContext, ProofResult, Refusal, RefusalCode as RC, RingIdentity,
)
from whip.fwadapter.emu import hooks
from whip.fwadapter.locate import SINGLE_ROUTE_ROLES, _Ctx, locate_report
from whip.fwadapter.plan import Edit, check_edits
from whip.fwadapter.registry import Ledger

ROOT = Path(__file__).resolve().parents[1]
FW = ROOT / "firmware"
NONE = fa.VersionStamp.none()
DATED = fa.VersionStamp(date="261216")
pipeline = __import__("whip.fwadapter.pipeline", fromlist=["x"])
STOCK, HZ25, RT12 = "rt02cr-stock-3.12.02.bin", "rt02cr-25hz.bin", "rt12col-stock-1.00.00.bin"
MAPS = (STOCK, HZ25, RT12)


@lru_cache(maxsize=None)
def image(name: str) -> bytes:
    return (FW / name).read_bytes()


@lru_cache(maxsize=None)
def mapped(name: str):
    d = image(name)
    return d, fa.locate(d), _Ctx(d).cm


def put(data: bytes, off: int, blob: bytes) -> bytes:
    out = bytearray(data)
    out[off:off + len(blob)] = blob
    return bytes(out)


@lru_cache(maxsize=None)
def x48(name: str):
    p = fa.plan(image(name), recipe="stk_core", placement="x48-branch", assume_chip_id=0x23, stamp=NONE)
    return p, fa.materialise(p)


def proof_input(name: str, image_override: bytes | None = None):
    p, out = x48(name)
    return pipeline._proof_input(p, image_override or out, ledger=Ledger.load_default(), rollback=None, ring=None)


def fake_runner(ctx):
    return tuple(ProofResult(i, True, {"fake": True}, "test-only") for i in (ctx.required or REQUIRED_EMU_PROOFS[ctx.recipe]))


def nop_edit(d: bytes, off: int, role: str = "mutant") -> Edit:
    return Edit(off, d[off:off + 4], thumb.NOP2, "nop", role, "r3 probe")


# ================================================ thumb-correctness-r3-01 ====
def _consumed_result_mutant() -> bytes:
    """Reviewer's input: after the subtype-1 notify BL, the next BL becomes
    ``cmp r0,#0; beq .`` so the base consumes the enqueue result in r0."""
    d, sm, _ = mapped(STOCK)
    slot = next(s for s, sub, k in sm.notify_calls if sub == 1 and k == "bl")
    assert thumb.bl_target(d, slot + 4) is not None
    return container.refresh(put(d, slot + 4, bytes.fromhex("002800d0")))


def test_nop_of_a_call_whose_result_is_read_refuses_at_p7():
    mutant = _consumed_result_mutant()
    with pytest.raises(Refusal) as exc:
        fa.plan(mutant, recipe="auto", placement="x48-branch", assume_chip_id=0x23, stamp=DATED)
    assert exc.value.code is RC.CONSTRAINT and exc.value.stage == "P7"
    assert exc.value.detail["role"] == "notify_call_1"
    assert any("reads ['r0']" in p for p in exc.value.detail["problems"])


@pytest.mark.parametrize("blob,what", [("00d000bf", "flags"), ("0b1c00bf", "['r1']"), ("1a4600bf", "['r3']")])
def test_liveness_sees_flags_and_r1_to_r3(blob, what):
    d, sm, _ = mapped(STOCK)
    slot = next(s for s, sub, k in sm.notify_calls if sub == 1)
    problems = liveness.removed_call_problems(put(d, slot + 4, bytes.fromhex(blob)), slot + 4)
    assert problems and what in problems[0]


@pytest.mark.parametrize("name", [STOCK, RT12])
def test_every_planned_nop_on_the_archived_maps_is_dead(name):
    d, sm, _ = mapped(name)
    slots = [s for s, sub, k in sm.notify_calls if k == "bl" and sub in (1, 2, 5)]
    slots.append(sm.symbols["conn_param_call"])
    assert len(slots) == 4
    for s in slots:
        assert liveness.removed_call_problems(d, s + 4) == [], hex(s)


# ================================================ thumb-correctness-r3-02 ====
def _raw_bl_template_doc() -> dict:
    doc = json.loads((helpers.TEMPLATE_DIR / "stk_gesture_b.json").read_text())
    code = bytearray(bytes.fromhex(doc["code"]))
    assert code[0x80:0x84] == bytes.fromhex("024b9847")                   # ldr r3,=CHIP_WRITE; blx r3
    code[0x80:0x84] = thumb.encode_bl(0xC084 + 0x80, 0xEBAE)               # right at ONE host only
    doc["code"] = code.hex()
    return doc


def test_template_admission_refuses_a_raw_bl_outside_its_slots():
    with pytest.raises(ValueError, match="raw edges leaving the template"):
        helpers._from_doc(_raw_bl_template_doc())
    for name in ("stk_compact_a", "stk_gesture_b"):          # the pinned templates stay admitted
        tpl, _ = helpers.load(name)
        assert thumb.outbound_edges(tpl.code, helpers.template_data_positions(tpl.slots)) == []


@pytest.mark.parametrize("name", [STOCK, HZ25])
def test_p_closure_fails_a_raw_bl_leaving_the_helper(name):
    p, out = x48(name)
    host = p.facts["host"][0]
    raw = thumb.encode_bl(host, p.sitemap.symbols["timer_create"])
    res = proofs_static.p_closure(proof_input(name, put(out, host, raw)))
    assert not res.passed and "undeclared edges leaving the helper" in proofs_static.clauses(res)
    assert proofs_static.p_closure(proof_input(name)).passed


# ================================================ boot-services-r3-01 ========
LIFECYCLE = {   # creator, timeout callback, stop, disconnect reset (reviewer's disassembly)
    HZ25: {"creator": 0x80C8, "callback": 0x7F80, "stop": 0x8114, "reset": 0x8000,
           "create_bl": 0x80DE, "callback_memset": 0x7FB8, "stop_bl": 0x8120},
    STOCK: {"creator": 0x82EC, "callback": 0x81A4, "stop": 0x8338, "reset": 0x8224},
    RT12: {"creator": 0x80E8, "callback": 0x7FA0, "stop": 0x8134, "reset": 0x8020},
}


@pytest.mark.parametrize("name", MAPS)
def test_dfu_reassembly_timer_lifecycle_is_in_the_dfu_closure(name):
    _, sm, _ = mapped(name)
    g = LIFECYCLE[name]
    for role in ("creator", "callback", "stop", "reset"):
        assert g[role] in sm.dfu_closure, (role, hex(g[role]))
    from whip.fwadapter.locate import _run
    m = _run(image(name)).extra["dfu_machine"]
    assert m["timer_creators"] == (g["creator"],) and m["timer_callbacks"] == (g["callback"],)


def test_edits_in_the_dfu_timer_lifecycle_refuse_and_p_dfu_kills_them():
    d, sm, cm = mapped(HZ25)
    g = LIFECYCLE[HZ25]
    for off in (g["create_bl"], g["callback_memset"], g["stop_bl"]):
        with pytest.raises(Refusal) as exc:
            check_edits(d, sm, [nop_edit(d, off)], cm=cm)
        assert exc.value.code is RC.EDIT_PROTECTED, hex(off)
    _, out = x48(HZ25)
    res = proofs_static.p_dfu(proof_input(HZ25, put(out, g["create_bl"], thumb.NOP2)))
    assert not res.passed and ("closure", hex(g["creator"])) in res.detail["changed"]


def test_the_mutation_suite_has_a_killed_dfu_timer_create_mutant():
    rows, _ = mutation.run(proof_input(STOCK), emu_available=False)
    row = [r for r in rows if r["mutant"].startswith("DFU timer-create BL nop'd")]
    assert row and all(r["killed"] is True for r in row)
    raw = [r for r in rows if r.get("clause") == "undeclared edges leaving the helper"]
    assert raw and all(r["killed"] is True for r in raw)


# ================================================ boot-services-r3-02 ========
ADV = {"adv_start_le_start_bl": 0x68E4, "re_advertise_bl": 0x69A6, "adv_data_set_bl": 0x72C2,
       "functions": (0x709C, 0x689A, 0x6A5C, 0x6B74, 0x68EA, 0x159BE, 0x1598C)}


def test_advertising_lifecycle_is_protected_except_the_disc_hook_slot():
    d, sm, cm = mapped(HZ25)
    for f in ADV["functions"]:
        assert any(lo <= f < hi for lo, hi, _ in sm.protected), hex(f)
    for key in ("adv_start_le_start_bl", "re_advertise_bl", "adv_data_set_bl"):
        with pytest.raises(Refusal) as exc:
            check_edits(d, sm, [nop_edit(d, ADV[key])], cm=cm)
        assert exc.value.code is RC.EDIT_PROTECTED, key
    hook = sm.symbols["disc_hook"]
    assert not any(lo < hook + 4 and hook < hi for lo, hi, _ in sm.protected)
    assert any(e.role == "disc_hook" for e in x48(HZ25)[0].edits)       # the typed edit still plans


def test_p_protect_kills_a_nopped_le_adv_start_call():
    _, out = x48(HZ25)
    res = proofs_static.p_protect(proof_input(HZ25, put(out, ADV["adv_start_le_start_bl"], thumb.NOP2)))
    assert not res.passed


@pytest.mark.parametrize("name", [STOCK, RT12])
def test_gap_group_locates_on_every_map(name):
    from whip.fwadapter.locate import _run
    gap = _run(image(name)).extra["gap"]
    assert gap["conn"] in gap["handlers"] and gap["adv_start"] and len(gap["adv_wrappers"]) == 2


# ======================== signature-soundness-r3 raw_start r7 provenance =====
def test_a_foreign_edge_into_arm04_refuses_raw_start():
    """Reviewer's 4-byte mutant: arm 6's target becomes ``movs r7,#0; b arm04``."""
    from whip.fwadapter import sigdsl
    from whip.fwadapter import signatures as S
    d, sm, _ = mapped(STOCK)
    ladder = sm.symbols["a1_handler"] + len(sigdsl.compile(S.ANCHORS["a1_handler"].text))
    arm6 = thumb.bcc(d, ladder + 4 * 5 + 2)[1]
    a4 = sm.symbols["arm04"]
    assert thumb.bcc(d, ladder + 4 * 3 + 2)[1] == a4
    mutant = put(d, arm6, bytes.fromhex("0027") + thumb.encode_b(arm6 + 2, a4))
    with pytest.raises(Refusal) as exc:
        fa.locate(container.refresh(mutant))
    assert exc.value.code is RC.CONSTRAINT and exc.value.detail["role"] == "raw_start"
    assert exc.value.detail["reason"] == "edge into the r7 path"


# ====================== signature-soundness-r3 notify subtype by dataflow =====
def test_a_dead_path_subtype_store_cannot_relabel_a_notify_slot():
    """Reviewer's mutant: in the subtype-3 block, a never-taken path stores
    subtype 1 (``cmp r6,#0; beq`` over ``movs r2,#1; strb r2,[r1,#5]``) before
    the ``b`` to the shared call block, and the first frame's subtype becomes 3,
    so address order labelled the accelerometer slot 1 (and rate25 NOPped it)."""
    d, sm, cm = mapped(STOCK)
    inbound = cm.inbound_edges()
    slot3 = next(s for s, sub, _ in sm.notify_calls if sub == 3)
    call_block = next(t for t in sorted(inbound) if slot3 - 16 <= t < slot3
                      and any(k == "b" for _, k in inbound[t]))
    b_src = next(s for s, k in inbound[call_block] if k == "b")
    start = b_src - 10
    assert d[b_src + 2:b_src + 4] == bytes(2)                 # pad halfword before the literal pool
    blob = (bytes.fromhex("002e") + thumb.encode_bcc(0, start + 2, start + 8) + bytes.fromhex("0122")
            + bytes.fromhex("4a71") + bytes.fromhex("0f21") + bytes.fromhex("01a8")
            + thumb.encode_b(start + 12, call_block))
    first = next(s for s, sub, _ in sm.notify_calls if sub == 1)
    prior = sorted(o for o in cm.functions[sm.symbols["producer"]] if o < first)
    strb = max(o for o in prior if thumb.hw(d, o) & 0xFFC0 == 0x7140)
    reg = thumb.hw(d, strb) & 7
    movs = max(o for o in prior if o < strb and thumb.hw(d, o) & 0xF800 == 0x2000
               and (thumb.hw(d, o) >> 8) & 7 == reg)
    assert d[movs] == 1
    mutant = put(put(d, start, blob), movs, bytes([3]))
    rep = locate_report(container.refresh(mutant))
    assert rep["group:notify"].code is RC.BAD_OPERAND
    assert "every path" in rep["group:notify"].detail["reason"]


# ======================= signature-soundness-r3 tautological second routes =====
def test_service_calls_are_declared_single_route():
    for name in MAPS:
        sm = mapped(name)[1]
        for kind in ("uart", "dfu", "dis", "hid", "fee7"):
            role = f"service_call_{kind}"
            assert role in SINGLE_ROUTE_ROLES and len(sm.sites[role].routes) == 1


def test_a1_handler_second_route_can_disagree():
    d, sm, cm = mapped(STOCK)
    hit, call = sm.symbols["a1_handler"], sm.symbols["a1_dispatch_call"]
    other = next(o for o, i in sorted(cm.insns.items()) if i.kind == "bl" and i.target != hit
                 and not cm.extent(hit)[0] <= o < cm.extent(hit)[1] and o != call)
    mutant = put(d, call, thumb.encode_bl(call, sm.symbols["producer"]))
    mutant = put(mutant, other, thumb.encode_bl(other, hit))
    rep = locate_report(container.refresh(mutant))
    assert rep["group:a1"].code is RC.ROUTE_DISAGREE and rep["group:a1"].detail["role"] == "a1_handler"


def test_producer_second_route_can_disagree():
    d, sm, cm = mapped(STOCK)
    imm = sm.symbols["raw_timer_imm"]
    lit = thumb.ldr_literal(d, imm + 6)[1]                      # the raw timer's callback literal
    mutant = put(d, lit, ((sm.symbols["timer_create"] + sm.bias) | 1).to_bytes(4, "little"))
    rep = locate_report(container.refresh(mutant))
    assert rep["group:a1"].code is RC.ROUTE_DISAGREE and rep["group:a1"].detail["role"] == "producer"


# ============== acquisition-safety-r3-02 / test-quality-r3 simulated sessions =====
def _cli(argv, ring):
    from probe import fwadapter_acquire as cli
    return cli.main(argv, connector=fr.fake_connector(ring))


def test_a_fake_ring_cli_read_plan_reloaded_from_disk_stays_simulated(tmp_path):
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
    device = [json.loads(x) for x in (out / "transcript.jsonl").read_text().splitlines()
              if json.loads(x)["kind"] == "device"]
    assert device[0]["device_evidence"] is False
    result = acquire.load_read_result(out, plan)
    assert acquire.result_verified(result) and acquire.result_simulated(result)
    att = attest.parse_chip_id(plan, result, identity=ident)
    led = Ledger.load_default().without(ident.file_sha256, ident.payload_sha256).with_rows(
        dict(Ledger.load_default().row("rt02cr/25hz"), reviewed_by="test", approved_placements=["x48-branch"],
             sitemap_digest=fa.locate(base).digest))
    p = fa.plan(base, attestation=att, attestation_evidence=(plan, result), stamp=DATED, ledger=led)
    assert p.facts["attestation_session"] == "simulated"           # emit refuses (pipeline gate)


def test_a_client_declaring_itself_not_simulated_is_still_simulated():
    base = image(HZ25)
    ident = fa.identify(base)
    ring_id = RingIdentity("AA:BB", "COLMI R02_TEST", ident.hardware, ident.dis_firmware)
    from whip.fwadapter import attest
    plan = attest.plan_chip_id(ident, fa.locate(base), ring_id, header=base[0x50:0x450], data=base)
    memory = fr.partition_memory(base[0x50:], {plan.reads[1][0]: b"\x23"})
    ring = fr.FakeRing(memory, dis=ring_id)
    ring.simulated = False                                         # the old self-declaration bypass
    res = fr.run_session(ring, lambda reader: acquire.execute_read_plan(reader, plan))
    import asyncio
    final = asyncio.run(acquire.finish_session(ring, res.result))
    assert acquire.result_verified(final) and acquire.result_simulated(final)


def test_simulated_partition_sessions_cap_builds_and_are_recorded(tmp_path):
    from whip.fwadapter import onboard
    archived = image(HZ25)
    ring_id = dataclasses.replace(fr.D507, dis_firmware="RT02CR_3.12.07_260514")
    out = tmp_path / "acq"
    gates = ["--address", ring_id.address, "--expected-name-suffix", "R02_D507", "--expected-hardware",
             "RT02CR_V3.1", "--expected-firmware", ring_id.dis_firmware, "--confirmed-idle-clients",
             "--reply-timeout", "2", "--spacing", "0", "--out", str(out)]
    assert _cli(["partition", *gates], fr.FakeRing(fr.container_memory(archived), dis=ring_id)) == 0
    dump = part.load_dump(out)
    assert part.session_verified(dump) and part.session_simulated(dump)
    session = onboard.onboard_dumps([dump], ring=ring_id)
    assert session.record.simulated_session is True
    assert onboard.record_json(session.record)["simulated_session"] is True
    p = fa.plan(archived, recipe="stk_core", placement="x48-branch", assume_chip_id=0x23, stamp=DATED)
    r = fa.build(p, emu=fake_runner, determinism=False, rollback=session.rollback[1],
                 rollback_auth="header-sha256", rollback_simulated=True)
    assert r.tier == "ANALYSIS_ONLY" and r.manifest["rollback"]["simulated_session"] is True
    assert any("simulated session" in x for x in r.manifest["tier_reasons"])


# ============================================ acquisition-safety-r3-03 ========
def test_quarantine_evidence_comes_from_the_transcript_not_report_json(tmp_path):
    from probe import fwadapter_acquire as cli
    out = tmp_path / "obs"
    gates = ["--address", fr.D507.address, "--expected-name-suffix", "R02_D507", "--expected-hardware",
             "RT02CR_V3.1", "--expected-firmware", fr.D507.dis_firmware, "--confirmed-idle-clients"]
    assert _cli(["observe", *gates, "--out", str(out), "--seconds", "0.05"], fr.FakeRing({})) == 0
    report = json.loads((out / "report.json").read_text())
    report["observation"]["families"] = {"73/0c": 1, "73/12": 1}          # edited outside the chain
    (out / "report.json").write_text(json.dumps(report))
    args = cli.build_parser().parse_args(["partition", *gates, "--quarantine-evidence", str(out)])
    with pytest.raises(Refusal) as exc:
        cli.check_quarantine_evidence(args, frozenset({0x0C, 0x12}))
    assert "transcript" in str(exc.value.detail)


# ============================================== test-quality-r3 E-GESTURE =====
def _ctx(name: str, output: bytes) -> EmuContext:
    p, _ = x48(name)
    return EmuContext("stk_core", p.sitemap.layout, image(name), output, p.sitemap, dict(p.helper_exports),
                      tuple(s.kind for s in p.sitemap.services), None)


@pytest.mark.parametrize("value", ["11", "01", "ff"])
def test_e_gesture_rejects_any_non_stop_chip_run_value(value):
    p, out = x48(STOCK)
    host = p.facts["host"][0]
    assert out[host + 0x6E:host + 0x70] == bytes.fromhex("0020")
    res = hooks.prove_gesture(_ctx(STOCK, put(out, host + 0x6E, bytes.fromhex(value + "20"))), mapped(STOCK)[2])
    assert not res.passed and any("chip RUN in mode 4" in x and "not the STOP payload" in x
                                  for x in res.detail["problems"])


def test_a_weakened_chip_run_clause_fails_the_clause_self_test(monkeypatch):
    real = hooks._chip_run_clauses
    monkeypatch.setattr(hooks, "_chip_run_clauses",
                        lambda *a: [c for c in real(*a) if c != "not the STOP payload"])
    _, out = x48(STOCK)
    res = hooks.prove_gesture(_ctx(STOCK, out), mapped(STOCK)[2])
    assert not res.passed and any("clause controls misreported" in x for x in res.detail["problems"])
    monkeypatch.undo()
    assert hooks._clause_self_test() == []


@pytest.mark.parametrize("fn,drop", [("_sensor_clauses", "live writes"), ("_idle_clauses", "writes differ")])
def test_other_weakened_gesture_clauses_fail_the_self_test(monkeypatch, fn, drop):
    real = getattr(hooks, fn)
    monkeypatch.setattr(hooks, fn, lambda *a: [c for c in real(*a) if c != drop])
    assert hooks._clause_self_test() != []


# ================================== test-quality-r3 flashing adapter deny-list =====
def _rewrapped(tmp_path: Path, data: bytes, name: str) -> Path:
    out = container.refresh(data, wrapper_firmware="RT02CR_9.99.99_999999" if data[0x30:0x36] == b"RT02CR"
                            else "RT12COL_9.99.99_999999")
    path = tmp_path / name
    path.write_bytes(out)
    return path


def _preflight(path: Path):
    from whip import flashing, fwimage
    flashing.preflight(fwimage.inspect(path), {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "id": "x"},
                       allow_unpinned=False, progress=None)


def test_preflight_refuses_an_adapter_denied_payload_under_another_wrapper(tmp_path, monkeypatch):
    from whip import flashing
    from whip.fwadapter import registry
    path = _rewrapped(tmp_path, image(HZ25), "rewrapped.bin")
    assert hashlib.sha256(path.read_bytes()).hexdigest() not in flashing.REVOKED_IMAGE_REASONS
    payload = hashlib.sha256(path.read_bytes()[0x450:]).hexdigest()
    monkeypatch.setattr(registry, "REVOKED_PAYLOAD_SHA256", registry.REVOKED_PAYLOAD_SHA256 | {payload})
    with pytest.raises(flashing.FlashAborted, match="deny-list"):
        _preflight(path)


def test_preflight_refuses_an_adapter_only_denied_file_hash(tmp_path, monkeypatch):
    from whip import flashing
    from whip.fwadapter import contracts
    path = _rewrapped(tmp_path, image(HZ25), "adapter-only.bin")
    file_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(contracts, "REVOKED_SHA256", contracts.REVOKED_SHA256 | {file_sha})
    with pytest.raises(flashing.FlashAborted, match="deny-list"):
        _preflight(path)


def test_preflight_refuses_the_revoked_rt12col_v3_payload_under_another_wrapper(tmp_path):
    from whip import flashing
    v3 = (FW / "rt12col-25hz-health-default-gesture-v3-experimental.bin").read_bytes()
    path = _rewrapped(tmp_path, v3, "v3-rewrapped.bin")
    assert hashlib.sha256(path.read_bytes()).hexdigest() not in flashing.REVOKED_IMAGE_REASONS
    with pytest.raises(flashing.FlashAborted, match="deny-list"):
        _preflight(path)
    for fn in (fa.identify, fa.locate):
        with pytest.raises(Refusal) as exc:
            fn(path.read_bytes())
        assert exc.value.code is RC.DENY_REVOKED
    with pytest.raises(Refusal) as exc:
        fa.plan(path.read_bytes(), assume_chip_id=0x44, stamp=DATED)
    assert exc.value.code is RC.DENY_REVOKED


# ================================================== safety-gates-r3-01 =====
def test_bare_rate25_can_never_be_offline_proven():
    base = image(HZ25)
    ident = fa.identify(base)
    led = Ledger.load_default().without(ident.file_sha256, ident.payload_sha256).with_rows(
        dict(Ledger.load_default().row("rt02cr/25hz"), reviewed_by="test", approved_placements=["x48-branch"],
             sitemap_digest=fa.locate(base).digest))
    att, evidence = fr.attested(base)
    p = fa.plan(base, recipe="rate25", attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    assert p.tier_ceiling == "ANALYSIS_ONLY"
    assert any("no freshness/gesture proof" in r for r in p.tier_reasons)
    stk = fa.plan(base, attestation=att, attestation_evidence=evidence, stamp=DATED, ledger=led)
    assert stk.tier_ceiling == "OFFLINE_PROVEN"


def test_every_offline_provable_recipe_carries_a_behaviour_proof():
    from whip.fwadapter.recipes import RECIPES
    for r in RECIPES.values():
        if not r.reproduction_only:
            has = set(REQUIRED_EMU_PROOFS[r.emu_key]) & pipeline.UNIFIED_BEHAVIOUR_PROOFS
            assert has or r.name == "rate25", r.name


# ================================================== safety-gates-r3-02 =====
def test_a_forward_stamp_cannot_take_the_poc_rings_stock_identity():
    # Phase 2 (E2): 3.12.92 is not vendor stock but this repository's D507 build;
    # the refusal now comes from its ledger row ("impersonates a known image")
    # instead of registry.RESERVED_DIS. The assertion is unchanged.
    with pytest.raises(Refusal) as exc:
        fa.plan(image(HZ25), assume_chip_id=0x23, stamp=fa.VersionStamp(date="260428", release="3.12.92_"))
    assert exc.value.code is RC.STAMP_UNDECIDED and exc.value.detail["stamped"] == "RT02CR_3.12.92_260428"


def test_a_forward_stamp_without_wrapper_is_capped():
    p = fa.plan(image(HZ25), assume_chip_id=0x23, stamp=fa.VersionStamp(date="261216", wrapper=False))
    assert p.tier_ceiling == "ANALYSIS_ONLY"
    assert any("without wrapper" in r for r in p.tier_reasons)


# ================================================== safety-gates-r3-03 =====
@lru_cache(maxsize=None)
def _built():
    p = fa.plan(image(HZ25), recipe="stk_core", placement="x48-branch", assume_chip_id=0x23, stamp=DATED)
    return fa.build(p, emu=fake_runner, determinism=False)


def test_fingerprint_cli_verifies_the_manifest_and_coverage(tmp_path, capsys):
    from probe import fwadapter as cli
    from whip.fwadapter import fingerprint as fp_mod
    from whip.fwadapter import manifest as manifest_mod
    r = _built()
    (tmp_path / "base.bin").write_bytes(r.base)
    (tmp_path / "image.bin").write_bytes(r.image)
    good = tmp_path / "good.json"
    good.write_text(manifest_mod.dumps(r.manifest))
    assert cli.main(["fingerprint", "--manifest", str(good)]) == 0
    # Reads dropped, the plan's own sha AND the manifest self-hash recomputed.
    doc = json.loads(good.read_text())
    plan = fp_mod.from_json(doc["fingerprint"]["plan"])
    short = dataclasses.replace(plan, reads=plan.reads[:1], expect_target=plan.expect_target[:1],
                                expect_base=plan.expect_base[:1])
    doc["fingerprint"]["plan"] = fp_mod.to_json(short)
    doc["fingerprint"]["sha256"] = short.sha256()
    doc.pop("manifest_sha256")
    from whip.fwadapter.contracts import canonical_sha256
    doc["manifest_sha256"] = canonical_sha256(doc)
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(doc))
    assert manifest_mod.verify(doc) == []
    rc = cli.main(["fingerprint", "--manifest", str(edited), "--classify", str(tmp_path),
                   "--base", str(tmp_path / "base.bin"), "--image", str(tmp_path / "image.bin")])
    assert rc == 2 and "does not cover" in capsys.readouterr().err
    rc = cli.main(["fingerprint", "--manifest", str(good), "--classify", str(tmp_path)])
    assert rc == 2 and "--base and --image" in capsys.readouterr().err
    mismatch = json.loads(good.read_text())
    mismatch["fingerprint"]["sha256"] = "0" * 64
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(mismatch))
    assert cli.main(["fingerprint", "--manifest", str(bad)]) == 2
