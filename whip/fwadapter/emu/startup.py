"""E-STARTUP: emulated BLE service registration (design 8.2, F6).

Runs the located ``service_setup`` function from its entry to its return with
the ROM trapped, on the base and on the output. The ROM GATT gateway is not a
constant: it is the ROM address of the FIRST trapped call, which must carry
the server-init op ``0x3100``. Every later call to the same gateway with the
add-service op ``0x3102`` is one registration ``(database, size, first
callback)``; the gateway model writes a sequential service ID through ``r1``
and a success byte through the result pointer in stack word 3 (the wrapper's
ABI, read from the code). Databases are classified by CONTENT (primary-service
row: 128-bit UART/DFU UUIDs, 16-bit 0x180A/0xFEE7/0x1812), never by call order.

Asserted:

* base: the registrations equal the static SiteMap services (route 1) in call
  order, kind, database, size and first callback word (route 2 agreeing);
* output: the registered kinds equal ``ctx.expected_services_out``; every
  registered database, size and first callback equals the base's, and the
  database and callback-table bytes are unchanged;
* no gateway argument (r1..r3, four stack words) points into a changed byte,
  and no flash structure an argument points at changed ANYWHERE: a Thumb
  pointer covers its function's spans, any other pointer the flash data
  extent up to the next instruction or literal target (boot-services-r2-03);
* the declared service count equals the number of services added, on base
  and output (server_init(5) followed by four adds FAILS: the revoked image's
  defect class, whichever service is missing);
* every kept service keeps its assigned service ID, and the later gateway ops
  keep their order and r0..r3 (r3 carries an assigned service ID, so any
  difference is a renumbering and fails).

The reproduction-only ``fee7-db`` shape therefore FAILS this proof by design:
the adapter refuses to build it rather than report it as passing.

Limits: the ROM gateway, upper stack and radio are models; registration here is
what the application asks for, not what the stack accepts or advertises.
"""
from __future__ import annotations

from dataclasses import dataclass

from whip.fwadapter import signatures as S
from whip.fwadapter import thumb
from whip.fwadapter.contracts import PAYLOAD_START, EmuContext, ProofResult
from whip.fwadapter.emu.harness import LIMITS, Call, EmuFault, Machine, changed_spans

PROOF_ID = "E-STARTUP"
OP_SERVER_INIT = 0x3100          # ROM GATT gateway op: declare N services (r1)
OP_ADD_SERVICE = 0x3102          # ROM GATT gateway op: add one service (r1=&id, r2=db, r3=size, [sp]=callbacks)
RESULT_POINTER_WORD = 3          # stack word holding the wrapper's result-byte pointer
LIMIT = "service registration requested by application code under a modelled ROM gateway; " + LIMITS


@dataclass(frozen=True)
class Registration:
    kind: str | None
    database: int          # file offset
    size: int
    first_callback: int    # absolute value passed in stack word 0
    service_id: int


@dataclass(frozen=True)
class StartupTrace:
    gateway: int
    declared: int                          # r1 of the server-init op
    registrations: tuple[Registration, ...]
    other_ops: tuple[tuple[int, int, int, int, int], ...]   # (rom address, r0, r1, r2, r3)
    all_args: tuple[tuple[int, ...], ...]  # r1..r3 + stack words of every ROM call
    executed: int


def classify(data: bytes, bias: int, db: int) -> str | None:
    """Service kind of a database at file offset ``db`` by its primary-service row, or None."""
    if not PAYLOAD_START <= db <= len(data) - S.ROW_SIZE:
        return None
    flags, typ = thumb.hw(data, db), thumb.hw(data, db + 2)
    if typ != 0x2800:
        return None
    if flags == 0x0802:
        value = thumb.hw(data, db + 4)
        return next((k for k, v in S.SERVICE_UUID16.items() if v == value), None)
    if flags == 0x0800 and thumb.hw(data, db + S.ROW_VALUE_LEN) == 16:
        ptr = thumb.u32(data, db + S.ROW_VALUE_PTR) - bias
        if PAYLOAD_START <= ptr <= len(data) - 16:
            u = data[ptr:ptr + 16][::-1].hex()
            text = f"{u[0:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:32]}"
            return next((k for k, v in S.SERVICE_UUID128.items() if v == text), None)
    return None


def trace(data: bytes, service_setup: int) -> StartupTrace:
    """Run ``service_setup`` once with the ROM trapped; raise EmuFault on any fault."""
    m = Machine(data, rom_default=1)
    state: dict = {"gateway": None, "ids": []}

    def rom(machine: Machine, call: Call) -> int:
        op = call.args[0]
        if state["gateway"] is None:
            if op != OP_SERVER_INIT:
                raise EmuFault("first-rom-call-not-server-init", address=hex(call.target), op=hex(op))
            state["gateway"] = call.target
        if call.target == state["gateway"] and op == OP_ADD_SERVICE:
            sid = len(state["ids"])
            machine.write(call.args[1], bytes([sid]))
            machine.write(call.stack[RESULT_POINTER_WORD], b"\x01")
            state["ids"].append(sid)
        return 1

    for address in m.rom_entries:
        m.rom(address, rom)
    res = m.run(service_setup, trace=True)
    if res.reached != "return" or not res.balanced:
        raise EmuFault("setup-did-not-return-balanced", sp=hex(res.regs["sp"]))
    gateway = state["gateway"]
    if gateway is None:
        raise EmuFault("no-gateway-call")
    init = [c for c in res.calls if c.kind == "rom" and c.target == gateway and c.args[0] == OP_SERVER_INIT]
    if len(init) != 1:
        raise EmuFault("server-init-count", count=len(init))
    regs, others, all_args = [], [], []
    ids = iter(state["ids"])
    for c in res.calls:
        if c.kind != "rom":
            continue
        all_args.append(c.args[1:] + c.stack)
        if c.target == gateway and c.args[0] == OP_ADD_SERVICE:
            db = c.args[2] - m.bias
            regs.append(Registration(kind=classify(data, m.bias, db), database=db, size=c.args[3],
                                     first_callback=c.stack[0], service_id=next(ids)))
        elif c is not init[0]:
            others.append((c.target, c.args[0], c.args[1], c.args[2], c.args[3]))
    return StartupTrace(gateway=gateway, declared=init[0].args[1], registrations=tuple(regs),
                        other_ops=tuple(others), all_args=tuple(all_args), executed=len(res.executed))


def buffer_changes(base: bytes, output: bytes, all_args) -> list:
    """Pointer arguments whose referenced flash bytes differ between base and output.

    A Thumb pointer to a function entry of the base's CodeMap covers that
    function's spans; any other pointer into the payload covers the flash data
    extent of ``protect.data_extent`` (to the next instruction or literal
    target, at most ``protect.FLASH_DATA_EXTENT`` bytes).
    """
    from whip.fwadapter import protect
    from whip.fwadapter.emu.harness import code_map
    cm = code_map(base)
    bias = cm.bias
    targets = protect.literal_data_targets(base, bias, cm)
    out, seen = [], set()
    for args in all_args:
        for v in args:
            f = (v & ~1) - bias
            if v in seen or not PAYLOAD_START <= f < len(base):
                continue
            seen.add(v)
            if v & 1 and f in cm.functions:
                spans = cm.spans(f)
            else:
                spans = ((f, protect.data_extent(base, cm, f, targets)),)
            for lo, hi in spans:
                if base[lo:hi] != output[lo:hi]:
                    out.append((hex(v), hex(lo), hex(hi)))
                    break
    return out


def _base_matches_sitemap(base: bytes, tr: StartupTrace, sitemap) -> list:
    bad = []
    want = [(s.kind, s.database, s.size) for s in sitemap.services]
    got = [(r.kind, r.database, r.size) for r in tr.registrations]
    if got != want:
        bad.append(("base registrations differ from the static classification",
                    [(k, hex(d), hex(n)) for k, d, n in got], [(k, hex(d), hex(n)) for k, d, n in want]))
    for s, r in zip(sitemap.services, tr.registrations):
        if s.callback_table is not None and r.first_callback != thumb.u32(base, s.callback_table):
            bad.append(("first callback differs from the callback table", s.kind))
    return bad


def prove(ctx: EmuContext) -> ProofResult:
    sm = ctx.base_sitemap
    detail: dict = {}
    try:
        base_tr = trace(ctx.base, sm.symbols["service_setup"])
        out_tr = trace(ctx.output, sm.symbols["service_setup"])
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    bad = _base_matches_sitemap(ctx.base, base_tr, sm)
    base_by_kind = {r.kind: r for r in base_tr.registrations}
    out_kinds = tuple(r.kind for r in out_tr.registrations)
    if out_kinds != tuple(ctx.expected_services_out):
        bad.append(("output registers", list(out_kinds), "expected", list(ctx.expected_services_out)))
    for r in out_tr.registrations:
        b = base_by_kind.get(r.kind)
        if b is None or (r.database, r.size, r.first_callback) != (b.database, b.size, b.first_callback):
            bad.append(("registration differs from base", r.kind, hex(r.database)))
            continue
        if ctx.output[r.database:r.database + r.size] != ctx.base[r.database:r.database + r.size]:
            bad.append(("database bytes changed", r.kind))
        svc = next((s for s in sm.services if s.kind == r.kind), None)
        if svc is not None and svc.callback_table is not None and \
                ctx.output[svc.callback_table:svc.callback_table + 12] != ctx.base[svc.callback_table:svc.callback_table + 12]:
            bad.append(("callback table changed", r.kind))
    if out_tr.gateway != base_tr.gateway or out_tr.declared != base_tr.declared:
        bad.append(("gateway or declared service count changed", hex(out_tr.gateway), out_tr.declared))
    # The server is declared with N services: exactly N must be added. A build
    # that declares 5 and adds 4 is the revoked image's defect class
    # (boot-services-r1-01), whatever service it dropped.
    for label, tr in (("base", base_tr), ("output", out_tr)):
        if tr.declared != len(tr.registrations):
            bad.append((f"{label} declares {tr.declared} services but registers {len(tr.registrations)}",))
    # Assigned service IDs of every kept service must not move (renumbering
    # changes what later stack calls address).
    out_ids = {r.kind: r.service_id for r in out_tr.registrations}
    shifted = [(k, b.service_id, out_ids[k]) for k, b in base_by_kind.items()
               if k in out_ids and out_ids[k] != b.service_id]
    if shifted:
        bad.append(("service IDs renumbered", shifted))
    spans = changed_spans(ctx.base, ctx.output, sm.bias)
    touched = sorted({hex(v) for args in out_tr.all_args for v in args
                      if any(lo <= (v & ~1) < hi for lo, hi in spans)})
    if touched:
        bad.append(("gateway argument points into a changed span", touched[:8]))
    # Pointer arguments are BUFFERS (boot-services-r2-03): a changed byte
    # anywhere inside the referenced flash structure counts, not only at the
    # pointer value itself.
    changed_buffers = buffer_changes(ctx.base, ctx.output, out_tr.all_args)
    if changed_buffers:
        bad.append(("gateway argument buffer changed", changed_buffers[:8]))
    r3_diffs = []
    if [o[:4] for o in out_tr.other_ops] != [o[:4] for o in base_tr.other_ops]:
        bad.append(("later gateway ops changed",))
    else:
        for o, b in zip(out_tr.other_ops, base_tr.other_ops):
            if o[4] != b[4]:
                r3_diffs.append((hex(o[0]), hex(o[1]), b[4], o[4]))
        if r3_diffs:
            # r3 carries an assigned service ID: any shift is a renumbering.
            bad.append(("later gateway op service-ID argument changed", r3_diffs))
    detail.update(
        gateway=hex(base_tr.gateway), declared=base_tr.declared, declared_output=out_tr.declared,
        registered_output=len(out_tr.registrations), service_ids_shifted=shifted,
        base=[(r.kind, hex(r.database), hex(r.size), hex(r.first_callback)) for r in base_tr.registrations],
        output=[(r.kind, hex(r.database), hex(r.size), hex(r.first_callback)) for r in out_tr.registrations],
        expected_out=list(ctx.expected_services_out), executed_base=base_tr.executed,
        executed_output=out_tr.executed, later_ops=len(base_tr.other_ops), r3_diffs=r3_diffs,
        changed_spans=len(spans), problems=bad)
    return ProofResult(PROOF_ID, not bad, detail, LIMIT)


def prove_vendor(data: bytes, sitemap) -> ProofResult:
    """E-STARTUP on an unmodified image (onboarding COMPARED state): route 2 equals route 1."""
    try:
        tr = trace(data, sitemap.symbols["service_setup"])
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"image": "vendor", "fault": exc.reason, **exc.detail}, LIMIT)
    bad = _base_matches_sitemap(data, tr, sitemap)
    if tr.declared != len(tr.registrations):
        bad.append((f"declares {tr.declared} services but registers {len(tr.registrations)}",))
    if sorted(r.kind or "?" for r in tr.registrations) != sorted(S.SERVICE_KINDS):
        bad.append(("vendor image does not register exactly the five known services",
                    [r.kind for r in tr.registrations]))
    detail = {"image": "vendor", "gateway": hex(tr.gateway), "declared": tr.declared, "executed": tr.executed,
              "registered": [(r.kind, hex(r.database), hex(r.size), hex(r.first_callback))
                             for r in tr.registrations], "problems": bad}
    return ProofResult(PROOF_ID, not bad, detail, LIMIT)
