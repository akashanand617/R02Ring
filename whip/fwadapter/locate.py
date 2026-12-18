"""Signature locator: bytes in, complete ``SiteMap`` or ``Refusal`` out (design 6.4).

Every site is derived from a catalogue signature (``signatures.py``) or from an
operand decoded at a located site; this module contains no file offset. Rules:

* E1/E2: anchors are searched over the whole payload and accepted only with
  exactly the expected hit count and the pinned decoy margin.
* E3: anchor sites lie on CodeMap instruction boundaries inside one function
  and outside literal pools.
* E4: masked operands are decoded and typed (BL -> evidenced function entry,
  RAM-executed code, or a ROM import another BL of the image also calls; RAM
  literal -> inside the image's data/BSS); every ``<bl>`` token of a matched
  anchor is typed; decoded callees that carry their own signature are
  validated (``TARGET_SIG``).
* E5: every patch/protect site has at least two agreeing routes from
  different evidence, EXCEPT the roles in ``SINGLE_ROUTE_ROLES``, which have one
  derivation and a named check; E5 is not met for them.
* E6: forms come from closed lists; patched forms give ``ALREADY_PATCHED``.
* E7: cross-site constraints are checked after all sites.
* E8: ``locate`` never returns a partial map; ``locate_report`` is diagnostic.
* E9: the result is a pure function of the bytes (stable ``SiteMap.digest``).

Static limits (stated wherever a proof depends on this map): register-indirect,
computed, ROM and upper-stack references are invisible here; RAM-executed code
is decoded linearly for its BLs into flash only; uniqueness on the known maps
does not bound an unseen image. No I/O, no BLE.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict
from typing import Callable

from whip.fwadapter import codemap as codemap_mod
from whip.fwadapter import container, protect, services, sigdsl, thumb
from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import (
    CODE_SYMBOLS, RAM_SYMBOLS, PAYLOAD_START, RAM_WINDOW, Identity, Refusal,
    RefusalCode, Site, SiteMap, canonical_sha256,
)

R = RefusalCode
PATCH_ROLES_MIN_ROUTES = 2
BL_TOKEN_MASK = bytes.fromhex("00f800d0")
MIN_ROM_IMPORT = 0x100        # below this a ROM "call" is a null or vector-table pointer


class _Ctx:
    """Mutable working state of one ``locate`` call (never returned)."""

    def __init__(self, data: bytes):
        self.data = data
        self.cont = container.parse(data)
        self.bias = self.cont.bias
        t = self.cont.tail
        self.cm = codemap_mod.build(data, self.bias, t.ram_image_src,
                                    ram_code=(t.ram_image_src, t.ram_image_len, t.ram_image_dst))
        self.sites: dict[str, Site] = {}
        self.symbols: dict[str, int] = {}
        self.extra: dict = {}
        self.refusals: dict[str, Refusal] = {}
        self.current_group = ""
        self.site_group: dict[str, str] = {}
        lo, hi = self.cont.tail.ram_data_range
        self.ram_range = (lo, hi)

    # ---------------------------------------------------------- helpers --
    def abs(self, off: int) -> int:
        return off + self.bias

    def file(self, absolute: int) -> int:
        return (absolute & ~1) - self.bias

    def sig(self, role: str) -> sigdsl.Signature:
        a = S.ANCHORS[role]
        return sigdsl.compile(a.text, align=a.align)

    def anchor(self, role: str, stage: str) -> tuple[int, int]:
        """(hit, margin) for a unique anchor; refusal otherwise (E1, E2)."""
        sig = self.sig(role)
        hits = sigdsl.search(self.data, sig)
        expect = S.ANCHORS[role].expect
        if not hits:
            self.patched_or_missing(role, stage)
        if len(hits) != expect:
            raise Refusal(R.SIG_AMBIGUOUS, stage, {"role": role, "hits": [hex(h) for h in hits]})
        hit = hits[0]
        m = sigdsl.margin(self.data, sig, hit)
        if m < sig.required_margin:
            raise Refusal(R.SIG_LOW_MARGIN, stage, {"role": role, "margin": m,
                                                    "required": sig.required_margin})
        self.type_masked_bls(role, sig, hit, stage)
        return hit, m

    def type_masked_bls(self, role: str, sig: sigdsl.Signature, hit: int, stage: str) -> None:
        """E4 for every ``<bl>`` token of a matched anchor (signature-soundness-r2).

        Each masked BL must reach an evidenced function entry of this image,
        RAM-executed code, or a ROM import (below the RAM window, not a null or
        vector-table address) that some BL OUTSIDE this anchor also calls.
        Positions a group decodes and types itself (``S.ANCHOR_OPERAND_SITES``)
        are left to that group, which gives the more specific refusal.
        """
        own = set(S.ANCHOR_OPERAND_SITES.get(role, ()))
        t = self.cont.tail
        for i in range(0, len(sig) - 3, 2):
            if sig.mask[i:i + 4] != BL_TOKEN_MASK or i in own:
                continue
            o = hit + i
            target = thumb.bl_target(self.data, o)
            if target is None:
                raise Refusal(R.BAD_OPERAND, stage, {"role": role, "offset": hex(o), "expected": "bl"})
            absolute = target + self.bias
            if PAYLOAD_START <= target < len(self.data):
                ok, why = self.cm.is_evidenced_entry(target), "not an evidenced function entry"
            elif t.ram_image_dst <= absolute < t.ram_image_dst + t.ram_image_len:
                ok, why = True, ""
            elif MIN_ROM_IMPORT <= absolute < RAM_WINDOW[0]:
                elsewhere = [x for x in self.cm.callers(target) if not hit <= x < hit + len(sig)]
                ok, why = bool(elsewhere), "ROM target no other call site of this image uses"
            else:
                ok, why = False, "outside the image, RAM code and ROM"
            if not ok:
                raise Refusal(R.BAD_OPERAND, stage, {"role": role, "offset": hex(o), "target": hex(absolute),
                                                     "reason": why})

    def patched_or_missing(self, role: str, stage: str, *, window: tuple[int, int] | None = None,
                           called_entry: bool = False):
        """ALREADY_PATCHED when a known patched form is present, else SIG_MISSING.

        ``called_entry`` (signature-soundness-r2-already-patched-overmatch):
        a hit counts only at a CodeMap function entry that some BL calls, i.e.
        the position of a patched FUNCTION ENTRY. A short form such as
        ``bx lr`` otherwise matches any vendor epilogue in the window and
        would report an unpatched variant as patched.
        """
        for text in S.PATCHED_FORMS.get(role, ()):
            sig = sigdsl.compile(text)
            if window is None:
                hits = sigdsl.search(self.data, sig)
            else:
                hits = [h for h in sigdsl.search(self.data, sig, start=window[0], end=window[1])]
            if called_entry:
                hits = [h for h in hits if h in self.cm.functions and self.cm.callers(h)]
            if hits:
                raise Refusal(R.ALREADY_PATCHED, stage, {"role": role, "form": text,
                                                         "hits": [hex(h) for h in hits]})
        raise Refusal(R.SIG_MISSING, stage, {"role": role})

    def window_ok(self, role: str, off: int, length: int, stage: str) -> None:
        """E3 on a site window."""
        ok, why = self.cm.window_ok(off, length)
        if not ok:
            raise Refusal(R.SIG_MISSING, stage, {"role": role, "E3": why, "offset": hex(off)})

    def bl(self, off: int, role: str, stage: str) -> int:
        t = thumb.bl_target(self.data, off)
        if t is None:
            raise Refusal(R.BAD_OPERAND, stage, {"role": role, "offset": hex(off), "expected": "bl"})
        return t

    def code_target(self, target: int, role: str, stage: str) -> int:
        """E4: a BL into the image must reach an EVIDENCED function entry.

        Every in-code BL target is a CodeMap entry by construction, so plain
        ``is_entry`` cannot fail; ``is_evidenced_entry`` also requires that no
        other function owns the target and that it looks like a function start.
        """
        if not self.cm.is_evidenced_entry(target):
            raise Refusal(R.BAD_OPERAND, stage, {"role": role, "target": hex(target),
                                                 "reason": "not an evidenced function entry"})
        return target

    def ram(self, value: int, role: str, stage: str) -> int:
        lo, hi = self.ram_range
        if not (lo <= value < hi and RAM_WINDOW[0] <= value < RAM_WINDOW[1]):
            raise Refusal(R.BAD_OPERAND, stage, {"role": role, "value": hex(value),
                                                 "reason": "not in this image's data/BSS"})
        return value

    def callee_sig(self, name: str, target: int, role: str, stage: str) -> None:
        sig = sigdsl.compile(S.CALLEE_SIGNATURES[name])
        if not sigdsl.matches_at(self.data, sig, target):
            raise Refusal(R.TARGET_SIG, stage, {"role": role, "callee": name, "target": hex(target)})

    def ldr(self, off: int, role: str, stage: str, reg: int | None = None) -> tuple[int, int, int]:
        r = thumb.ldr_literal(self.data, off)
        if r is None or (reg is not None and r[0] != reg):
            raise Refusal(R.BAD_OPERAND, stage, {"role": role, "offset": hex(off), "expected": "ldr literal"})
        return r

    def add_site(self, role: str, off: int, length: int, form: str,
                 routes: list[tuple[str, int]], hits: int = 1, margin: int | None = None) -> None:
        offs = {o for _, o in routes}
        if offs != {off}:
            raise Refusal(R.ROUTE_DISAGREE, "locate", {"role": role,
                                                        "routes": [(n, hex(o)) for n, o in routes]})
        window = self.data[off:off + length]
        ev = canonical_sha256({"role": role, "offset": off, "length": length, "form": form,
                               "bytes": window.hex()})
        self.site_group[role] = self.current_group
        self.sites[role] = Site(role=role, offset=off, length=length, form=form,
                                routes=tuple(routes), hits=hits, margin=margin, evidence_sha256=ev)


# ------------------------------------------------------------------ groups --
def _g_entry(c: _Ctx) -> None:
    e = c.cont.entry
    if not c.cm.is_evidenced_entry(e):
        raise Refusal(R.ENTRY_VECTOR, "locate", {"entry": hex(e)})
    c.symbols["entry"] = e
    c.symbols["reset_pool"] = c.cont.tail.reset_pool
    c.symbols["overlay_descriptor"] = c.cont.tail.overlay_descriptor
    c.add_site("entry", e, 8, "vendor", [("entry-vector", e)])


def _g_services(c: _Ctx) -> None:
    services.classify(c)


def _boot_successors(c: _Ctx, f: int):
    """(target, site, kind) static transfers out of function ``f``: BL, tail call, literal code pointer."""
    d, cm = c.data, c.cm
    for o in sorted(cm.functions[f]):
        ins = cm.insns[o]
        if ins.kind == "bl" and ins.target in cm.functions:
            yield ins.target, o, "bl"
        elif ins.kind in ("b", "bcc") and ins.target in cm.functions and ins.target != f:
            yield ins.target, o, "tail"
        elif ins.kind == "ldr_lit" and ins.target is not None:
            v = thumb.u32(d, ins.target)
            t = (v & ~1) - c.bias
            if v & 1 and t in cm.functions:
                yield t, o, "pointer"


def _g_boot(c: _Ctx) -> None:
    """Boot path into service setup and setup's own closure (boot-services-r2-01/-03).

    ``service_setup`` must have exactly one static call (flash BL; no RAM-code
    or tail-call edge); the function owning it is ``main()``. A breadth-first
    walk over BL, tail-call and literal code-pointer edges from the entry
    vector must reach ``main()``; every function on that path, ``main()`` and
    its direct init callees are protected, so an edit that drops or retargets
    the boot call into setup is refused (P7) and fails P-PROTECT. Setup's
    complete forward closure (router, client callback, registration
    wrappers), the flash tables those functions load (e.g. the six-word GATT
    client callback table) and functions those tables point at are
    protected too. P-SVC-STATIC re-checks the boot call in the output.
    """
    stage = "locate.boot"
    cm = c.cm
    ss = c.symbols["service_setup"]
    callers = cm.callers(ss)
    other = [(hex(s), k) for s, k in cm.inbound_edges().get(ss, ()) if k not in ("bl", "pointer")]
    if len(callers) != 1 or cm.ram_callers(ss) or other or len(cm.owners(callers[0])) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"role": "boot_setup_call", "callers": [hex(x) for x in callers],
                                             "ram_callers": [hex(x) for x in cm.ram_callers(ss)], "other": other})
    call = callers[0]
    main = cm.owners(call)[0]
    entry = c.symbols["entry"]
    prev: dict[int, tuple[int, int, str] | None] = {entry: None}
    todo = [entry]
    while todo:
        nxt = []
        for f in todo:
            for t, o, k in _boot_successors(c, f):
                if t not in prev:
                    prev[t] = (f, o, k)
                    nxt.append(t)
        todo = sorted(nxt)
    if main not in prev:
        raise Refusal(R.CONSTRAINT, stage, {"role": "boot_main", "main": hex(main),
                                             "reason": "no static path from the entry vector to main()"})
    chain, x = [], main
    while x is not None:
        chain.append(x)
        p = prev[x]
        x = p[0] if p else None
    chain.reverse()
    init_callees = tuple(sorted({t for _, t in cm.function_bls(main) if t in cm.functions}))
    setup_closure = cm.forward_closure([ss], complete=True)
    tables = protect.flash_data_reads(c.data, c.cont, cm, setup_closure)
    pointed = set()
    for lo, hi in tables:
        for w in range(lo + ((-lo) % 4), hi - 3, 4):
            v = thumb.u32(c.data, w)
            t = (v & ~1) - c.bias
            if v & 1 and cm.is_evidenced_entry(t):
                pointed.add(t)
    c.extra["boot"] = {"call": call, "main": main, "chain": tuple(chain), "init_callees": init_callees}
    c.extra["setup_closure"] = tuple(sorted(set(setup_closure) | pointed))
    c.extra["setup_tables"] = tuple((lo, hi, "flash table read by the service setup closure") for lo, hi in tables)


def _g_dfu(c: _Ctx) -> None:
    stage = "locate.dfu"
    hit, m = c.anchor("dfu_timer", stage)
    imm = hit + S.ANCHOR_SITE["dfu_timer"]
    c.window_ok("dfu_timer", hit, len(c.sig("dfu_timer")), stage)
    fn = c.cm.enclosing(hit)
    bl_off = hit + len(c.sig("dfu_timer")) - 4
    rom = c.abs(c.bl(bl_off, "dfu_timer", stage))
    if rom != S.ROM_TIMER_RESTART:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 7, "rom_target": hex(rom)})
    svc = {s.kind: s for s in c.extra["services"]}
    dfu = svc["DFU"]
    cbs = [c.file(thumb.u32(c.data, dfu.callback_table + 4 * i)) for i in range(3)]
    # Complete closure: BL edges, tail calls and Thumb code pointers loaded by a
    # reached function (the DFU timer callback stub is reached only that way).
    closure = c.cm.forward_closure(cbs, complete=True)
    if fn not in closure:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 7, "dfu_timer_fn": hex(fn)})
    phit, pm = c.anchor("rx_prelude", stage)
    if phit not in closure:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 7, "rx_prelude": hex(phit)})
    machine, mfacts = _dfu_state_machine(c, closure, stage)
    lifecycle, lfacts = _dfu_timer_lifecycle(c, fn, stage)
    mfacts = {**mfacts, **lfacts}
    callback_closure = closure
    closure = tuple(sorted(set(closure) | set(machine) | set(lifecycle)))
    c.extra["dfu_closure"] = closure
    c.extra["dfu_callback_closure"] = callback_closure
    c.extra["dfu_callbacks"] = tuple(cbs)
    c.extra["dfu_machine"] = mfacts
    # Route 2: the period shape searched only inside the DFU closure's own
    # function spans (reached from the DFU callback table and the command
    # state machine), not the payload.
    period = sigdsl.compile(S.SHAPES["dfu_timer_period"])
    in_closure = sorted({h for f in closure for lo, hi in c.cm.spans(f)
                         for h in sigdsl.search(c.data, period, start=lo, end=hi)})
    c.symbols.update(dfu_timer_fn=fn, dfu_timer_imm=imm, rx_prelude=phit)
    c.add_site("dfu_timer_imm", imm, 1, "vendor",
               [("anchor", imm), ("period-shape-in-dfu-closure", in_closure[0] if len(in_closure) == 1 else -1)],
               margin=m)
    c.add_site("rx_prelude", phit, len(c.sig("rx_prelude")), "vendor", [("anchor", phit)], margin=pm)


def _ram_literals(c: _Ctx, fn: int) -> set[int]:
    out = set()
    for o in c.cm.functions[fn]:
        r = thumb.ldr_literal(c.data, o)
        if r is not None and RAM_WINDOW[0] <= r[2] < RAM_WINDOW[1]:
            out.add(r[2])
    return out


def _dfu_state_machine(c: _Ctx, callback_closure, stage: str) -> tuple[tuple[int, ...], dict]:
    """The DFU command state machine (boot-services-r2-02).

    Received frames reach the START/INIT/DATA/CHECK/END handlers through an
    app-task event post, which no BL walk from the DFU GATT callbacks follows.
    Route 1: the INIT handler anchor; its sole BL caller's function is the
    BC-frame command dispatcher. Route 2: that dispatcher loads a RAM buffer
    literal that a function of the callback closure (the frame copier) also
    loads. The reply callback is the code pointer handed, at boot, to the one
    setter that stores into the DFU state struct's reply field (the field the
    INIT handler calls through). Returns the BL forward closure of the
    dispatcher, the reply callback and the setter, plus the registering function.
    """
    d, cm = c.data, c.cm
    ihit, _ = c.anchor("dfu_init_handler", stage)
    if not cm.is_evidenced_entry(ihit):
        raise Refusal(R.SIG_MISSING, stage, {"role": "dfu_init_handler", "E3": "not a function entry"})
    callers = cm.callers(ihit)
    owners = cm.owners(callers[0]) if len(callers) == 1 else ()
    if len(callers) != 1 or cm.ram_callers(ihit) or len(owners) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"role": "dfu_dispatcher", "init_callers": [hex(x) for x in callers],
                                             "owners": [hex(x) for x in owners]})
    dispatcher = owners[0]
    shared = _ram_literals(c, dispatcher) & set().union(*(_ram_literals(c, f) for f in callback_closure))
    if not shared:
        raise Refusal(R.ROUTE_DISAGREE, stage, {"role": "dfu_dispatcher", "dispatcher": hex(dispatcher),
                                                 "reason": "shares no RAM frame buffer with the DFU callback closure"})
    from whip.fwadapter import services as services_mod
    _, _, state_lit = c.ldr(ihit + S.ANCHOR_SITE["dfu_state_literal"], "dfu_state", stage, reg=3)
    want = (state_lit - S.DFU_STATE_ADJUST) & 0xFFFFFFFF
    store = 0x6000 | ((S.DFU_REPLY_FIELD // 4) << 6)             # str r0,[rN,#field]
    setters = []
    for f, offs in sorted(cm.functions.items()):
        if state_lit not in _ram_literals(c, f):
            continue
        for o in sorted(offs):
            h = thumb.hw(d, o)
            if h & 0xFFC7 == store and services_mod._decode_reg(c, f, o, (h >> 3) & 7) == want:
                setters.append((f, o))
    if len(setters) != 1:
        raise Refusal(R.SIG_MISSING if not setters else R.SIG_AMBIGUOUS, stage,
                      {"role": "dfu_reply_setter", "setters": [(hex(f), hex(o)) for f, o in setters]})
    setter = setters[0][0]
    scallers = cm.callers(setter)
    if len(scallers) != 1 or cm.ram_callers(setter):
        raise Refusal(R.CONSTRAINT, stage, {"role": "dfu_reply_setter", "callers": [hex(x) for x in scallers]})
    registrar = cm.enclosing(scallers[0])
    ptr = services_mod._decode_reg(c, registrar, scallers[0], 0)
    reply = None if ptr is None or not ptr & 1 else c.file(ptr)
    if reply is None or not cm.is_evidenced_entry(reply):
        raise Refusal(R.BAD_OPERAND, stage, {"role": "dfu_reply_callback",
                                             "value": None if ptr is None else hex(ptr)})
    # The registrar itself (its call into the setter and the pointer it hands
    # over) is protected. Its other callees are NOT added here; the DFU
    # reassembly timer's lifecycle (creator, callback, stop, disconnect reset),
    # which the registrar also reaches, is located separately by
    # ``_dfu_timer_lifecycle`` (boot-services-r3-01).
    machine = tuple(sorted(set(cm.forward_closure([dispatcher, reply, setter])) | {registrar}))
    facts = {"init_handler": ihit, "dispatcher": dispatcher, "frame_buffer": sorted(shared),
             "reply_setter": setter, "reply_registrar": registrar, "reply_callback": reply}
    return machine, facts


def _dfu_timer_lifecycle(c: _Ctx, timer_fn: int, stage: str) -> tuple[tuple[int, ...], dict]:
    """Every function of the DFU reassembly timer's lifecycle (boot-services-r3-01).

    The located ``dfu_timer_fn`` only restarts the reassembly timer. The timer
    is created, stopped, timed out (its callback clears the reassembly state)
    and reset on disconnect by other functions that share its one RAM state
    literal. Seeds: every function that loads that literal. Returned: the BL
    forward closure of the seeds plus every Thumb code pointer a seed loads
    (the callback handed to the ROM timer create) and its BL closure.
    ``dfu_timer_fn`` loading anything other than exactly one RAM literal is an
    unknown form and refuses CONSTRAINT.
    """
    cm, d = c.cm, c.data
    lits = _ram_literals(c, timer_fn)
    if len(lits) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"role": "dfu_timer_state", "dfu_timer_fn": hex(timer_fn),
                                             "ram_literals": sorted(hex(x) for x in lits)})
    lit = next(iter(lits))
    users = tuple(sorted(f for f in cm.functions if lit in _ram_literals(c, f)))
    pointers = set()
    for u in users:
        for o in cm.functions[u]:
            r = thumb.ldr_literal(d, o)
            if r is not None and r[2] & 1 and cm.is_evidenced_entry(c.file(r[2])):
                pointers.add(c.file(r[2]))
    closure = tuple(sorted(set(cm.forward_closure(users)) | set(cm.forward_closure(sorted(pointers)))))
    creators = tuple(sorted(u for u in users if any(
        (r := thumb.ldr_literal(d, o)) is not None and r[2] & 1 and c.file(r[2]) in pointers
        for o in cm.functions[u])))
    facts = {"timer_state": lit, "timer_state_users": users, "timer_callbacks": tuple(sorted(pointers)),
             "timer_creators": creators}
    return closure, facts


def _g_cd(c: _Ctx) -> None:
    stage = "locate.cd"
    hit, m = c.anchor("cd_handler", stage)
    if not c.cm.is_evidenced_entry(hit):
        raise Refusal(R.SIG_MISSING, stage, {"role": "cd_handler", "E3": "not a function entry"})
    bls = c.cm.function_bls(hit)
    tail = [t for o, t in bls if c.cm.is_evidenced_entry(t)]
    if not tail:
        raise Refusal(R.SIG_MISSING, stage, {"role": "cd_handler", "reason": "no tail call"})
    enqueue = tail[-1]
    c.symbols["cd_handler"] = hit
    c.symbols["notify_enqueue"] = enqueue
    c.add_site("cd_handler", hit, len(c.sig("cd_handler")), "vendor", [("anchor", hit)], margin=m)
    ghit, gm = c.anchor("legacy_gate", stage)
    c.window_ok("legacy_gate", ghit, len(c.sig("legacy_gate")), stage)
    prelude = c.symbols.get("rx_prelude")
    gfn = c.cm.enclosing(ghit)
    # A CHECK, not a second derivation of the offset (it cannot disagree):
    # the gate's function must call the receive prelude.
    if prelude is None or not any(gfn in c.cm.owners(x) for x in c.cm.callers(prelude)):
        raise Refusal(R.CONSTRAINT, stage, {"role": "legacy_gate",
                                             "reason": "the gate's function does not call the receive prelude"})
    c.symbols["legacy_gate"] = ghit
    c.add_site("legacy_gate", ghit, len(c.sig("legacy_gate")), "vendor", [("anchor", ghit)], margin=gm)


def _g_a1(c: _Ctx) -> None:
    stage = "locate.a1"
    d = c.data
    hit, m = c.anchor("a1_handler", stage)
    if not c.cm.is_evidenced_entry(hit):
        raise Refusal(R.SIG_MISSING, stage, {"role": "a1_handler", "E3": "not a function entry"})
    callers = c.cm.callers(hit)
    # Route 2 (signature-soundness-r3, independent of the anchor): the target
    # of the BL at T of the sole ``cmp r1,#0xa1; beq T`` whose T is a BL,
    # whatever that BL calls. It is compared with the anchor by add_site
    # (ROUTE_DISAGREE), not pre-filtered to equal it.
    pairs = []
    for o in sorted(c.cm.insns):
        if thumb.hw(d, o) == 0x29A1:
            b = thumb.bcc(d, o + 2)
            if b is not None and b[0] == 0 and thumb.bl_target(d, b[1]) is not None:
                pairs.append(b[1])
    if len(callers) != 1 or c.cm.ram_callers(hit):
        raise Refusal(R.CONSTRAINT, stage, {"role": "a1_dispatch_call",
                                             "callers": [hex(x) for x in callers],
                                             "ram_callers": [hex(x) for x in c.cm.ram_callers(hit)],
                                             "cmp_a1": [hex(x) for x in pairs]})
    c.symbols["a1_handler"] = hit
    c.symbols["a1_dispatch_call"] = callers[0]
    c.add_site("a1_handler", hit, len(c.sig("a1_handler")), "vendor",
               [("anchor", hit), ("cmp-a1-dispatch", thumb.bl_target(d, pairs[0]) if len(pairs) == 1 else -1)],
               margin=m)
    lit_off = hit + S.ANCHOR_SITE["a1_state_literal"]
    rd, _, val = c.ldr(lit_off, "state_base", stage, reg=7)
    base = c.ram(val - S.RAW_STATE_LITERAL_ADJUST, "state_base_ram", stage)
    # Ladder: cmp r0,#n; beq arm_n for n = 1..8, right after the anchor.
    ladder = hit + len(c.sig("a1_handler"))
    arms = {}
    for i in range(S.A1_LADDER_ARMS):
        o = ladder + 4 * i
        b = thumb.bcc(d, o + 2)
        if thumb.hw(d, o) != 0x2800 | (i + 1) or b is None or b[0] != 0:
            raise Refusal(R.SIG_MISSING, stage, {"role": "a1_ladder", "arm": i + 1})
        arms[i + 1] = b[1]
    a4, a5 = arms[4], arms[5]
    sig_a = sigdsl.compile(S.SHAPES["arm04_layout_A"])
    sig_b = sigdsl.compile(S.SHAPES["arm04_layout_B"])
    if sigdsl.matches_at(d, sig_b, a4):
        layout, arm_len = "B", len(sig_b)
    elif sigdsl.matches_at(d, sig_a, a4):
        layout, arm_len = "A", len(sig_a)
    else:
        for text in S.PATCHED_FORMS["arm04"]:
            if sigdsl.matches_at(d, sigdsl.compile(text), a4):
                raise Refusal(R.ALREADY_PATCHED, stage, {"role": "arm04", "form": text})
        raise Refusal(R.FORM_UNKNOWN, stage, {"role": "arm04", "bytes": d[a4:a4 + 24].hex()})
    c.extra["layout"] = layout
    c.window_ok("arm04", a4, arm_len, stage)
    release = c.code_target(c.bl(a4 + 2, "owner_release", stage), "owner_release", stage)
    request = c.code_target(c.bl(a4 + 10, "owner_request", stage), "owner_request", stage)
    lit = c.ldr(a4, "arm04", stage, reg=0)[2]
    if lit != 0xFFFF:
        raise Refusal(R.BAD_OPERAND, stage, {"role": "arm04", "first_literal": hex(lit)})
    # r7 provenance: nothing between the entry ``ldr r7`` and arm 04 writes r7
    # along the ladder path (static route for raw_start).
    path = list(range(hit + S.ANCHOR_SITE["a1_after_state"], ladder + 4 * 4, 2)) + list(range(a4, a4 + 6, 2))
    if any(7 in thumb.writes_regs(d, o) for o in path if c.cm.is_insn(o)):
        raise Refusal(R.CONSTRAINT, stage, {"role": "raw_start", "reason": "r7 redefined"})
    raw_start = a4 + 6
    # ... and no other control-flow edge enters that path (the link-state rule,
    # signature-soundness-r3): nothing may land between the ``ldr r7`` and the
    # arm-4 beq, and the only edge into arm04..raw_start is the ladder's own
    # arm-4 beq. Another path reaching arm04 could carry a different r7, and
    # the hook stores mode 4 through r7.
    arm4_beq = ladder + 4 * 3 + 2
    foreign = [(hex(t), hex(s_), k) for t, s_, k in
               c.cm.edges_into(hit + S.ANCHOR_SITE["a1_state_literal"] + 2, ladder + 4 * 4)]
    foreign += [(hex(t), hex(s_), k) for t, s_, k in c.cm.edges_into(a4, raw_start + 1)
                if not (t == a4 and s_ == arm4_beq and k == "bcc")]
    if foreign:
        raise Refusal(R.CONSTRAINT, stage, {"role": "raw_start", "reason": "edge into the r7 path",
                                             "edges": foreign[:8]})
    # Route 2: the arm's own ``movs r0,#1; lsls r0,#11; bl`` (owner 0x800) found
    # by searching the arm window, not by the fixed +6.
    own = sigdsl.search(d, sigdsl.compile(S.SHAPES["owner_0x800_call"]), start=a4, end=a4 + arm_len)
    # A CHECK, not a second route: both arm forms pin these bytes at +6, so the
    # owner-0x800 call search can never disagree with arm04+6.
    if own != [raw_start]:
        raise Refusal(R.CONSTRAINT, stage, {"role": "raw_start", "owner_0x800_calls": [hex(x) for x in own]})
    c.add_site("arm04", a4, arm_len, f"layout-{layout}", [("ladder", a4)])
    c.add_site("raw_start", raw_start, 8, f"layout-{layout}", [("arm04+6", raw_start)])
    # Tail: arm 04's final ``b`` -> shared tail -> raw timer shape.
    tail = thumb.b_target(d, a4 + arm_len - 2)
    if tail is None:
        raise Refusal(R.BAD_OPERAND, stage, {"role": "arm04", "reason": "no tail branch"})
    fn_lo, fn_hi = c.cm.extent(hit)
    shape = sigdsl.compile(S.SHAPES["raw_timer"])
    in_fn = [h for h in sigdsl.search(d, shape, start=fn_lo, end=fn_hi)]
    near = [h for h in in_fn if tail <= h < tail + S.RAW_TIMER_WINDOW]
    if len(in_fn) != 2 or len(near) != 1:
        raise Refusal(R.SIG_AMBIGUOUS if in_fn else R.SIG_MISSING, stage,
                      {"role": "raw_timer_imm", "in_handler": [hex(h) for h in in_fn],
                       "near_tail": [hex(h) for h in near]})
    imm, decoy = near[0], [h for h in in_fn if h != near[0]][0]
    for h in (imm, decoy):
        c.window_ok("raw_timer", h, len(shape), stage)
    form = S.RAW_TIMER_IMM_FORMS.get(d[imm])
    if form is None or d[decoy] != 0x7D:
        raise Refusal(R.FORM_UNKNOWN, stage, {"role": "raw_timer_imm", "value": d[imm], "decoy": d[decoy]})
    tc = c.code_target(c.bl(imm + 10, "timer_create", stage), "timer_create", stage)
    cb_lit = c.ldr(imm + 6, "raw_timer", stage, reg=1)[2]
    slot_lit = c.ldr(imm - 2, "raw_timer", stage, reg=0)[2]
    timer_slot = c.ram(slot_lit - S.TIMER_SLOT_ADJUST, "timer_slot_ram", stage)
    # Route 2: of the two in-handler instances, the one at the SHARED tail: at
    # least two unconditional branches of the handler land on straight-line
    # code that runs into its ``ldr r0`` (global edge index, not arm 04's ``b``).
    shared = [h for h in in_fn if _merge_branches(c, h - 2, hit) >= 2]
    c.add_site("raw_timer_imm", imm, 1, form,
               [("arm04-tail", imm), ("shared-tail-instance", shared[0] if len(shared) == 1 else -1)], hits=2)
    # Arm 05 stop call (constraint 2 operand).
    stop_sig = sigdsl.compile(S.SHAPES["arm05_stop"])
    stops = [o + 2 for o in sigdsl.search(d, stop_sig, start=a5, end=a5 + S.RAW_TIMER_WINDOW)]
    if len(stops) != 1:
        raise Refusal(R.SIG_MISSING, stage, {"role": "raw_stop_call", "hits": len(stops)})
    stop = stops[0]
    stop_lit = None
    for o in range(stop - 4, a5 - 2, -2):         # nearest ``ldr r0`` feeding ``subs r0,#0x10``
        r = thumb.ldr_literal(d, o)
        if r is not None and r[0] == 0:
            stop_lit = r[2]
            break
        if 0 in thumb.writes_regs(d, o):
            break
    if stop_lit is None:
        raise Refusal(R.BAD_OPERAND, stage, {"role": "raw_stop_call", "expected": "ldr r0 literal"})
    tsd = c.code_target(c.bl(stop, "timer_stop_delete", stage), "timer_stop_delete", stage)
    c.callee_sig("timer_stop_delete", tsd, "raw_stop_call", stage)
    c.add_site("raw_stop_call", stop, 4, "vendor", [("arm05-window", stop)])
    # Producer: anchor + timer callback literal + one-shot BL at the handler tail.
    phit, pm = c.anchor("producer", stage)
    oneshots = [o for o, t in c.cm.function_bls(hit) if t == phit]
    # Constraint 1 (a CHECK): exactly one one-shot BL from the handler to the
    # producer. Route 2 (signature-soundness-r3): the raw timer's callback
    # literal, decoded independently and compared by add_site, NOT pre-checked
    # to equal the anchor (that made it a route that could never disagree).
    if not cb_lit & 1 or len(oneshots) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 1, "callback": hex(cb_lit),
                                             "producer": hex(phit), "oneshots": len(oneshots)})
    c.add_site("producer", phit, len(c.sig("producer")), "vendor",
               [("anchor", phit), ("timer-callback-literal", c.file(cb_lit))], margin=pm)
    c.symbols.update(arm04=a4, arm05=a5, raw_start=raw_start, raw_timer_imm=imm,
                     raw_timer_decoy=decoy, raw_stop_call=stop, producer=phit,
                     timer_create=tc, timer_stop_delete=tsd, owner_release=release,
                     owner_request=request)
    c.extra["raw_oneshot_call"] = oneshots[0]
    c.extra["a1_tail"] = tail
    c.extra["stop_literal"] = stop_lit
    c.symbols["state_base_ram"] = base
    c.symbols["timer_slot_ram"] = timer_slot
    if layout == "A":
        c.symbols["mode_byte_ram"] = base
    else:
        c.symbols["mode_byte_ram"] = base + 1
        c.symbols["active_byte_ram"] = base


def _merge_branches(c: _Ctx, at: int, fn: int, window: int = 8) -> int:
    """Unconditional branches of function ``fn`` whose target runs straight into ``at``.

    A target ``t <= at`` counts when every instruction from ``t`` up to ``at``
    is decoded and none is a branch or terminator (calls are allowed).
    """
    count, t = 0, at
    for _ in range(window):
        count += sum(1 for src, kind in c.cm.inbound_edges().get(t, ())
                     if kind == "b" and fn in c.cm.owners(src))
        prev = next((p for p in (t - 2, t - 4) if (i := c.cm.insns.get(p)) is not None
                     and p + i.length == t), None)
        if prev is None or c.cm.insns[prev].kind in ("b", "bcc", "bx", "pop_pc", "mov_pc", "udf", "invalid"):
            break
        t = prev
    return count


NOTIFY_SUBTYPE_WINDOW = 64       # instructions searched back along any one path from a slot


def _dominating_subtype(c: _Ctx, at: int) -> int | None:
    """Subtype immediate carried to the instruction at ``at`` on EVERY path.

    Backward dataflow over the CodeMap (signature-soundness-r3): from ``at``
    every predecessor is followed, both the fall-through predecessor and the
    source of every ``b``/``bcc`` edge landing on an instruction. On each path
    the nearest ``strb rX,[rY,#5]`` is found, then the ``movs rX,#imm`` that
    last writes rX. The result is that immediate only when every path agrees;
    None when any path has no such store/immediate within the window, reaches
    a function entry, a call/pointer/switch edge, or writes rX otherwise, or
    when paths disagree. A store on a never-executed path therefore cannot
    relabel a slot: it disagrees with the live path.
    """
    cm, d = c.cm, c.data
    inbound = cm.inbound_edges()

    def fall_pred(x: int) -> int | None:
        for p in (x - 2, x - 4):
            i = cm.insns.get(p)
            if i is not None and p + i.length == x and i.kind not in (
                    "b", "bx", "pop_pc", "mov_pc", "udf", "invalid", "svc", "bkpt"):
                return p
        return None

    found: set[int | None] = set()
    todo, seen = [(at, None, 0)], set()
    while todo:
        x, reg, n = todo.pop()
        if (x, reg) in seen:
            continue
        seen.add((x, reg))
        if n >= NOTIFY_SUBTYPE_WINDOW or x in cm.functions:
            found.add(None)
            continue
        preds = []
        fp = fall_pred(x)
        if fp is not None:
            preds.append(fp)
        for src, kind in inbound.get(x, ()):
            if kind in ("b", "bcc") and cm.is_insn(src):
                preds.append(src)
            else:
                found.add(None)
        if not preds:
            found.add(None)
        for p in preds:
            h = thumb.hw(d, p)
            if reg is None:
                todo.append((p, (h & 7) if h & 0xFFC0 == 0x7140 else None, n + 1))   # strb rX,[rY,#5]
            elif h & 0xF800 == 0x2000 and (h >> 8) & 7 == reg:
                found.add(h & 0xFF)                                                   # movs rX,#imm
            elif reg in thumb.writes_regs(d, p):
                found.add(None)
            else:
                todo.append((p, reg, n + 1))
        if None in found:
            return None
    return found.pop() if len(found) == 1 else None


def _notify_slots(c: _Ctx) -> None:
    stage = "locate.notify"
    d, p = c.data, c.symbols["producer"]
    offs = sorted(c.cm.functions[p])
    slots = []
    for i, o in enumerate(offs):
        h = thumb.hw(d, o)
        if h & 0xFFC0 != 0x74C0 or thumb.hw(d, o + 2) != 0xA801:   # strb rX,[rN,#0x13]; add r0,sp,#4
            continue
        slot = o + 4
        if thumb.bl_target(d, slot) is not None:
            kind = "bl"
        elif d[slot:slot + 4] == thumb.NOP2:
            kind = "nop"
        else:
            raise Refusal(R.FORM_UNKNOWN, stage, {"role": "notify_call", "slot": hex(slot)})
        # Subtype by dataflow along the path (signature-soundness-r3): walking
        # back from the slot through straight-line fall-through predecessors
        # with NO inbound edge, the nearest ``strb rX,[rY,#5]`` and then the
        # ``movs rX,#imm`` feeding it (no edge may land after the movs either).
        # Address order alone could pick a store on a never-executed path.
        sub = _dominating_subtype(c, slot)
        if sub is None:
            # A subtype not fed by a ``movs`` immediate is an unknown form: a
            # typed refusal, never an untyped crash in the ordering below.
            raise Refusal(R.BAD_OPERAND, stage, {"role": "notify_call", "slot": hex(slot),
                                                 "reason": "no single movs-fed subtype store reaches the slot "
                                                           "on every path"})
        slots.append((slot, sub, kind))
    if len(slots) != 4 or sorted(s for _, s, _ in slots) != [1, 2, 3, 5]:
        raise Refusal(R.SIG_MISSING, stage, {"notify_slots": [(hex(a), b, k) for a, b, k in slots]})
    kinds = {s: k for _, s, k in slots}
    if kinds[3] != "bl":
        raise Refusal(R.FORM_UNKNOWN, stage, {"role": "notify_call", "subtype": 3, "kind": kinds[3]})
    others = {kinds[s] for s in (1, 2, 5)}
    if len(others) != 1:
        raise Refusal(R.FORM_MIXED, stage, {"notify_kinds": kinds})
    enqueue = c.symbols.get("notify_enqueue")
    for slot, sub, kind in slots:
        if kind == "bl" and thumb.bl_target(d, slot) != enqueue:
            raise Refusal(R.CONSTRAINT, stage, {"constraint": 6, "slot": hex(slot)})
    c.extra["notify_calls"] = tuple(slots)
    c.extra["notify_form"] = "vendor" if others == {"bl"} else "upstream"


def _g_optical(c: _Ctx) -> None:
    stage = "locate.optical"
    d = c.data
    hit, m = c.anchor("optical_arm", stage)
    tail_sig = sigdsl.compile(S.SHAPES["optical_return_tail"])
    tails = sigdsl.search(d, tail_sig, start=hit - S.OPTICAL_TAIL_WINDOW, end=hit)
    if len(tails) != 1:
        raise Refusal(R.SIG_MISSING, stage, {"role": "optical_return_tail", "hits": len(tails)})
    tail = tails[0]
    entry_sig = sigdsl.compile(S.SHAPES["sensor_enable_entry"])
    cands = [o for o in range(tail, tail - S.SENSOR_ENTRY_WINDOW, -2)
             if sigdsl.matches_at(d, entry_sig, o)]
    if not cands:
        c.patched_or_missing("sensor_enable", stage, window=(tail - S.SENSOR_ENTRY_WINDOW, tail),
                             called_entry=True)
    se = cands[0]
    c.window_ok("optical_arm", hit, len(c.sig("optical_arm")), stage)
    if not c.cm.is_evidenced_entry(se) or len(c.cm.callers(se)) != 1 or c.cm.ram_callers(se):
        raise Refusal(R.CONSTRAINT, stage, {"role": "sensor_enable", "entry": c.cm.is_evidenced_entry(se),
                                             "callers": len(c.cm.callers(se)),
                                             "ram_callers": len(c.cm.ram_callers(se))})
    cancel = c.code_target(c.bl(se + 4, "indicator_cancel", stage), "indicator_cancel", stage)
    c.symbols.update(optical_arm=hit, optical_return_tail=tail, sensor_enable=se,
                     sensor_enable_resume=se + S.SENSOR_RESUME_ADJUST, indicator_cancel=cancel)
    c.add_site("optical_arm", hit, len(c.sig("optical_arm")), "vendor", [("anchor", hit)], margin=m)
    # Route 2: the CodeMap function that owns the optical arm (ownership by
    # recursive descent, not the backwards pattern walk of route 1).
    own = c.cm.owners(hit)
    c.add_site("sensor_enable", se, 6, "vendor",
               [("tail-walkback", se), ("optical-arm-owner", own[0] if len(own) == 1 else -1)])


def _g_chip(c: _Ctx) -> None:
    stage = "locate.chip"
    hit, m = c.anchor("chip_control", stage)
    if not c.cm.is_evidenced_entry(hit):
        raise Refusal(R.SIG_MISSING, stage, {"role": "chip_control", "E3": "not a function entry"})
    sig = c.sig("chip_control")
    write = c.code_target(c.bl(hit + len(sig) - 6, "chip_write", stage), "chip_write", stage)
    # Route 2: the one CodeMap function whose instructions carry the VC30F
    # control register (0x7b) and both of its RUN/STOP values, by content.
    want = {bytes.fromhex(x) for x in S.CHIP_CONTROL_IMMEDIATES}
    writers = [f for f, offs in c.cm.functions.items()
               if want <= {c.data[o:o + 2] for o in offs}]
    c.symbols.update(chip_control=hit, chip_write=write)
    c.add_site("chip_control", hit, len(sig), "vendor",
               [("anchor", hit), ("vc30f-control-writer", writers[0] if len(writers) == 1 else -1)], margin=m)


def _accel_literals(c: _Ctx, fn: int, reg: int | None) -> set[int]:
    out = set()
    for o in c.cm.functions[fn]:
        r = thumb.ldr_literal(c.data, o)
        if r is not None and (reg is None or r[0] == reg) and RAM_WINDOW[0] <= r[2] < RAM_WINDOW[1]:
            out.add(r[2])
    return out


def _g_accel(c: _Ctx) -> None:
    stage = "locate.accel"
    d = c.data
    whit, wm = c.anchor("accel_wake", stage)
    if not c.cm.is_evidenced_entry(whit):
        raise Refusal(R.SIG_MISSING, stage, {"role": "accel_wake", "E3": "not a function entry"})
    wlits = {c.ldr(whit + k, "accel_wake", stage, reg=4)[2] for k in S.ANCHOR_SITE["accel_wake_ldr"]}
    ihit, im = c.anchor("idle", stage)
    site = ihit + S.ANCHOR_SITE["idle"]
    c.window_ok("idle", site, 4, stage)
    ifn = c.cm.enclosing(site)
    ilits = _accel_literals(c, ifn, 4)
    shit, sm = c.anchor("chip_selector", stage)
    c.window_ok("chip_selector", shit, 14, stage)
    sfn = c.cm.enclosing(shit)
    slits = _accel_literals(c, sfn, None)
    base = wlits & ilits & slits
    if len(wlits) != 1 or len(base) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 5, "wake": sorted(map(hex, wlits)),
                                             "idle": sorted(map(hex, ilits)), "selector": sorted(map(hex, slits))})
    accel_base = c.ram(base.pop(), "accel_driver_base_ram", stage)
    if len(c.cm.callers(ifn)) != 1 or c.cm.ram_callers(ifn):
        raise Refusal(R.CONSTRAINT, stage, {"role": "idle_site", "callers": len(c.cm.callers(ifn)),
                                             "ram_callers": len(c.cm.ram_callers(ifn))})
    # Route 2 for the idle site: over EVERY function that loads the accelerometer
    # base (from the wake anchor's literal) into r4, the unique idle-request
    # consumer ``ldrb r0,[r4,#6]; cmp r0,#0``; independent of the idle anchor.
    consumer = sigdsl.compile(S.SHAPES["idle_consumer"])
    owners_r4 = {e for w, users in c.cm.literal_users.items() if thumb.u32(d, w) == accel_base
                 for u in users if thumb.ldr_literal(d, u)[0] == 4 for e in c.cm.owners(u)}
    consumers = sorted({o for f in owners_r4 for o in c.cm.functions[f] if sigdsl.matches_at(d, consumer, o)})
    c.symbols.update(accel_wake=whit, idle_site=site, chip_selector=shit,
                     accel_driver_base_ram=accel_base)
    c.add_site("accel_wake", whit, len(c.sig("accel_wake")), "vendor", [("anchor", whit)], margin=wm)
    c.add_site("idle_site", site, 4, "vendor",
               [("anchor", site), ("accel-base-consumer-scan", consumers[0] if len(consumers) == 1 else -1)],
               margin=im)
    c.add_site("chip_selector", shit, 14, "vendor", [("anchor", shit)], margin=sm)
    # Branches: beq 0x23 -> stk, beq 0x44 -> lis, beq 0x48 -> x48; b -> shared return.
    stk = thumb.bcc(d, shit + 2)[1]
    lis = thumb.bcc(d, shit + 6)[1]
    x48_beq = shit + 10
    x48 = thumb.bcc(d, x48_beq)[1]
    ret = thumb.b_target(d, shit + 12)
    island = stk - 2
    if thumb.b_target(d, island) != ret or thumb.b_target(d, x48 - 2) != ret:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "reason": "terminators before branches"})
    if x48 & 3 or not x48 < ret:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "x48": hex(x48), "return": hex(ret)})
    # Exactly one inbound edge (the selector beq); no BL into the region.
    inbound = []
    for o, ins in c.cm.insns.items():
        if x48 <= o < ret:
            continue
        if ins.kind in ("b", "bcc", "bl") and ins.target is not None and x48 <= ins.target < ret:
            inbound.append(o)
    inbound += [site for site, (_, _, targets) in c.cm.switch_tables.items()
                if not x48 <= site < ret and any(x48 <= t < ret for t in targets)]
    if inbound != [x48_beq]:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "inbound": [hex(x) for x in sorted(inbound)]})
    # RAM-executed code calling into the region (thumb-correctness-r2-02).
    ram_in = c.cm.ram_edges_into(x48, ret)
    if ram_in:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "reason": "RAM-executed BL into the region",
                                             "edges": [(hex(t), hex(s)) for t, s in ram_in[:8]]})
    # Live code outside the region READING data inside it through a
    # pc-relative literal or ``adr`` (thumb-correctness-r2-01): overwriting
    # that word with helper code would corrupt a live load.
    reads = codemap_mod.data_reads_into(c.cm, x48, ret)
    if reads:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "reason": "live code reads data inside the region",
                                             "reads": [(hex(u), k, hex(w)) for u, k, w in reads[:8]]})
    coincidences = _adjudicate_pointers(c, x48, ret, stage)
    c.extra["coincidences"] = coincidences
    c.symbols.update(stk_branch=stk, lis_branch=lis, x48_start=x48, x48_end=ret,
                     x48_redirect_island=island)
    # Single route each: the inbound-edge scan above is constraint 8 (it must
    # equal [x48_beq]); its "route" would always equal selector+10.
    c.add_site("x48_beq", x48_beq, 2, "vendor", [("selector+10", x48_beq)])
    c.add_site("x48_region", x48, ret - x48, "vendor", [("selector-beq", x48)])


def _adjudicate_pointers(c: _Ctx, start: int, end: int, stage: str) -> tuple[tuple[int, str], ...]:
    """Words pointing into [start, end): stored pointers refuse; coincidences are recorded."""
    d, out = c.data, []
    lo, hi = c.abs(start), c.abs(end)
    for w in range(PAYLOAD_START, len(d) - 3, 4):
        v = thumb.u32(d, w)
        if not lo <= (v & ~1) < hi:
            continue
        if w in c.cm.literal_users:
            raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "pointer": hex(w), "kind": "ldr literal"})
        if v & 1 and c.cm.is_entry(c.file(v)):
            raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "pointer": hex(w), "kind": "code pointer"})
        if c.cm.is_insn(w) and c.cm.is_insn(w + 2) and not v & 1 and c.cm.owners(w):
            a, b = thumb.classify(d, w).kind, thumb.classify(d, w + 2).kind
            out.append((w, f"{d[w:w + 2].hex()}:{a} {d[w + 2:w + 4].hex()}:{b}"))
            continue
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 8, "pointer": hex(w), "kind": "data or unreached"})
    return tuple(out)


def _g_disconnect(c: _Ctx) -> None:
    stage = "locate.disconnect"
    d = c.data
    hit, m = c.anchor("disc_hook", stage)
    site = hit + S.ANCHOR_SITE["disc_hook"]
    c.window_ok("disc_hook", site, 4, stage)
    cleanup = c.bl(site, "disc_hook", stage)
    sig = sigdsl.compile(S.CALLEE_SIGNATURES["disc_cleanup"])
    if not sigdsl.matches_at(d, sig, cleanup):
        # ALREADY_PATCHED only for a known helper form: the hook reaches code
        # that still calls the vendor cleanup (BL or Thumb literal pointer to a
        # function matching its signature). Anything else is an unknown or
        # altered cleanup and refuses TARGET_SIG (signature-soundness-r2).
        if _reaches_cleanup_wrapper(c, cleanup, sig):
            raise Refusal(R.ALREADY_PATCHED, stage, {"role": "disc_hook", "target": hex(cleanup),
                                                     "reason": "hook BL reaches a wrapper of the vendor cleanup"})
        raise Refusal(R.TARGET_SIG, stage, {"role": "disc_hook", "target": hex(cleanup),
                                            "callee": "disc_cleanup",
                                            "reason": "hook BL reaches neither the vendor cleanup nor a known wrapper"})
    c.code_target(cleanup, "disc_cleanup", stage)
    if c.cm.callers(cleanup) != (site,) or c.cm.ram_callers(cleanup):
        raise Refusal(R.CONSTRAINT, stage, {"role": "disc_cleanup", "callers": [hex(x) for x in c.cm.callers(cleanup)],
                                             "ram_callers": [hex(x) for x in c.cm.ram_callers(cleanup)]})
    # Route 2 for the hook site: the sole caller of the cleanup located by its
    # OWN signature over the whole payload (not the hook BL's decoded target).
    found = sigdsl.search(d, sig)
    cleanup_callers = c.cm.callers(found[0]) if len(found) == 1 else ()
    link = _link_state(c, hit, site, stage)
    c.symbols.update(disc_hook=site, disc_cleanup=cleanup, link_state_ram=link)
    c.add_site("disc_hook", site, 4, "vendor",
               [("anchor", site), ("signature-cleanup-sole-caller",
                                   cleanup_callers[0] if len(cleanup_callers) == 1 else -1)], margin=m)


def _g_gap(c: _Ctx) -> None:
    """GAP message dispatch and the advertising lifecycle (boot-services-r3-02).

    Derived from the located ``disc_hook`` (inside the connection-state
    handler), with no offset of its own:

    * ``conn``: the sole function owning the hook BL;
    * ``dispatcher``: the sole function whose BLs call ``conn`` (the GAP message
      dispatcher); ``handlers``: its in-image BL callees (device-state,
      connection-state, ... handlers);
    * ``adv_start``: in-image callees of ``conn`` that another handler also
      calls (the advertising (re)start routine reached on stack-ready and on
      disconnect);
    * ``adv_wrappers``: callees of ``adv_start`` that make no in-image BL (the
      upper-stack gateway wrappers: advertising parameter/data set, start);
    * ``adv_users``: every function calling one of those wrappers (the
      advertising-data builder with the 16-bit UUID list, GAP init, ...).

    All of them are protected; ``conn`` except the 4-byte ``disc_hook`` call
    slot, the one typed edit allowed there. Missing or ambiguous structure
    refuses (the group feeds the protected set: PROTECT_UNLOCATED).
    """
    stage = "locate.gap"
    cm = c.cm
    hook = c.symbols["disc_hook"]
    owners = cm.owners(hook)
    if len(owners) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"role": "gap_conn_handler", "owners": [hex(x) for x in owners]})
    conn = owners[0]
    callers = cm.callers(conn)
    disp = sorted({o for x in callers for o in cm.owners(x)})
    other = [(hex(s_), k) for s_, k in cm.inbound_edges().get(conn, ()) if k != "bl"]
    if len(disp) != 1 or cm.ram_callers(conn) or other:
        raise Refusal(R.CONSTRAINT, stage, {"role": "gap_dispatcher", "dispatchers": [hex(x) for x in disp],
                                             "ram_callers": [hex(x) for x in cm.ram_callers(conn)],
                                             "other_edges": other})
    dispatcher = disp[0]

    def callees(f: int) -> set[int]:
        return {t for _, t in cm.function_bls(f) if t in cm.functions and t != f}

    handlers = sorted(callees(dispatcher))
    if conn not in handlers:
        raise Refusal(R.CONSTRAINT, stage, {"role": "gap_dispatcher", "reason": "conn handler not a callee"})
    adv_start = sorted(t for t in callees(conn) if any(t in callees(h) for h in handlers if h != conn))
    wrappers = sorted({w for s_ in adv_start for w in callees(s_) if not callees(w)})
    if not adv_start or not wrappers:
        raise Refusal(R.SIG_MISSING, stage, {"role": "adv_start", "adv_start": [hex(x) for x in adv_start],
                                             "adv_wrappers": [hex(x) for x in wrappers]})
    users = sorted({o for w in wrappers for x in cm.callers(w) for o in cm.owners(x)})
    c.extra["gap"] = {"conn": conn, "dispatcher": dispatcher, "handlers": tuple(handlers),
                      "adv_start": tuple(adv_start), "adv_wrappers": tuple(wrappers), "adv_users": tuple(users),
                      "hook_slot": (hook, hook + 4)}


CLEANUP_WRAPPER_WINDOW = 0x60


def _reaches_cleanup_wrapper(c: _Ctx, target: int, sig) -> bool:
    """True when the code at ``target`` calls a vendor-cleanup-shaped function
    within ``CLEANUP_WRAPPER_WINDOW`` bytes (BL, or a Thumb literal pointer)."""
    d = c.data
    if not PAYLOAD_START <= target < len(d) - 4:
        return False
    for o in range(target, min(target + CLEANUP_WRAPPER_WINDOW, len(d) - 4), 2):
        t = thumb.bl_target(d, o)
        if t is not None and t != target and sigdsl.matches_at(d, sig, t):
            return True
        r = thumb.ldr_literal(d, o)
        if r is not None and r[2] & 1 and sigdsl.matches_at(d, sig, c.file(r[2])):
            return True
    return False


def _link_state(c: _Ctx, hit: int, site: int, stage: str) -> int:
    """``link_state_ram`` by two routes that must agree.

    Route 1 (r7 provenance, the same rule as ``raw_start``): the vendor store
    ``strb r0,[r7,#0x11]`` inside the anchor takes r7 from the nearest earlier
    ``ldr r7,=X`` of the SAME function; no instruction of that function between
    the load and the store may write r7, and no edge from outside may enter
    the span. Route 2: every ``ldr rB,=Y; ...; ldrb rN,[rB,#0x11]; cmp rN,#2``
    (the connected-state comparisons, at least two) names one address Y+0x11.
    """
    d = c.data
    store = hit + S.ANCHOR_SITE["disc_link_store"]
    fn = c.cm.enclosing(site)
    insns = sorted(o for o in c.cm.functions[fn] if o < store)
    loads = [o for o in insns if (r := thumb.ldr_literal(d, o)) is not None and r[0] == 7]
    if not loads or store not in c.cm.functions[fn]:
        raise Refusal(R.SIG_MISSING, stage, {"role": "link_state_ram", "reason": "no ldr r7 in the function"})
    ldr7 = loads[-1]
    between = [o for o in insns if ldr7 < o < store]
    if any(7 in thumb.writes_regs(d, o) for o in between):
        raise Refusal(R.CONSTRAINT, stage, {"role": "link_state_ram", "reason": "r7 redefined before the store",
                                             "ldr": hex(ldr7), "store": hex(store)})
    foreign = [(hex(t), hex(s)) for t, s, _ in c.cm.edges_into(ldr7 + 2, store + 2)
               if not ldr7 <= s < store]
    if foreign:
        raise Refusal(R.CONSTRAINT, stage, {"role": "link_state_ram", "reason": "edge into the r7 span",
                                             "edges": foreign[:8]})
    link = thumb.ldr_literal(d, ldr7)[2] + S.LINK_STATE_ADJUST
    compared: dict[int, int] = {}
    for o, ins in c.cm.insns.items():
        r = thumb.ldr_literal(d, o) if ins.kind == "ldr_lit" else None
        if r is None:
            continue
        cur = o + 2
        for _ in range(S.LINK_COMPARE_WINDOW):
            if not c.cm.is_insn(cur):
                break
            h = thumb.hw(d, cur)
            if (h & 0xF800 == 0x7800 and (h >> 3) & 7 == r[0]
                    and (h >> 6) & 0x1F == S.LINK_STATE_ADJUST
                    and d[cur + 2:cur + 4] == bytes([S.LINK_CONNECTED, 0x28 | (h & 7)])):
                addr = r[2] + S.LINK_STATE_ADJUST
                compared[addr] = compared.get(addr, 0) + 1
                break
            if r[0] in thumb.writes_regs(d, cur):
                break
            cur += c.cm.insns[cur].length
    if len(compared) != 1 or sum(compared.values()) < 2 or link not in compared:
        raise Refusal(R.ROUTE_DISAGREE, stage, {"role": "link_state_ram", "r7_store": hex(link),
                                                 "connected_compares": {hex(k): v for k, v in compared.items()}})
    return c.ram(link, "link_state_ram", stage)


def _g_rate(c: _Ctx) -> None:
    stage = "locate.rate"
    d = c.data
    bhit, bm = c.anchor("queue_retry_b", stage)
    fn = c.cm.enclosing(bhit)
    lo, hi = c.cm.extent(fn)
    a_sig = sigdsl.compile(S.SHAPES["queue_retry_a"])
    ahits = sigdsl.search(d, a_sig, start=lo, end=hi)
    if len(ahits) != 1:
        raise Refusal(R.SIG_MISSING if not ahits else R.SIG_AMBIGUOUS, stage, {"role": "queue_retry_a", "hits": len(ahits)})
    ahit = ahits[0]
    b6, b10 = S.ANCHOR_SITE["queue_retry_b"]
    limits = (ahit + 6, ahit + 14, bhit + b6, bhit + b10)
    forms = {S.RETRY_LIMIT_FORMS.get(d[o]) for o in limits}
    if None in forms or len(forms) != 1:
        raise Refusal(R.FORM_MIXED if None not in forms else R.FORM_UNKNOWN, stage,
                      {"role": "queue_retry_limits", "values": [d[o] for o in limits]})
    if len(c.cm.callers(fn)) != 1 or c.cm.ram_callers(fn):
        raise Refusal(R.CONSTRAINT, stage, {"role": "queue_retry", "callers": len(c.cm.callers(fn)),
                                             "ram_callers": len(c.cm.ram_callers(fn))})
    # Route 2: every retry-limit compare and argument in the function, by shape
    # and closed value set over the function's own instructions.
    cmp_sig = sigdsl.compile(S.SHAPES["queue_limit_cmp"])
    mov_sig = sigdsl.compile(S.SHAPES["queue_limit_movs"])
    fn_insns = sorted(c.cm.functions[fn])
    scanned = sorted({o + 2 for o in fn_insns if sigdsl.matches_at(d, cmp_sig, o) and d[o + 2] in S.RETRY_LIMIT_FORMS}
                     | {o for o in fn_insns if sigdsl.matches_at(d, mov_sig, o) and d[o] in S.RETRY_LIMIT_FORMS})
    if scanned != sorted(limits):
        raise Refusal(R.ROUTE_DISAGREE, stage, {"role": "queue_retry", "anchors": [hex(x) for x in limits],
                                                 "scan": [hex(x) for x in scanned]})
    c.extra["queue_retry_limits"] = limits
    c.add_site("queue_retry", limits[0], limits[3] + 1 - limits[0], forms.pop(),
               [("anchor-b-and-shape-a", limits[0]), ("function-limit-scan", scanned[0])], margin=bm)
    chit, cm_ = c.anchor("conn_param", stage)
    slot = chit + S.ANCHOR_SITE["conn_param"]
    c.window_ok("conn_param_call", slot, 4, stage)
    if thumb.bl_target(d, slot) is not None:
        cform = "vendor"
        # E4 + TARGET_SIG: the vendor slot must call the connection-parameter
        # request, never whatever function a BL there happens to reach.
        callee = c.code_target(c.bl(slot, "conn_param_call", stage), "conn_param_request", stage)
        c.callee_sig("conn_param_request", callee, "conn_param_call", stage)
    elif d[slot:slot + 4] == thumb.NOP2:
        cform = "upstream"
    else:
        raise Refusal(R.FORM_UNKNOWN, stage, {"role": "conn_param_call"})
    c.symbols["conn_param_call"] = slot
    c.add_site("conn_param_call", slot, 4, cform,
               [("anchor+40", slot), ("slot-before-final-timer-create", _call_slot_before_timer(c, slot, stage))],
               margin=cm_)
    mhit, mm = c.anchor("maintenance", stage)
    if not c.cm.is_evidenced_entry(mhit):
        raise Refusal(R.SIG_MISSING, stage, {"role": "maintenance_fn", "E3": "not a function entry"})
    ldr_off = mhit + S.ANCHOR_SITE["maintenance_ldr"]
    _, lit, value = c.ldr(ldr_off, "maintenance", stage, reg=0)
    mform = S.MAINTENANCE_FORMS.get(value)
    if mform is None:
        raise Refusal(R.FORM_UNKNOWN, stage, {"role": "maintenance_literal", "value": value})
    if c.cm.literal_users.get(lit) != (ldr_off,):
        # rate25 rewrites this word: a literal shared with any other load would
        # silently change that load's value too.
        raise Refusal(R.CONSTRAINT, stage, {"role": "maintenance_literal", "literal": hex(lit),
                                             "users": [hex(u) for u in c.cm.literal_users.get(lit, ())]})
    # Route 2: the maintenance function's only literal load whose value is a
    # known period form (by value domain, not by the fixed +24 position).
    periods = sorted({r[1] for o in c.cm.functions[mhit] if (r := thumb.ldr_literal(d, o)) is not None
                      and r[2] in S.MAINTENANCE_FORMS})
    c.symbols.update(maintenance_fn=mhit, maintenance_literal=lit)
    c.add_site("maintenance_literal", lit, 4, mform,
               [("ldr-at+24", lit), ("period-form-literal", periods[0] if len(periods) == 1 else -1)], margin=mm)
    lhit, lm = c.anchor("lease", stage)
    body = lhit + S.ANCHOR_SITE["lease"]
    c.window_ok("lease", body, 10, stage)
    stub = thumb.bl_target(d, body + 6)
    if stub is None or d[stub:stub + 2] != bytes.fromhex(S.LEASE_STUB):
        raise Refusal(R.TARGET_SIG, stage, {"role": "lease_body", "reason": "BL target is not a bx lr stub"})
    # Route 2: the enclosing function's only lease epilogue, walked back by the body length.
    lfn = c.cm.enclosing(body)
    epis = [o for o in c.cm.functions[lfn] if sigdsl.matches_at(d, sigdsl.compile(S.SHAPES["lease_epilogue"]), o)]
    c.symbols.update(lease_body=body, lease_epilogue=body + S.LEASE_EPILOGUE_ADJUST)
    c.add_site("lease_body", body, 10, "vendor",
               [("anchor+6", body),
                ("function-epilogue-walkback", epis[0] - S.LEASE_EPILOGUE_ADJUST if len(epis) == 1 else -1)],
               margin=lm)


def _call_slot_before_timer(c: _Ctx, slot: int, stage: str) -> int:
    """Route 2 for ``conn_param_call``: the 4-byte call slot (BL or ``nop; nop``)
    immediately before the containing function's sole ``bl timer_create``,
    walked backwards over decoded instructions (needs the A1 group's
    independently validated ``timer_create``)."""
    d, tc = c.data, c.symbols["timer_create"]
    fn = c.cm.enclosing(slot)
    finals = [o for o, t in c.cm.function_bls(fn) if t == tc]
    if len(finals) != 1:
        raise Refusal(R.SIG_MISSING, stage, {"role": "conn_param_call", "timer_create_calls": len(finals)})
    for o in sorted((x for x in c.cm.functions[fn] if x < finals[0]), reverse=True):
        if c.cm.insns[o].kind == "bl":
            return o
        if d[o - 2:o + 2] == thumb.NOP2 and c.cm.is_insn(o - 2):
            return o - 2
    return -1


def _g_hid(c: _Ctx) -> None:
    stage = "locate.hid"
    targets = []
    for role in ("hid_mouse_sender", "hid_consumer_press", "hid_consumer_release"):
        hit, _ = c.anchor(role, stage)
        if not c.cm.is_evidenced_entry(hit):
            raise Refusal(R.SIG_MISSING, stage, {"role": role, "E3": "not a function entry"})
        bls = c.cm.function_bls(hit)
        targets.append(bls[-1][1])
    if len(set(targets)) != 1:
        raise Refusal(R.ROUTE_DISAGREE, stage, {"role": "hid_notify", "targets": [hex(t) for t in targets]})
    c.symbols["hid_notify"] = c.code_target(targets[0], "hid_notify", stage)


def _g_versions(c: _Ctx) -> None:
    c.extra["version_records"] = c.cont.version_records


GROUPS: tuple[tuple[str, Callable[[_Ctx], None], tuple[str, ...]], ...] = (
    ("entry", _g_entry, ()),
    ("services", _g_services, ()),
    ("boot", _g_boot, ("entry", "services")),
    ("dfu", _g_dfu, ("services",)),
    ("cd", _g_cd, ("dfu",)),
    ("a1", _g_a1, ()),
    ("notify", _notify_slots, ("a1", "cd")),
    ("optical", _g_optical, ()),
    ("chip", _g_chip, ()),
    ("accel", _g_accel, ()),
    ("disconnect", _g_disconnect, ()),
    ("gap", _g_gap, ("disconnect",)),
    ("rate", _g_rate, ("a1",)),
    ("hid", _g_hid, ()),
    ("versions", _g_versions, ()),
)


# Groups whose items feed the protected set (design 6.6): failure to locate them
# refuses PROTECT_UNLOCATED.
PROTECT_GROUPS = frozenset({"entry", "services", "boot", "dfu", "cd", "gap"})


def _run(data: bytes) -> _Ctx:
    c = _Ctx(data)
    done: set[str] = set()
    for name, fn, deps in GROUPS:
        missing = [x for x in deps if x not in done]
        if missing:
            c.refusals[name] = Refusal(R.SIG_MISSING, f"locate.{name}", {"dependency": missing})
            continue
        c.current_group = name
        try:
            fn(c)
            done.add(name)
        except Refusal as exc:
            c.refusals[name] = exc
        except Exception as exc:  # noqa: BLE001 - an unseen image must refuse, never crash untyped
            c.refusals[name] = Refusal(R.BAD_OPERAND, f"locate.{name}",
                                       {"group": name, "unexpected": f"{type(exc).__name__}: {exc}"[:300]})
    return c


NESTED_IN = {"x48_beq": "chip_selector", "raw_start": "arm04"}

# Sites with ONE derivation of their offset (signature-soundness-r2): a
# "second route" computed from the same evidence can never disagree, so it is
# not claimed. Each is still constrained by the checks named here; rule E5
# (two independent routes) is NOT met for these roles.
SINGLE_ROUTE_ROLES = {
    "entry": "entry vector word; checked to be an evidenced function entry",
    "cd_handler": "anchor; checked to be an evidenced function entry",
    "legacy_gate": "anchor; its function must call the receive prelude (constraint)",
    "rx_prelude": "anchor; must lie in the DFU callback closure (constraint 7)",
    "optical_arm": "anchor; the return tail must lie within its window",
    "accel_wake": "anchor; its accelerometer-base literal must agree with idle and selector (constraint 5)",
    "chip_selector": "anchor; accelerometer-base literal agreement (constraint 5)",
    "raw_stop_call": "arm 05 window; callee checked by TARGET_SIG",
    "arm04": "A1 ladder arm 4; form checked against the two layouts",
    "raw_start": "arm04 + 6; both arm forms pin these bytes (owner-0x800 call checked)",
    "x48_beq": "selector + 10; constraint 8 requires it to be the region's only inbound edge",
    "x48_region": "selector beq target; constraint 8 (no other edge, data read or pointer into it)",
    # signature-soundness-r3: the "setup-window BL" route was the same BL as the
    # content-classified add function's sole caller (candidates are filtered to
    # callers inside setup), so it could never disagree.
    "service_call_uart": "content-classified add function's sole caller; must be one of setup's five BLs, "
                         "in classified order (constraint)",
    "service_call_dfu": "content-classified add function's sole caller; must be one of setup's five BLs, "
                        "in classified order (constraint)",
    "service_call_dis": "content-classified add function's sole caller; must be one of setup's five BLs, "
                        "in classified order (constraint)",
    "service_call_hid": "content-classified add function's sole caller; must be one of setup's five BLs, "
                        "in classified order (constraint)",
    "service_call_fee7": "content-classified add function's sole caller; must be one of setup's five BLs, "
                         "in classified order (constraint)",
}


def _nested(child: str, c0: int, c1: int, parent: str, p0: int, p1: int) -> bool:
    want = "service_setup" if child.startswith("service_call_") else NESTED_IN.get(child)
    return want == parent and p0 <= c0 and c1 <= p1


def _check_constraints(c: _Ctx) -> None:
    s = c.symbols
    stage = "locate.constraints"
    # 2: timer slot == state base + 0x10 == arm 05 stop argument.
    if not (s["timer_slot_ram"] == s["state_base_ram"] + S.TIMER_SLOT_ADJUST
            == c.extra["stop_literal"] - S.TIMER_SLOT_ADJUST):
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 2})
    # 3: layout <-> mode/active bytes.
    if c.extra["layout"] == "A":
        if s["mode_byte_ram"] != s["state_base_ram"] or "active_byte_ram" in s:
            raise Refusal(R.CONSTRAINT, stage, {"constraint": 3})
    elif s["mode_byte_ram"] != s["state_base_ram"] + 1 or s["active_byte_ram"] != s["state_base_ram"]:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 3})
    # 4: five distinct databases; FEE7 db + size == callback table; CRC at +12.
    svcs = c.extra["services"]
    if len({x.database for x in svcs}) != 5:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 4})
    fee7 = [x for x in svcs if x.kind == "FEE7"][0]
    if s["crc16_table"] != fee7.callback_table + 12:
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 4, "crc16": hex(s["crc16_table"])})
    # 6: notify enqueue target.
    if any(k == "bl" and thumb.bl_target(c.data, o) != s["notify_enqueue"]
           for o, _, k in c.extra["notify_calls"]):
        raise Refusal(R.CONSTRAINT, stage, {"constraint": 6})
    # 9: located windows do not overlap, except declared sub-windows.
    spans = sorted((x.offset, x.offset + x.length, x.role) for x in c.sites.values())
    for i, (a0, a1, ra) in enumerate(spans):
        for b0, b1, rb in spans[i + 1:]:
            if b0 >= a1:
                break
            if not (_nested(rb, b0, b1, ra, a0, a1) or _nested(ra, a0, a1, rb, b0, b1)):
                raise Refusal(R.CONSTRAINT, stage, {"constraint": 9, "overlap": [ra, rb]})
    # E5: at least two routes for every site that is not DECLARED single-route.
    for site in c.sites.values():
        if len(site.routes) < PATCH_ROLES_MIN_ROUTES and site.role not in SINGLE_ROUTE_ROLES:
            raise Refusal(R.ROUTE_DISAGREE, stage, {"role": site.role, "routes": len(site.routes)})
        if site.role in SINGLE_ROUTE_ROLES and len(site.routes) != 1:
            raise Refusal(R.ROUTE_DISAGREE, stage, {"role": site.role, "routes": len(site.routes),
                                                     "reason": "declared single-route"})


def _sitemap(c: _Ctx) -> SiteMap:
    missing = [k for k in CODE_SYMBOLS if k not in c.symbols]
    ram_missing = [k for k in RAM_SYMBOLS if k not in c.symbols
                   and not (k == "active_byte_ram" and c.extra["layout"] == "A")]
    if missing or ram_missing:
        raise Refusal(R.SIG_MISSING, "locate", {"symbols": missing + ram_missing})
    prot, carve = protect.compute(c.data, c.cont, c.cm, c.symbols, c.extra)
    body = {
        "bias": c.bias, "layout": c.extra["layout"],
        "sites": {k: asdict(v) for k, v in sorted(c.sites.items())},
        "symbols": dict(sorted(c.symbols.items())),
        "notify_calls": [list(x) for x in c.extra["notify_calls"]],
        "queue_retry_limits": list(c.extra["queue_retry_limits"]),
        "version_records": [list(x) for x in c.extra["version_records"]],
        "services": [asdict(x) for x in c.extra["services"]],
        "dfu_closure": list(c.extra["dfu_closure"]),
        "protected": [list(x) for x in prot],
        "carve_outs": [list(x) for x in carve],
        "coincidences": [list(x) for x in c.extra["coincidences"]],
    }
    return SiteMap(
        bias=c.bias, layout=c.extra["layout"], sites=dict(sorted(c.sites.items())),
        symbols=dict(sorted(c.symbols.items())), notify_calls=c.extra["notify_calls"],
        queue_retry_limits=c.extra["queue_retry_limits"], version_records=c.extra["version_records"],
        services=c.extra["services"], dfu_closure=c.extra["dfu_closure"], protected=prot,
        carve_outs=carve, coincidences=c.extra["coincidences"], digest=canonical_sha256(body),
    )


def refuse_denied(data: bytes, stage: str) -> None:
    """Design 9.2: no code path reads a revoked image past hashing it.

    Checked at the start of every public locator entry point (and by
    ``align.witness``) against the revoked file AND payload hashes, so a
    caller that skips ``identify`` cannot disassemble a revoked image."""
    from whip.fwadapter.contracts import REVOKED_SHA256
    from whip.fwadapter.registry import REVOKED_PAYLOAD_SHA256
    file_sha = hashlib.sha256(data).hexdigest()
    payload_sha = hashlib.sha256(data[PAYLOAD_START:]).hexdigest()
    if file_sha in REVOKED_SHA256 or payload_sha in REVOKED_PAYLOAD_SHA256 or payload_sha in REVOKED_SHA256:
        raise Refusal(R.DENY_REVOKED, stage, {"file_sha256": file_sha, "payload_sha256": payload_sha},
                      not_done="the image was hashed only; nothing was parsed or located")


def locate(data: bytes, *, identity: Identity | None = None) -> SiteMap:
    """Complete SiteMap or Refusal (never partial)."""
    refuse_denied(data, "locate")
    if identity is not None and identity.file_sha256 != hashlib.sha256(data).hexdigest():
        raise Refusal(R.CONSTRAINT, "locate", {"reason": "identity does not describe these bytes"})
    c = _run(data)
    if c.refusals:
        patched = sorted(k for k, v in c.refusals.items() if v.code is R.ALREADY_PATCHED)
        # A protected group that failed for any reason OTHER than a known
        # patched form refuses PROTECT_UNLOCATED even when another group looks
        # patched (signature-soundness-r2): ALREADY_PATCHED must not mask it.
        # (A group skipped only because a dependency failed is that
        # dependency's consequence, not a separate unlocated group.)
        unlocated = [n for n, _, _ in GROUPS if n in PROTECT_GROUPS and n in c.refusals
                     and c.refusals[n].code is not R.ALREADY_PATCHED
                     and "dependency" not in c.refusals[n].detail]
        if unlocated:
            name = unlocated[0]
            cause = c.refusals[name]
            raise Refusal(R.PROTECT_UNLOCATED, cause.stage,
                          {"group": name, "cause": cause.code.value, **cause.detail,
                           **({"patched_groups": patched} if patched else {})},
                          not_done="nothing was located, planned or built")
        if patched:
            first = c.refusals[patched[0]]
            raise Refusal(R.ALREADY_PATCHED, first.stage,
                          {"groups": patched, **first.detail})
        name = next(n for n, _, _ in GROUPS if n in c.refusals)
        raise c.refusals[name]
    try:
        _check_constraints(c)
        return _sitemap(c)
    except Refusal:
        raise
    except Exception as exc:  # noqa: BLE001 - typed refusal, never an untyped crash
        raise Refusal(R.CONSTRAINT, "locate.constraints",
                      {"unexpected": f"{type(exc).__name__}: {exc}"[:300]}) from exc


def gap_lifecycle(data: bytes) -> dict:
    """The located GAP dispatch / advertising lifecycle of ``data`` (``_g_gap``)
    plus main()'s direct init callees (``_g_boot``), for the E-ADV emulated proof.

    Same derivation as the protected set (no offset of its own); a base whose
    ``gap`` or ``boot`` group does not locate refuses ``PROTECT_UNLOCATED``.
    """
    refuse_denied(data, "locate.gap_lifecycle")
    c = _run(data)
    gap, boot = c.extra.get("gap"), c.extra.get("boot")
    if gap is None or boot is None:
        cause = c.refusals.get("gap") or c.refusals.get("boot")
        raise Refusal(R.PROTECT_UNLOCATED, "locate.gap_lifecycle",
                      {"group": "gap" if gap is None else "boot",
                       **({"cause": cause.code.value} if cause is not None else {})})
    return {**gap, "init_callees": tuple(boot["init_callees"])}


def locate_report(data: bytes) -> dict[str, object]:
    """Diagnostic only: per-role Site or Refusal. Cannot feed ``plan``."""
    refuse_denied(data, "locate_report")
    c = _run(data)
    out: dict[str, object] = dict(c.sites)
    for name, ref in c.refusals.items():
        out[f"group:{name}"] = ref
    out["_symbols"] = dict(c.symbols)
    out["_site_groups"] = dict(c.site_group)
    return out


def sitemap_json(sm: SiteMap) -> dict:
    """JSON-able view of a SiteMap (manifest and CLI)."""
    return {
        "bias": sm.bias, "layout": sm.layout, "digest": sm.digest,
        "sites": {k: asdict(v) for k, v in sm.sites.items()},
        "symbols": dict(sm.symbols),
        "notify_calls": [list(x) for x in sm.notify_calls],
        "queue_retry_limits": list(sm.queue_retry_limits),
        "version_records": [list(x) for x in sm.version_records],
        "services": [asdict(x) for x in sm.services],
        "dfu_closure": list(sm.dfu_closure),
        "protected": [list(x) for x in sm.protected],
        "carve_outs": [list(x) for x in sm.carve_outs],
        "coincidences": [list(x) for x in sm.coincidences],
    }


# ------------------------------------------------- extended (phase 2/3) ----
EXTENDED_SYMBOLS = (
    "lis_ctrl1_write", "lis_writer", "a1_oneshot_call", "a1_epilogue", "raw_timer_path",
    "dispatch_3b_hook", "handler_3b", "motion_setter", "motion_release", "stk_active",
    "stk_init", "stk_init_end", "stk_init_branch", "reset_selector", "stk_reset_branch",
    "hid_mouse_sender", "hid_consumer_press", "hid_consumer_release", "hid_swipe_scheduler",
    "hid_map_iphone", "hid_map_touch",
)


def locate_extended(data: bytes, sitemap: SiteMap | None = None) -> dict:
    """Diagnostic: the LIS2DW12/3B/HID sites of design phases 2 and 3.

    Requires a complete base SiteMap. Every value is derived from a catalogue
    anchor, a decoded operand or a cross-route; uniqueness and margins follow
    the same rules as ``locate``. Not part of the contract SiteMap and not used
    by any admitted recipe; refuses rather than return a partial result.
    """
    refuse_denied(data, "locate.extended")
    sm = sitemap or locate(data)
    c = _Ctx(data)
    stage = "locate.extended"
    d, s = data, sm.symbols
    out: dict = {}

    def ext_anchor(role: str) -> int:
        a = S.EXTENDED_ANCHORS[role]
        sig = sigdsl.compile(a.text, align=a.align)
        hits = sigdsl.search(d, sig)
        if len(hits) != a.expect:
            raise Refusal(R.SIG_MISSING if not hits else R.SIG_AMBIGUOUS, stage, {"role": role, "hits": len(hits)})
        m = sigdsl.margin(d, sig, hits[0])
        if m < sig.required_margin:
            raise Refusal(R.SIG_LOW_MARGIN, stage, {"role": role, "margin": m})
        return hits[0]

    ctrl1 = s["lis_branch"] + S.EXTENDED_SITE["lis_ctrl1_write"]
    if not sigdsl.matches_at(d, sigdsl.compile(S.LIS_CTRL1_WRITE), ctrl1):
        raise Refusal(R.SIG_MISSING, stage, {"role": "lis_ctrl1_write"})
    out["lis_ctrl1_write"] = ctrl1
    out["lis_writer"] = c.code_target(c.bl(ctrl1 + 4, "lis_writer", stage), "lis_writer", stage)
    oneshots = [o for o, t in c.cm.function_bls(s["a1_handler"]) if t == s["producer"]]
    if len(oneshots) != 1:
        raise Refusal(R.CONSTRAINT, stage, {"role": "a1_oneshot_call", "hits": len(oneshots)})
    out["a1_oneshot_call"] = oneshots[0]
    out["a1_epilogue"] = oneshots[0] + 4
    out["raw_timer_path"] = s["raw_timer_imm"] - 2
    hook = ext_anchor("dispatch_3b")
    out["dispatch_3b_hook"] = hook + S.EXTENDED_SITE["dispatch_3b_hook"]
    beq = thumb.bcc(d, hook + S.EXTENDED_SITE["dispatch_3b_beq"])
    handler = None if beq is None else thumb.bl_target(d, beq[1])
    if handler is None or not c.cm.is_entry(handler):
        raise Refusal(R.BAD_OPERAND, stage, {"role": "handler_3b"})
    out["handler_3b"] = handler
    hb = set(c.cm.bl_targets_of(handler))
    setter = ext_anchor("motion_setter")
    if setter not in hb:
        raise Refusal(R.ROUTE_DISAGREE, stage, {"role": "motion_setter"})
    out["motion_setter"] = setter
    release = hb & set(c.cm.bl_targets_of(s["disc_cleanup"]))
    if len(release) != 1:
        raise Refusal(R.ROUTE_DISAGREE, stage, {"role": "motion_release", "shared": sorted(map(hex, release))})
    out["motion_release"] = release.pop()
    out["stk_active"] = ext_anchor("stk_active")
    out["stk_init"] = ext_anchor("stk_init")
    out["stk_init_end"] = out["stk_init"] + S.EXTENDED_SITE["stk_init_size"]
    if thumb.bcc(d, s["chip_selector"] + 2)[1] != s["stk_branch"]:
        raise Refusal(R.CONSTRAINT, stage, {"role": "stk_init_branch"})
    out["stk_init_branch"] = s["chip_selector"] + 2
    rs = ext_anchor("reset_selector")
    out["reset_selector"] = rs
    out["stk_reset_branch"] = rs + S.EXTENDED_SITE["stk_reset_branch"]
    for role in ("hid_mouse_sender", "hid_consumer_press", "hid_consumer_release"):
        a = S.ANCHORS[role]
        hits = sigdsl.search(d, sigdsl.compile(a.text))
        if len(hits) != 1:
            raise Refusal(R.SIG_MISSING, stage, {"role": role})
        out[role] = hits[0]
    out["hid_native_release_calls"] = c.cm.callers(out["hid_consumer_release"])
    out["hid_swipe_scheduler"] = ext_anchor("hid_swipe_scheduler")
    for role, prefix in (("hid_map_iphone", S.HID_MOUSE_PREFIX), ("hid_map_touch", S.HID_TOUCH_PREFIX)):
        blob = bytes.fromhex(prefix + S.HID_CONSUMER_DESCRIPTOR)
        hits = sigdsl.search(d, sigdsl.exact(blob))
        if len(hits) != 1:
            raise Refusal(R.SIG_MISSING if not hits else R.SIG_AMBIGUOUS, stage, {"role": role})
        out[role] = hits[0]
        out[role + "_consumer"] = hits[0] + len(bytes.fromhex(prefix))
    return out
