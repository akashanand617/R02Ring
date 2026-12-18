"""E-ADV: emulated advertising (re)start, base versus output.

A ring that stops advertising can never be reflashed. Statically the GAP
dispatcher, its handlers, the advertising (re)start routine, the upper-stack
advertising wrappers and their users are protected (``locate._g_gap``,
``protect.compute``); this proof runs the paths that START advertising on the
base and on the output and requires the output to ask the stack for exactly the
same advertising calls with byte-identical arguments.

Every function is derived from the located GAP structure
(``locate.gap_lifecycle``), never an offset:

* advertising wrappers: ``adv_wrappers`` plus every ``adv_start`` function that
  makes no in-image BL (the upper-stack gateway wrappers). A trapped ROM call
  whose return address lies inside one of them is an ADVERTISING CALL;
* restart routine(s): the ``adv_start`` functions that call a wrapper;
* start wrapper: the target of the LAST wrapper BL of the restart routine (the
  advertising-start request; its parameter sets come first).

Paths (each run from the image's own reset RAM, ROM trapped and returning 0):

``gap_init``      every ``adv_users`` function that is a direct init callee of
                  main(): GAP init, which sets advertising parameters, the
                  advertising data and the scan response;
``stack_ready``   every GAP handler other than the connection-state handler
                  that calls a restart routine (the device-state handler), with
                  its state argument ``r0`` = each value 0..255;
``disconnect``    the connection-state handler (``conn``) with ``r0`` = 0 and
                  new state ``r1`` in 0..3 and cause ``r2`` in ``DISC_CAUSES``,
                  from reset RAM and with the raw-mode byte preset to 4
                  (disconnect during a Gesture session). In a hooked build this
                  runs the ``disc_hook`` helper for real before the restart.

An advertising call is recorded as (wrapper, gateway op ``r0``, every one of
``r1``..``r3`` that the wrapper itself writes before its gateway BL, and, when
the wrapper writes both ``r2`` and ``r3`` with ``0 < r2 <= MAX_BUFFER`` and
``r3`` pointing into RAM or the image, the ``r2`` bytes at ``r3`` read AT THE
CALL). Registers the wrapper only passes through are caller scratch and are not
compared.

Pass iff: no run faults on either image (unmapped access, null function
pointer, ROM execution outside the import set, a non-ARMv6-M encoding, more
than ``MAX_INSNS`` instructions); for every input the output's advertising-call
sequence and whether it executed the ``disc_hook`` slot equal the base's,
except a set-parameter buffer difference the plan declares in
``EmuContext.adv_changes`` (``{"param": r1, "old": hex, "new": hex}``; no
recipe declares one today); and the base is not vacuous (GAP init makes a
buffer-carrying call, some stack-ready input and some disconnect input reach
every wrapper the restart routine calls, and some disconnect input executes the
``disc_hook`` slot).

Negative controls (in the proof, on the output, each must FAIL the rules):
the restart routine's BL(s) to the start wrapper replaced by ``nop``; one byte
of the first GAP-init advertising buffer that maps to an image byte flipped.

Limits: ROM, the upper stack and the radio are traps. This shows that the
application asks the stack to set the same advertising parameters and data and
to start advertising on the same paths, not that the stack accepts the request
or that the radio transmits. ROM library calls (``memcpy`` and the like) are
trapped, so buffers they would fill keep reset contents in BOTH images. Flash
below the image (OEM configuration) is modelled as erased (0xFF). The state of
other tasks, timers and any advertising path not listed above (e.g. a timeout
restart) is not exercised.
"""
from __future__ import annotations

from dataclasses import dataclass

from whip.fwadapter import thumb
from whip.fwadapter.contracts import APP_PARTITION_ADDRESS, PAYLOAD_START, EmuContext, ProofResult
from whip.fwadapter.emu import register_runner
from whip.fwadapter.emu.harness import DEFAULT_MAX_INSNS, LIMITS, RAM_END, RAM_START, EmuFault, Machine

PROOF_ID = "E-ADV"
# SPI-flash window start (the 1 MiB-aligned base of the APP partition, 0x800000 on RTL8762E);
# [FLASH_BASE, image) -- OEM configuration and the boot partitions -- is modelled as erased.
FLASH_BASE = APP_PARTITION_ADDRESS & ~((1 << 20) - 1)
ERASED = 0xFF
MAX_BUFFER = 0x100               # largest r2 read as a set-parameter length
MAX_INSNS = DEFAULT_MAX_INSNS    # per run (observed peak on the archived bases is under 1000 distinct pcs)
STATE_BYTES = tuple(range(256))  # device-state handler argument (a state byte)
CONN_STATES = (0, 1, 2, 3)       # GAP connection states: disconnected, connecting, connected, disconnecting
DISC_CAUSES = (0, 0x108, 0x113, 0x116, 0x122, 0x12A, 0x13E)   # HCI reasons, plain and 0x100-tagged
GESTURE_MODE = 4
LIMIT = ("advertising requests made by application code to a trapped upper stack; not stack acceptance "
         "and not radio transmission. ROM library calls are trapped (buffers they fill keep reset "
         "contents in both images); flash below the image is modelled as erased. " + LIMITS)


@dataclass(frozen=True)
class AdvCall:
    wrapper: int                          # file offset of the wrapper function
    op: int                               # gateway r0
    regs: tuple[tuple[int, int], ...]     # (register, value) for wrapper-written r1..r3
    buffer: bytes | None                  # r2 bytes at r3, read at the call

    def key(self):
        return (self.wrapper, self.op, self.regs, self.buffer)

    def param(self) -> int | None:
        return dict(self.regs).get(1)

    def as_json(self) -> list:
        return [hex(self.wrapper), hex(self.op), [(f"r{r}", hex(v)) for r, v in self.regs],
                None if self.buffer is None else self.buffer.hex()]


@dataclass(frozen=True)
class Outcome:
    fault: tuple | None                   # (reason, detail) or None
    calls: tuple[AdvCall, ...]
    disc: bool                            # executed the disc_hook slot
    executed: int

    def key(self):
        return (self.fault, tuple(c.key() for c in self.calls), self.disc)


@dataclass(frozen=True)
class Structure:
    gap: dict
    wrappers: tuple[int, ...]             # advertising wrapper functions (leaf gateway wrappers)
    written: dict                         # wrapper -> frozenset of r1..r3 written before its gateway BL
    restart: tuple[int, ...]
    start_wrapper: int
    start_bls: tuple[int, ...]            # BL sites in the restart routine(s) to the start wrapper
    restart_wrappers: frozenset[int]      # every wrapper a restart routine calls
    init: tuple[int, ...]                 # GAP-init functions (adv_users that main() calls)
    ready: tuple[int, ...]                # stack-ready handlers
    spans: tuple[tuple[int, int, int], ...]   # (lo, hi, wrapper) code spans of the base's wrappers


_STRUCT_CACHE: dict = {}


def structure(base: bytes, cm) -> Structure:
    """The advertising structure of ``base`` (cached by content). Raises EmuFault if incomplete."""
    import hashlib
    key = hashlib.sha256(base).hexdigest()
    if key in _STRUCT_CACHE:
        return _STRUCT_CACHE[key]
    from whip.fwadapter.locate import gap_lifecycle
    g = gap_lifecycle(base)

    def callees(f: int) -> list[tuple[int, int]]:
        return [(s, t) for s, t in cm.function_bls(f) if t in cm.functions and t != f]

    leaf = sorted(set(g["adv_wrappers"]) | {f for f in g["adv_start"] if not callees(f)})
    written = {}
    for w in leaf:
        offs = sorted(cm.functions[w])
        gate = [o for o in offs if cm.insns[o].kind == "bl" and o + 4 <= len(base)
                and (thumb.bl_target(base, o) or 0) not in cm.functions]
        if len(gate) != 1:
            raise EmuFault("adv-wrapper-gateway", wrapper=hex(w), gateway_bls=[hex(x) for x in gate])
        regs: set[int] = set()
        for o in offs:
            if w <= o < gate[0]:
                regs |= thumb.writes_regs(base, o)
        written[w] = frozenset(regs & {1, 2, 3})
    restart = tuple(sorted(f for f in g["adv_start"] if any(t in leaf for _, t in callees(f))))
    if not restart:
        raise EmuFault("adv-no-restart-routine")
    starts = set()
    start_bls = []
    for r in restart:
        bls = sorted((s, t) for s, t in callees(r) if t in leaf)
        starts.add(bls[-1][1])
    if len(starts) != 1:
        raise EmuFault("adv-start-wrapper-ambiguous", starts=[hex(x) for x in sorted(starts)])
    start = starts.pop()
    for r in restart:
        start_bls += [s for s, t in callees(r) if t == start]
    init = tuple(f for f in g["adv_users"] if f in g["init_callees"])
    ready = tuple(h for h in g["handlers"] if h != g["conn"]
                  and any(t in restart for _, t in callees(h)))
    if not init or not ready:
        raise EmuFault("adv-path-unlocated", init=[hex(x) for x in init], ready=[hex(x) for x in ready])
    need = frozenset(t for r in restart for _, t in callees(r) if t in leaf)
    s = Structure(gap=g, wrappers=tuple(leaf), written=written, restart=restart, start_wrapper=start,
                  start_bls=tuple(sorted(start_bls)), restart_wrappers=need, init=init, ready=ready,
                  spans=tuple((a, b, w) for w in leaf for a, b in cm.spans(w)))
    _STRUCT_CACHE[key] = s
    if len(_STRUCT_CACHE) > 8:
        _STRUCT_CACHE.pop(next(iter(_STRUCT_CACHE)))
    return s


def _inputs(st: Structure, mode_ram: int | None):
    """(path, label, entry, regs, ram presets) for every run, in a fixed order."""
    out = []
    for f in st.init:
        out.append(("gap_init", f"{f:#x}", f, {}, ()))
    for h in st.ready:
        for v in STATE_BYTES:
            out.append(("stack_ready", f"{h:#x} r0={v:#x}", h, {"r0": v}, ()))
    presets = [("reset", ())]
    if mode_ram is not None:
        presets.append(("mode4", ((mode_ram, bytes([GESTURE_MODE])),)))
    for pname, pre in presets:
        for state in CONN_STATES:
            for cause in DISC_CAUSES:
                out.append(("disconnect", f"{pname} r1={state} r2={cause:#x}", st.gap["conn"],
                            {"r0": 0, "r1": state, "r2": cause}, pre))
    return out


class _Runner:
    """One machine per image; every run restores the reset RAM snapshot."""

    def __init__(self, data: bytes, st: Structure):
        import unicorn
        self.m = m = Machine(data, max_insns=MAX_INSNS, rom_default=0)
        lo = m._flash[0]
        if lo > FLASH_BASE:
            m.uc.mem_map(FLASH_BASE, lo - FLASH_BASE, unicorn.UC_PROT_READ)
            m.uc.mem_write(FLASH_BASE, bytes([ERASED]) * (lo - FLASH_BASE))
        self.st = st
        self.spans = st.spans
        self.calls: list[AdvCall] = []
        for address in m.rom_entries:
            m.rom(address, self._rom)
        self.snap = m.snapshot()
        self.hook = st.gap["hook_slot"][0]

    def _owner(self, off: int):
        return next((w for a, b, w in self.spans if a <= off < b), None)

    def _readable(self, addr: int, n: int) -> bool:
        m = self.m
        return (RAM_START <= addr and addr + n <= RAM_END) or (m.bias + PAYLOAD_START <= addr and addr + n <= m.bias + len(m.data))

    def _rom(self, m: Machine, call) -> int:
        w = self._owner(call.ret_file)
        if w is not None:
            regs = tuple((r, call.args[r]) for r in (1, 2, 3) if r in self.st.written[w])
            buf = None
            if {2, 3} <= self.st.written[w]:
                n, p = call.args[2], call.args[3]
                if 0 < n <= MAX_BUFFER and self._readable(p, n):
                    buf = m.read(p, n)
            self.calls.append(AdvCall(w, call.args[0], regs, buf))
        return 0

    def run(self, entry: int, regs: dict, presets) -> Outcome:
        m = self.m
        m.restore(self.snap)
        for addr, blob in presets:
            m.write(addr, blob)
        self.calls = []
        try:
            res = m.run(entry, regs=regs, trace=True)
        except EmuFault as exc:
            return Outcome((exc.reason, tuple(sorted((k, str(v)) for k, v in exc.detail.items()))),
                           tuple(self.calls), False, 0)
        if res.reached != "return" or not res.balanced:
            return Outcome(("did-not-return-balanced", ()), tuple(self.calls), False, len(res.executed))
        return Outcome(None, tuple(self.calls), self.hook in res.executed, len(res.executed))


def trace(data: bytes, st: Structure, mode_ram: int | None, only=None) -> dict:
    """{(path, label): Outcome} for every input (``only``: a set of paths to run)."""
    r = _Runner(data, st)
    return {(path, label): r.run(entry, regs, pre)
            for path, label, entry, regs, pre in _inputs(st, mode_ram) if only is None or path in only}


def _declared(changes, b: AdvCall, o: AdvCall) -> bool:
    """True when ONLY the buffer differs and the plan declares exactly this (param, old, new)."""
    if (b.wrapper, b.op, b.regs) != (o.wrapper, o.op, o.regs) or b.buffer is None or o.buffer is None:
        return False
    return any(c.get("param") == b.param() and c.get("old") == b.buffer.hex() and c.get("new") == o.buffer.hex()
               for c in changes)


def compare(base_tr: dict, out_tr: dict, changes=()) -> tuple[list, list]:
    """(problems, declared differences used) for two traces over the same inputs."""
    bad, used = [], []
    for k, b in base_tr.items():
        o = out_tr.get(k)
        if o is None:
            bad.append(("input not run on output", k))
            continue
        for label, oc in (("base", b), ("output", o)):
            if oc.fault is not None:
                bad.append((f"{label} faulted", k, oc.fault))
        if b.fault is not None or o.fault is not None:
            continue
        if b.disc != o.disc:
            bad.append(("disc_hook slot executed differs", k, b.disc, o.disc))
        if len(b.calls) != len(o.calls):
            bad.append(("advertising call count differs", k, len(b.calls), len(o.calls),
                        [c.as_json() for c in b.calls], [c.as_json() for c in o.calls]))
            continue
        for i, (bc, oc_) in enumerate(zip(b.calls, o.calls)):
            if bc.key() == oc_.key():
                continue
            if _declared(changes, bc, oc_):
                used.append((k, i, bc.as_json(), oc_.as_json()))
                continue
            bad.append(("advertising call differs", k, i, bc.as_json(), oc_.as_json()))
    return bad, used


def vacuity(st: Structure, base_tr: dict) -> list:
    """Problems that make the proof vacuous on the base."""
    bad = []
    need = st.restart_wrappers
    init = [o for (p, _), o in base_tr.items() if p == "gap_init"]
    if not any(c.buffer for o in init for c in o.calls):
        bad.append(("GAP init makes no buffer-carrying advertising call",))
    for path in ("stack_ready", "disconnect"):
        hits = [k for k, o in base_tr.items() if k[0] == path and o.fault is None
                and need <= {c.wrapper for c in o.calls}]
        if not hits:
            bad.append((f"no {path} input reaches every restart wrapper", [hex(x) for x in sorted(need)]))
    if not any(o.disc for (p, _), o in base_tr.items() if p == "disconnect"):
        bad.append(("no disconnect input executes the disc_hook slot",))
    return bad


def _summary(tr: dict) -> dict:
    out: dict = {}
    for (path, _), o in tr.items():
        s = out.setdefault(path, {"inputs": 0, "with_adv_calls": 0, "disc": 0, "faults": 0, "max_executed_offsets": 0})
        s["inputs"] += 1
        s["with_adv_calls"] += bool(o.calls)
        s["disc"] += o.disc
        s["faults"] += o.fault is not None
        s["max_executed_offsets"] = max(s["max_executed_offsets"], o.executed)
    return out


def _file_offset(m: Machine, addr: int) -> int | None:
    """Image file offset holding the reset value of ``addr`` (flash, RAM-image or init-data block)."""
    t = m.tail
    if m.bias + PAYLOAD_START <= addr < m.bias + len(m.data):
        return addr - m.bias
    for src, dst, n in ((t.ram_image_src, t.ram_image_dst, t.ram_image_len), (t.init_src, t.init_dst, t.init_len)):
        if dst <= addr < dst + n:
            return src + (addr - dst)
    return None


def _controls(ctx: EmuContext, st: Structure, base_tr: dict, mode_ram) -> list[dict]:
    rows = []
    out = bytearray(ctx.output)
    for s in st.start_bls:
        out[s:s + 4] = thumb.NOP2
    tr = trace(bytes(out), st, mode_ram, only={"stack_ready", "disconnect"})
    sub = {k: v for k, v in base_tr.items() if k in tr}
    rows.append({"control": "restart BL(s) to the start wrapper nop'd",
                 "sites": [hex(s) for s in st.start_bls], "killed": bool(compare(sub, tr, ctx.adv_changes)[0])})
    target = None
    r = _Runner(ctx.output, st)
    m = r.m
    for f in st.init:
        r.calls = []
        r.run(f, {}, ())
        for c in r.calls:
            if c.buffer:
                p = dict(c.regs)[3]
                off = _file_offset(m, p)
                if off is not None:
                    target = (p, off)
                    break
        if target:
            break
    if target is None:
        rows.append({"control": "advertising-buffer byte flipped", "killed": False,
                     "note": "no GAP-init advertising buffer maps to an image byte"})
        return rows
    out = bytearray(ctx.output)
    out[target[1]] ^= 0x01
    tr = trace(bytes(out), st, mode_ram, only={"gap_init"})
    sub = {k: v for k, v in base_tr.items() if k in tr}
    rows.append({"control": "advertising-buffer byte flipped", "address": hex(target[0]),
                 "file_offset": hex(target[1]), "killed": bool(compare(sub, tr, ctx.adv_changes)[0])})
    return rows


def prove(ctx: EmuContext, cm=None, *, controls: bool = True) -> ProofResult:
    from whip.fwadapter.emu.harness import code_map
    cm = cm or code_map(ctx.base)
    try:
        st = structure(ctx.base, cm)
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    except Exception as exc:  # noqa: BLE001 - a Refusal from the locator is a failed proof here
        return ProofResult(PROOF_ID, False, {"fault": f"{type(exc).__name__}: {exc}"[:300]}, LIMIT)
    mode_ram = ctx.base_sitemap.symbols.get("mode_byte_ram")
    if len(ctx.base) != len(ctx.output):
        return ProofResult(PROOF_ID, False, {"fault": "size-differs"}, LIMIT)
    base_tr = trace(ctx.base, st, mode_ram)
    out_tr = trace(ctx.output, st, mode_ram)
    bad, used = compare(base_tr, out_tr, tuple(ctx.adv_changes))
    bad += vacuity(st, base_tr)
    rows = []
    if controls:
        rows = _controls(ctx, st, base_tr, mode_ram)
        for row in rows:
            if not row["killed"]:
                bad.append(("negative control not detected", row["control"]))
    init_calls = [c.as_json() for (p, _), o in base_tr.items() if p == "gap_init" for c in o.calls]
    detail = {
        "restart": [hex(x) for x in st.restart], "start_wrapper": hex(st.start_wrapper),
        "start_bls": [hex(x) for x in st.start_bls], "wrappers": [hex(x) for x in st.wrappers],
        "gap_init": [hex(x) for x in st.init], "stack_ready_handlers": [hex(x) for x in st.ready],
        "conn": hex(st.gap["conn"]), "disc_hook": hex(st.gap["hook_slot"][0]),
        "base_paths": _summary(base_tr), "output_paths": _summary(out_tr),
        "gap_init_calls_base": init_calls, "declared_changes_used": used,
        "controls": rows, "problems": bad[:16], "problem_count": len(bad),
    }
    return ProofResult(PROOF_ID, not bad, detail, LIMIT)


def _runner(ctx, cm):
    return prove(ctx, cm)


register_runner(PROOF_ID, _runner)
