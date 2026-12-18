"""Static liveness of a removed call's results (thumb-correctness-r3-01).

Replacing ``bl f`` with two NOPs leaves r0..r3 holding the caller's values and
the flags unchanged, where the call would have left its return value (r0, r1)
and AAPCS-clobbered r2, r3 and flags. That is only behaviour-preserving when
nothing after the slot reads them. ``removed_call_problems`` walks every static
path from the instruction after the slot and reports any read of r0..r3 or of
the flags before it is overwritten.

Rules (conservative; an unproven register stays live):

* conditional branches follow both arms; ``b`` follows its target;
* a ``bl`` ends flag tracking (flags are undefined after an AAPCS call). The
  callee is analysed the same way (bounded depth): registers it may read before
  writing count as reads at the call; of the registers it may leave unwritten
  on a return path, r0 and r1 (the AAPCS result registers, e.g. ``memcpy``
  returning its first argument) stay pending after the call, while r2/r3 are
  AAPCS-clobbered there and dropped. A call outside the image, ``blx``, an
  unknown instruction, exhausting the depth or path budget, or reaching a
  return of the caller with r0 still pending is a read;
* ``push`` of a pending register is a read, except the AAPCS ``push {r3, ...}``
  padding at a callee's entry; ``pop`` never clears a pending register (it may
  restore the stale value).

Static limits: register-indirect and computed control flow is not followed
(it is refused as unknown). After a later call, r2/r3 are taken as clobbered
(AAPCS), so interprocedural register allocation that relies on a callee
preserving r2/r3 across that later call is not modelled; at the caller's own
return only r0 is treated as a result (a 64-bit result whose high word alone
comes from the removed call is not modelled). Pure Python over bytes (no
capstone/unicorn): a 16-bit ARMv6-M register decoder; any encoding it does
not know is unknown control flow. No I/O, no BLE.
"""
from __future__ import annotations

from whip.fwadapter import thumb
from whip.fwadapter.contracts import PAYLOAD_START

ARG_REGS = frozenset({0, 1, 2, 3})
RESULT_REGS = frozenset({0, 1})     # still tracked after a later call: a callee may return them unchanged
RETURN_REGS = frozenset({0})        # read by the caller at a return (64-bit returns: see the module limits)
N_FLAG, Z_FLAG, C_FLAG, V_FLAG = 0b1000, 0b0100, 0b0010, 0b0001
ALL_FLAGS = 0b1111
NZ, NZCV = N_FLAG | Z_FLAG, ALL_FLAGS
PATH_DEPTH = 64          # instructions per path
CALL_DEPTH = 2           # nested callee analysis

# Condition code -> flags read (eq ne cs cc mi pl vs vc hi ls ge lt gt le).
COND_READS = (Z_FLAG, Z_FLAG, C_FLAG, C_FLAG, N_FLAG, N_FLAG, V_FLAG, V_FLAG,
              C_FLAG | Z_FLAG, C_FLAG | Z_FLAG, N_FLAG | V_FLAG, N_FLAG | V_FLAG,
              Z_FLAG | N_FLAG | V_FLAG, Z_FLAG | N_FLAG | V_FLAG)


def flag_effect(data: bytes, off: int) -> tuple[int, int, str]:
    """(flags read, flags written, flow) of one ARMv6-M instruction; conservative.

    ``flow``: "next", "b", "bcc", "end" (BL, return: an AAPCS boundary after
    which flags are undefined) or "unknown" (treated as reading every flag).
    Written sets under-approximate (shifts may leave C unchanged), so an
    unproven bit stays live. Shared with ``emu.hooks`` (one decoder).
    """
    h = thumb.hw(data, off)
    if thumb.is_32bit(h):
        return (0, 0, "end") if thumb.bl_target(data, off) is not None else (ALL_FLAGS, 0, "unknown")
    if h & 0xF000 == 0xD000:
        cond = (h >> 8) & 0xF
        if cond < 0xE:
            return COND_READS[cond], 0, "bcc"
        return ALL_FLAGS, 0, "unknown"                    # udf / svc
    if h & 0xF800 == 0xE000:
        return 0, 0, "b"
    if h & 0xFF00 == 0xBD00 or h & 0xFF87 == 0x4700:       # pop {.., pc}; bx rm
        return 0, 0, "end"
    if h & 0xFF87 == 0x4780:                               # blx rm (a call)
        return 0, 0, "end"
    top5 = h >> 11
    if top5 in (0x00, 0x01, 0x02):                         # lsls/lsrs/asrs imm
        return 0, NZ, "next"
    if top5 == 0x03:                                       # adds/subs reg/imm3
        return 0, NZCV, "next"
    if top5 == 0x04:                                       # movs imm8
        return 0, NZ, "next"
    if top5 in (0x05, 0x06, 0x07):                         # cmp / adds / subs imm8
        return 0, NZCV, "next"
    if h & 0xFC00 == 0x4000:                               # data processing
        op = (h >> 6) & 0xF
        if op in (0x5, 0x6):                               # adcs / sbcs read C
            return C_FLAG, NZCV, "next"
        if op in (0x9, 0xA, 0xB):                          # rsbs / cmp / cmn
            return 0, NZCV, "next"
        return 0, NZ, "next"
    if h & 0xFF00 == 0x4500:                               # cmp (high registers)
        return 0, NZCV, "next"
    if h & 0xFF00 == 0xDF00 or h & 0xFF00 == 0xBE00:
        return ALL_FLAGS, 0, "unknown"
    return 0, 0, "next"


def _low(regs) -> frozenset[int]:
    return frozenset(r for r in regs if r < 4)


def _list(h: int) -> frozenset[int]:
    return frozenset(r for r in range(8) if h >> r & 1)


def _rw16(h: int):
    """(reads, writes) of r0..r3 for a 16-bit non-flow ARMv6-M instruction, or None if unknown.

    Reads over-approximate and writes are exact (a write is claimed only where
    the encoding always writes), so liveness built on it never hides a read.
    ``pop`` claims no write (it may restore a stale pushed value).
    """
    top5 = h >> 11
    rd, rn = h & 7, (h >> 3) & 7
    if top5 in (0x00, 0x01, 0x02):                         # lsls/lsrs/asrs rd, rm, #imm
        return _low({rn}), _low({rd})
    if top5 == 0x03:                                       # adds/subs rd, rn, rm|#imm3
        reads = {rn} if h & 0x0400 else {rn, (h >> 6) & 7}
        return _low(reads), _low({rd})
    if top5 in (0x04, 0x05, 0x06, 0x07):                   # movs/cmp/adds/subs rdn, #imm8
        r = (h >> 8) & 7
        if top5 == 0x04:
            return frozenset(), _low({r})
        if top5 == 0x05:
            return _low({r}), frozenset()
        return _low({r}), _low({r})
    if h & 0xFC00 == 0x4000:                               # data processing rdn, rm
        op = (h >> 6) & 0xF
        if op in (0x9, 0xF):                               # rsbs rd, rn, #0 / mvns rd, rm
            return _low({rn}), _low({rd})
        if op in (0x8, 0xA, 0xB):                          # tst / cmp / cmn
            return _low({rd, rn}), frozenset()
        return _low({rd, rn}), _low({rd})
    if h & 0xFC00 == 0x4400:                               # add / cmp / mov (high registers)
        op = (h >> 8) & 3
        rdn, rm = (h & 7) | ((h >> 4) & 8), (h >> 3) & 0xF
        if op == 0:
            return _low({rdn, rm}), _low({rdn})
        if op == 1:
            return _low({rdn, rm}), frozenset()
        if op == 2:
            return _low({rm}), _low({rdn})
        return None
    if top5 == 0x09:                                       # ldr rt, [pc, #imm]
        return frozenset(), _low({(h >> 8) & 7})
    if h & 0xF000 == 0x5000:                               # ldr/str register offset
        rm = (h >> 6) & 7
        if (h >> 9) & 7 in (0, 1, 2):                      # str / strh / strb
            return _low({rd, rn, rm}), frozenset()
        return _low({rn, rm}), _low({rd})
    if h & 0xE000 == 0x6000 or h & 0xF000 == 0x8000:       # ldr/str immediate
        return (_low({rn}), _low({rd})) if h & 0x0800 else (_low({rd, rn}), frozenset())
    if h & 0xF000 == 0x9000:                               # ldr/str sp-relative
        r = (h >> 8) & 7
        return (frozenset(), _low({r})) if h & 0x0800 else (_low({r}), frozenset())
    if h & 0xF000 == 0xA000:                               # adr / add rd, sp, #imm
        return frozenset(), _low({(h >> 8) & 7})
    if h & 0xFF00 == 0xB000:                               # add/sub sp, #imm
        return frozenset(), frozenset()
    if h & 0xFF00 == 0xB200 or h & 0xFF00 == 0xBA00:       # sxth/sxtb/uxth/uxtb, rev/rev16/revsh
        return _low({rn}), _low({rd})
    if h & 0xFE00 == 0xB400:                               # push {list[, lr]}
        return _low(_list(h)), frozenset()
    if h & 0xFE00 == 0xBC00 and not h & 0x100:             # pop {list} (no pc)
        return frozenset(), frozenset()
    if h in (0xB662, 0xB672) or h & 0xFF0F == 0xBF00:      # cpsie/cpsid, hints (nop, wfi, ...)
        return frozenset(), frozenset()
    if h & 0xF000 == 0xC000:                               # stm / ldm rn!, {list}
        r, lst = (h >> 8) & 7, _list(h)
        if h & 0x0800:
            return _low({r}), _low(lst | ({r} if r not in lst else set()))
        return _low(lst | {r}), frozenset()
    return None


def _step(data: bytes, o: int):
    """(reads, writes, flow, target, length) for r0..r3 of one instruction.

    flow: next, b, bcc, call, return, unknown.
    """
    if not 0 <= o < len(data) - 1:
        return frozenset(), frozenset(), "unknown", None, 2
    h = thumb.hw(data, o)
    if thumb.is_32bit(h):
        t = thumb.bl_target(data, o)
        if t is not None:
            return frozenset(), frozenset(), "call", t, 4
        h2 = thumb.hw(data, o + 2) if o + 4 <= len(data) else 0
        if h == 0xF3EF and h2 & 0xF000 == 0x8000:          # mrs rd, spec
            return frozenset(), _low({(h2 >> 8) & 0xF}), "next", None, 4
        if h & 0xFFF0 == 0xF380 and h2 & 0xFF00 == 0x8800:  # msr spec, rn
            return _low({h & 0xF}), frozenset(), "next", None, 4
        if h == 0xF3BF and h2 & 0xFFF0 in (0x8F40, 0x8F50, 0x8F60):
            return frozenset(), frozenset(), "next", None, 4
        return frozenset(), frozenset(), "unknown", None, 4
    if h & 0xF000 == 0xD000:
        if (h >> 8) & 0xF < 0xE:
            return frozenset(), frozenset(), "bcc", thumb.bcc(data, o)[1], 2
        return frozenset(), frozenset(), "unknown", None, 2
    if h & 0xF800 == 0xE000:
        return frozenset(), frozenset(), "b", thumb.b_target(data, o), 2
    if h & 0xFF00 == 0xBD00 or h == 0x4770:                # pop {.., pc}; bx lr
        return frozenset(), frozenset(), "return", None, 2
    if h & 0xFF00 == 0x4700 or h & 0xFF87 == 0x4687 or h & 0xFF87 == 0x4487:
        return frozenset(), frozenset(), "unknown", None, 2   # bx/blx rm, mov pc / add pc
    rw = _rw16(h)
    if rw is None:
        return frozenset(), frozenset(), "unknown", None, 2
    return rw[0], rw[1], "next", None, 2


def _padding_push(data: bytes, entry: int) -> bool:
    """``push {r3, ...}`` whose lowest register is r3 (AAPCS stack alignment)."""
    h = thumb.hw(data, entry)
    return h & 0xFE00 == 0xB400 and h & 0x0F == 0x08


def callee_effect(data: bytes, entry: int, pending: frozenset[int] = ARG_REGS,
                  *, calls: int = CALL_DEPTH, _memo=None) -> tuple[frozenset[int], frozenset[int], str]:
    """(read, passthrough, why) of ``pending`` registers across a call to ``entry``.

    ``read``: may be read before written; ``passthrough``: may still hold the
    caller's value on some return path. Conservative on anything unknown.
    """
    memo = {} if _memo is None else _memo
    key = (entry, pending, calls)
    if key in memo:
        return memo[key]
    if not PAYLOAD_START <= entry < len(data) - 1:
        res = (pending, pending, f"callee {entry:#x} is outside the image")
        memo[key] = res
        return res
    read, through, why = set(), set(), ""
    todo, seen = [(entry, pending, 0)], set()
    while todo:
        o, pend, n = todo.pop()
        if not pend or (o, pend) in seen:
            continue
        seen.add((o, pend))
        if n >= PATH_DEPTH:
            read |= pend
            why = why or f"path budget exhausted in callee at {o:#x}"
            continue
        reads, writes, flow, target, ln = _step(data, o)
        if o == entry and _padding_push(data, o):
            reads = reads - {3}
        hit = reads & pend
        if hit:
            read |= hit
            pend = pend - hit
        pend = pend - writes
        if flow == "next":
            todo.append((o + ln, pend, n + 1))
        elif flow == "b":
            todo.append((target, pend, n + 1))
        elif flow == "bcc":
            todo.append((target, pend, n + 1))
            todo.append((o + ln, pend, n + 1))
        elif flow == "return":
            through |= pend
        elif flow == "call":
            if calls <= 0:
                read |= pend
                why = why or f"call depth exhausted at {o:#x}"
                continue
            r2, t2, w2 = callee_effect(data, target, pend, calls=calls - 1, _memo=memo)
            read |= r2
            why = why or w2
            todo.append((o + ln, frozenset(t2) & RESULT_REGS, n + 1))
        else:
            read |= pend
            why = why or f"unknown control flow at {o:#x}"
    res = (frozenset(read), frozenset(through), why)
    memo[key] = res
    return res


def removed_call_problems(data: bytes, after: int) -> list[str]:
    """Problems that make removing the call that ends at file offset ``after`` unsound (empty = dead)."""
    problems: list[str] = []
    memo: dict = {}
    todo, seen = [(after, ARG_REGS, ALL_FLAGS, 0)], set()
    while todo:
        o, pend, flags, n = todo.pop()
        if (not pend and not flags) or (o, pend, flags) in seen:
            continue
        seen.add((o, pend, flags))
        where = f"{o:#x}"
        if n >= PATH_DEPTH:
            problems.append(f"path budget exhausted at {where} with r{sorted(pend)} live")
            continue
        reads, writes, flow, target, ln = _step(data, o)
        if reads & pend:
            problems.append(f"{where} reads {sorted(f'r{i}' for i in reads & pend)} left by the removed call")
            continue
        pend = pend - writes
        if flags and flow in ("next", "b", "bcc"):
            fr, fw, _ = flag_effect(data, o)
            if fr & flags:
                problems.append(f"{where} reads flags {fr & flags:#x} left by the removed call")
                continue
            flags &= ~fw
        if flow == "next":
            todo.append((o + ln, pend, flags, n + 1))
        elif flow == "b":
            todo.append((target, pend, flags, n + 1))
        elif flow == "bcc":
            todo.append((target, pend, flags, n + 1))
            todo.append((o + ln, pend, flags, n + 1))
        elif flow == "call":
            if not pend:
                continue
            r2, t2, why = callee_effect(data, target, pend, _memo=memo)
            if r2:
                problems.append(f"call at {where} to {target:#x} may read {sorted(f'r{i}' for i in r2)}"
                                + (f" ({why})" if why else ""))
                continue
            todo.append((o + ln, frozenset(t2) & RESULT_REGS, 0, n + 1))
        elif flow == "return":
            if pend & RETURN_REGS:
                problems.append(f"return at {where} with {sorted(f'r{i}' for i in pend & RETURN_REGS)} unwritten")
        else:
            problems.append(f"unknown control flow at {where}")
    return sorted(set(problems))
