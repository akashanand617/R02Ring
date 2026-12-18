"""Recursive-descent code map of an RT02CR/RT12COL application payload.

Offline and pure: a CodeMap is a deterministic function of the container bytes
and the reset-pool extent. It records which file offsets decode as reachable
ARMv6-M instructions, which function each belongs to, every BL call edge, every
literal-pool user, the compiler's inline switch tables, and the ROM import set.

Reachability starts from the application entry and grows by BL targets, inline
switch-table targets, Thumb code pointers loaded as literals, and Thumb words in
data that point at a ``push {..., lr}`` prologue. Flash-executed code is bounded
by the RAM-image source block of the reset pool.

RAM-executed code (thumb-correctness-r2-02): the reset pool copies the
RAM-image block to its execution address, and code there calls back into flash
with BL. When ``ram_code`` is given, that block is decoded LINEARLY at its
execution address; every BL whose target lies in flash code becomes a root of
the map (so flash code reached only from RAM is decoded) and an inbound edge of
kind ``ram`` whose source is the file offset of the BL inside the copied block
(``ram_callers``). The block mixes code and initialised data, so a linear decode
may also report BL-shaped data words: that over-approximates (more edges, more
refusals), never hides an edge.

Limits (stated in every consumer's proof): register-indirect, computed, ROM and
upper-stack references are invisible to a static map; RAM code is decoded only
linearly (its own control flow is not followed); a call into a no-return
function may let the decoder fall into data.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass, field

from whip.fwadapter import thumb
from whip.fwadapter.contracts import PAYLOAD_START

# Keil/ARMCC ``__ARM_common_switch8``: r3 = index, inline table after the BL:
# byte n, then n+1 byte entries; target = (return address + 1) + 2 * entry.
SWITCH8_BODY = bytes.fromhex("30b47446641e2578641cab4200d21d46635d5b00e31830bc1847")

_STOP_KINDS = frozenset({"bx", "pop_pc", "mov_pc", "udf", "invalid"})


@dataclass
class CodeMap:
    data: bytes
    bias: int
    code_start: int
    code_end: int
    insns: dict[int, thumb.Insn] = field(default_factory=dict)
    entries: tuple[int, ...] = ()
    functions: dict[int, frozenset[int]] = field(default_factory=dict)
    bl_callers: dict[int, tuple[int, ...]] = field(default_factory=dict)
    literal_users: dict[int, tuple[int, ...]] = field(default_factory=dict)
    switch_tables: dict[int, tuple[int, int, tuple[int, ...]]] = field(default_factory=dict)
    switch_helpers: frozenset[int] = frozenset()
    rom_imports: frozenset[int] = frozenset()
    ram_calls: frozenset[int] = frozenset()
    pointer_seeds: frozenset[int] = frozenset()
    orphans: frozenset[int] = frozenset()
    # Flash target -> file offsets (inside the copied RAM-image block) of the
    # RAM-executed BLs that reach it. Not in ``bl_callers``: those sources are
    # not flash instruction positions (a BL there is relative to its RAM address).
    ram_bl_callers: dict[int, tuple[int, ...]] = field(default_factory=dict)
    ram_code: tuple[int, int, int] | None = None     # (source file offset, length, execution address)
    _owners: dict[int, tuple[int, ...]] = field(default_factory=dict)
    _sorted_entries: list[int] = field(default_factory=list)
    _inbound: dict | None = None

    # ------------------------------------------------------------ queries --
    def is_insn(self, off: int) -> bool:
        return off in self.insns

    def is_entry(self, off: int) -> bool:
        """``off`` begins a CodeMap function. Every in-code BL target is one BY
        CONSTRUCTION, so this alone never types a BL target (rule E4): use
        ``is_evidenced_entry`` for that."""
        return off in self.functions

    def is_evidenced_entry(self, off: int) -> bool:
        """E4: a function entry with evidence other than the BL that reaches it.

        Required: no other function's descent reaches ``off`` (it is not the
        middle or the epilogue of another function), AND it begins with a push
        prologue or follows a terminator, a literal word or padding, or it is a
        data-word code pointer. A BL retargeted into the middle of a function
        creates an entry that another function also owns and is rejected.
        """
        if off not in self.functions or self.owners(off) != (off,):
            return False
        if off in self.pointer_seeds or _plausible_entry(self.data, off):
            return True
        lits = self.literal_users
        if (off - 4) in lits or ((off - 2) & ~3) in lits:
            return True
        return self.data[off - 2:off] in (b"\x00\x00", thumb.NOP)

    def inbound_edges(self) -> dict[int, tuple[tuple[int, str], ...]]:
        """Every static control-transfer INTO a file offset: target -> ((source, kind), ...).

        Kinds: ``b``/``bcc``/``bl`` (decoded instructions), ``switch`` (inline
        switch-table entries), ``ram`` (a BL of RAM-executed code; source is
        its file offset inside the copied block) and ``pointer`` (any
        4-byte-aligned payload word, literal or data, holding a Thumb pointer
        into flash code). Register-indirect, computed, ROM and upper-stack
        transfers are invisible here.
        """
        if self._inbound is None:
            edges: dict[int, list[tuple[int, str]]] = defaultdict(list)
            for o, ins in self.insns.items():
                if ins.kind in ("b", "bcc", "bl") and ins.target is not None:
                    edges[ins.target].append((o, ins.kind))
            for site, (_, _, targets) in self.switch_tables.items():
                for t in targets:
                    edges[t].append((site, "switch"))
            for t, srcs in self.ram_bl_callers.items():
                for s in srcs:
                    edges[t].append((s, "ram"))
            start = PAYLOAD_START + ((-PAYLOAD_START) % 4)
            for w in range(start, len(self.data) - 3, 4):
                v = thumb.u32(self.data, w)
                t = (v & ~1) - self.bias
                if v & 1 and self.code_start <= t < self.code_end:
                    edges[t].append((w, "pointer"))
            self._inbound = {k: tuple(sorted(v)) for k, v in edges.items()}
        return self._inbound

    def edges_into(self, lo: int, hi: int) -> list[tuple[int, int, str]]:
        """(target, source, kind) for every inbound edge with lo <= target < hi."""
        return sorted((t, s, k) for t, srcs in self.inbound_edges().items() if lo <= t < hi
                      for s, k in srcs)

    def is_orphan_code(self, off: int) -> bool:
        """True when every owner of ``off`` is an orphan (statically unreferenced)."""
        own = self.owners(off)
        return bool(own) and all(e in self.orphans for e in own)

    def owners(self, off: int) -> tuple[int, ...]:
        """Function entries whose descent reaches the instruction at ``off``."""
        return self._owners.get(off, ())

    def in_literal(self, off: int, length: int = 1) -> bool:
        lo = off & ~3
        for word in range(lo, off + length, 4):
            if word in self.literal_users:
                return True
        return False

    def window_ok(self, off: int, length: int) -> tuple[bool, str]:
        """E3: whole window on decoded boundaries, one function, no literal."""
        cur, end = off, off + length
        common: set[int] | None = None
        while cur < end:
            ins = self.insns.get(cur)
            if ins is None:
                return False, f"{cur:#x} is not a reachable instruction boundary"
            own = set(self.owners(cur))
            common = own if common is None else common & own
            cur += ins.length
        if cur != end:
            return False, f"window ends inside an instruction at {end:#x}"
        if not common:
            return False, "window spans more than one function"
        if self.in_literal(off, length):
            return False, "window overlaps a literal pool"
        return True, "ok"

    def enclosing(self, off: int) -> int:
        """The unique function entry owning ``off`` (smallest entry <= off on ties)."""
        own = self.owners(off)
        if not own:
            raise KeyError(f"{off:#x} is not in any reachable function")
        below = [e for e in own if e <= off]
        return max(below) if below else min(own)

    def extent(self, entry: int) -> tuple[int, int]:
        """[min, max end) byte span of a function's instructions plus its literals."""
        offs = self.functions[entry]
        lo = min(offs)
        hi = max(o + self.insns[o].length for o in offs)
        for o in offs:
            ins = self.insns[o]
            if ins.kind == "ldr_lit" and ins.target is not None and ins.target + 4 > hi \
                    and ins.target - hi < 0x400:
                hi = ins.target + 4
        return lo, hi

    def spans(self, entry: int) -> tuple[tuple[int, int], ...]:
        """Coalesced [start, end) byte runs of a function's instructions and literal words.

        Unlike ``extent`` this never covers a neighbouring function that merely
        sits between two parts of a non-contiguous body.
        """
        covered: set[int] = set()
        for o in self.functions[entry]:
            ins = self.insns[o]
            covered.update(range(o, o + ins.length))
            if ins.kind == "ldr_lit" and ins.target is not None:
                covered.update(range(ins.target, ins.target + 4))
        runs: list[tuple[int, int]] = []
        for b in sorted(covered):
            if runs and runs[-1][1] == b:
                runs[-1] = (runs[-1][0], b + 1)
            else:
                runs.append((b, b + 1))
        return tuple(runs)

    def callers(self, target: int) -> tuple[int, ...]:
        """Flash BL call sites of ``target`` (see ``ram_callers`` for RAM-executed ones)."""
        return self.bl_callers.get(target, ())

    def ram_callers(self, target: int) -> tuple[int, ...]:
        """File offsets (inside the copied RAM-image block) of RAM-executed BLs to ``target``."""
        return self.ram_bl_callers.get(target, ())

    def ram_edges_into(self, lo: int, hi: int) -> list[tuple[int, int]]:
        """(target, source) of every RAM-executed BL with lo <= target < hi."""
        return sorted((t, s) for t, srcs in self.ram_bl_callers.items() if lo <= t < hi for s in srcs)

    def bl_targets_of(self, entry: int) -> tuple[int, ...]:
        out = []
        for o in sorted(self.functions[entry]):
            ins = self.insns[o]
            if ins.kind == "bl":
                out.append(ins.target)
        return tuple(out)

    def function_bls(self, entry: int) -> tuple[tuple[int, int], ...]:
        return tuple((o, self.insns[o].target) for o in sorted(self.functions[entry])
                     if self.insns[o].kind == "bl")

    def forward_closure(self, roots, *, complete: bool = False) -> tuple[int, ...]:
        """Functions reachable from ``roots`` by BL.

        With ``complete`` the walk also follows tail calls (``b``/``bcc`` to
        another entry) and every Thumb code pointer a reached function loads
        as a literal (e.g. a timer callback handed to ``timer_create``): code
        reached only through such a pointer still runs on that path.
        """
        seen: set[int] = set()
        todo = deque(sorted(set(roots)))
        while todo:
            f = todo.popleft()
            if f in seen or f not in self.functions:
                continue
            seen.add(f)
            nxt = list(self.bl_targets_of(f))
            if complete:
                for o in self.functions[f]:
                    ins = self.insns[o]
                    if ins.kind in ("b", "bcc") and ins.target in self.functions and ins.target != f:
                        nxt.append(ins.target)
                    elif ins.kind == "ldr_lit" and ins.target is not None:
                        v = thumb.u32(self.data, ins.target)
                        t = (v & ~1) - self.bias
                        if v & 1 and t in self.functions:
                            nxt.append(t)
            for t in nxt:
                if t in self.functions and t not in seen:
                    todo.append(t)
        return tuple(sorted(seen))

    def entry_at_or_before(self, off: int) -> int | None:
        i = bisect_right(self._sorted_entries, off)
        return self._sorted_entries[i - 1] if i else None


def data_reads_into(cm: CodeMap, lo: int, hi: int, *, image: bytes | None = None,
                    exclude: tuple[int, int] | None = None) -> list[tuple[int, str, int]]:
    """(user, kind, word) for every decoded instruction OUTSIDE ``exclude``
    (default ``[lo, hi)``) that reads data inside ``[lo, hi)`` pc-relatively.

    ``ldr rX,[pc,#imm]`` reads the 4-byte word at its literal offset; ``adr``
    forms an address that the code then dereferences (its extent is unknown,
    so any target within 3 bytes before the span counts). Instruction
    positions come from the CodeMap; with ``image`` they are re-decoded in
    those bytes (an output image), so a retargeted load is seen.
    """
    data = cm.data if image is None else image
    ex_lo, ex_hi = exclude if exclude is not None else (lo, hi)
    out = []
    for o in cm.insns:
        if ex_lo <= o < ex_hi:
            continue
        lit = thumb.ldr_literal(data, o)
        if lit is not None:
            w = lit[1]
            if w < hi and lo < w + 4:
                out.append((o, "ldr_lit", w))
            continue
        a = thumb.adr_target(data, o) if o + 2 <= len(data) else None
        if a is not None and lo - 3 <= a[1] < hi:
            out.append((o, "adr", a[1]))
    return sorted(out)


def _plausible_entry(data: bytes, off: int) -> bool:
    """A code pointer target: a push prologue, or code right after a terminator."""
    if thumb.classify(data, off).kind == "invalid":
        return False
    if thumb.hw(data, off) & 0xFE00 == 0xB400:
        return True
    prev = thumb.classify(data, off - 2)
    return prev.kind in ("pop_pc", "b") or (prev.kind == "bx" and prev.reg == 14)


def ram_code_bls(data: bytes, bias: int, ram_code: tuple[int, int, int] | None,
                 code_start: int, code_end: int) -> dict[int, tuple[int, ...]]:
    """Flash target -> file offsets of the RAM-executed BLs reaching it (linear decode).

    ``ram_code`` is (source file offset, length, execution address) of the
    copied RAM-image block. A BL at file offset ``o`` executes at
    ``dst + (o - src)``; its target is computed from that RUN address.
    """
    if ram_code is None:
        return {}
    src, length, dst = ram_code
    out: dict[int, list[int]] = defaultdict(list)
    o, end = src, min(src + length, len(data))
    while o + 2 <= end:
        ins = thumb.classify(data, o)
        if ins.kind == "bl" and o + 4 <= end:
            run = dst + (o - src)
            target = run + 4 + thumb.bl_disp(data, o) - bias
            if code_start <= target < code_end and not target & 1:
                out[target].append(o)
        o += ins.length
    return {k: tuple(v) for k, v in out.items()}


def build(data: bytes, bias: int, code_end: int, *, ram_code: tuple[int, int, int] | None = None) -> CodeMap:
    """Build the map for ``[PAYLOAD_START, code_end)`` given the entry vector.

    ``ram_code`` (source file offset, length, execution address) adds the
    RAM-executed code's BLs into flash as roots and ``ram`` edges.
    """
    if not PAYLOAD_START < code_end <= len(data):
        raise ValueError("code_end outside the payload")
    entry_word = thumb.u32(data, PAYLOAD_START + 4)
    entry = (entry_word & ~1) - bias
    in_code = lambda o: PAYLOAD_START <= o < code_end and not o & 1  # noqa: E731
    ram_bls = ram_code_bls(data, bias, ram_code, PAYLOAD_START, code_end)

    switch_helpers = set()
    pos = data.find(SWITCH8_BODY, PAYLOAD_START, code_end)
    while pos != -1:
        if not pos & 1:
            switch_helpers.add(pos)
        pos = data.find(SWITCH8_BODY, pos + 1, code_end)

    insns: dict[int, thumb.Insn] = {}
    entries: set[int] = set()
    ptr_seeds: set[int] = set()
    switch_tables: dict[int, tuple[int, int, tuple[int, ...]]] = {}

    def decode(o: int) -> thumb.Insn:
        ins = insns.get(o)
        if ins is None:
            ins = thumb.classify(data, o)
            insns[o] = ins
        return ins

    def switch_targets(site: int) -> tuple[int, int, tuple[int, ...]] | None:
        ret = site + 4
        if ret >= code_end:
            return None
        n = data[ret]
        table_end = ret + 1 + n + 1
        if table_end > code_end:
            return None
        # target = (ret | 1) + 2 * entry, executed via bx -> file ret + 2 * entry
        targets = tuple(ret + 2 * data[ret + 1 + i] for i in range(n + 1))
        end = (table_end + 1) & ~1
        if not all(in_code(t) for t in targets):
            return None
        return ret, end, targets

    def successors(o: int, ins: thumb.Insn) -> tuple[list[int], list[int]]:
        """(intra-function successors, new function entries)."""
        nxt, new = [], []
        k = ins.kind
        if k == "bl":
            t = ins.target
            if t in switch_helpers:
                tab = switch_targets(o)
                if tab is not None:
                    switch_tables[o] = tab
                    nxt.extend(tab[2])
                return nxt, new
            if in_code(t):
                new.append(t)
            nxt.append(o + 4)
        elif k == "b":
            if in_code(ins.target):
                nxt.append(ins.target)
        elif k == "bcc":
            if in_code(ins.target):
                nxt.append(ins.target)
            nxt.append(o + 2)
        elif k in _STOP_KINDS:
            pass
        else:
            if k == "ldr_lit" and ins.target is not None:
                val = thumb.u32(data, ins.target)
                tgt = (val & ~1) - bias
                if val & 1 and in_code(tgt) and _plausible_entry(data, tgt):
                    new.append(tgt)
            nxt.append(o + ins.length)
        return [n for n in nxt if in_code(n)], new

    def closure(roots_in, into: dict, known: set, invalid_ok: bool) -> tuple[set, bool]:
        """Decode everything reachable from roots; return (entries, clean)."""
        found: set[int] = set()
        todo = deque(sorted(roots_in))
        while todo:
            f = todo.popleft()
            if f in found or f in known:
                continue
            found.add(f)
            stack, seen = [f], set()
            while stack:
                o = stack.pop()
                if o in seen:
                    continue
                seen.add(o)
                ins = insns.get(o) or into.get(o)
                if ins is None:
                    ins = thumb.classify(data, o)
                    into[o] = ins
                if ins.kind == "invalid" and not invalid_ok:
                    return found, False
                nxt, new = successors(o, ins)
                stack.extend(nxt)
                todo.extend(e for e in new if e not in found and e not in known)
        return found, True

    # Phase 1: global reachability (order independent closure) from the entry,
    # the RAM-executed code's BL targets, literal code pointers and data words
    # that point at code prologues.
    roots = {entry} | set(ram_bls)
    while True:
        new_entries, _ = closure(roots - entries, insns, entries, invalid_ok=True)
        entries |= new_entries
        covered = set()
        for o, ins in insns.items():
            covered.update(range(o, o + ins.length))
        lit_words = {ins.target for ins in insns.values() if ins.kind == "ldr_lit"}
        roots = set()
        for w in range(PAYLOAD_START, len(data) - 3, 4):
            if w in covered and w not in lit_words:
                continue
            val = thumb.u32(data, w)
            if not val & 1:
                continue
            tgt = (val & ~1) - bias
            if in_code(tgt) and _plausible_entry(data, tgt) and tgt not in entries:
                roots.add(tgt)
                ptr_seeds.add(tgt)
        if not roots:
            break

    # Phase 1b: orphan functions. Code with no static reference (reached from
    # ROM/upper-stack registrations, computed addresses, or dead) is decoded
    # only from a push-with-LR prologue that follows a terminator or a literal
    # word, and only if its whole closure decodes cleanly without touching a
    # literal word or the middle of a known instruction. Orphans are reported.
    orphans: set[int] = set()
    lit_words = {ins.target for ins in insns.values() if ins.kind == "ldr_lit"}
    covered = {}
    for o, ins in insns.items():
        for k in range(ins.length):
            covered[o + k] = o
    for cand in range(PAYLOAD_START + 2, code_end, 2):
        if cand in covered or thumb.hw(data, cand) & 0xFF00 != 0xB500:
            continue
        prev = covered.get(cand - 2)
        prev_ins = insns.get(prev) if prev is not None else thumb.classify(data, cand - 2)
        after_lit = (cand - 4) in lit_words or ((cand - 2) & ~3) in lit_words
        after_pad = thumb.hw(data, cand - 2) in (0x0000, 0xBF00) and (cand - 2) not in covered
        if not (after_lit or after_pad or (prev_ins is not None and (
                prev_ins.kind in ("pop_pc", "b") or (prev_ins.kind == "bx" and prev_ins.reg == 14)))):
            continue
        trial: dict[int, thumb.Insn] = {}
        found, clean = closure({cand}, trial, entries | orphans, invalid_ok=False)
        if not clean:
            continue
        bad = False
        for o, ins in trial.items():
            if any(((o + k) & ~3) in lit_words for k in range(ins.length)):
                bad = True
                break
            if any(o + k in covered and covered[o + k] != o for k in range(ins.length)):
                bad = True
                break
        if bad:
            continue
        insns.update(trial)
        for o, ins in trial.items():
            for k in range(ins.length):
                covered[o + k] = o
            if ins.kind == "ldr_lit":
                lit_words.add(ins.target)
        orphans |= found
    entries |= orphans

    # Phase 2: per-function extents; a B to another entry is a tail call.
    functions: dict[int, frozenset[int]] = {}
    owners: dict[int, list[int]] = defaultdict(list)
    for f in sorted(entries):
        stack, seen = [f], set()
        while stack:
            o = stack.pop()
            if o in seen:
                continue
            seen.add(o)
            ins = insns[o]
            nxt, _ = successors(o, ins)
            if ins.kind == "b" and ins.target in entries and ins.target != f:
                nxt = []                      # tail call: the callee owns its body
            stack.extend(nxt)
        functions[f] = frozenset(seen)
        for o in seen:
            owners[o].append(f)

    bl_callers: dict[int, list[int]] = defaultdict(list)
    lit_users: dict[int, list[int]] = defaultdict(list)
    rom, ram = set(), set()
    for o in sorted(insns):
        ins = insns[o]
        if ins.kind == "bl":
            bl_callers[ins.target].append(o)
            absolute = ins.target + bias
            if absolute < 0x200000:
                rom.add(absolute)
            elif not in_code(ins.target):
                ram.add(absolute)
        elif ins.kind == "ldr_lit" and ins.target is not None:
            lit_users[ins.target].append(o)

    cm = CodeMap(
        data=data, bias=bias, code_start=PAYLOAD_START, code_end=code_end,
        insns=insns, entries=tuple(sorted(entries)), functions=functions,
        bl_callers={k: tuple(v) for k, v in bl_callers.items()},
        literal_users={k: tuple(v) for k, v in lit_users.items()},
        switch_tables=switch_tables, switch_helpers=frozenset(switch_helpers),
        rom_imports=frozenset(rom), ram_calls=frozenset(ram),
        pointer_seeds=frozenset(ptr_seeds), orphans=frozenset(orphans),
        ram_bl_callers=ram_bls, ram_code=ram_code,
    )
    cm._owners = {k: tuple(sorted(v)) for k, v in owners.items()}
    cm._sorted_entries = sorted(entries)
    return cm
