"""Static service classification (design 6.5 ``services[]``, route 1).

Never by call order: each of the five service databases is found by its
content (primary-service row with UUID 6e40fff0-... UART, de5bf728-... DFU,
0x180A DIS, 0xFEE7 FEE7, 0x1812 HID), then database -> sole literal window ->
``ldr`` user -> add function -> its sole BL caller, which must lie in the
located setup window. The add function's size argument (r2) is evaluated by
straight-line constant tracking, including initialised RAM read through the
image's own reset-pool copy blocks; the callback table follows the database.
Route 2 is C's E-STARTUP. Pure functions over a locator context; no I/O.
"""
from __future__ import annotations

from whip.fwadapter import sigdsl, thumb
from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import PAYLOAD_START, RAM_WINDOW, Refusal, RefusalCode, ServiceReg

R = RefusalCode


def _row_uuid(c, off: int) -> tuple[str, object] | None:
    d = c.data
    if off + S.ROW_SIZE > len(d):
        return None
    flags, typ = thumb.hw(d, off), thumb.hw(d, off + 2)
    if typ != 0x2800:
        return None
    if flags == 0x0802:
        return "u16", thumb.hw(d, off + 4)
    if flags == 0x0800:
        ptr = thumb.u32(d, off + S.ROW_VALUE_PTR)
        f = c.file(ptr)
        if thumb.hw(d, off + S.ROW_VALUE_LEN) != 16 or not PAYLOAD_START <= f <= len(d) - 16:
            return None
        u = d[f:f + 16][::-1].hex()
        return "u128", f"{u[0:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:32]}"
    return None


def ram_initial(c, address: int, size: int) -> int | None:
    """Initial value of RAM bytes from the image's own copy blocks (reset pool)."""
    t = c.cont.tail
    for src, dst, length in ((t.ram_image_src, t.ram_image_dst, t.ram_image_len),
                             (t.init_src, t.init_dst, t.init_len)):
        if dst <= address and address + size <= dst + length:
            o = src + (address - dst)
            return int.from_bytes(c.data[o:o + size], "little")
    if t.bss_start <= address and address + size <= t.bss_start + t.bss_len:
        return 0
    return None


def _decode_reg(c, fn: int, bl_off: int, reg: int) -> int | None:
    """Constant value of ``reg`` at a BL by straight-line evaluation, else None.

    Tracks movs/lsls/adds/subs immediates, ``mov rd,rm``, literal loads and
    ``ldrh``/``ldr`` from initialised RAM (read through the reset-pool copy
    blocks). Any other write makes the register unknown.
    """
    regs: dict[int, int | None] = {}
    d = c.data
    for o in sorted(x for x in c.cm.functions[fn] if x < bl_off):
        h = thumb.hw(d, o)
        lit = thumb.ldr_literal(d, o)
        if lit is not None:
            regs[lit[0]] = lit[2]
        elif h & 0xF800 == 0x2000:                       # movs rd,#imm
            regs[(h >> 8) & 7] = h & 0xFF
        elif h & 0xF800 == 0x0000 and regs.get((h >> 3) & 7) is not None:   # lsls rd,rm,#imm
            regs[h & 7] = (regs[(h >> 3) & 7] << ((h >> 6) & 0x1F)) & 0xFFFFFFFF
        elif h & 0xF800 == 0x3000 and regs.get((h >> 8) & 7) is not None:   # adds rd,#imm
            regs[(h >> 8) & 7] = (regs[(h >> 8) & 7] + (h & 0xFF)) & 0xFFFFFFFF
        elif h & 0xF800 == 0x3800 and regs.get((h >> 8) & 7) is not None:   # subs rd,#imm
            regs[(h >> 8) & 7] = (regs[(h >> 8) & 7] - (h & 0xFF)) & 0xFFFFFFFF
        elif h & 0xFF00 == 0x4600:                                          # mov rd,rm
            rd, rm = (h & 7) | ((h >> 4) & 8), (h >> 3) & 0xF
            regs[rd] = regs.get(rm)
        elif h & 0xF800 in (0x8800, 0x6800) and regs.get((h >> 3) & 7) is not None:  # ldrh/ldr rd,[rn,#imm]
            size = 2 if h & 0xF800 == 0x8800 else 4
            addr = regs[(h >> 3) & 7] + ((h >> 6) & 0x1F) * size
            regs[h & 7] = ram_initial(c, addr, size) if RAM_WINDOW[0] <= addr < RAM_WINDOW[1] else None
        else:
            for r in thumb.writes_regs(d, o):
                regs[r] = None
    return regs.get(reg)


def _decode_r2(c, fn: int, bl_off: int) -> int | None:
    return _decode_reg(c, fn, bl_off, 2)


def classify(c) -> None:
    """Route 1 (content) classification of the five services; fills ``c``."""
    stage = "locate.services"
    hit, m = c.anchor("service_setup", stage)
    sig = c.sig("service_setup")
    c.window_ok("service_setup", hit, len(sig), stage)
    bls = [o for o in range(hit, hit + len(sig), 2)
           if sig.mask[o - hit:o - hit + 4] == bytes.fromhex("00f800d0")]
    if len(bls) != 6:
        raise Refusal(R.SIG_MISSING, stage, {"service_setup_bls": len(bls)})
    calls = bls[1:]
    # Route 1 (content): database -> sole literal -> ldr user -> function -> sole caller.
    found: dict[str, ServiceReg] = {}
    rows = {}
    for off in range(PAYLOAD_START + ((-PAYLOAD_START) % 4), len(c.data) - S.ROW_SIZE, 4):
        u = _row_uuid(c, off)
        if u is None:
            continue
        for kind, v in S.SERVICE_UUID16.items():
            if u == ("u16", v):
                rows.setdefault(kind, []).append(off)
        for kind, v in S.SERVICE_UUID128.items():
            if u == ("u128", v):
                rows.setdefault(kind, []).append(off)
    lit_words: dict[int, list[int]] = {}
    for w, users in c.cm.literal_users.items():
        lit_words.setdefault(thumb.u32(c.data, w), []).append(w)
    for kind in S.SERVICE_KINDS:
        dbs = rows.get(kind, [])
        if len(dbs) != 1:
            raise Refusal(R.SIG_MISSING if not dbs else R.SIG_AMBIGUOUS, stage,
                          {"service": kind, "databases": [hex(x) for x in dbs]})
    starts = sorted(rows[k][0] for k in S.SERVICE_KINDS)
    db_args: dict[str, int] = {}
    for kind in S.SERVICE_KINDS:
        db = rows[kind][0]
        later = [x for x in starts if x > db]
        limit = min([db + S.SERVICE_SEARCH_SPAN] + later)
        fns = set()
        for value, words in lit_words.items():
            f = c.file(value)
            if db <= f < limit and not value & 1:
                for w in words:
                    for user in c.cm.literal_users[w]:
                        for e in c.cm.owners(user):
                            fns.add(e)
        cands = [f for f in sorted(fns) if len(c.cm.callers(f)) == 1 and c.cm.callers(f)[0] in calls
                 and not c.cm.ram_callers(f)]
        if len(cands) != 1:
            if any(thumb.hw(c.data, o) == 0x20FF for o in calls):
                raise Refusal(R.ALREADY_PATCHED, stage, {"service": kind, "reason": "add call retired"})
            raise Refusal(R.SIG_MISSING, stage, {"service": kind, "add_functions": [hex(f) for f in cands]})
        add_fn = cands[0]
        if not c.cm.is_evidenced_entry(add_fn):
            # E4: a setup BL retargeted past the add function's prologue makes a
            # "function" that the real add function also owns.
            raise Refusal(R.BAD_OPERAND, stage, {"service": kind, "add_fn": hex(add_fn),
                                                 "reason": "not an evidenced function entry"})
        call = c.cm.callers(add_fn)[0]
        wrapper_bls = [o for o, t in c.cm.function_bls(add_fn) if c.cm.is_entry(t)]
        size = _decode_r2(c, add_fn, wrapper_bls[0]) if wrapper_bls else None
        if size is None or size % 4:
            raise Refusal(R.BAD_OPERAND, stage, {"service": kind, "size": size})
        # Route 2 for the database: the pointer the add function hands its
        # wrapper in r1, by constant evaluation of the add function's code
        # (independent of the UUID content scan that gave ``db``).
        ptr = _decode_reg(c, add_fn, wrapper_bls[0], 1)
        db_arg = None if ptr is None else c.file(ptr)
        if db_arg != db:
            raise Refusal(R.ROUTE_DISAGREE, stage, {"service": kind, "uuid_content": hex(db),
                                                     "add_argument": None if db_arg is None else hex(db_arg)})
        db_args[kind] = db_arg
        cb = db + size
        words = [thumb.u32(c.data, cb + 4 * i) for i in range(3)] if cb + 12 <= len(c.data) else []
        # The first word (the read callback the stack is handed) must be a Thumb
        # function entry; the other two are entries or null (DIS registers
        # [cb, 0, 0]). Null words are part of the protected table bytes.
        cb_ok = (len(words) == 3 and bool(words[0] & 1) and c.cm.is_entry(c.file(words[0]))
                 and all(w == 0 or (w & 1 and c.cm.is_entry(c.file(w))) for w in words[1:]))
        found[kind] = ServiceReg(kind=kind, call_site=call, add_fn=add_fn, database=db,
                                 size=size, callback_table=cb if cb_ok else None)
    order = sorted(found.values(), key=lambda s: s.call_site)
    if [s.call_site for s in order] != calls:
        raise Refusal(R.ROUTE_DISAGREE, stage, {"calls": [hex(x) for x in calls],
                                                 "classified": [hex(s.call_site) for s in order]})
    c.extra["services"] = tuple(order)
    c.symbols["service_setup"] = hit
    # Route 2: the one function that owns every content-classified add call.
    common = set.intersection(*(set(c.cm.owners(s.call_site)) for s in order))
    setup2 = min(common) if len(common) == 1 else None
    c.add_site("service_setup", hit, len(sig), "vendor",
               [("anchor", hit), ("owner-of-classified-add-calls", -1 if setup2 is None else setup2)], margin=m)
    for s in order:
        # Declared single-route (locate.SINGLE_ROUTE_ROLES, signature-soundness-r3).
        c.add_site(f"service_call_{s.kind.lower()}", s.call_site, 4, "vendor",
                   [("database-content-caller", c.cm.callers(s.add_fn)[0])])
    fee7 = found["FEE7"]
    # Every service's callback table (first word a Thumb entry, the others
    # entries or null) is located, protected and statically checked; a service
    # whose table does not have that shape refuses instead of going unprotected.
    for kind in S.SERVICE_KINDS:
        if found[kind].callback_table is None:
            raise Refusal(R.CONSTRAINT, stage, {"constraint": 4, "reason": f"{kind} callback table"})
    table = S.crc16_modbus_table()
    hits = sigdsl.search(c.data, sigdsl.exact(table, align=2))
    if len(hits) != 1:
        raise Refusal(R.SIG_MISSING if not hits else R.SIG_AMBIGUOUS, stage, {"crc16_table": len(hits)})
    crc = hits[0]
    c.symbols["crc16_table"] = crc
    c.add_site("crc16_table", crc, len(table), "vendor",
               [("anchor", crc), ("fee7-callbacks+12", fee7.callback_table + 12)])
    c.add_site("fee7_db", fee7.database, fee7.size, "vendor",
               [("uuid-content", fee7.database), ("add-function-r1", db_args["FEE7"])])
