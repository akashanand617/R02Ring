"""Protected set and typed carve-outs (design 6.6).

Computed per image from located items; never numeric. Every range is a
``[start, end)`` file-offset span with a reason. P-PROTECT requires every range
to hash equal between input and output, except bytes covered by a typed
carve-out of the kind the recipe declares.

Covered: container header; entry stub and reset routine; reset pool; RAM-code
and init-data source blocks (which contain the overlay descriptor) and the
relocated overlay; the boot chain from the entry vector to ``main()``,
``main()`` itself (its one call into service setup) and its direct init
callees; service setup, its complete call closure (router, client callback,
registration wrappers), the flash tables that closure loads (e.g. the GATT
client callback table) and functions those tables point at; the five add
functions, the shared add wrapper, all five databases and their callback
tables, 128-bit UUIDs and the CRC-16 table; the DFU closure (every function
extent): the forward closure of the DFU GATT callbacks including the
reassembly timer, PLUS the DFU command state machine reached through the
app-task event post (the BC-frame dispatcher's BL closure with the START..END
handlers, the reply callback and its boot-time setter/registrar) and the flash
data those functions load, and the DFU reassembly timer's lifecycle (creator,
timeout callback, stop, disconnect reset; boot-services-r3-01); the GAP
message dispatcher, its handlers, the advertising (re)start routine, the
advertising gateway wrappers and every function calling them (the
advertising-data builder with the 16-bit UUID list; boot-services-r3-02), the
connection-state handler except its 4-byte ``disc_hook`` call slot; the CD
handler, the legacy gate/fast dispatcher, the receive prelude and the UART
notify enqueue.

Not covered (stated limit): the chip selector and STK8321 init spans are
protected only once a chip-ID attestation exists, which is a plan-time fact;
the plan stage enforces them. HID report maps beyond the HID database are not
located here. Static extents cannot see register-indirect or ROM references;
flash data spans are bounded (next instruction, next literal target, at most
``FLASH_DATA_EXTENT`` bytes), not recovered types. Decision
(boot-services-r2-04): the DFU-service 0xBC notification queue drain (queue
retry block B) is NOT protected: ``rate25`` changes its retry limit and the
delay argument after it on vendor bases, as the upstream-lineage images
already do; DFU command replies bypass that queue. If a retry byte ever lies
inside a protected extent, the ``queue_retry_limit`` carve-out applies and a
recipe must declare it.

Typed carve-outs (the only edits allowed inside a protected range):
``fee7_call`` (the FEE7-classified add call) and ``fee7_db`` (the FEE7 database
bytes, nothing else of the service), both for the ``fee7-db`` placement only,
whose tier is fixed at REPRODUCTION_ONLY; and ``queue_retry_limit`` (four bytes, only if a retry block
ever lies inside a protected extent; on the known maps it does not).
"""
from __future__ import annotations

from whip.fwadapter.contracts import PAYLOAD_START
from whip.fwadapter.signatures import ROW_VALUE_PTR

CARVE_FEE7_CALL = "fee7_call"
CARVE_FEE7_DB = "fee7_db"
CARVE_RETRY = "queue_retry_limit"
UUID128_LEN = 16


def _merge(ranges: list[tuple[int, int, str]]) -> tuple[tuple[int, int, str], ...]:
    """Sort and de-duplicate; overlapping ranges keep separate reasons."""
    seen = set()
    out = []
    for r in sorted(ranges):
        if r not in seen and r[0] < r[1]:
            seen.add(r)
            out.append(r)
    return tuple(out)


def compute(data: bytes, cont, cm, symbols: dict, extra: dict) -> tuple[tuple, tuple]:
    """(protected, carve_outs) for a located image."""
    rng: list[tuple[int, int, str]] = []
    tail = cont.tail

    def fn(entry: int, reason: str) -> None:
        for lo, hi in cm.spans(entry):
            rng.append((lo, hi, reason))

    rng.append((0, PAYLOAD_START, "container header"))
    rng.append((PAYLOAD_START, PAYLOAD_START + 8, "entry stub"))
    fn(symbols["entry"], "reset routine")
    rng.append((tail.reset_pool, tail.reset_pool + 32, "reset pool"))
    rng.append((tail.ram_image_src, tail.ram_image_src + tail.ram_image_len, "RAM-code/data source"))
    rng.append((tail.init_src, tail.init_src + tail.init_len, "init-data source and overlay descriptor"))
    rng.append((tail.overlay_load, len(data), "relocated overlay"))
    fn(symbols["service_setup"], "service setup")
    wrappers = set()
    for s in extra["services"]:
        fn(s.add_fn, f"{s.kind} add function")
        rng.append((s.database, s.database + s.size, f"{s.kind} database"))
        if s.callback_table is not None:
            rng.append((s.callback_table, s.callback_table + 12, f"{s.kind} callback table"))
        for off, target in cm.function_bls(s.add_fn):
            if cm.is_entry(target):
                wrappers.add(target)
        if s.kind in ("UART", "DFU"):
            ptr = int.from_bytes(data[s.database + ROW_VALUE_PTR:s.database + ROW_VALUE_PTR + 4], "little") - cont.bias
            rng.append((ptr, ptr + UUID128_LEN, f"{s.kind} 128-bit UUID"))
    for w in sorted(wrappers):
        fn(w, "service add wrapper")
    rng.append((symbols["crc16_table"], symbols["crc16_table"] + 512, "CRC-16 table"))
    for f in extra["dfu_closure"]:
        fn(f, "DFU forward closure")
    # Flash data the DFU closure reads (boot-services-r2-02): e.g. the phone
    # model connection-parameter preset table. Extent: up to the next decoded
    # instruction or the next address any literal points at, at most
    # FLASH_DATA_EXTENT bytes (a stated bound, not a recovered type).
    for lo, hi in flash_data_reads(data, cont, cm, extra["dfu_closure"]):
        rng.append((lo, hi, "flash data read by the DFU closure"))
    # Boot chain into service setup (boot-services-r2-01): every function on
    # the static path from the entry vector to main(), main() itself (its
    # call into service setup and its other init calls) and main()'s direct
    # init callees (GAP/advertising init, task init, ...).
    boot = extra.get("boot")
    if boot is not None:
        for f in boot["chain"]:
            fn(f, "boot chain to service setup")
        fn(boot["main"], "main(): boot call into service setup")
        for f in boot["init_callees"]:
            fn(f, "main() init callee")
    # Service setup's own call closure (boot-services-r2-03): the app profile
    # router, client callback and registration wrappers it reaches.
    for f in extra.get("setup_closure", ()):
        fn(f, "service setup call closure")
    for lo, hi, reason in extra.get("setup_tables", ()):
        rng.append((lo, hi, reason))
    # GAP dispatch and advertising lifecycle (boot-services-r3-02): the GAP
    # message dispatcher, its handlers, the advertising (re)start routine, the
    # upper-stack advertising wrappers and every function calling them (the
    # advertising-data builder, GAP init). The connection-state handler is
    # protected except its 4-byte disc_hook call slot.
    gap = extra.get("gap")
    if gap is not None:
        hlo, hhi = gap["hook_slot"]
        for f in sorted({gap["dispatcher"], *gap["handlers"], *gap["adv_start"], *gap["adv_wrappers"],
                         *gap["adv_users"]}):
            reason = "GAP dispatch / advertising lifecycle"
            if f != gap["conn"]:
                fn(f, reason)
                continue
            for lo, hi in cm.spans(f):
                for a, b in ((lo, min(hi, hlo)), (max(lo, hhi), hi)):
                    if a < b:
                        rng.append((a, b, "GAP connection-state handler (except the disc_hook slot)"))
    rng.append((symbols["dfu_timer_imm"], symbols["dfu_timer_imm"] + 1, "DFU reassembly timer immediate"))
    fn(symbols["dfu_timer_fn"], "DFU reassembly timer function")
    fn(symbols["cd_handler"], "CD handler")
    fn(cm.enclosing(symbols["legacy_gate"]), "legacy gate and fast dispatcher")
    fn(symbols["rx_prelude"], "receive prelude")
    fn(symbols["notify_enqueue"], "UART notify enqueue")
    protected = _merge(rng)

    carve: list[tuple[int, int, str]] = []
    fee7 = [s for s in extra["services"] if s.kind == "FEE7"][0]
    carve.append((fee7.call_site, fee7.call_site + 4, CARVE_FEE7_CALL))
    # The retired FEE7 database is the helper host of the reproduction-only
    # ``fee7-db`` placement; its callback table and add function stay protected.
    carve.append((fee7.database, fee7.database + fee7.size, CARVE_FEE7_DB))
    for off in extra.get("queue_retry_limits", ()):
        if any(lo <= off < hi for lo, hi, _ in protected):
            carve.append((off, off + 1, CARVE_RETRY))
    return protected, _merge(carve)


FLASH_DATA_EXTENT = 0x100


def flash_data_reads(data: bytes, cont, cm, functions) -> list[tuple[int, int]]:
    """[lo, hi) flash data spans that ``functions`` load a pointer to (even literal values in the payload).

    Each span runs from the pointed-at byte to the next decoded instruction, the
    next other literal-pointer target, or ``FLASH_DATA_EXTENT`` bytes, whichever
    comes first.
    """
    from whip.fwadapter import thumb
    targets = literal_data_targets(data, cont.bias, cm)
    starts = []
    for fn_ in functions:
        for o in cm.functions[fn_]:
            r = thumb.ldr_literal(data, o)
            if r is None or r[2] & 1:
                continue
            f = r[2] - cont.bias
            if PAYLOAD_START <= f < len(data) and not cm.is_insn(f):
                starts.append(f)
    return [(lo, data_extent(data, cm, lo, targets)) for lo in sorted(set(starts))]


def literal_data_targets(data: bytes, bias: int, cm) -> set[int]:
    """File offsets of every even (data) literal value pointing into the payload."""
    from whip.fwadapter import thumb
    out = set()
    for w in cm.literal_users:
        v = thumb.u32(data, w)
        f = v - bias
        if not v & 1 and PAYLOAD_START <= f < len(data):
            out.add(f)
    return out


def data_extent(data: bytes, cm, lo: int, targets) -> int:
    """End of the flash data span starting at ``lo`` (see ``flash_data_reads``)."""
    hi = min(lo + FLASH_DATA_EXTENT, len(data))
    for o in range(lo + 1, hi):
        if o in targets or (not o & 1 and cm.is_insn(o)):
            return o
    return hi


def protected_hit(protected, offset: int, length: int) -> list[tuple[int, int, str]]:
    """Protected ranges overlapping [offset, offset + length)."""
    return [r for r in protected if r[0] < offset + length and offset < r[1]]


def carve_allows(carve_outs, kind: str, offset: int, length: int) -> bool:
    return any(c[2] == kind and c[0] <= offset and offset + length <= c[1] for c in carve_outs)
