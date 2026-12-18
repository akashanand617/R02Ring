"""Developer tool: RT12COL V6 helper -> pinned ``lis2dw12_v6`` template JSON. NEVER imported by the pipeline.

    python -m whip.fwadapter.tools.gen_lis_template --out whip/fwadapter/templates/lis2dw12_v6.json

Source of truth: ``whip.fwrt12col_unified.V6_HELPER_TEMPLATE`` (assembled from
``firmware/rt12col_gesture_helpers_v6.S``) and ``V6_HELPER_CALLS``. No
toolchain runs; the derivation is mechanical and every step refuses loudly:

1. Every ``V6_HELPER_CALLS`` site holds the ``00bf00bf`` marker. A call whose
   target lies inside the helper (three: ``gesture_config_common`` once,
   ``restore_stock`` twice) is position independent and is encoded into the
   template code; every other call becomes a ``bl`` slot named by the
   symbol its stock target is located as (SiteMap name or LIS2DW12 driver
   name, ``CALL_SYMBOLS``): 14 slots.
2. The one Thumb-1 tail branch (``b lis_write`` at helper offset 0x0c, marker
   ``00bf``) becomes a ``b11`` slot.
3. Every ``ldr rX,[pc,#imm]`` in the blob is decoded: all five read the SAME
   single literal word (offset 0xd0, value ``0x209cd4`` on the reference
   image), which becomes the ``lit_ram`` slot ``state_base_ram``. A second
   literal word, or a literal read outside the blob, refuses.
4. The V7 comparison is a parameter, not a second blob: ``gesture_ctrl1`` is
   the immediate of the single ``movs r1,#0x61`` (V6 200 Hz; V7 0x51 100 Hz).
5. The reference instantiation at RT12COL stock 1.00.00's ``x48_start`` with
   its located symbols must equal ``V6_HELPER_BYTES`` byte for byte; its
   SHA-256 is ``reference_sha256``.

The output carries ``admitted: false``: admission is a human decision. This
tool reads repo images and writes only ``--out`` (exclusive create unless
``--replace``; never under firmware/, data/ or ios/). No BLE, no flash.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCE_IMAGE = "firmware/rt12col-stock-1.00.00.bin"
ASM_SOURCE = "firmware/rt12col_gesture_helpers_v6.S"
NAME = "lis2dw12_v6"
TAIL_B11_OFFSET = 0x0C                    # ``config_v6_tail_write_stock_ctrl1`` (helper offset)
CTRL1_PARAMETER = {"default": 0x61, "allowed": [0x61, 0x51],
                   "meaning": "LIS2DW12 CTRL1 written on Gesture entry: 0x61 = 200 Hz LP2 (V6), "
                              "0x51 = 100 Hz LP2 (V7 comparison)"}

# Stock call targets of V6_HELPER_CALLS -> the symbol that locates them.
# SiteMap names: producer, owner_release, owner_request, timer_stop_delete,
# disc_cleanup. LIS2DW12 driver names (drivers/lis2dw12.py): lis_write,
# motion_state_set, motion_release.
CALL_SYMBOLS = {
    0x1DEE: "producer", 0xDB18: "owner_release", 0xDB32: "owner_request", 0x3D40: "timer_stop_delete",
    0x705E: "disc_cleanup", 0xBCE4: "lis_write", 0xD408: "motion_state_set", 0xC61C: "motion_release",
}
DRIVER_SYMBOLS = ("lis_write", "motion_state_set", "motion_release")
EXPORTS = (                                # name -> absolute helper entry in fwrt12col_unified
    ("lis2dw12_gesture_config", "LIS2DW12_CONFIG_HELPER"),
    ("raw_start_config", "V6_RAW_START_CONFIG_HELPER"),
    ("gesture_config_common", "V6_GESTURE_CONFIG_COMMON"),
    ("restore_stock", "V6_RESTORE_STOCK_HELPER"),
    ("disconnect_restore", "V6_DISCONNECT_RESTORE_HELPER"),
    ("lease_tick", "V6_LEASE_TICK_HELPER"),
    ("raw_first_entry", "V6_RAW_FIRST_ENTRY_HELPER"),
)


class GenError(RuntimeError):
    pass


def generate() -> dict:
    sys.path.insert(0, str(REPO))
    from whip import fwrt12col_unified as u
    from whip.fwadapter import drivers, helpers, thumb
    from whip.fwadapter.contracts import HelperTemplate, Slot
    from whip.fwadapter.locate import _Ctx, locate

    host = u.LIS2DW12_CONFIG_HELPER
    code = bytearray(u.V6_HELPER_TEMPLATE)
    if len(code) != u.V6_HELPER_REGION_END - host:
        raise GenError("V6 template length drifted")
    exports = {name: getattr(u, const) - host for name, const in EXPORTS}
    inside = {v + host for v in exports.values()}
    slots: list[list] = []
    internal = 0
    for site, target in sorted(u.V6_HELPER_CALLS.items()):
        o = site - host
        if bytes(code[o:o + 4]) != thumb.NOP2:
            raise GenError(f"V6 BL marker drifted at {site:#x}")
        if host <= target < u.V6_HELPER_REGION_END:
            if target not in inside:
                raise GenError(f"internal call {site:#x} -> {target:#x} is not a helper entry")
            code[o:o + 4] = thumb.encode_bl(o, target - host)
            internal += 1
            continue
        sym = CALL_SYMBOLS.get(target)
        if sym is None:
            raise GenError(f"no symbol locates the V6 call target {target:#x}")
        slots.append([o, "bl", sym, 0])
    if internal != 3 or len(slots) != 14:
        raise GenError(f"unexpected V6 call split: {internal} internal, {len(slots)} slots")
    if bytes(code[TAIL_B11_OFFSET:TAIL_B11_OFFSET + 2]) != thumb.NOP:
        raise GenError("V6 tail-branch marker drifted")
    slots.append([TAIL_B11_OFFSET, "b11", "lis_write", 0])
    # Literal words: every ldr literal in the blob.
    lits = set()
    o = 0
    while o + 2 <= len(code):
        r = thumb.ldr_literal(bytes(code), o)
        if r is not None:
            lits.add(r[1])
        o += 2
    if len(lits) != 1:
        raise GenError(f"expected exactly one literal word, found {sorted(lits)}")
    lit = lits.pop()
    if lit % 4 or lit + 4 != len(code):
        raise GenError(f"literal word at {lit:#x} is not the aligned blob tail")
    if int.from_bytes(code[lit:lit + 4], "little") != 0x209CD4:
        raise GenError("literal word is not the RT12COL raw-state base")
    code[lit:lit + 4] = bytes(4)
    slots.append([lit, "lit_ram", "state_base_ram", 0])
    slots.sort(key=lambda s: s[0])
    ctrl1 = bytes(code).find(bytes([CTRL1_PARAMETER["default"], 0x21]))
    if ctrl1 < 0 or bytes(code).count(bytes([CTRL1_PARAMETER["default"], 0x21])) != 1:
        raise GenError("Gesture CTRL1 immediate is not unique")

    data = (REPO / REFERENCE_IMAGE).read_bytes()
    sm = locate(data)
    if sm.symbols["x48_start"] != host:
        raise GenError("reference x48_start is not the V6 helper host")
    ds = drivers.locate_driver(drivers.by_part("LIS2DW12"), data, sm, _Ctx(data).cm)
    from whip.fwadapter import features
    syms = features.symbols(sm, ds)
    ref_symbols = {s[2]: syms[s[2]] for s in slots}
    for addr, sym in CALL_SYMBOLS.items():
        if ref_symbols.get(sym, addr) != addr:
            raise GenError(f"{sym} located at {ref_symbols[sym]:#x}, V6 calls {addr:#x}")
    tpl = HelperTemplate(name=NAME, requires=frozenset({"layout:B", "chip:0x44"}), code=bytes(code),
                         slots=tuple(Slot(*s) for s in slots), exports=exports, align=4,
                         source="whip/fwrt12col_unified.py:V6_HELPER_TEMPLATE",
                         source_sha256=hashlib.sha256(u.V6_HELPER_TEMPLATE).hexdigest(),
                         reference_symbols=ref_symbols, reference_sha256="")
    ref = helpers.instantiate(tpl, ref_symbols, host=host, bias=sm.bias)
    if ref != u.V6_HELPER_BYTES:
        raise GenError("reference instantiation differs from fwrt12col_unified.V6_HELPER_BYTES")
    v7 = bytearray(code)
    v7[ctrl1] = 0x51
    import dataclasses
    ref7 = helpers.instantiate(dataclasses.replace(tpl, code=bytes(v7)), ref_symbols, host=host, bias=sm.bias)
    if ref7 != u.V7_HELPER_BYTES:
        raise GenError("CTRL1 0x51 instantiation differs from fwrt12col_unified.V7_HELPER_BYTES")
    return {
        "schema": helpers.TEMPLATE_SCHEMA,
        "name": NAME,
        "requires": ["chip:0x44", "layout:B"],
        "code": bytes(code).hex(),
        "slots": slots,
        "exports": exports,
        "align": 4,
        "driver": "LIS2DW12",
        "driver_symbols": list(DRIVER_SYMBOLS),
        "parameters": {"gesture_ctrl1": {"offset": ctrl1, **CTRL1_PARAMETER}},
        "source": tpl.source,
        "source_sha256": tpl.source_sha256,
        "assembly_source": ASM_SOURCE,
        "assembly_source_sha256": hashlib.sha256((REPO / ASM_SOURCE).read_bytes()).hexdigest(),
        "reference_image_sha256": hashlib.sha256(data).hexdigest(),
        "reference_symbols": dict(sorted(ref_symbols.items())),
        "reference_host": "x48-branch",
        "reference_host_offset": host,
        "reference_bias": sm.bias,
        "reference_sha256": hashlib.sha256(ref).hexdigest(),
        "reference_sha256_ctrl1_0x51": hashlib.sha256(ref7).hexdigest(),
        "admitted": False,
        "admission": ("NOT ADMITTED: mechanically derived from the reviewed RT12COL V6 helper; its reference "
                      "instantiation equals fwrt12col_unified.V6_HELPER_BYTES (and V7_HELPER_BYTES with CTRL1 "
                      "0x51). Admission is a human decision. Builds using it stay ANALYSIS_ONLY. V6 is "
                      "off-ring tested only; this template proves nothing about a ring."),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--replace", action="store_true", help="overwrite an existing --out")
    args = ap.parse_args(argv)
    doc = generate()
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    out = args.out.resolve()
    try:
        rel = out.relative_to(REPO)
        if rel.parts and rel.parts[0] in ("firmware", "data", "ios"):
            print("refused: output under firmware/, data/ or ios/", file=sys.stderr)
            return 2
    except ValueError:
        pass
    with open(out, "w" if args.replace else "x") as f:
        f.write(text)
    print(f"wrote {out} ({len(bytes.fromhex(doc['code']))} bytes, {len(doc['slots'])} slots); no BLE, no flash")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
