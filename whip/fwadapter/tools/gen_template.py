"""Developer tool: helper source -> pinned template JSON (design 8.5). NEVER imported by the pipeline.

    python -m whip.fwadapter.tools.gen_template --reference firmware/rt02cr-stock-3.12.02.bin \
        --out whip/fwadapter/templates/stk_gesture_b.json

Steps (each refuses loudly):

1. ``clang --target=armv6m-none-eabi -mcpu=cortex-m0plus -mthumb -ffreestanding -c``
   (the F11 flags) on ``helpers_src/stk_gesture_core.S`` into a temporary
   directory; any relocation section refuses (the helpers must be position
   independent).
2. The four ``.text.<helper>`` sections are concatenated in a fixed order at
   their section alignment; their start offsets are the exports.
3. The slot table is derived, not typed: the source is assembled twice with
   two distinct sentinel values per parameter and the outputs are diffed.
   Every differing 4-byte word must hold exactly one parameter's sentinel in
   both runs; any other difference (a parameter leaking into an immediate)
   refuses. Slot words are zero-filled in the template code.
4. The reference instantiation (reference image's located symbols, its
   ``x48_start`` host and bias) must equal a fresh clang run with those REAL
   values, byte for byte; its SHA-256 is pinned as ``reference_sha256``.

The output JSON carries ``admitted: false``: admission (design 8.5) needs a
human review of the source in addition to the automated criteria. This tool
reads repo images and writes only the ``--out`` file (exclusive create unless
``--replace``). No BLE, no flash.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SOURCE = Path(__file__).resolve().parents[1] / "helpers_src" / "stk_gesture_core.S"
SOURCE_REPO_PATH = "whip/fwadapter/helpers_src/stk_gesture_core.S"
CLANG_FLAGS = ("--target=armv6m-none-eabi", "-mcpu=cortex-m0plus", "-mthumb", "-ffreestanding", "-c")
ORDER = ("sensor_enable_gate", "idle_guard", "chip_control", "disconnect_cleanup")
TOOLCHAIN_UNAVAILABLE = "toolchain-unavailable: clang with an armv6m target is required"

# -D parameter -> (template symbol, slot kind)
PARAMS = {
    "RAW_MODE": ("mode_byte_ram", "lit_ram"),
    "RAW_BASE": ("state_base_ram", "lit_ram"),
    "LINK_STATE": ("link_state_ram", "lit_ram"),
    "SENSOR_SETUP": ("indicator_cancel", "lit_thumb"),
    "SENSOR_ENABLE_NEXT": ("sensor_enable_resume", "lit_thumb"),
    "CHIP_WRITE": ("chip_write", "lit_thumb"),
    "DISCONNECT_ORIGINAL": ("disc_cleanup", "lit_thumb"),
    "TIMER_STOP_DELETE": ("timer_stop_delete", "lit_thumb"),
}


class GenError(RuntimeError):
    pass


def clang() -> str | None:
    return shutil.which("clang")


def clang_version() -> str:
    exe = clang()
    if exe is None:
        raise GenError(TOOLCHAIN_UNAVAILABLE)
    return subprocess.run([exe, "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0]


def params_for(symbols: dict, bias: int, layout: str) -> dict[str, int]:
    """Real -D values for an image's located symbols."""
    out = {}
    for param, (symbol, kind) in PARAMS.items():
        value = symbols[symbol]
        out[param] = ((value + bias) | 1) if kind == "lit_thumb" else value
    return out


def assemble(params: dict[str, int], layout_b: int, *, source: Path | None = None) -> tuple[bytes, dict[str, int]]:
    """(blob, exports) from one clang run; refuses relocations."""
    from elftools.elf.elffile import ELFFile

    source = SOURCE if source is None else source

    exe = clang()
    if exe is None:
        raise GenError(TOOLCHAIN_UNAVAILABLE)
    defines = [f"-D{k}={v:#x}" for k, v in sorted(params.items())] + [f"-DLAYOUT_B={int(layout_b)}"]
    with tempfile.TemporaryDirectory(prefix="fwadapter-gen-") as tmp:
        obj = Path(tmp) / "helpers.o"
        proc = subprocess.run([exe, *CLANG_FLAGS, *defines, str(source), "-o", str(obj)],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise GenError(f"clang failed: {proc.stderr[-800:]}")
        elf = ELFFile(BytesIO(obj.read_bytes()))
    relocs = [s.name for s in elf.iter_sections() if s.name.startswith((".rel", ".rela"))]
    if relocs:
        raise GenError(f"relocation sections present: {relocs}")
    blob = bytearray()
    exports = {}
    for name in ORDER:
        sec = elf.get_section_by_name(f".text.{name}")
        if sec is None:
            raise GenError(f"missing section .text.{name}")
        align = max(1, sec["sh_addralign"])
        while len(blob) % align:
            blob.append(0)
        exports[name] = len(blob)
        blob += sec.data()
    return bytes(blob), exports


def _sentinels(run: int) -> dict[str, int]:
    out = {}
    for i, (param, (_symbol, kind)) in enumerate(sorted(PARAMS.items())):
        value = 0x5A000000 + (run << 20) + (i << 8)
        out[param] = value | 1 if kind == "lit_thumb" else value
    return out


def derive_slots(layout_b: int) -> tuple[bytes, dict[str, int], list[list]]:
    """(zero-filled code, exports, slots) by assembling with two sentinel sets and diffing."""
    s1, s2 = _sentinels(1), _sentinels(2)
    b1, e1 = assemble(s1, layout_b)
    b2, e2 = assemble(s2, layout_b)
    if len(b1) != len(b2) or e1 != e2:
        raise GenError("layout changes with parameter values")
    by_value = {v: p for p, v in s1.items()}
    slots, covered = [], set()
    for o in range(0, len(b1), 4):
        if b1[o:o + 4] == b2[o:o + 4]:
            continue
        v1 = int.from_bytes(b1[o:o + 4], "little")
        v2 = int.from_bytes(b2[o:o + 4], "little")
        param = by_value.get(v1)
        if param is None or s2[param] != v2:
            raise GenError(f"difference at {o:#x} is not a whole parameter literal")
        symbol, kind = PARAMS[param]
        slots.append([o, kind, symbol, 0])
        covered.update(range(o, o + 4))
    stray = [i for i in range(len(b1)) if b1[i] != b2[i] and i not in covered]
    if stray:
        raise GenError(f"parameter-dependent bytes outside slots: {stray[:8]}")
    code = bytearray(b1)
    for o, *_ in slots:
        code[o:o + 4] = bytes(4)
    return bytes(code), e1, slots


def generate(reference: bytes, *, name: str = "stk_gesture_b") -> dict:
    """Template JSON for the layout-B helpers, pinned to ``reference`` (stock 3.12.02 by design)."""
    sys.path.insert(0, str(REPO))
    from whip.fwadapter import helpers
    from whip.fwadapter.contracts import HelperTemplate, Slot
    from whip.fwadapter.locate import locate

    sm = locate(reference)
    if sm.layout != "B":
        raise GenError(f"reference image is layout {sm.layout}, expected B")
    code, exports, slots = derive_slots(1)
    tpl = HelperTemplate(name=name, requires=frozenset({"layout:B", "chip:0x23"}), code=code,
                         slots=tuple(Slot(o, k, s, a) for o, k, s, a in slots), exports=exports, align=4,
                         source=SOURCE_REPO_PATH, source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
                         reference_symbols={}, reference_sha256="")
    ref_symbols = {s: sm.symbols[s] for _, _, s, _ in slots}
    host = sm.symbols["x48_start"]
    ref = helpers.instantiate(tpl, ref_symbols, host=host, bias=sm.bias)
    real, real_exports = assemble(params_for(sm.symbols, sm.bias, sm.layout), 1)
    if ref != real or real_exports != exports:
        raise GenError("reference instantiation differs from a clang run with the real values")
    return {
        "schema": helpers.TEMPLATE_SCHEMA,
        "name": name,
        "requires": ["layout:B", "chip:0x23"],
        "code": code.hex(),
        "slots": slots,
        "exports": exports,
        "align": 4,
        "source": SOURCE_REPO_PATH,
        "source_sha256": tpl.source_sha256,
        "reference_image_sha256": hashlib.sha256(reference).hexdigest(),
        "reference_symbols": dict(sorted(ref_symbols.items())),
        "reference_host": "x48-branch",
        "reference_host_offset": host,
        "reference_bias": sm.bias,
        "reference_sha256": hashlib.sha256(ref).hexdigest(),
        "toolchain": {"clang": clang_version(), "flags": list(CLANG_FLAGS), "defines": ["LAYOUT_B=1"]},
        "admitted": False,
        "admission": ("NOT ADMITTED: automated criteria are tested (layout-A parameters reproduce "
                      "fwoptical_unified.HELPER_BLOB; these bytes equal a fresh clang run; emulated "
                      "hook proofs on stock 3.12.02 and RT12COL 1.00.00), but the source still needs "
                      "the human review of design 8.5 / decision 12.5. Builds using it stay ANALYSIS_ONLY. "
                      "Never booted on hardware."),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--reference", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--replace", action="store_true", help="overwrite an existing --out")
    args = ap.parse_args(argv)
    doc = generate(args.reference.read_bytes())
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    out = args.out.resolve()
    try:
        rel = out.relative_to(REPO)
        if rel.parts and rel.parts[0] in ("firmware", "data", "ios"):
            print("refused: output under firmware/, data/ or ios/", file=sys.stderr)
            return 2
    except ValueError:
        pass
    mode = "w" if args.replace else "x"
    with open(out, mode) as f:
        f.write(text)
    print(f"wrote {out} ({len(bytes.fromhex(doc['code']))} bytes, {len(doc['slots'])} slots); no BLE, no flash")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
