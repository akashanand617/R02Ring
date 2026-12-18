"""Rule L1 (no offsets in adapter code) and import hygiene (design 6.4, 9.2, K1).

L1 is applied here to engineer A's modules AND to engineer B's acquisition
modules (``acquire``, ``partition`` and ``probe/fwadapter_acquire.py``, with
B's own allowlist: test-quality-r2-b-modules-escape-l1-lint). C's modules
(emu/*, align, attest, onboard) are linted by ``test_fwadapter_c_lint.py``.
"""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "whip" / "fwadapter"
A_FILES = sorted([PKG / f for f in (
    "__init__.py", "contracts.py", "container.py", "identify.py", "registry.py", "thumb.py", "codemap.py",
    "sigdsl.py", "signatures.py", "locate.py", "services.py", "protect.py", "helpers.py", "plan.py",
    "pipeline.py", "proofs_static.py", "mutation.py", "fingerprint.py", "manifest.py", "paths.py",
    "liveness.py", "features.py", "families.py")]
    + [PKG / f for f in ("matrix.py", "capabilities.py", "signal_contract.py") if (PKG / f).exists()]
    + list((PKG / "recipes").glob("*.py")) + list((PKG / "drivers").glob("*.py"))) + [ROOT / "probe" / "fwadapter.py"]
BANNED = ((0x450, 0x24050), (0x200000, 0x210000), (0x800000, 0x900000))

# Every allowed value in a banned range, with its meaning. Container constants,
# partition/payload addresses, ROM imports and semantic constants (not offsets).
ALLOWLIST = {
    0x450: "PAYLOAD_START", 0x24000: "APP_PARTITION_SIZE", 0x23C00: "MAX_PAYLOAD_LENGTH",
    0x24050: "MAX container size", 0x826000: "APP_PARTITION_ADDRESS", 0x826400: "APP_PAYLOAD_ADDRESS",
    0x200000: "RAM_WINDOW low", 0x210000: "RAM_WINDOW high", 0x13694: "ROM timer-create import",
    0xFFFF: "owner-release mask literal", 0x2800: "GATT primary service UUID", 0x0800: "row flags",
    0x0802: "row flags", 0x180A: "DIS UUID", 0xFEE7: "FEE7 UUID", 0x1812: "HID UUID",
    0xA001: "CRC-16/Modbus polynomial", 60_000: "maintenance period ms", 600_000: "maintenance period ms",
    0x825FB0: "reference bias (test-verified template generator only)", 0x2000: "movs opcode",
    0x2200: "movs r2 opcode", 0x3200: "adds r2 opcode", 0x0800 | 0x2000: "opcode", 0x29A1: "cmp r1,#0xa1",
    0x20FF: "movs r0,#0xff", 0x0012: "lsls r2 opcode", 0x3000: "adds opcode", 0x8800: "ldrh opcode",
    0x6800: "ldr opcode", 0xA801: "add r0,sp,#4", 0x74C0: "strb #0x13 opcode", 0x7140: "strb #5 opcode",
    0x4800: "ldr literal opcode", 0x4700: "bx opcode", 0x4780: "blx opcode", 0x4687: "mov pc opcode",
    0x4400: "hi-reg opcode", 0xB400: "push opcode", 0xB500: "push lr opcode", 0xBC00: "pop opcode",
    0xBD00: "pop pc opcode", 0xBE00: "bkpt", 0xDE00: "udf", 0xDF00: "svc", 0xD000: "bcc/bl opcode",
    0xE000: "b opcode", 0xE800: "32-bit prefix", 0xF000: "bl prefix", 0xF800: "mask", 0xF380: "msr",
    0xF3EF: "mrs", 0xF3BF: "barrier", 0x8F40: "dsb", 0x8F50: "dmb", 0x8F60: "isb", 0x8000: "opcode",
    0x8800 | 0: "ldrh", 0xF83F: "mask", 0xFFC0: "mask", 0xFF00: "mask", 0xFF87: "mask", 0xFE00: "mask",
    0xF800 | 0: "mask", 0xFC00: "mask", 0xFFF0: "mask", 0xF000 | 0: "mask", 0x5000: "opcode",
    0x6000: "opcode", 0x9000: "opcode", 0xA000: "opcode", 0xB000: "opcode", 0xB200: "opcode",
    0xBA00: "opcode", 0xC000: "opcode", 0xE000 | 0: "opcode", 0x0FFF: "mask", 0x1000: "opcode",
    0xB662: "cpsie", 0xB672: "cpsid", 0x7FF: "imm11 mask", 0x400: "sign bit", 0x3FF: "imm10 mask",
    0x0F00: "mask", 0x8F00: "mask", 0x0E00: "mask", 0x2D00: "mask",
    0xBF00: "nop opcode", 0x4000: "data-processing opcode", 0x7FE: "Thumb-1 B max displacement",
    0x10000: "BSS slack constant",
    0x7800: "ldrb imm opcode", 0x3800: "subs rd,#imm opcode", 0x4600: "mov rd,rm opcode",
    0xFFC7: "str rt,[rn,#imm] mask with rn free",
    0x4500: "cmp high-register opcode", 0xFF0F: "hint (nop/yield/wfe/wfi/sev) mask", 0x4770: "bx lr",
    0x4487: "add pc, rm opcode",
}


def _int_literals(path: Path):
    tree = ast.parse(path.read_text(), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            yield node.lineno, node.value


# Engineer B's modules are linted below with B's allowlist; C's by
# test_fwadapter_c_lint.py; every other module under whip/fwadapter is A's and
# is linted here automatically, so a new or renamed module cannot drop out of
# the lint silently (test-quality-r1).
B_AND_C = {"acquire.py", "partition.py", "align.py", "attest.py", "onboard.py"}
B_FILES = [PKG / "acquire.py", PKG / "partition.py", ROOT / "probe" / "fwadapter_acquire.py"]
# Engineer B's allowed literals in a banned range (none today); a new one must
# be listed here with its meaning, never a site offset of one image.
B_ALLOWLIST: dict[int, str] = {}


def test_every_listed_file_exists_and_every_adapter_module_is_linted():
    assert all(p.exists() for p in A_FILES), [str(p) for p in A_FILES if not p.exists()]
    every = {p for p in PKG.rglob("*.py") if "__pycache__" not in p.parts}
    c_owned = {p for p in every if p.parent.name in ("emu", "tools")} | {PKG / n for n in B_AND_C}
    unlinted = sorted(str(p.relative_to(ROOT)) for p in every - c_owned - set(A_FILES))
    assert unlinted == [], unlinted


def test_no_offsets_in_adapter_code():
    bad = []
    for path in A_FILES:
        assert path.exists(), path
        for line, value in _int_literals(path):
            if any(lo <= value < hi for lo, hi in BANNED) and value not in ALLOWLIST:
                bad.append(f"{path.relative_to(ROOT)}:{line}: {value:#x}")
    assert not bad, "\n".join(bad)


def test_no_offsets_in_acquisition_modules():
    """Before: acquire.py, partition.py and probe/fwadapter_acquire.py were in
    no lint list, so ``FEE7_SETUP_CALL = 0x74B6`` there passed."""
    bad = []
    for path in B_FILES:
        assert path.exists(), path
        for line, value in _int_literals(path):
            if any(lo <= value < hi for lo, hi in BANNED) and value not in B_ALLOWLIST:
                bad.append(f"{path.relative_to(ROOT)}:{line}: {value:#x}")
    assert not bad, "\n".join(bad)


def test_acquisition_lint_catches_the_review_offsets(tmp_path):
    for text in ("FEE7_SETUP_CALL = 0x74B6\n", "UART_CALL = 0x749A\n", "DFU_TIMER = 0x7ED4\n"):
        probe = tmp_path / "b.py"
        probe.write_text(text)
        vals = [v for _, v in _int_literals(probe)]
        assert any(lo <= v < hi for v in vals for lo, hi in BANNED) and not set(vals) & set(B_ALLOWLIST)


def test_lint_catches_an_offset(tmp_path):
    probe = tmp_path / "x.py"
    probe.write_text("SITE = 0x74B6\n")
    vals = [v for _, v in _int_literals(probe)]
    assert any(lo <= v < hi for v in vals for lo, hi in BANNED) and 0x74B6 not in ALLOWLIST


def test_imports_never_pull_ble_or_emulators():
    code = (
        "import sys, importlib, pkgutil\n"
        "import whip.fwadapter as fa\n"
        "import whip.fwadapter.contracts\n"
        "assert 'capstone' not in sys.modules and 'unicorn' not in sys.modules, 'contracts pulled emulators'\n"
        "for m in ['container','identify','registry','thumb','codemap','sigdsl','signatures','locate',"
        "'protect','helpers','plan','pipeline','proofs_static','mutation','fingerprint','manifest',"
        "'recipes','recipes.rate25','recipes.stk_core','recipes.lis2dw12_core','recipes.oracle',"
        "'features','families','drivers','drivers.stk8321','drivers.lis2dw12']:\n"
        "    importlib.import_module('whip.fwadapter.' + m)\n"
        "import probe.fwadapter\n"
        "bad = [m for m in ('bleak', 'whip.capture') if m in sys.modules]\n"
        "assert not bad, bad\n"
        "print('ok')\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0 and proc.stdout.strip() == "ok", proc.stderr


def test_no_adapter_module_references_ble():
    for path in A_FILES:
        assert path.exists(), path
        if path.exists():
            text = path.read_text()
            assert "import bleak" not in text and "whip.capture" not in text.replace("``whip.capture``", ""), path


def test_cli_prints_notice_and_refusal_exit_code(tmp_path):
    proc = subprocess.run([sys.executable, "-m", "probe.fwadapter", "identify",
                           str(ROOT / "firmware" / "rt02cr-25hz.bin")], cwd=ROOT, capture_output=True,
                          text=True, timeout=120)
    assert proc.returncode == 0 and "No BLE connection, no flash performed" in proc.stdout
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"\x78\x56\x34\x12" + bytes(0x500))
    proc = subprocess.run([sys.executable, "-m", "probe.fwadapter", "identify", str(bad)], cwd=ROOT,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2 and "R-CONTAINER-FOREIGN" in proc.stderr
