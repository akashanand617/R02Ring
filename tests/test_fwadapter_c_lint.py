"""Rule L1 and import hygiene for engineer C's modules (design 6.4 L1, 9.2).

A's test_fwadapter_lint.py lints A's files only; this file lints C's: the
emulation package, align, attest, onboard, the template generator and the
onboarding CLI. Every allowed literal in a banned range is listed with its
meaning; none of them is a file offset or a runtime address of one image.
"""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "whip" / "fwadapter"
C_FILES = sorted((PKG / "emu").glob("*.py")) + [
    PKG / "align.py", PKG / "attest.py", PKG / "onboard.py", PKG / "tools" / "__init__.py",
    PKG / "tools" / "gen_template.py", ROOT / "probe" / "fwadapter_onboard.py"]
BANNED = ((0x450, 0x24050), (0x200000, 0x210000), (0x800000, 0x900000))
ALLOWLIST = {
    0x450: "PAYLOAD_START (container constant)",
    0x1000: "Unicorn page size",
    0x3100: "ROM GATT gateway op: server init", 0x3102: "ROM GATT gateway op: add service",
    0x2800: "GATT primary-service type / cmp r0,#imm opcode", 0x0800: "row flags / owner bit 0x800",
    0x0802: "row flags (inline 16-bit UUID)", 0xFFFF: "owner-release-all mask",
    0x5EED: "stub return sentinel", 0x1234: "chip-write stub return sentinel",
    0x4000: "data-processing opcode", 0x4500: "cmp high-register opcode", 0x4700: "bx opcode",
    0x4780: "blx opcode", 0x4800: "ldr literal opcode", 0x7800: "ldrb imm opcode",
    0xB500: "push {.., lr} opcode", 0xBD00: "pop {.., pc} opcode", 0xBE00: "bkpt", 0xDF00: "svc",
    0xD000: "b<cc> opcode", 0xE000: "b opcode", 0xF000: "bl prefix", 0xF800: "mask", 0xFC00: "mask",
    0xFF00: "mask", 0xFF87: "mask",
    0xB400: "push opcode", 0xFE00: "push opcode mask",
}


def _int_literals(path: Path):
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            yield node.lineno, node.value


def test_c_files_exist():
    assert all(p.exists() for p in C_FILES), [str(p) for p in C_FILES if not p.exists()]


def test_no_offsets_in_c_code():
    bad = [f"{p.relative_to(ROOT)}:{line}: {v:#x}" for p in C_FILES for line, v in _int_literals(p)
           if any(lo <= v < hi for lo, hi in BANNED) and v not in ALLOWLIST]
    assert not bad, "\n".join(bad)


def test_lint_catches_an_offset(tmp_path):
    probe = tmp_path / "x.py"
    probe.write_text("FEE7_CALL = 0x74B6\nSTATE = 0x209CB0\n")
    vals = [v for _, v in _int_literals(probe)]
    assert all(any(lo <= v < hi for lo, hi in BANNED) and v not in ALLOWLIST for v in vals)


def test_c_modules_never_reference_ble():
    for p in C_FILES:
        text = p.read_text()
        assert "import bleak" not in text and "from bleak" not in text, p
        assert "whip.capture" not in text and "from whip import capture" not in text, p


def test_importing_c_modules_pulls_no_ble_and_contracts_stays_emulator_free():
    code = (
        "import sys, importlib\n"
        "import whip.fwadapter.contracts\n"
        "assert 'unicorn' not in sys.modules and 'capstone' not in sys.modules\n"
        "for m in ['emu', 'emu.harness', 'emu.startup', 'emu.a1', 'emu.hooks', 'emu.cdread', 'align',\n"
        "          'attest', 'onboard', 'tools.gen_template']:\n"
        "    importlib.import_module('whip.fwadapter.' + m)\n"
        "import probe.fwadapter_onboard\n"
        "bad = [m for m in ('bleak', 'whip.capture') if m in sys.modules]\n"
        "assert not bad, bad\n"
        "print('ok')\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0 and proc.stdout.strip() == "ok", proc.stderr


def test_pipeline_default_runner_is_cs_run_required():
    from whip.fwadapter import emu, pipeline
    from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS
    assert pipeline._default_runner() is emu.run_required
    for recipe, ids in REQUIRED_EMU_PROOFS.items():
        assert set(ids) <= {"E-STARTUP", "E-ADV", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-DISCONNECT", "E-CD",
                            "E-LIS", "E-HID"}, recipe


def test_unimplemented_proofs_fail_rather_than_pass():
    from whip.fwadapter import emu
    from whip.fwadapter.contracts import EmuContext
    data = (ROOT / "firmware" / "rt12col-stock-1.00.00.bin").read_bytes()
    import whip.fwadapter as fa
    sm = fa.locate(data)
    for recipe, missing in (("lis2dw12_core", "E-LIS"), ("hid_v8", "E-HID")):
        ctx = EmuContext(recipe, "B", data, data, sm, {}, tuple(s.kind for s in sm.services), None)
        out = {p.id: p for p in emu.run_required(ctx)}
        assert out[missing].passed is False
        if missing == "E-HID":
            assert "not implemented" in out[missing].detail["reason"]
        # E4: E-LIS is implemented; on an unpatched output it fails (no helper exports, no driver symbols)
    assert emu.run_required(EmuContext("nope", "B", data, data, sm, {}, (), None))[0].passed is False


def test_cli_prints_notice_and_names_the_failed_signature(tmp_path):
    bad = tmp_path / "broken.bin"
    data = bytearray((ROOT / "firmware" / "rt02cr-stock-3.12.02.bin").read_bytes())
    from whip.fwadapter import container
    import whip.fwadapter as fa
    sel = fa.locate(bytes(data)).symbols["chip_selector"]
    data[sel] ^= 0x01                                                     # cmp r0,#0x22: selector gone
    bad.write_bytes(container.refresh(bytes(data)))
    proc = subprocess.run([sys.executable, "-m", "probe.fwadapter_onboard", "locate", str(bad)], cwd=ROOT,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2 and "No BLE connection, no flash performed" in proc.stdout
    assert '"signature": "chip_selector"' in proc.stdout
