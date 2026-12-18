"""Helper templates: loader, ``instantiate`` and hook encoders (design 6.7).

Pinned template bytes are authoritative; building never runs a toolchain.
``instantiate`` writes ONLY the declared slots of a template placed at a file
offset, and every written value is typed and re-decoded:

* ``lit_ram``   4-byte RAM address; must lie inside this image's data/BSS.
* ``lit_thumb`` 4-byte Thumb code pointer; must be a located function entry or
  the one declared resume point (``sensor_enable_resume``).
* ``bl``        4-byte BL from the slot to a located code symbol (+/-16 MiB).
* ``b11``       2-byte Thumb-1 ``b`` (+/-2 KiB).

A slot that cannot be bound refuses ``RELOC_UNBOUND``; one out of range or
failing its re-decode refuses ``RELOC_RANGE``. Templates declare ``requires``
(for example ``layout:A``); a mismatch refuses ``TEMPLATE_LAYOUT``.

The layout-A template ``stk_compact_a`` is generated from
``whip.fwoptical_unified.HELPER_BLOB`` and the design's F11 slot table by
``generate_stk_compact_a`` (a test pins the JSON file to it). Its disconnect
path computes the timer slot as ``mode_byte + 0x10``, which is only correct when
``mode_byte == state_base`` (layout A). No I/O except reading template JSON.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Mapping

from whip.fwadapter import thumb
from whip.fwadapter.contracts import (
    CODE_SYMBOLS, RAM_SYMBOLS, HelperTemplate, Refusal, RefusalCode, Slot,
)

TEMPLATE_DIR = Path(__file__).with_name("templates")
TEMPLATE_SCHEMA = "whip.fwadapter.template.v1"
RESUME_SYMBOLS = frozenset({"sensor_enable_resume"})
BL_MARKER = thumb.NOP2
R = RefusalCode

# F11 slot table of the pinned 184-byte layout-A blob (design 2, F11).
STK_COMPACT_A_SLOTS = (
    Slot(0x18, "lit_ram", "mode_byte_ram"),
    Slot(0x1C, "lit_thumb", "indicator_cancel"),
    Slot(0x20, "lit_thumb", "sensor_enable_resume"),
    Slot(0x40, "lit_ram", "mode_byte_ram"),
    Slot(0x44, "lit_ram", "link_state_ram"),
    Slot(0x88, "lit_ram", "mode_byte_ram"),
    Slot(0x8C, "lit_thumb", "chip_write"),
    Slot(0xAC, "lit_thumb", "disc_cleanup"),
    Slot(0xB0, "lit_ram", "mode_byte_ram"),
    Slot(0xB4, "lit_thumb", "timer_stop_delete"),
)
STK_EXPORTS = ("sensor_enable_gate", "idle_guard", "chip_control", "disconnect_cleanup")


def _slot_width(kind: str) -> int:
    return 2 if kind == "b11" else 4


def generate_stk_compact_a() -> dict:
    """JSON document for the layout-A template, derived from the pinned blob."""
    from whip import fwoptical_unified as fu
    blob = bytearray(fu.HELPER_BLOB)
    ref: dict[str, int] = {}
    for slot in STK_COMPACT_A_SLOTS:
        value = int.from_bytes(blob[slot.offset:slot.offset + 4], "little")
        if slot.kind == "lit_thumb":
            if not value & 1:
                raise ValueError(f"slot {slot.offset:#x} is not a Thumb pointer")
            ref[slot.symbol] = (value & ~1) - fu.BIAS
        else:
            ref[slot.symbol] = value
        blob[slot.offset:slot.offset + 4] = bytes(4)
    return {
        "schema": TEMPLATE_SCHEMA,
        "name": "stk_compact_a",
        "requires": ["layout:A", "chip:0x23"],
        "code": bytes(blob).hex(),
        "slots": [[s.offset, s.kind, s.symbol, s.addend] for s in STK_COMPACT_A_SLOTS],
        "exports": dict(fu.HELPERS),
        "align": 4,
        "source": "whip/fwoptical_unified.py:HELPER_BLOB",
        "source_sha256": hashlib.sha256(fu.HELPER_BLOB).hexdigest(),
        "reference_symbols": dict(sorted(ref.items())),
        "reference_host": "fee7_db",
        "reference_host_offset": fu.HELPER_OFFSET,
        "reference_sha256": hashlib.sha256(fu.HELPER_BLOB).hexdigest(),
        "reference_bias": fu.BIAS,
        "admitted": True,
        "admission": "pinned 184-byte blob of the compact candidate; offline proofs only, never booted",
    }


def template_data_positions(slots, base: int = 0) -> frozenset[int]:
    """Halfword offsets (plus ``base``) of literal slots: data, not instructions."""
    out = set()
    for s in slots:
        if s.kind in ("lit_ram", "lit_thumb"):
            out.update((base + s.offset, base + s.offset + 2))
    return frozenset(out)


def _from_doc(doc: Mapping) -> tuple[HelperTemplate, dict]:
    if doc.get("schema") != TEMPLATE_SCHEMA:
        raise ValueError("unexpected template schema")
    slots = tuple(Slot(int(o), k, s, int(a)) for o, k, s, a in doc["slots"])
    code = bytes.fromhex(doc["code"])
    known = set(CODE_SYMBOLS) | set(RAM_SYMBOLS)
    # Phase 2 (E4): a part-specific template may also bind symbols its sensor
    # driver locates (``drivers.DriverSites``), declared by name in the
    # template's ``driver_symbols``; they may never reuse a SiteMap name.
    driver_names = set(doc.get("driver_symbols", ()))
    if driver_names & known:
        raise ValueError(f"template {doc.get('name')}: driver_symbols reuse SiteMap names "
                         f"{sorted(driver_names & known)}")
    known |= driver_names
    for s in slots:
        if s.kind not in ("lit_ram", "lit_thumb", "bl", "b11") or s.symbol not in known:
            raise ValueError(f"bad slot {s}")
        w = _slot_width(s.kind)
        if s.offset < 0 or s.offset + w > len(code):
            raise ValueError(f"slot {s.offset:#x} outside the template")
        filler = BL_MARKER if s.kind == "bl" else (bytes(2) if s.kind == "b11" else bytes(4))
        if s.kind == "b11" and code[s.offset:s.offset + 2] not in (bytes(2), thumb.NOP):
            raise ValueError(f"b11 slot {s.offset:#x} not zero/nop-filled")
        if s.kind != "b11" and code[s.offset:s.offset + w] != filler:
            raise ValueError(f"slot {s.offset:#x} not {filler.hex()}-filled")
    bad = thumb.isa_problems(code, skip=template_data_positions(slots))
    if bad:
        # Admission rule (thumb-correctness-r2-03): every template instruction
        # must be an ARMv6-M encoding; Unicorn's M0 model would execute an
        # ARMv7-M form that HardFaults on the ring.
        raise ValueError(f"template {doc.get('name')} has non-ARMv6-M encodings: "
                         f"{[(hex(o), b, k) for o, b, k in bad[:8]]}")
    # Admission rule (thumb-correctness-r3-02): every position-dependent edge
    # (bl/b/bcc, ldr literal, adr) that leaves the template must be a declared
    # slot; a raw one would be correct at one host only and pass every static
    # proof at another.
    out = thumb.outbound_edges(code, skip=template_data_positions(slots),
                               slots=frozenset(s.offset for s in slots if s.kind in ("bl", "b11")))
    if out:
        raise ValueError(f"template {doc.get('name')} has raw edges leaving the template outside its declared "
                         f"slots: {[(hex(o), k, hex(t)) for o, k, t in out[:8]]}")
    tpl = HelperTemplate(
        name=doc["name"], requires=frozenset(doc["requires"]), code=code, slots=slots,
        exports={k: int(v) for k, v in doc["exports"].items()}, align=int(doc["align"]),
        source=doc["source"], source_sha256=doc["source_sha256"],
        reference_symbols={k: int(v) for k, v in doc["reference_symbols"].items()},
        reference_sha256=doc["reference_sha256"],
    )
    meta = {"admitted": bool(doc.get("admitted", False)), "reference_bias": doc.get("reference_bias"),
            "reference_host": doc.get("reference_host"), "reference_host_offset": doc.get("reference_host_offset"),
            "file_sha256": hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()}
    return tpl, meta


def load(name: str, *, directory: Path | None = None) -> tuple[HelperTemplate, dict]:
    """Load a template JSON and self-check its reference instantiation.

    Returns ``(template, meta)``; ``meta["admitted"]`` is False unless the JSON
    says so (C's layout-B template stays ANALYSIS_ONLY until admitted).
    """
    path = (directory or TEMPLATE_DIR) / f"{name}.json"
    if not path.is_file():
        raise Refusal(R.RECIPE_NONE, "helpers.load", {"template": name, "reason": "template file absent"})
    doc = json.loads(path.read_text())
    tpl, meta = _from_doc(doc)
    if meta.get("reference_bias") is not None and meta.get("reference_host_offset") is not None:
        ref = instantiate(tpl, tpl.reference_symbols, host=int(meta["reference_host_offset"]),
                          bias=int(meta["reference_bias"]), validate=None)
        if hashlib.sha256(ref).hexdigest() != tpl.reference_sha256:
            raise ValueError(f"template {name} reference instantiation drifted")
    return tpl, meta


def check_requires(tpl: HelperTemplate, facts: Mapping) -> None:
    for req in sorted(tpl.requires):
        key, _, want = req.partition(":")
        have = {"layout": facts.get("layout"),
                "chip": None if facts.get("chip_id") is None else f"{facts['chip_id']:#04x}"}.get(key)
        if have != want:
            raise Refusal(R.TEMPLATE_LAYOUT, "P5", {"template": tpl.name, "requires": req, "have": have})


def instantiate(tpl: HelperTemplate, symbols: Mapping[str, int], *, host: int, bias: int,
                validate=None) -> bytes:
    """Template bytes placed at file offset ``host`` with every slot bound.

    ``validate(kind, symbol, value)`` (optional) raises when a bound value is
    not acceptable for this image (data/BSS range, located entry).
    """
    if host % tpl.align:
        raise Refusal(R.RELOC_RANGE, "P6", {"template": tpl.name, "host": hex(host), "align": tpl.align})
    out = bytearray(tpl.code)
    for s in tpl.slots:
        if s.symbol not in symbols:
            raise Refusal(R.RELOC_UNBOUND, "P6", {"template": tpl.name, "slot": hex(s.offset), "symbol": s.symbol})
        value = symbols[s.symbol] + s.addend
        if validate is not None:
            validate(s.kind, s.symbol, value)
        site = host + s.offset
        if s.kind == "lit_ram":
            enc = value.to_bytes(4, "little")
        elif s.kind == "lit_thumb":
            enc = ((value + bias) | 1).to_bytes(4, "little")
        elif s.kind == "bl":
            try:
                enc = thumb.encode_bl(site, value)
            except ValueError as exc:
                raise Refusal(R.RELOC_RANGE, "P6", {"slot": hex(s.offset), "error": str(exc)}) from exc
            if thumb.bl_target(enc, 0) != value - site:
                raise Refusal(R.RELOC_RANGE, "P6", {"slot": hex(s.offset), "reason": "re-decode"})
        else:
            try:
                enc = thumb.encode_b(site, value)
            except ValueError as exc:
                raise Refusal(R.RELOC_RANGE, "P6", {"slot": hex(s.offset), "error": str(exc)}) from exc
        out[s.offset:s.offset + len(enc)] = enc
    return bytes(out)


def slot_values(tpl: HelperTemplate, blob: bytes, *, host: int, bias: int) -> dict[str, int]:
    """Decode every slot of an instantiated blob back to (symbol -> value)."""
    out: dict[str, int] = {}
    for s in tpl.slots:
        if s.kind == "lit_ram":
            v = int.from_bytes(blob[s.offset:s.offset + 4], "little")
        elif s.kind == "lit_thumb":
            v = (int.from_bytes(blob[s.offset:s.offset + 4], "little") & ~1) - bias
        elif s.kind == "bl":
            v = host + s.offset + 4 + thumb.bl_disp(blob, s.offset)
        else:
            v = thumb.b_target(blob, s.offset) + host
        out[f"{s.offset:#x}:{s.symbol}"] = v - s.addend
    return out


# ----------------------------------------------------------- hook encoders --
def entry_hook(site: int, target: int) -> bytes:
    """``mov r3,lr; bl target`` (6 bytes) at a function entry, re-decoded."""
    enc = bytes.fromhex("7346") + thumb.encode_bl(site + 2, target)
    if thumb.bl_target(enc, 2) != target - site:
        raise Refusal(R.RELOC_RANGE, "P6", {"site": hex(site), "reason": "entry hook re-decode"})
    return enc


def call_hook(site: int, target: int) -> bytes:
    enc = thumb.encode_bl(site, target)
    if thumb.bl_target(enc, 0) != target - site:
        raise Refusal(R.RELOC_RANGE, "P6", {"site": hex(site), "reason": "bl re-decode"})
    return enc
