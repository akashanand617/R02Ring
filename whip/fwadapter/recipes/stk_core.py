"""``stk_core``: STK8321 Health-default / temporary-Gesture hooks (design 6.7).

Behaviour of the compact candidate, expressed over located symbols only:

=================  =====================  =========================================
edit               site                   bytes
=================  =====================  =========================================
sensor gate        ``sensor_enable`` 6 B  ``mov r3,lr`` + BL sensor_enable_gate
idle guard         ``idle_site`` 4 B      BL idle_guard
chip control       ``chip_control`` 6 B   ``mov r3,lr`` + BL chip_control
raw start          ``raw_start`` 8 B      ``movs r0,#4; strb r0,[mode]`` + BL accel_wake
disconnect         ``disc_hook`` 4 B      BL disconnect_cleanup
=================  =====================  =========================================

Phase 2: the ``idle guard`` and ``raw start`` rows are STK8321-specific and
now come from the selected sensor driver (``drivers.stk8321.hooks``); this
stage keeps the template, placement redirect and the three part-neutral hooks
and inserts the driver's edits at the positions above (``HOOK_ORDER``), so the
edit list is unchanged in content and order (``tests/data/fwadapter_split_golden.json``).
The stage is registered as feature ``gesture_core`` (and, under its old stage
name, ``stk_core``).

Placements:

* ``x48-branch`` (forward): the selector's ``beq x48`` is retargeted to the
  computed island (``b shared_return``) and the template occupies the start of
  the dead 0x48-sensor branch; remaining branch bytes are unchanged. BLE service
  setup stays byte-identical. Needs a chip ID of 0x23 or 0x44 (attested for any
  tier above ANALYSIS_ONLY) and the user's approval (decision 12.1).
* ``fee7-db`` (REPRODUCTION_ONLY): the FEE7-classified add call becomes
  ``movs r0,#0xff; nop`` and the template replaces the FEE7 database. It exists
  only to reproduce ``7e2b3e2e...`` and the class of the revoked image's defect
  is guarded by classification, never by call order.

Inherited behavioural gaps (listed in every manifest): ``A1 04`` still runs
``disable(0xFFFF)``; the wake resets the Health cursor; mode-4 optical gating has
no link condition and the disconnect hook is the only cleanup.
"""
from __future__ import annotations

from whip.fwadapter import helpers, protect, thumb
from whip.fwadapter.contracts import Refusal, RefusalCode
from whip.fwadapter.plan import Edit
from whip.fwadapter.recipes import StageOut
from whip.fwadapter.signatures import CHIP_ID_LIS2DW12, CHIP_ID_STK8321

R = RefusalCode
RAW_MODE_GESTURE = 4
KNOWN_GAPS = (
    "A1 04 still runs disable(0xFFFF)",
    "the accelerometer wake resets the Health cursor",
    "mode-4 optical gating has no link condition; the disconnect hook is the only cleanup",
)
RETIRE_CALL = bytes.fromhex("ff2000bf")        # movs r0,#0xff; nop


def _raw_start_prefix(layout: str) -> bytes:
    """Moved to ``drivers.stk8321.raw_start_prefix`` (kept as a delegating alias)."""
    from whip.fwadapter.drivers import stk8321
    return stk8321.raw_start_prefix(layout)


# Hook edits in their pre-phase-2 order. ``sensor_enable``, ``chip_control`` and
# ``disc_hook`` are part-neutral (this stage); ``idle_site`` and ``raw_start``
# come from the selected sensor driver's ``hooks`` and are inserted at these
# positions, so the edit list is identical in content and order (split golden).
HOOK_ORDER = ("sensor_enable", "idle_site", "chip_control", "raw_start", "disc_hook")


def _driver(ctx):
    if ctx.driver is not None:
        return ctx.driver
    from whip.fwadapter import drivers
    return drivers.for_chip(ctx.facts.get("chip_id"))


def host_region(ctx) -> tuple[int, int, str]:
    sm = ctx.sitemap
    if ctx.placement == "x48-branch":
        chip = ctx.facts.get("chip_id")
        if chip not in (CHIP_ID_STK8321, CHIP_ID_LIS2DW12):
            raise Refusal(R.HOST_NOT_RETIRED, "P5", {"placement": "x48-branch", "chip_id": chip})
        return sm.symbols["x48_start"], sm.symbols["x48_end"], "helper:x48-branch"
    if ctx.placement == "fee7-db":
        fee7 = [s for s in sm.services if s.kind == "FEE7"][0]
        return fee7.database, fee7.database + fee7.size, "helper:fee7-db"
    raise Refusal(R.RECIPE_NONE, "P5", {"placement": ctx.placement})


def _validator(ctx):
    lo, hi = ctx.ram_range

    def check(kind: str, symbol: str, value: int) -> None:
        if kind == "lit_ram" and not lo <= value < hi:
            raise Refusal(R.RELOC_RANGE, "P6", {"symbol": symbol, "value": hex(value), "reason": "not data/BSS"})
        if kind in ("lit_thumb", "bl", "b11") and not (ctx.cm.is_evidenced_entry(value)
                                                        or symbol in helpers.RESUME_SYMBOLS):
            raise Refusal(R.RELOC_RANGE, "P6", {"symbol": symbol, "value": hex(value), "reason": "not an entry"})
    return check


def stage(ctx) -> StageOut:
    d, sm, tpl = ctx.data, ctx.sitemap, ctx.template
    if tpl is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"recipe": "stk_core", "reason": "no helper template"})
    helpers.check_requires(tpl, ctx.facts)
    start, end, role = host_region(ctx)
    if len(tpl.code) > end - start:
        raise Refusal(R.HELPER_CAPACITY, "P5", {"template": tpl.name, "size": len(tpl.code),
                                                "capacity": end - start})
    blob = helpers.instantiate(tpl, sm.symbols, host=start, bias=sm.bias, validate=_validator(ctx))
    out = StageOut()
    exports = {name: start + off for name, off in tpl.exports.items()}
    missing = [n for n in helpers.STK_EXPORTS if n not in exports]
    if missing:
        raise Refusal(R.RELOC_UNBOUND, "P6", {"template": tpl.name, "missing_exports": missing})
    out.exports.update(exports)
    for s in tpl.slots:
        value = sm.symbols[s.symbol] + s.addend
        out.bl_targets[start + s.offset] = (value, s.symbol, s.kind)
    if ctx.placement == "x48-branch":
        beq = sm.sites["x48_beq"].offset
        island = sm.symbols["x48_redirect_island"]
        new = thumb.encode_bcc(0, beq, island)
        out.edits.append(Edit(beq, d[beq:beq + 2], new, "redirect", "x48_beq",
                              "retire the 0x48-sensor branch: beq to the existing b shared_return"))
        out.bl_targets[beq] = (island, "x48_redirect_island", "bcc")
    else:
        fee7 = [s for s in sm.services if s.kind == "FEE7"][0]
        call = fee7.call_site
        out.edits.append(Edit(call, d[call:call + 4], RETIRE_CALL, "retire_call", "fee7_call",
                              "retire the FEE7-classified registration (reproduction only)"))
        out.carve_kinds |= {protect.CARVE_FEE7_CALL, protect.CARVE_FEE7_DB}
    out.edits.append(Edit(start, d[start:start + len(blob)], blob, "helper", role,
                          f"template {tpl.name} ({len(blob)} B of {end - start} B host)"))
    driver = _driver(ctx)
    if driver.hooks is None:
        raise Refusal(R.RECIPE_NONE, "P5", {"recipe": "stk_core", "part": driver.part,
                                            "reason": "the selected sensor driver has no gesture hooks"})
    hooked: dict[str, list] = {}
    se = sm.symbols["sensor_enable"]
    hooked["sensor_enable"] = [(Edit(se, d[se:se + 6], helpers.entry_hook(se, exports["sensor_enable_gate"]),
                                     "hook", "sensor_enable", "gate optical starts while raw mode is 4"),
                                {se + 2: (exports["sensor_enable_gate"], "sensor_enable_gate", "bl")})]
    cc = sm.symbols["chip_control"]
    hooked["chip_control"] = [(Edit(cc, d[cc:cc + 6], helpers.entry_hook(cc, exports["chip_control"]), "hook",
                                    "chip_control", "VC30F RUN becomes STOP while mode 4"),
                               {cc + 2: (exports["chip_control"], "chip_control", "bl")})]
    dh = sm.symbols["disc_hook"]
    hooked["disc_hook"] = [(Edit(dh, d[dh:dh + 4], helpers.call_hook(dh, exports["disconnect_cleanup"]), "hook",
                                 "disc_hook", "vendor cleanup, then clear mode 4 and stop the producer timer"),
                            {dh: (exports["disconnect_cleanup"], "disconnect_cleanup", "bl")})]
    part = driver.hooks(ctx, exports)
    extra = []
    for e in part.edits:
        targets = {k: v for k, v in part.bl_targets.items() if e.offset <= k < e.offset + len(e.new)}
        if e.role in ("sensor_enable", "chip_control", "disc_hook"):
            raise Refusal(R.CONSTRAINT, "P5", {"part": driver.part, "role": e.role,
                                                "reason": "a driver hook may not replace a part-neutral hook"})
        (hooked.setdefault(e.role, []) if e.role in HOOK_ORDER else extra).append((e, targets))
    for role in HOOK_ORDER:
        for e, targets in hooked.get(role, ()):
            out.edits.append(e)
            out.bl_targets.update(targets)
    for e, targets in extra:
        out.edits.append(e)
        out.bl_targets.update(targets)
    stray = sorted(set(part.bl_targets) - set(out.bl_targets))
    if stray:
        raise Refusal(R.CONSTRAINT, "P5", {"part": driver.part, "stray_bl_targets": [hex(k) for k in stray],
                                            "reason": "a driver bl_target lies outside every driver edit"})
    out.notes.extend(part.notes)
    out.notes.extend(KNOWN_GAPS)
    return out


# ------------------------------------------------- phase-2 declarations --
# Discovered by ``whip.fwadapter.features``. ``gesture_core`` is the feature
# name; ``stk_core`` is the same stage under the pre-phase-2 stage name, kept
# so profile ``stk_core`` still lists stages ("rate25", "stk_core").
from whip.fwadapter.features import Feature  # noqa: E402
from whip.fwadapter.recipes import RUNTIME_STK, Recipe  # noqa: E402

# Placement symbols (x48_* or the FEE7 service) are checked by ``host_region``.
_GESTURE_SYMBOLS = frozenset({"sensor_enable", "chip_control", "disc_hook"})
_GESTURE_SUMMARY = ("Health-default / temporary-Gesture: optical gate, chip control and disconnect cleanup "
                    "hooks plus the selected sensor driver's hooks, helper in the dead 0x48 branch")
FEATURES = (
    Feature(name="gesture_core", summary=_GESTURE_SUMMARY, stage=stage, requires_symbols=_GESTURE_SYMBOLS,
            needs_template=True, conflicts=frozenset({"stk_core"}), uses_driver_hooks=True),
    Feature(name="stk_core", summary="alias of gesture_core under its pre-phase-2 stage name",
            stage=stage, requires_symbols=_GESTURE_SYMBOLS, needs_template=True,
            conflicts=frozenset({"gesture_core"}), uses_driver_hooks=True),
)

PROFILES = (
    Recipe("stk_core", ("rate25", "stk_core"), "stk_core", True, False,
           frozenset({CHIP_ID_STK8321}), frozenset({"A", "B"}), RUNTIME_STK,
           features=("rate25", "gesture_core")),
)
