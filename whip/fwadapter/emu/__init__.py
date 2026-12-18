"""Emulated proofs for the unified adapter (engineer C; design 8.2, contract K6).

``run_required(ctx)`` returns EXACTLY the proof ids of ``ctx.required``
(phase 2: the plan's ``required_emu``) or, when that is empty,
``REQUIRED_EMU_PROOFS[ctx.recipe]``, each a ``ProofResult`` from the runner
registered in ``EMU_RUNNERS``:

=============  =============================================================
E-STARTUP      service registration of base and output (``emu.startup``)
E-ADV          advertising (re)start calls and arguments of base and output (``emu.adv``)
E-A1           ``A1 04, 04, 05, 02`` command path (``emu.a1``)
E-HOOK-EQUIV   hooks transparent outside mode 4, with the D8 self-test (``emu.hooks``)
E-GESTURE      mode-4 behaviour of the hooks (``emu.hooks``)
E-DISCONNECT   disconnect clears mode 4 and stops the created timer (``emu.hooks``)
E-CD           the output's CD handler serves every fingerprint read (``emu.cdread``)
E-LIS          LIS2DW12 Gesture session helpers and hooks (``emu.lis``, phase 2 E4)
E-HID          NOT IMPLEMENTED: always returned as failed, so a build that
               requires it refuses (HID is not ported)
=============  =============================================================

Every proof runs in Unicorn over located symbols only; no offsets live here.
A fault inside a proof is a failed proof, never a skip. Nothing here reads a
ring, writes a file or flashes. Limits are carried in every ``ProofResult``.
"""
from __future__ import annotations

import importlib
import pkgutil
from typing import Callable

from whip.fwadapter.contracts import REQUIRED_EMU_PROOFS, EmuContext, ProofResult

NOT_IMPLEMENTED = ("E-HID",)          # E-LIS registers from emu/lis.py (phase 2, E4)

# Phase 2 (4.6): proof id -> runner(ctx, codemap). The six proofs below register
# here; any other module of this package may call ``register_runner`` at import
# (discovered lazily by ``run_required``, so importing this package pulls no
# emulator). A required id without a runner is a FAILED result, never a skip.
EMU_RUNNERS: dict[str, Callable[[EmuContext, object], ProofResult]] = {}
_STATE = {"done": False}


def register_runner(proof_id: str, fn: Callable[[EmuContext, object], ProofResult]) -> None:
    """Register the runner of ``proof_id``; a duplicate id raises ``ValueError``."""
    if proof_id in EMU_RUNNERS:
        raise ValueError(f"duplicate emulated-proof runner {proof_id!r}")
    EMU_RUNNERS[proof_id] = fn


def _startup(ctx, cm):
    from whip.fwadapter.emu import startup
    return startup.prove(ctx)


def _a1(ctx, cm):
    from whip.fwadapter.emu import a1
    return a1.prove(ctx)


def _hook_equiv(ctx, cm):
    from whip.fwadapter.emu import hooks
    return hooks.prove_equiv(ctx, cm)


def _gesture(ctx, cm):
    from whip.fwadapter.emu import hooks
    return hooks.prove_gesture(ctx, cm)


def _disconnect(ctx, cm):
    from whip.fwadapter.emu import hooks
    return hooks.prove_disconnect(ctx, cm)


def _cd(ctx, cm):
    from whip.fwadapter.emu import cdread
    return cdread.prove(ctx, cm)


for _pid, _fn in (("E-STARTUP", _startup), ("E-A1", _a1), ("E-HOOK-EQUIV", _hook_equiv),
                  ("E-GESTURE", _gesture), ("E-DISCONNECT", _disconnect), ("E-CD", _cd)):
    register_runner(_pid, _fn)


def _discover() -> None:
    """Import every module of this package once so self-registering runners register."""
    if _STATE["done"]:
        return
    for m in sorted(m.name for m in pkgutil.iter_modules(__path__)):
        importlib.import_module(f"{__name__}.{m}")       # a failing import is NOT skipped
    _STATE["done"] = True


def run_required(ctx: EmuContext) -> tuple[ProofResult, ...]:
    """Run exactly the emulated proofs required (K6): ``ctx.required`` when given,
    else ``REQUIRED_EMU_PROOFS[ctx.recipe]``."""
    from whip.fwadapter.emu import harness

    need = tuple(ctx.required) or REQUIRED_EMU_PROOFS.get(ctx.recipe)
    if need is None:
        return (ProofResult("E-UNKNOWN-RECIPE", False, {"recipe": ctx.recipe},
                            "no emulated proof set is declared for this recipe"),)
    _discover()
    cm = harness.code_map(ctx.base)
    out = []
    for pid in need:
        fn = EMU_RUNNERS.get(pid)
        if fn is not None:
            out.append(fn(ctx, cm))
        else:
            out.append(ProofResult(pid, False, {"reason": "not implemented by engineer C"},
                                   "this proof does not exist yet; any build requiring it refuses"))
    return tuple(out)
