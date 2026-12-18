"""Unicorn Cortex-M0 machine for the adapter's emulated proofs (design 8.2).

Offline and in memory only. The machine maps:

* ROM ``[0, 0x200000)`` as a TRAP region. No ROM bytes exist here: execution of
  an address in this image's ROM import set (BL targets and Thumb literal
  pointers below the image) is recorded with ``r0..r3``, four stack words and the
  return address, a per-address handler (or the default) supplies ``r0`` and
  control returns to ``lr``. Execution of any other ROM address (address 0 from
  a null function pointer, an unknown entry) is a FAULT.
* The OTA container at its load bias (read + execute, never writable).
* RAM ``[0x200000, 0x220000)`` read/write but not executable, populated from the
  image's own reset pool (RAM-image and init-data copy blocks; BSS zero).

Boundary stubs are located function entries (file offsets from a ``SiteMap``),
never constants. Any Unicorn exception, any execution outside mapped code, any
ROM execution outside the import set, a write to flash, an MMIO access and a
run that does not reach its declared end are failures (``EmuFault``), never a
skip. The run's end is either the return sentinel (``lr``) or an explicit
``stop_at`` file offset.

Cortex-M0+ faults Unicorn's M0 model does not raise are checked by hooks and
reported as faults: any executed encoding ``thumb.classify`` does not accept as
ARMv6-M (invalid, UDF, or a 32-bit form other than BL/MSR/MRS/DSB/DMB/ISB),
and any unaligned halfword or word load/store (flash or RAM).

Stated limits (every proof repeats them): ROM, upper stack, RTOS, interrupts
and peripherals are stubs; RAM starts from the image's reset state only;
these runs show what application code asks for, not what a ring does. Nothing
here opens a connection, writes a file or flashes anything.
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Mapping

from whip.fwadapter import codemap as codemap_mod
from whip.fwadapter import container, thumb
from whip.fwadapter.contracts import RAM_WINDOW

ROM_END = RAM_WINDOW[0]
RAM_START = RAM_WINDOW[0]
RAM_END = 0x220000
STACK_TOP = 0x21F000
SCRATCH = 0x21E000          # packet buffers for driven handlers
SENTINEL = 0x1FFFF0         # return address handed to every driven function (inside the ROM trap)
MIN_ROM_ENTRY = 0x100       # below this a "ROM call" is a null or vector-table pointer
DEFAULT_MAX_INSNS = 200_000
PAGE = 0x1000
LIMITS = ("ROM, upper stack, RTOS, interrupts and peripherals are stubs or traps; RAM starts from the "
          "image's own reset copy; service IDs are modelled sequentially. These runs show what the "
          "application code asks for, not what a ring does, and say nothing about timing, radio or sensors.")

REGS = ("r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc")


class EmuFault(Exception):
    """A run that did not complete exactly as declared."""

    def __init__(self, reason: str, **detail):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Call:
    kind: str                         # "rom" or "stub"
    name: str
    target: int                       # ROM: absolute address; stub: file offset
    args: tuple[int, int, int, int]   # r0..r3 at entry
    stack: tuple[int, int, int, int]  # four words at sp
    ret_file: int                     # file offset of the return address (Thumb bit cleared)
    extra: Mapping = field(default_factory=dict)


@dataclass(frozen=True)
class RunResult:
    reached: str                      # "return" or "stop"
    regs: Mapping[str, int]
    flags: int                        # NZCV in bits 3..0
    writes: tuple[tuple[int, int, int], ...]   # (address, size, value) for every RAM write, in order
    calls: tuple[Call, ...]
    start_sp: int
    executed: frozenset[int] = frozenset()     # distinct file offsets (only when traced)

    @property
    def balanced(self) -> bool:
        return self.regs["sp"] == self.start_sp


Handler = Callable[["Machine", Call], "int | None"]

_CM_CACHE: "OrderedDict[str, codemap_mod.CodeMap]" = OrderedDict()
_CM_CACHE_SIZE = 8


def code_map(data: bytes) -> codemap_mod.CodeMap:
    """CodeMap of a container (cached by SHA-256; pure function of the bytes)."""
    key = hashlib.sha256(data).hexdigest()
    cm = _CM_CACHE.get(key)
    if cm is None:
        bias, tail = layout(data)
        cm = codemap_mod.build(data, bias, tail.ram_image_src,
                               ram_code=(tail.ram_image_src, tail.ram_image_len, tail.ram_image_dst))
        _CM_CACHE[key] = cm
        while len(_CM_CACHE) > _CM_CACHE_SIZE:
            _CM_CACHE.popitem(last=False)
    else:
        _CM_CACHE.move_to_end(key)
    return cm


def layout(data: bytes) -> tuple[int, container.TailChain]:
    """(bias, tail chain) from the entry vector and reset pool (I4, I5).

    Deliberately NOT the full container check: mutants and negative controls
    are emulated without a refreshed SHA or body sum. Proofs about the container
    itself are static (P-CONTAINER).
    """
    container.check_magic(data)
    bias, _entry = container.entry_vector(data)
    return bias, container.tail_chain(data, bias)


def rom_entries(cm: codemap_mod.CodeMap) -> frozenset[int]:
    """Absolute ROM addresses this image can reach: BL import targets and Thumb literal pointers."""
    out = {a for a in cm.rom_imports if MIN_ROM_ENTRY <= a < ROM_END}
    for word in cm.literal_users:
        if word + 4 <= len(cm.data):
            v = thumb.u32(cm.data, word)
            if v & 1 and MIN_ROM_ENTRY <= (v & ~1) < ROM_END:
                out.add(v & ~1)
    return frozenset(out)


class Machine:
    """One emulated image. ``run`` drives a located function; state persists across runs."""

    def __init__(self, data: bytes, *, max_insns: int = DEFAULT_MAX_INSNS, rom_default: int = 0):
        import unicorn as uc_mod
        from unicorn import arm_const

        self._u, self._a = uc_mod, arm_const
        self.data = bytes(data)
        self.bias, self.tail = layout(self.data)
        self.cm = code_map(self.data)
        self.rom_entries = rom_entries(self.cm)
        self.max_insns = max_insns
        self.rom_default = rom_default
        self.stubs: dict[int, tuple[str, Handler | None, int]] = {}
        self.rom_handlers: dict[int, Handler] = {}
        bss_end = self.tail.bss_start + self.tail.bss_len
        if not (RAM_START <= self.tail.ram_image_dst and bss_end <= SCRATCH):
            raise EmuFault("ram-layout", bss_end=hex(bss_end), scratch=hex(SCRATCH))
        uc = uc_mod.Uc(uc_mod.UC_ARCH_ARM, uc_mod.UC_MODE_THUMB | uc_mod.UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(arm_const.UC_CPU_ARM_CORTEX_M0)
        uc.mem_map(0, ROM_END, uc_mod.UC_PROT_READ | uc_mod.UC_PROT_EXEC)
        lo = self.bias & ~(PAGE - 1)
        hi = (self.bias + len(self.data) + PAGE - 1) & ~(PAGE - 1)
        uc.mem_map(lo, hi - lo, uc_mod.UC_PROT_READ | uc_mod.UC_PROT_EXEC)
        uc.mem_write(self.bias, self.data)
        uc.mem_map(RAM_START, RAM_END - RAM_START, uc_mod.UC_PROT_READ | uc_mod.UC_PROT_WRITE)
        t = self.tail
        for src, dst, length in ((t.ram_image_src, t.ram_image_dst, t.ram_image_len),
                                 (t.init_src, t.init_dst, t.init_len)):
            uc.mem_write(dst, self.data[src:src + length])
        self.uc = uc
        self._flash = (lo, hi)
        self._calls: list[Call] = []
        self._writes: list[tuple[int, int, int]] = []
        self._executed: set[int] = set()
        self._reached: str | None = None
        self._fault: EmuFault | None = None
        self._stop_abs: int | None = None
        uc.hook_add(uc_mod.UC_HOOK_CODE, self._rom_hook, begin=0, end=ROM_END - 1)
        uc.hook_add(uc_mod.UC_HOOK_MEM_WRITE, self._write_hook, begin=RAM_START, end=RAM_END - 1)
        # Cortex-M0+ faults that Unicorn's M0 model does not raise
        # (thumb-correctness-r2-03): ARMv7-M-only encodings execute and
        # unaligned word/halfword accesses succeed there. Both are checked
        # here and turned into a fault.
        self._isa_ok: dict[int, str | None] = {}
        uc.hook_add(uc_mod.UC_HOOK_CODE, self._isa_hook, begin=lo, end=hi - 1)
        uc.hook_add(uc_mod.UC_HOOK_MEM_READ, self._read_hook, begin=lo, end=hi - 1)
        uc.hook_add(uc_mod.UC_HOOK_MEM_READ, self._read_hook, begin=RAM_START, end=RAM_END - 1)
        self._stub_hooks: dict[int, int] = {}

    # ------------------------------------------------------------ helpers --
    def abs(self, off: int) -> int:
        return off + self.bias

    def file(self, absolute: int) -> int:
        return (absolute & ~1) - self.bias

    def reg(self, name: str) -> int:
        return self.uc.reg_read(getattr(self._a, f"UC_ARM_REG_{name.upper()}"))

    def set_reg(self, name: str, value: int) -> None:
        self.uc.reg_write(getattr(self._a, f"UC_ARM_REG_{name.upper()}"), value & 0xFFFFFFFF)

    def read(self, address: int, n: int) -> bytes:
        return bytes(self.uc.mem_read(address, n))

    def write(self, address: int, blob: bytes) -> None:
        if not (RAM_START <= address and address + len(blob) <= RAM_END):
            raise EmuFault("host-write-outside-ram", address=hex(address))
        self.uc.mem_write(address, bytes(blob))

    def u8(self, address: int) -> int:
        return self.read(address, 1)[0]

    def u32(self, address: int) -> int:
        return int.from_bytes(self.read(address, 4), "little")

    def calls(self) -> tuple[Call, ...]:
        return tuple(self._calls)

    def snapshot(self) -> bytes:
        """The whole RAM map (restored by ``restore`` so independent runs share one machine)."""
        return self.read(RAM_START, RAM_END - RAM_START)

    def restore(self, ram: bytes) -> None:
        if len(ram) != RAM_END - RAM_START:
            raise EmuFault("bad-snapshot", size=len(ram))
        self.uc.mem_write(RAM_START, ram)

    # -------------------------------------------------------------- stubs --
    def stub(self, file_off: int, name: str, handler: Handler | None = None, *, ret: int = 0) -> None:
        """Declare a located function entry a boundary: record the call, return ``ret`` (or handler's r0)."""
        if not self.cm.is_entry(file_off):
            raise EmuFault("stub-not-an-entry", name=name, offset=hex(file_off))
        self.stubs[file_off] = (name, handler, ret)
        if file_off not in self._stub_hooks:
            a = self.abs(file_off)
            self._stub_hooks[file_off] = self.uc.hook_add(self._u.UC_HOOK_CODE, self._stub_hook, begin=a, end=a)

    def rom(self, absolute: int, handler: Handler) -> None:
        if absolute not in self.rom_entries:
            raise EmuFault("rom-handler-outside-imports", address=hex(absolute))
        self.rom_handlers[absolute] = handler

    def _call(self, kind: str, name: str, target: int) -> Call:
        sp = self.reg("sp")
        stack = tuple(int.from_bytes(self.read(sp + 4 * i, 4), "little") for i in range(4))
        args = tuple(self.reg(f"r{i}") for i in range(4))
        return Call(kind=kind, name=name, target=target, args=args, stack=stack,
                    ret_file=self.file(self.reg("lr")))

    def _return(self, r0: int | None) -> None:
        if r0 is not None:
            self.set_reg("r0", r0)
        self.set_reg("pc", self.reg("lr"))

    # -------------------------------------------------------------- hooks --
    def _rom_hook(self, uc, address, size, _user):
        if self._fault is not None:
            uc.emu_stop()
            return
        if address == SENTINEL:
            self._reached = "return"
            uc.emu_stop()
            return
        if address not in self.rom_entries:
            self._fault = EmuFault("rom-outside-imports", address=hex(address),
                                   lr_file=hex(self.file(self.reg("lr"))))
            uc.emu_stop()
            return
        call = self._call("rom", f"rom:{address:#x}", address)
        handler = self.rom_handlers.get(address)
        try:
            r0 = handler(self, call) if handler is not None else self.rom_default
        except EmuFault as exc:
            self._fault = exc
            uc.emu_stop()
            return
        self._calls.append(call)
        self._return(r0)

    def _stub_hook(self, uc, address, size, _user):
        if self._fault is not None:
            uc.emu_stop()
            return
        off = address - self.bias
        if self._stop_abs == address:
            self._reached = "stop"
            uc.emu_stop()
            return
        name, handler, ret = self.stubs[off]
        call = self._call("stub", name, off)
        try:
            r0 = handler(self, call) if handler is not None else ret
        except EmuFault as exc:
            self._fault = exc
            uc.emu_stop()
            return
        self._calls.append(call)
        self._return(r0)

    def _stop_hook(self, uc, address, size, _user):
        if address == self._stop_abs:
            self._reached = "stop"
            uc.emu_stop()

    def _trace_hook(self, uc, address, size, _user):
        self._executed.add(address - self.bias)

    def _write_hook(self, uc, access, address, size, value, _user):
        if size in (2, 4) and address & (size - 1) and self._fault is None:
            self._fault = EmuFault("unaligned-access", access="write", address=hex(address), size=size,
                                   pc_file=hex(self.reg("pc") - self.bias))
            uc.emu_stop()
        self._writes.append((address, size, value & ((1 << (8 * size)) - 1)))

    def _read_hook(self, uc, access, address, size, value, _user):
        if size in (2, 4) and address & (size - 1) and self._fault is None:
            self._fault = EmuFault("unaligned-access", access="read", address=hex(address), size=size,
                                   pc_file=hex(self.reg("pc") - self.bias))
            uc.emu_stop()

    def _isa_hook(self, uc, address, size, _user):
        """Fault on an encoding that is not ARMv6-M (``thumb.classify``)."""
        off = address - self.bias
        why = self._isa_ok.get(off, "")
        if why == "":
            if not 0 <= off <= len(self.data) - 2:
                why = None
            else:
                kind = thumb.classify(self.data, off).kind
                if kind in ("invalid", "udf"):
                    why = f"{kind} on ARMv6-M"
                elif size == 4 and kind not in ("bl", "wide"):
                    why = f"32-bit {kind} is not an ARMv6-M encoding"
                else:
                    why = None
            self._isa_ok[off] = why
        if why is not None and self._fault is None:
            self._fault = EmuFault("isa-not-armv6m", pc_file=hex(off), bytes=self.data[off:off + size].hex(),
                                   why=why)
            uc.emu_stop()

    # ---------------------------------------------------------------- run --
    def run(self, entry: int, *, regs: Mapping[str, int] | None = None, stop_at: int | None = None,
            sp: int = STACK_TOP, lr: int = SENTINEL | 1, trace: bool = False) -> RunResult:
        """Execute from file offset ``entry`` until the return sentinel or ``stop_at``.

        ``regs`` sets r0..r12 (others start at zero). Raises ``EmuFault`` on any
        fault, on reaching neither end within ``max_insns``, or on an unmapped access.
        """
        if not self.cm.is_insn(entry) and entry not in self.stubs:
            raise EmuFault("entry-not-an-instruction", entry=hex(entry))
        for i in range(13):
            self.set_reg(f"r{i}", 0)
        for name, value in (regs or {}).items():
            if name not in REGS[:13]:
                raise EmuFault("bad-register", name=name)
            self.set_reg(name, value)
        self.set_reg("sp", sp)
        self.set_reg("lr", lr)
        self._calls, self._writes, self._executed = [], [], set()
        self._reached, self._fault = None, None
        extra = []
        self._stop_abs = None
        if stop_at is not None:
            self._stop_abs = self.abs(stop_at)
            if stop_at not in self.stubs:
                extra.append(self.uc.hook_add(self._u.UC_HOOK_CODE, self._stop_hook,
                                              begin=self._stop_abs, end=self._stop_abs))
        if trace:
            extra.append(self.uc.hook_add(self._u.UC_HOOK_CODE, self._trace_hook,
                                          begin=self._flash[0], end=self._flash[1] - 1))
        try:
            self.uc.emu_start(self.abs(entry) | 1, 0xFFFFFFFF, count=self.max_insns)
        except self._u.UcError as exc:
            pc = self.reg("pc")
            raise EmuFault("unicorn", error=str(exc), pc=hex(pc), pc_file=hex(pc - self.bias)) from exc
        finally:
            for h in extra:
                self.uc.hook_del(h)
            self._stop_abs = None
        if self._fault is not None:
            raise self._fault
        if self._reached is None:
            raise EmuFault("no-end", pc_file=hex(self.reg("pc") - self.bias), max_insns=self.max_insns)
        if self._reached == "stop" and stop_at is None:
            raise EmuFault("unexpected-stop")
        if self._reached == "return" and stop_at is not None:
            raise EmuFault("returned-before-stop", stop_at=hex(stop_at))
        regs_out = {name: self.reg(name) for name in REGS}
        return RunResult(reached=self._reached, regs=regs_out, flags=(self.reg("xpsr") >> 28) & 0xF,
                         writes=tuple(self._writes), calls=tuple(self._calls), start_sp=sp,
                         executed=frozenset(self._executed))


def changed_spans(base: bytes, output: bytes, bias: int) -> tuple[tuple[int, int], ...]:
    """Absolute [lo, hi) runs of payload bytes that differ between two equal-size images."""
    from whip.fwadapter.contracts import PAYLOAD_START
    if len(base) != len(output):
        raise EmuFault("size-differs", base=len(base), output=len(output))
    runs: list[tuple[int, int]] = []
    for i in range(PAYLOAD_START, len(base)):
        if base[i] != output[i]:
            if runs and runs[-1][1] == i + bias:
                runs[-1] = (runs[-1][0], i + bias + 1)
            else:
                runs.append((i + bias, i + bias + 1))
    return tuple(runs)
