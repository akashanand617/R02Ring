"""E-CD: the output's own CD handler serves every fingerprint read (design 8.2).

For each read ``(address, n)`` of the post-flash fingerprint plan, the located
``cd_handler`` of the OUTPUT image is driven with the packet
``CD 01 n <address BE32>``. Boundaries: ``notify_enqueue`` (captures the 16-byte
reply). The handler's op-1 arm copies through one ROM routine; that ROM address
is DERIVED (first BL of the op-1 arm, which the cd_handler anchor's
``cmp r1,#1; beq`` selects) and modelled as a byte copy ``(r0 <- r1, r2 bytes)``.

Asserted per read: the run returns balanced; exactly one reply; reply byte 0 is
``0xCD``; bytes 1..n equal the output image at that address AND the plan's
``expect_target``; the remaining data bytes are zero; byte 15 is the packet
checksum computed by the image's own checksum routine. The same is run on the
base image against ``expect_base``.

Limits: the receive prelude and the legacy gate that precede the handler on a
ring are not executed; the ROM copy is a model. This shows the bytes the
handler would serve from this image, not that a ring runs this image.
"""
from __future__ import annotations

from whip.fwadapter import sigdsl, thumb
from whip.fwadapter import signatures as S
from whip.fwadapter.contracts import CD01_MAX_READ, EmuContext, ProofResult
from whip.fwadapter.emu.harness import LIMITS, SCRATCH, Call, EmuFault, Machine

PROOF_ID = "E-CD"
CD, READ_OP = 0xCD, 0x01
OP1_BEQ_FROM_END = 4          # the anchor ends ``0129 ..d0 0229``: the op-1 beq is 4 bytes before the end
LIMIT = "CD handler op-1 with a modelled ROM copy and the reply as a boundary; " + LIMITS


def read_packet(address: int, n: int) -> bytes:
    body = bytes([CD, READ_OP, n]) + address.to_bytes(4, "big") + bytes(8)
    return body + bytes([sum(body) & 0xFF])


def op1_copy_routine(data: bytes, sitemap, cm) -> int:
    """Absolute ROM address of the copy called by the op-1 arm."""
    h = sitemap.symbols["cd_handler"]
    end = h + len(sigdsl.compile(S.ANCHORS["cd_handler"].text))
    beq = thumb.bcc(data, end - OP1_BEQ_FROM_END)
    if beq is None or beq[0] != 0:
        raise EmuFault("cd-op1-beq", at=hex(end - OP1_BEQ_FROM_END))
    o = beq[1]
    for _ in range(16):
        ins = cm.insns.get(o)
        if ins is None:
            break
        if ins.kind == "bl":
            target = ins.target + sitemap.bias
            if target >= sitemap.bias:
                raise EmuFault("cd-op1-first-call-not-rom", target=hex(target))
            return target
        o += ins.length
    raise EmuFault("cd-op1-no-copy", arm=hex(beq[1]))


def serve(data: bytes, sitemap, cm, reads) -> list[bytes]:
    """Drive the handler for every (absolute address, n) read; return the 16-byte replies."""
    s = sitemap.symbols
    m = Machine(data)
    copy = op1_copy_routine(data, sitemap, cm)
    replies: list[bytes] = []

    def rom_copy(machine: Machine, call: Call) -> int:
        dst, src, n = call.args[0], call.args[1], call.args[2]
        machine.write(dst, machine.read(src, n))
        return dst

    def enqueue(machine: Machine, call: Call) -> int:
        replies.append(machine.read(call.args[0], 16))
        return 0

    m.rom(copy, rom_copy)
    m.stub(s["notify_enqueue"], "notify_enqueue", enqueue)
    ram = m.snapshot()
    out = []
    for address, n in reads:
        m.restore(ram)
        replies.clear()
        m.write(SCRATCH, read_packet(address, n))
        res = m.run(s["cd_handler"], regs={"r0": SCRATCH})
        if res.reached != "return" or not res.balanced or len(replies) != 1:
            raise EmuFault("cd-run", address=hex(address), replies=len(replies), reached=res.reached)
        out.append(replies[0])
    return out


def check(data: bytes, bias: int, reads, replies, expect) -> list:
    bad = []
    for i, ((address, n), rep) in enumerate(zip(reads, replies)):
        f = address - bias
        want = data[f:f + n]
        if rep[0] != CD or rep[1:1 + n] != want or any(rep[1 + n:1 + CD01_MAX_READ]) \
                or rep[15] != sum(rep[:15]) & 0xFF:
            bad.append((i, hex(address), rep.hex()))
        elif expect is not None and expect[i] is not None and expect[i] != want.hex():
            bad.append((i, hex(address), "plan expectation differs from the served bytes"))
    return bad


def prove(ctx: EmuContext, cm) -> ProofResult:
    plan = ctx.fingerprint
    if plan is None or not plan.reads:
        return ProofResult(PROOF_ID, False, {"reason": "no fingerprint plan to serve"}, LIMIT)
    sm = ctx.base_sitemap
    try:
        out = serve(ctx.output, sm, cm, plan.reads)
        base = serve(ctx.base, sm, cm, plan.reads)
    except EmuFault as exc:
        return ProofResult(PROOF_ID, False, {"fault": exc.reason, **exc.detail}, LIMIT)
    bad = check(ctx.output, sm.bias, plan.reads, out, plan.expect_target)
    bad += [("base",) + b for b in check(ctx.base, sm.bias, plan.reads, base, plan.expect_base)]
    return ProofResult(PROOF_ID, not bad, {"reads": len(plan.reads), "plan_sha256": plan.sha256(),
                                           "copy_routine": hex(op1_copy_routine(ctx.output, sm, cm)),
                                           "problems": bad[:16]}, LIMIT)
