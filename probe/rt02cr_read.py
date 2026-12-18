"""Acquire the installed RT02CR application over CD01; never flash.

RT02CR_V3.1 uses the same 144 KiB application partition at 0x826000 as
RT12COL, so this reuses the fixed RT12COL reader and acquisition plan
unchanged: two equal nested headers, the header-declared payload, then a final
header recheck. Only the identity gate and report labels differ. CD01 has stock
bookkeeping side effects, so close QRing, the iPhone app and every other client
first. A malformed/late/foreign reply aborts with no retry.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import time

from whip import capture, fwrt12col, fwrt12col_read, protocol


HARDWARE = "RT02CR_V3.1"


class RT02CRReader(fwrt12col_read.RT12COLReader):
    """RT02CR stock emits 0x73 status notifications of other subtypes (1 was
    observed mid-read). A checksum-valid 0x73 can never be taken for a CD reply,
    so every subtype is quarantined under the same 64-packet budget; the
    payload SHA still authenticates the whole read."""

    def notify(self, sender, raw):
        packet = bytes(raw)
        metadata = protocol.notification_metadata(packet)
        if metadata["command"] == 0x73 and metadata["checksum_valid"]:
            self.quarantined_status_count += 1
            self.emit({"kind": "quarantined_status", **metadata,
                       "monotonic": time.monotonic(), "read_slot_consumed": False})
            if self.quarantined_status_count > fwrt12col_read.MAX_QUARANTINED_STATUS:
                self._fail_batch(RuntimeError("status-notification budget exceeded"))
            return
        super().notify(sender, raw)


async def run(args) -> int:
    if not args.confirmed_idle_clients:
        raise ValueError("explicit idle/exclusive-session confirmation is required")
    out = args.output.resolve()
    out.mkdir(exist_ok=False)
    resume_header = None
    resume_prefix = b""
    if args.resume_transcript is not None:
        resume_header, resume_prefix = fwrt12col_read.recover_resume_prefix(
            args.resume_transcript.resolve().read_bytes()
        )
    transcript_path = out / "transcript.jsonl"
    with transcript_path.open("x") as stream:
        request_count = 0

        def emit(item):
            nonlocal request_count
            if item.get("kind") == "request":
                request_count += 1
            stream.write(json.dumps(item, sort_keys=True) + "\n")
            stream.flush()

        emit({
            "kind": "header",
            "wall": time.time(),
            "plan": "rt02cr-installed-partition-v1",
            "flashing": False,
            "sensor_commands": False,
            "memory_writes": False,
            "automatic_retry": False,
            "warning": "CD01 changes stock bookkeeping; full payload read only after repeated header validation",
        })
        reader = None
        try:
            device = await capture.find_ring(address=args.address, timeout=args.scan_timeout)
            async with capture.connected(device) as client:
                info = await capture.read_device_info(client, device)
                emit({"kind": "device", **info.as_dict()})
                if ((args.address is not None and info.address != args.address)
                        or info.hardware != HARDWARE
                        or info.firmware != args.expected_firmware
                        or not protocol.looks_like_ring(info.name)):
                    raise RuntimeError(
                        f"unexpected ring identity {info.name!r} {info.hardware!r} "
                        f"{info.firmware!r}; no CD01 command sent"
                    )
                reader = RT02CRReader(
                    client, emit, timeout=args.reply_timeout, spacing=args.spacing,
                    batch_size=args.batch_size,
                )
                await client.start_notify(protocol.UART_TX_CHAR_UUID, reader.notify)
                try:
                    async with asyncio.timeout(args.session_timeout):
                        partition, report = await fwrt12col_read.collect_stock_partition(
                            reader, resume_header=resume_header, resume_prefix=resume_prefix,
                        )
                finally:
                    await client.stop_notify(protocol.UART_TX_CHAR_UUID)

            report.update(
                schema="whip.rt02cr.installed-partition.v1",
                hardware=info.hardware,
                firmware=info.firmware,
                name=info.name,
                requests=request_count,
                install_approved=False,
            )
            (out / "rt02cr-installed-partition.bin").write_bytes(partition)
            with (out / "report.json").open("x") as target:
                json.dump(report, target, indent=2, sort_keys=True)
                target.write("\n")
            emit({"kind": "completed", **report})
            print(f"Read {len(partition)} bytes; header SHA matches: "
                  f"{report['header_payload_sha_matches']}. Saved under {out}; nothing was flashed.")
            return 0
        except BaseException as exc:
            if reader is not None:
                reader.poisoned = True
                reader.closed = True
            emit({"kind": "aborted", "error": str(exc), "retry": False})
            raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", help="exact CoreBluetooth UUID or platform BLE address")
    parser.add_argument("--expected-firmware", required=True,
                        help="exact DIS firmware string the ring must report, e.g. RT02CR_3.12.01_260428")
    parser.add_argument("--output", required=True, type=Path, help="new evidence directory")
    parser.add_argument("--confirmed-idle-clients", action="store_true")
    parser.add_argument("--scan-timeout", type=float, default=20.0)
    parser.add_argument("--reply-timeout", type=float, default=3.0)
    parser.add_argument("--session-timeout", type=float, default=900.0)
    parser.add_argument("--spacing", type=float, default=0.005)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--resume-transcript", type=Path,
                        help="aborted prior transcript; reuse only its exact contiguous checksummed prefix")
    args = parser.parse_args()
    try:
        return asyncio.run(run(args))
    except (RuntimeError, ValueError, TimeoutError) as exc:
        print(f"RT02CR acquisition stopped without retry: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
