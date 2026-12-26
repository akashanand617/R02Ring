"""List every ring-like BLE advertisement. Listens only: no connection, nothing sent.

    PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/scan_rings.py [--seconds 20]

A ring that is connected to a phone (or charging/asleep) does not advertise.
"""
import argparse
import asyncio

from bleak import BleakScanner

from whip import protocol

UART = protocol.UART_SERVICE_UUID.lower()
DFU = protocol.DFU_SERVICE_UUID.lower()


async def main(seconds: float) -> int:
    found = await BleakScanner.discover(timeout=seconds, return_adv=True)
    rows = []
    for address, (device, adv) in found.items():
        name = adv.local_name or device.name or ""
        uuids = [u.lower() for u in adv.service_uuids]
        if not (protocol.looks_like_ring(name) or UART in uuids or DFU in uuids):
            continue
        mac = next((data[2:8].hex(":") for data in adv.manufacturer_data.values()
                    if len(data) >= 8 and data[:2] == b"\xfe\xe7"), "?")
        rows.append((adv.rssi, name or "(unnamed)", address, mac, ",".join(u[4:8] for u in uuids)))
    print(f"{len(found)} devices advertising; {len(rows)} ring-like")
    for rssi, name, address, mac, services in sorted(rows, reverse=True):
        print(f"  {rssi:4d} dBm  {name:22s} {address}  mac {mac}  services {services or '-'}")
    if not rows:
        print("  none: connected elsewhere (phone app?), charging/asleep, or out of range")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seconds", type=float, default=20)
    raise SystemExit(asyncio.run(main(ap.parse_args().seconds)))
