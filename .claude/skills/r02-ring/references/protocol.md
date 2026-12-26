# Protocol

Code: `whip/protocol.py` (packets), `whip/capture.py` (BLE), `whip/dfu.py` (DFU framing),
`whip/fwbuild.py` / `whip/fwadapter/container.py` (OTA container).

## GATT

| Service | UUID | Characteristics |
|---|---|---|
| UART | `6e40fff0-b5a3-f393-e0a9-e50e24dcca9e` | write `6e400002-…`, notify `6e400003-…` |
| DFU | `de5bf728-d711-4e47-af26-65e3012a5dc7` | notify `de5bf729-…`, write `de5bf72a-…` |
| DIS | `180a` | firmware `2a26`, hardware `2a27` |
| also present | HID `1812` (Boot Mouse), WeChat step sync `fee7` | |

## UART packets

16 bytes: command, up to 14 data bytes, checksum = sum of bytes 0..14 mod 256.

| Packet | Meaning | Notes |
|---|---|---|
| `03` | battery → `03 <pct> <charging>` | safe identity probe |
| `A1 04` | start raw stream (disable-all, enable `0x800`, mode 4, 32 ms producer) | the only raw parameter that streams motion; refused with `A1 FF` while charging |
| `A1 05` then `A1 02` | stop raw stream | `A1 02` alone leaves optical bit `0x800` set (LEDs stuck on) |
| `3B 02 01 03` / `3B 02 01 00` | host motion hold on / off (volatile, keeps the STK8321 awake while connected) | needed on firmware without the adapter's idle guard (D507 `.91`/`.92`, stock 25 Hz images); mode 1 is NOT equivalent (can emit HID input) |
| `69 06 04` | stop realtime HR | `69 01 04` STARTS HR |
| `16 02 02 3c`, `2c 02 02` | disable scheduled HR / SpO2 logging | health app may re-enable; settings are global |
| `CE 02 33 7B 00 …` | raw I2C write: VC30F STOP | arbitrary-register write; diagnostics only |
| `CD 01 <addr> <len≤14>` | memory read | replies carry no address/ID; runs bookkeeping; one at a time, never retry |
| `A2 <action>` | RT12COL V8–V10 HID action | ignored on other builds |
| `BF`, `CE`, `CD` | legacy debug/settings writes | never send outside reviewed plans |

Never send an unknown command to "see what happens": dispatch has side effects.

## Raw notifications

Tag `A1`, subtype byte 1: `01` SpO2, `02` PPG, `03` accelerometer, `05` near-static.
Accelerometer decode (signed 16-bit big-endian, **axis order Y, Z, X**):

```python
x = int.from_bytes(p[6:8], "big", signed=True)
y = int.from_bytes(p[2:4], "big", signed=True)
z = int.from_bytes(p[4:6], "big", signed=True)
```

8005 counts per g (±4 g range, `0x0F ← 0x05`). One sample per packet. Rate = producer
period immediate × 10 ms (instruction says ×8; measured ×10): #125 1 Hz, #4 25 Hz, #3 33 Hz, #2 50 Hz (lossy).
Unsolicited `0x73` status packets exist (several subtypes); acquisition aborts on them
unless a subtype is explicitly quarantined with evidence.

## DFU

Frame `BC cmd len_lo len_hi crc16_lo crc16_hi payload`, CRC-16/Modbus over the payload.
START `01`, INIT `02` (init type `04` skips the hardware-string check; `01` checks it),
DATA `03` (1024-byte chunks, 240-byte BLE segments), CHECK `04` (the receipt), END `05`
(**never acknowledged**: the ring reboots; silence is success). 134 chunks / 669 writes
for a 137 KB image, ~70 s. `whip/flashing.py` holds every gate.

## OTA container (Realtek families, magic `e5c3bd81`)

| Offset | Field |
|---|---|
| `0x0c` | u32 sum of every byte `0x50..EOF` (computed **last**) |
| `0x10` / `0x30` | firmware / hardware strings |
| `0x50` | nested Realtek header (0x400 bytes) |
| `0x52` | u16 flags; bit 7 = `not_ready` (vendor `0x981`, rebuilt `0x901`) |
| `0x58` | payload length (filesize − 0x450) |
| `0x1c4` | 32-byte SHA-256 |
| `0x450` | application payload (plain Thumb, not encrypted) |

SHA scheme: rebuilt images hash `0x450..EOF`; **vendor images** (flags bit 0x80) hash three
regions relative to `0x50`: `[0x0c,0x174) + [0x194,0x2f0) + [0x3f0,EOF)`. Strict families
(RY03CR, RT11CR) reject a wrong digest; RT02CR/RY02 tolerate a stale one. Build order:
patch payload → refresh SHA → clear `not_ready` → recompute body sum.
BlueX (R02_V3.0/R01): magic `78563412`, 0x100 header, CRC32; different SoC entirely.
