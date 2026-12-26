# Lessons and traps

Each cost real time or a ring. Check here before debugging.

## BLE and the Mac

- **Stale macOS bond** blocks every connection while the ring advertises strongly. Fix:
  System Settings → Bluetooth → forget the device. Restarts and toggles do not help.
- **Name lookups miss rings**: `device.name` can be `None`; the name is in the
  advertisement's local name. `probe.scan --name` can fail where `--address` works.
- **A connected ring does not advertise.** "Ring missing" usually means the phone app holds it.
- **Connect is slow** (slow advertising, slow interval, four services): 90 s timeouts.
- **Address rotation**: Chrome may show two entries for one ring; CoreBluetooth collapses them.
- Avoid binding in QRing; if you must, unbind and forget the device on the Mac after.

## Streaming

- **Freeze**: after ~125 quiet samples the STK8321 driver idles the chip and the producer
  repeats one cached sample at full rate with 0 % loss. Ambient captures in this repo were
  28–39 % frozen. Fixes: adapter idle guard (`gesture_core`) or host `3B 02 01 03`.
- **Mid-stream slowdown** (~24 → ~15 Hz at ~20 s): the ring's own connection-update request,
  repeated every 5 s. Fix: `no_conn_param_request`. It is not the Mac.
- **Stopping**: `A1 05` then `A1 02`. `A1 02` alone left the optical sensor running for
  months of debugging. `69 01 04` STARTS heart rate; the stop is `69 06 04`.
- **Charging** makes every `A1` command answer `A1 FF`.
- **Loss tracks motion**, not just the link; still chunks 0.1–0.2 %, moving up to 6 %.
- A perfect loss score can hide a 1.1 s hole (stock 1 Hz). Report rate, loss, gaps and freshness together.

## Firmware

- **The container is not encrypted.** Disassemble from `0x450`; linear disassembly from 0
  finds nothing. Entropy and an unverifiable checksum are not evidence of encryption.
- **Vendor SHA is three regions, not stale.** Rebuilt images use plain `0x450..EOF`.
- **`0x7ed4` (RT02CR) / `0x7ef4` (RT12COL) is the DFU reassembly timer**, not the rate.
- **Same offset, different meaning across layouts**: `0x74B6` = FEE7 call on the 25 Hz map
  but UART on RT12COL; `0x2248` = rate byte on layout A but an `A1 05` BL on stock. Locate by
  signature, never by offset.
- **The lost ring**: the revoked unified V1 disabled the UART registration instead of FEE7.
  Emulated service registration (E-STARTUP) and advertising (E-ADV) now catch that class.
- **`imm × 8 ms` in the code, `imm × 10 ms` delivered.** Predict from measurement.
- **END is never acknowledged**; CHECK is the receipt.
- **Cross-family flashes boot but can lose the sensor** (RT02CR image on RT12COL hardware).
- **Strict-boot families revert silently**: CHECK ok, ring comes back on stock. Only the
  post-flash fingerprint tells you.
- **The build's helper sits in a dead sensor branch** (chip 0x48) proven to have one inbound
  edge and no data readers; placements need explicit approval per ledger row.
- **Every review round found real defects that all tests passed.** Do the adversarial review.

## Claims that were wrong (do not repeat them)

- "The firmware is encrypted" — no.
- "LEDs and the accelerometer are inseparable" — no; the stop command was wrong.
- "D507 runs unknown vendor firmware 3.12.92" — 3.12.92 is this repo's build; factory is 3.12.01.
- "V10 was never physically tested" — it was installed: mode switch worked, ring-sent HID did not.
- "The 15 Hz drop is the Mac" — it is the ring's connection-update request.
- "The ring sat 60° rotated between sessions" and "flick up is random" — both withdrawn (hand pitch, and a sense-estimator artefact); see CLAUDE.md gesture notes.

## Process

- Read before acting: `docs/START_HERE.md`, the newest `CLAUDE.md` section, this skill.
- Ask before every flash; say what is proven and how.
- Commit device evidence (transcripts, logs, captures) with the change that used it.
- Prefer fixed, reviewed read plans to clever one-off reads; never retry a CD01 session.
