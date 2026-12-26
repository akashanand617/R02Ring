# Device runbook

Every step that touches a ring, in order, with its gate. Run from the repo root.
`PY="PYTHONPATH=. .venv/bin/python"`. In zsh, pass flags literally (an unquoted
`$GATES` string does not word-split). `S=.claude/skills/r02-ring/scripts`.

**Before any device step:** the iPhone app and QRing closed; ring off the charger; if it
advertises but nothing connects, forget it in macOS Bluetooth settings (stale bond).
Connecting is slow (tens of seconds); timeouts are 90 s for a reason.

## 1. Find the ring (listen only)

```sh
PYTHONPATH=. .venv/bin/python $S/scan_rings.py --seconds 20
```

No line → it is connected elsewhere (phone app), charging/asleep, or out of range. A ring
never advertises while a client holds it. If it vanished right after a flash, see §7.

## 2. Identity and battery

```sh
PYTHONPATH=. .venv/bin/python -m probe.scan --address <ADDR>          # quick: DIS strings + battery
# or the gated, archived form used before builds/flashes:
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_acquire battery --address <ADDR> \
  --expected-name-suffix R02_D507 --expected-hardware RT02CR_V3.1 \
  --expected-firmware <exact DIS> --confirmed-idle-clients \
  [--accept-unread-cd-handler <exact DIS>]  --out build/adapter/acquisitions/<new-dir>
PYTHONPATH=. .venv/bin/python $S/ring_json.py build/adapter/acquisitions/<dir> build/adapter/<ring>.json
```

`--accept-unread-cd-handler` is needed for a DIS outside the ledger's known builds (e.g.
`RT02CR_3.12.95_260428` until it is registered). The gate refuses a wrong DIS, wrong
hardware, wrong name, or a charging ring (exit 2).

## 3. Motion stream and freshness

```sh
$S/stream_check.sh <ADDR> <label> 60        # ring STILL on the desk, no host hold
# worn, or firmware that needs the hold:
PYTHONPATH=. .venv/bin/python -m probe.stream --duration 90 --label <l> --address <ADDR> --motion-hold
PYTHONPATH=. .venv/bin/python $S/rate_windows.py data/raw/<capture>.jsonl
```

Healthy gesture firmware: ≥ 25 Hz in **every** 10 s window, implied loss < 2 %,
`frozen runs 0`, distinct XYZ > 90 % even when still. Diagnoses:

| Symptom | Cause | Fix |
|---|---|---|
| distinct ~0 %, one frozen run the whole time, rate looks fine | STK8321 idled; producer repeats cached sample | adapter `gesture_core` idle guard, or host `--motion-hold` |
| ~24 Hz for ~20 s, then ~15 Hz in packet pairs ~120 ms apart | ring requests a slower connection, repeats every 5 s (`conn_param_call`) | feature `no_conn_param_request` |
| bimodal intervals (1× and 2× period), ~26 % loss | producing faster than BLE delivers (#2, 50 Hz) | 25 Hz |
| `A1 FF` replies | ring is charging | take it off the charger |
| LEDs stay on after stopping | stopped with `A1 02` only | `A1 05` then `A1 02` |

## 4. Read the sensor chip ID (5 CD01 reads)

```sh
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_onboard attest-plan <base-image.bin> \
  --ring build/adapter/<ring>.json --out build/adapter/<attest-plan>.json        # prints plan_sha256
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_acquire read-plan --address <ADDR> \
  --expected-name-suffix <sfx> --expected-hardware <HW> --expected-firmware <DIS> --confirmed-idle-clients \
  --plan build/adapter/<attest-plan>.json --confirm-plan-sha256 <sha> --out build/adapter/acquisitions/<dir>
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_onboard attest-check build/adapter/<attest-plan>.json \
  build/adapter/acquisitions/<dir>/result.json --container <base-image.bin>
```

Works when the ring runs the base or a ledgered derived build of it (`base_row`).
`chip_id` 35 (0x23) = STK8321, 68 (0x44) = LIS2DW12. Pass the plan + result to `build`
with `--attestation` to clear "chip ID assumed".

## 5. Pre-flash gates (read-only)

Needs a build directory from the adapter with bound fingerprints (`build --ring <ring.json>
--installed <image the ring runs now>`).

```sh
$S/preflash_gates.sh build/adapter/builds/<build-dir>
```

Must print battery ≥ 40 %, not charging, and `classify: base`. Also: dry runs pass
(`probe.flash <img> --dry-run`, and for each rollback image), the image hash is in the
flash lock, tier `OFFLINE_PROVEN`, `manifest.verify == []`.

## 6. Flash (only after the owner's explicit go for this image)

```sh
PYTHONPATH=. .venv/bin/python -m probe.flash <build-dir>/<image>.bin --address <ADDR> \
  --init-type 4 [--allow-unpinned] [--yes]
```

`--yes` skips the typed confirmation: use it only when the go was given in the
conversation. Do not interrupt a transfer in progress. Success = `CHECK ok` then
`END no reply`. `--allow-unpinned` is needed for images not in `firmware/SHA256SUMS`; the
D507 lineage lock still requires the exact hash.

## 7. Post-flash check (before anything else)

```sh
$S/postflash_check.sh build/adapter/builds/<build-dir>
```

Waits 20 s, scans, runs the bound post-flash fingerprint. `target` → proceed to §3 and the
open physical gates. `base` → image not installed. `unknown` or not advertising after a
few minutes and a charger tap → roll back if DFU is reachable; check for a stale macOS bond.

## 8. Roll back

```sh
PYTHONPATH=. .venv/bin/python -m probe.flash firmware/<pinned rollback>.bin --address <ADDR> --init-type 4
```

D507: `rt02cr-d507-25hz-accel-3.12.92-experimental.bin` (previous gesture build) or
`rt02cr-d507-stock-3.12.01-restore.bin` (factory). RT12COL: V6 or `rt12col-stock-1.00.00.bin`.
A rollback needs a ring that still advertises DFU; there is no recovery past that.

## 9. Physical gates after a new build

Record each as measured evidence (`firmware/research/<date>/…`, docs):
stream still without hold (§3); worn stream; Health return — HR reading, steps, SpO2 after
a Gesture session; Health is the default after reboot; prompted gesture test
(`probe.livetest`); battery drain over a long run; one rollback drill.

## Evidence

Keep every acquisition directory, flash log and capture. Archive a session under
`firmware/research/<date>/<topic>/` (top-level `firmware/*.bin` requires split-golden and
signal-table entries, so put new images in the research folder with their own SHA256SUMS
unless you also register them).
