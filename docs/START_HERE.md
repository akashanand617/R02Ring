# Start here

The one page to read before working on R02Ring, whether you are a person or an agent.
Agents: the project skill [`.claude/skills/r02-ring`](../.claude/skills/r02-ring/SKILL.md) packages
this knowledge with step-by-step procedures and helper scripts for every ring task.
It covers what works today, how to put the app on a phone, how to test with or without
a ring, how firmware is built and flashed, and the rules that keep rings alive. Details
live in the linked documents; `CLAUDE.md` / `AGENTS.md` are the long chronological log.

## 1. What this project is

R02Ring adds health tracking and gesture control to Colmi R02-family smart rings:

- **iPhone app** (`ios/`): syncs heart rate, steps and sleep; runs Gesture sessions that
  stream 25 Hz motion to an on-phone Core ML classifier and map gestures to actions.
- **Gesture model** (`whip/`, `probe/`): 11 classes (flick and double flick in four
  directions, snap, double clap, wave). Held-out test: 101/102 exact, 0 false events in
  26 ambient minutes.
- **Custom firmware**: a ring boots in Health mode (stock health code untouched) and
  enters a temporary Gesture mode on request (`A1 04`), returning to Health on
  `A1 05`, `A1 02`. Built by the **firmware adapter** (`whip/fwadapter/`), which writes
  each feature once and applies it to any supported ring family.

## 2. Rings and where each stands (2026-12-17)

| Ring | Hardware | Firmware now | Status |
|---|---|---|---|
| `COLMI R02_D507` | `RT02CR_V3.1`, STK8321 (chip ID 0x23 read on the ring) | **`RT02CR_3.12.95_260428`**, adapter build `d6ffac6f…6e1d` | **Working.** 25.01 Hz, 0.49 % loss, no freeze while still, no host keep-awake needed. Health continuity and worn gesture accuracy not yet re-measured on it. |
| `R02_DE07` | `RT12COL_V1.0`, LIS2DW12 | RT12COL V7–V10 lineage | Gesture/Health switch works (V6/V7 measured). Ring-sent HID (keys, media, scroll) gave **no working control**; app-side actions (Apple Music, Shortcuts) work. |
| `R02_CC07` | `RT02CR_V3.1` | unknown | **Lost**: stopped advertising after the revoked unified V1 flash (2026-09-24). Do not reuse that image. |

Other documented families (RT02R, RT09, RT11CR, RY02, RY03CR, BlueX R02_V3.0/R01, …) are
rows in the feature × family matrix with the exact reason each is not supported yet;
mostly "no image in repo". Run `python -m probe.fwadapter matrix`.

## 3. Set up

### Mac (Python side)

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Everything runs from the repository root as `PYTHONPATH=. .venv/bin/python -m <module>`.

### iPhone (app)

1. Open `ios/R02Ring.xcodeproj` in Xcode, scheme **R02Ring**, choose your signing team,
   select your iPhone (iOS 17+) and Run.
2. Allow Bluetooth. Pick the ring by its name suffix (e.g. `R02_D507`).
3. The app identifies the installed firmware by its DIS version **and** by reading back
   the changed bytes (`ios/R02Ring/Health/FirmwareSwitching.swift`). Recognised gesture
   builds: D507 `3.12.92` and `3.12.95`, RT12COL V6–V10. Anything else gets health sync
   only or "Unknown firmware".
4. In the Gestures tab: start a session, hold the fingers-down calibration pose for 3 s,
   gesture. Snap pauses the session and returns the ring to Health.

Command-line simulator tests need full Xcode, not the command-line tools:

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
xcrun simctl boot <simulator-id>
cd ios && xcodebuild test -scheme R02Ring -destination 'platform=iOS Simulator,id=<simulator-id>'
```

## 4. Test without a ring

| What | Command | Expect |
|---|---|---|
| Firmware adapter, flash gates, D507 lineage | `.venv/bin/python -m pytest tests/test_fwadapter_*.py tests/test_flash.py tests/test_fwrt02cr_d507.py -q -n 10 --dist loadfile` | all pass (~1,500 tests, ~7 min on 10 cores) |
| Gesture accuracy regression | `.venv/bin/python -m pytest tests/test_gesture_accuracy.py tests/test_ring_profile.py -q` | held-out ≥ 97 % exact, 0 ambient events, recorded live sessions ≥ 19/20 (needs the local `data/` corpus; skips without it) |
| Pinned firmware images rebuild | `PYTHONPATH=. .venv/bin/python -m probe.fwadapter reproduce --all` and `--features` | 12/12 and 5/5 OK |
| iOS | `xcodebuild test` (above) | 405 pass |

Tests that need a ring never run in the default suite. Some older reader-archive tests
(`tests/test_fwram_read.py`, `tests/test_fwrom_hook_archive.py`) and toolchain-pinned tests
fail or skip on this machine at `HEAD` too; they are not regressions.

## 5. Work with a ring

**Rules.**
- Only one Bluetooth client at a time: close the iPhone app and QRing before a Mac session.
- If a ring advertises but nothing connects, forget it in macOS Bluetooth settings (stale bond).
- The ring must be off the charger for streaming and flashing; ≥ 40 % battery to flash.
- Every device command writes to a ring. Read-only reads (`CD01`) still run bookkeeping
  on the ring; use the fixed plans below, never ad-hoc memory reads.
- **Never flash without the owner's explicit go.** A ring that stops advertising cannot
  be recovered; there is no hardware recovery route for these rings.

**Everyday commands** (D507 shown; use the address `probe.scan --all` prints):

```sh
PYTHONPATH=. .venv/bin/python -m probe.scan --all --timeout 15                  # find rings (no connection)
PYTHONPATH=. .venv/bin/python -m probe.scan --address <ADDR>                    # firmware, hardware, battery
PYTHONPATH=. .venv/bin/python -m probe.stream --duration 60 --label test --address <ADDR>
#   rate ≥ 25 Hz, loss < 2 %, "frozen runs 0" with the ring still = healthy gesture firmware
PYTHONPATH=. .venv/bin/python -m probe.livetest --address <ADDR>                # cued gesture test (wear the ring)
PYTHONPATH=. .venv/bin/python -m probe.serve                                    # local console, http://127.0.0.1:8642
```

Firmware that keeps the factory accelerometer idle (D507 `3.12.91`/`.92`) needs the host
keep-awake (`--motion-hold`), otherwise a still ring repeats one cached sample at a
healthy-looking 25 Hz. Always check `distinct XYZ` / `frozen runs`, never rate alone.

## 6. Firmware: how a build is made, proved and flashed

The adapter is offline-only; nothing in `whip/fwadapter/` opens a radio.

```
image ──identify──▶ family + version ──locate──▶ ~32 named sites (by code pattern, never offset)
      ──plan──▶ features' edits + tier ceiling ──build──▶ image + 14 static + 8 emulated proofs
      ──emit──▶ written ONLY if tier == OFFLINE_PROVEN ──probe.flash──▶ ring
      ──post-flash fingerprint──▶ "target" or roll back
```

- **Families** (`families.py`, `ledger.json`): which images exist, which are reviewed bases.
- **Features** (`recipes/*.py`): `raw_rate_25hz`, `accel_only_notify`,
  `no_conn_param_request`, `gesture_core` (Health-default / temporary-Gesture helper),
  `lis_gesture_session` (RT12COL), …; profiles combine them, e.g. `d507_gesture_conn`.
- **Sensor drivers** (`drivers/`): STK8321 and LIS2DW12, chosen by the chip ID read on the ring.
- **Proofs**: emulated startup service registration, advertising start/restart (E-ADV),
  A1 mode switch, hook equivalence, idle hold, disconnect cleanup, CD reads; static
  protection of boot, DFU and advertising code; mutation self-test (540 mutants).
- **Tiers**: `ANALYSIS_ONLY` → `OFFLINE_PROVEN`. Human decisions are recorded in the repo,
  never inferred: `reviewed_by`, `approved_placements`, `accepted_unmeasured_roles` on a
  ledger row, `admitted` on a helper template. `probe.fwadapter plan … --explain-tier`
  names who must clear each remaining reason.
- **Flash lock** (`whip/flashing.py`): a D507-lineage ring accepts only images whose exact
  SHA-256 is in `_D507_IMAGES`; revoked images are refused everywhere.

Rebuild what D507 runs (byte-identical, prints `d6ffac6f…6e1d`):

```sh
PYTHONPATH=. .venv/bin/python -m probe.fwadapter build firmware/rt02cr-d507-stock-3.12.01-restore.bin \
  --recipe d507_gesture_conn --placement x48-branch --stamp release:3.12.95_ \
  --attestation firmware/research/2026-12-17/d507-adapter-flash/acquisitions/d507-attest-plan-392.json \
                firmware/research/2026-12-17/d507-adapter-flash/acquisitions/d507-attest-392-1/result.json \
  --out build/adapter/builds/<new-dir>
```

The full device sequence (battery gate, pre-flash fingerprint, flash, post-flash
fingerprint, rollback) is [UNIFIED_ADAPTER_PHASE2.md §13](UNIFIED_ADAPTER_PHASE2.md); the
D507 session that followed it is §16–17. Rollback images for D507:
`firmware/rt02cr-d507-25hz-accel-3.12.92-experimental.bin` (previous gesture build) and
`firmware/rt02cr-d507-stock-3.12.01-restore.bin` (factory).

**To add a feature or a family**, follow §14 and §15 of the same document: write the
stage once over named sites, declare where its edits have physically run, add tests,
and check the matrix. A new family starts with an image (vendor download or the
read-only acquisition in `probe.fwadapter_acquire`) and `probe.fwadapter identify/locate`.

## 7. Where to read next

| Topic | Document |
|---|---|
| Adapter design and phase-1 proofs | [UNIFIED_ADAPTER.md](UNIFIED_ADAPTER.md) |
| Phase 2: features × families × drivers, matrix, D507 runbook and results | [UNIFIED_ADAPTER_PHASE2.md](UNIFIED_ADAPTER_PHASE2.md) |
| **Bringing the remaining families onto the adapter** | [FAMILY_ROADMAP.md](FAMILY_ROADMAP.md) |
| Everything extracted about every firmware family | [R02_FIRMWARE_FAMILIES.md](R02_FIRMWARE_FAMILIES.md) |
| What public sources say about every Colmi family | [PUBLIC_FAMILIES_SURVEY.md](PUBLIC_FAMILIES_SURVEY.md) |
| RT12COL firmware V1–V10 | [RT12COL_FIRMWARE.md](RT12COL_FIRMWARE.md), [RING_HID_RESEARCH.md](RING_HID_RESEARCH.md) |
| RT02CR code map, LED and freeze mechanics | [FIRMWARE_RESEARCH.md](FIRMWARE_RESEARCH.md) |
| Signal contract the gesture model needs | [GESTURE_SIGNAL_CONTRACT.md](GESTURE_SIGNAL_CONTRACT.md) |
| iOS app internals | [../ios/IMPLEMENTATION.md](../ios/IMPLEMENTATION.md) |
| Lost-ring recovery attempts | [BLE_RECOVERY.md](BLE_RECOVERY.md) |

## 8. Open work

- D507 `3.12.95`: confirm optical Health (HR, SpO2, steps, sleep) after a Gesture session,
  Health default after reboot, worn gesture accuracy (`probe.livetest`), battery drain,
  and one rollback flash.
- Record those measurements in the adapter (`signal_contract.HOLD_FREE_MEASURED`,
  `rate25.RAN_ON`) as reviewed edits, then register `3.12.94`/`3.12.95` as ledger rows.
- Remaining families, in order (RT02R, RT09, RY03CR, RY02, RT11CR, then BlueX): the
  11-step onboarding procedure and a per-family plan are in [FAMILY_ROADMAP.md](FAMILY_ROADMAP.md).
- HID on RT12COL needs a new approach; ring-sent HID gave no working phone control.
