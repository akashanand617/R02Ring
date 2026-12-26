---
name: r02-ring
description: Full working knowledge and tooling for Colmi R02-family smart rings in this repo (R02Ring / Claude_Whip) — identify any ring and its firmware, stream and verify motion freshness, read the sensor chip ID, build firmware with the cross-family adapter (whip/fwadapter), prove it offline, flash it with pre/post fingerprints and roll back, add the build to the iOS app, run the gesture-accuracy tests, and onboard a new ring family or firmware feature. Use it for any task touching a Colmi ring, its BLE protocol, DFU/flashing, firmware patches, the gesture model's input signal, probe/* or whip/fw* tools, or the R02Ring app's ring/firmware handling — including casual asks like "check the ring", "flash D507", "is it 25 Hz", "add RT09", "why is it freezing".
---

# Colmi R02 rings

This skill carries everything learned building R02Ring's ring tooling: what each ring
family is, the protocol and its traps, and complete procedures (with helper scripts) for
every task from "is the ring there?" to "flash a new firmware feature and prove it works".

## Non-negotiable rules

Each one exists because breaking it lost a ring or a day. Follow them even if asked to
hurry; if a user wants to skip one, explain the specific risk and let them decide.

1. **Flash only with the owner's explicit go for that exact image.** A Realtek ring that
   stops advertising cannot be recovered. `R02_CC07` was lost this way.
2. **Flash only adapter images at tier `OFFLINE_PROVEN`, or pinned rollback images.** No
   hand patches, no bypassed refusals, never a revoked hash
   (`whip.flashing.REVOKED_IMAGE_REASONS`, adapter deny-lists).
3. **Fingerprint before and after every flash** with the build's bound plans. After a
   flash the first command is the post-flash fingerprint; anything but `target` → roll back.
4. **Never edit DFU, boot, service-registration or advertising code**, nor the DFU
   reassembly timer (RT02CR `0x7ed4`, RT12COL `0x7ef4`, same idiom as the rate site).
5. **One BLE client at a time**; ring off the charger for streams/flashes; ≥ 40 % to flash.
6. **No ad-hoc commands or memory reads.** Stock UART dispatch has side effects and `CD 01`
   reads run ring bookkeeping. Use the fixed plans in `probe.fwadapter_acquire`.
7. **Rate ≠ freshness.** Judge a stream by `distinct XYZ` and `frozen runs` with the ring
   still, plus rate per 10 s window (a mid-stream drop is a real failure).
8. **Human decisions live in the repo**: `reviewed_by`, `approved_placements`,
   `accepted_unmeasured_roles` (ledger rows), `admitted` (templates), hashes in
   `whip.flashing._D507_IMAGES`. Record the person and date; never infer approval.
9. **Report proof levels honestly**: emulated/static ≠ measured on a ring.

## What to do for each kind of task

| The user wants… | Do this |
|---|---|
| Find a ring / check it's alive | `scripts/scan_rings.py` (passive), then `probe.scan --address`. [device-runbook §1](references/device-runbook.md) |
| Know what firmware a ring runs and whether it's ours | DIS via `probe.scan`; confirm bytes with a fingerprint read-plan. [device-runbook §2](references/device-runbook.md) |
| Test motion / "is it 25 Hz" / freezing | `probe.stream` still without hold, then `scripts/rate_windows.py`. [device-runbook §3](references/device-runbook.md) |
| Test gestures | offline: `tests/test_gesture_accuracy.py`; live: `probe.livetest`. [gestures](references/gestures.md) |
| Read the sensor chip ID | attestation plan, 5 CD01 reads. [device-runbook §4](references/device-runbook.md) |
| Build firmware for a ring | adapter plan → build → prove. [firmware-adapter](references/firmware-adapter.md) |
| Flash and verify | gates → flash → post-flash fingerprint → stream. [device-runbook §5–7](references/device-runbook.md) |
| Roll back | pinned rollback image via `probe.flash`. [device-runbook §8](references/device-runbook.md) |
| Add a firmware feature | write a stage over named sites, declare `ran_on`, tests, matrix. [firmware-adapter §Adding a feature](references/firmware-adapter.md) |
| Support a new ring family | 11-step onboarding. [firmware-adapter §Adding a family](references/firmware-adapter.md), `docs/FAMILY_ROADMAP.md` |
| Make the iOS app recognise a build | `scripts/app_sites.py` + Swift edits + iOS tests. [ios-app](references/ios-app.md) |
| Diagnose something odd | [lessons](references/lessons.md) first; most symptoms are a known trap |
| Big multi-step work (new family, audit) | parallel agents with adversarial review. [firmware-adapter §Running large work](references/firmware-adapter.md) |

## Reference files

- [references/families.md](references/families.md) — families, identity strings, images, hashes, ports.
- [references/protocol.md](references/protocol.md) — UUIDs, packets, A1/3B/CD/DFU, OTA container, checksums.
- [references/device-runbook.md](references/device-runbook.md) — every device procedure with exact commands and gates.
- [references/firmware-adapter.md](references/firmware-adapter.md) — pipeline, features, drivers, proofs, tiers, approvals, extending it.
- [references/gestures.md](references/gestures.md) — signal contract, model, accuracy and live tests.
- [references/ios-app.md](references/ios-app.md) — firmware recognition in the app, build and test.
- [references/lessons.md](references/lessons.md) — traps and corrected beliefs.

## Scripts (run from the repo root with `PYTHONPATH=. .venv/bin/python`)

| Script | Radio? | Purpose |
|---|---|---|
| `scripts/scan_rings.py [--seconds 20]` | listen only | every ring-like advertisement with RSSI, services, MAC from manufacturer data |
| `scripts/rate_windows.py <capture.jsonl>` | no | rate and distinct-sample fraction per 10 s window, interval histogram |
| `scripts/plan_sha.py <plan.json>` | no | SHA-256 a read plan must be confirmed with |
| `scripts/classify_fp.py <plan.json> <result-dir>` | no | `base` / `target` / `unknown` for a fingerprint read |
| `scripts/ring_json.py <acquisition-dir> <out.json>` | no | ring identity JSON from a battery/identity report |
| `scripts/app_sites.py <base.bin> <new.bin>` | no | Swift byte-check windows covering every changed byte |
| `scripts/stream_check.sh <ADDR> <label> [seconds]` | **yes** (stream) | stream still without hold + per-window summary |
| `scripts/preflash_gates.sh <build-dir>` | **yes** (read-only) | battery gate + pre-flash fingerprint (ring, DIS and plan hash come from the build's bound plan); must print `base` |
| `scripts/postflash_check.sh <build-dir> [wait-s]` | **yes** (read-only) | wait, scan, post-flash fingerprint; must print `target` |

The flash itself is deliberately not scripted: run `probe.flash` by hand after the go.

## Setup

```sh
python3.11 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest tests/test_fwadapter_*.py tests/test_flash.py tests/test_fwrt02cr_d507.py -q -n 10 --dist loadfile
```

Repo docs for depth: `docs/START_HERE.md`, `docs/UNIFIED_ADAPTER_PHASE2.md` (§13 runbook,
§14–15 extending, §16–17 D507 results), `docs/FAMILY_ROADMAP.md`,
`docs/R02_FIRMWARE_FAMILIES.md`, `docs/PUBLIC_FAMILIES_SURVEY.md`, `CLAUDE.md` (dated log).
