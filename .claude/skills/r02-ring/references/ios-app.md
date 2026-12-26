# iOS app (ios/R02Ring.xcodeproj, scheme R02Ring)

## How the app decides what a ring is

`ios/R02Ring/Health/FirmwareSwitching.swift` (`FirmwareIdentity`) and
`ios/R02Ring/Model/AppModel.swift` (firmware classification):

1. Read DIS hardware/firmware strings.
2. For a known gesture build, read back fixed 14-byte windows over `CD 01` and compare with
   the expected bytes. Only a full match enables Gesture sessions ("verified").
   - D507: `d507GestureVersion` (3.12.92) / `d507GestureSites`, `d507AdapterVersion`
     (3.12.95) / `d507AdapterSites` (28 windows, all 235 changed bytes);
     `d507GestureMatches(_:)` picks the list by DIS.
   - RT12COL V6–V10: their own versions and fingerprints (V10: 855 bytes).
3. `syncOnlyStockVersions` → health sync only, firmware installs locked.
4. Anything else → "Unknown firmware · automatic health sync paused".

The D507 gesture path keeps the host `3B` hold and the VC30F STOP on entry
(`requiresMotionHold`, `stopsOpticsOnEntry`) because the adapter manifest marks
`motion_hold: true` until a hold-free measurement is recorded in the adapter.

## Adding a new firmware build to the app

```sh
PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/app_sites.py <base.bin> <new.bin>
```

prints Swift `(Site(offset:…), hex("…"))` lines covering every changed payload byte and the
changed-offset list for the test. Then:

1. Add `static let <name>Version = "<DIS>"` and `<name>Sites` in `FirmwareIdentity`.
2. Route it in `AppModel` (the D507 block maps version → sites) and set its message.
3. Add it to `syncOnlyStockVersions` if firmware installs must stay locked on that lineage.
4. Add a test like `D507GestureTests.testAdapterFingerprintCoversEveryChangedByte`.
5. If the family differs (axes, lease, hold), mirror `whip/ring_profile.py` in
   `GestureSession.swift` and its replay tests.

## Build and test

Command-line tests need full Xcode:

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
xcrun simctl list devices available | grep iPhone
xcrun simctl boot <id>                    # testing fails with "Unable to getenv(TESTMANAGERD_SIM_SOCK)" if not booted
cd ios && xcodebuild test -scheme R02Ring -destination 'platform=iOS Simulator,id=<id>'   # 405 tests
```

Installing on a phone: open the project in Xcode, choose a signing team and the device,
Run. `devicectl` is not on the command-line-tools path; phone installs are done by the user.
The app and a Mac session cannot both hold the ring.

## App features to know

Gesture actions via `GestureActionRouter` (Apple Music next/previous default, snap pauses
the session → ring returns to Health); App Intents "Toggle/Start Gesture Session", "Pause
Gestures" (Back Tap via Shortcuts); background sessions on by default with idle
auto-pause; event logs `Documents/GestureEvents/events_*.jsonl` (same nine keys as the
Python EventLog) and `lifecycle_*.jsonl`. Details: `ios/IMPLEMENTATION.md`.
