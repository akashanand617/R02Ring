# Roadmap: bringing every Colmi R02 family onto the firmware adapter

The adapter (`whip/fwadapter/`) is ready to take new families: features are written once
over named sites, sensor drivers are chosen by chip ID, and every build is proven
offline before it can be written. RT02CR (both code layouts, including D507's) and
RT12COL are ported; D507 runs an adapter build on hardware. This page is the plan for
everything else. Facts about each family come from
[PUBLIC_FAMILIES_SURVEY.md](PUBLIC_FAMILIES_SURVEY.md) ([S] = stated by a public source,
[I] = inference) and are **not** verified here unless marked so.

Check the live state any time with `PYTHONPATH=. .venv/bin/python -m probe.fwadapter matrix`.

## 1. The onboarding procedure (same for every family)

Each step has a gate; do not skip ahead.

| # | Step | Where | Gate to pass |
|---|---|---|---|
| 1 | **Get an image.** Prefer a vendor download (`http://api2.qcwxkjvip.com/download/ota/<HW>/<FW>.bin`, or the `last-ota` API with a low `romVersion`, see survey §0). Otherwise read it off a ring with the read-only acquisition (`probe.fwadapter_acquire partition …`), which needs the owner's go and an idle ring. | `firmware/` + `firmware/SHA256SUMS` | File SHA recorded; container verifies (`probe.fwadapter identify`), plain or vendor three-region digest |
| 2 | **Add or update the family row.** Hardware string, aliases, firmware pattern, SoC, documented accelerometer/optical parts, app base, boot strictness. | `whip/fwadapter/families.py` | `tests/test_fwadapter_families.py` |
| 3 | **Locate.** Run `probe.fwadapter locate <image>`. Every site must be found exactly once with margin. A missing or ambiguous signature is the work item: extend `signatures.py` / `locate.py` with a pattern that still matches every existing image uniquely, never an offset. | `whip/fwadapter/{signatures,locate}.py` | `tests/test_fwadapter_locate.py` stays green on all images; the new image locates |
| 4 | **Emulate the stock image.** E-STARTUP (services: UART, DFU, DIS, FEE7, HID), E-ADV (advertising), E-A1 (mode switch), E-CD (reads) must pass on the *unmodified* image. Failures here usually mean a new code layout (like layout A vs B on RT02CR). | `whip/fwadapter/emu/` | the stock image passes every base-side emulation |
| 5 | **Sensor driver.** Identify the accelerometer from the image's driver code and, on a ring, from the chip ID (attestation plan, 5 reads). Reuse `drivers/stk8321.py` or `drivers/lis2dw12.py`; add a driver for a new part (e.g. LIS3DH over SPI). | `whip/fwadapter/drivers/` | driver locates its sites; `tests/test_fwadapter_drivers.py` |
| 6 | **Ledger row.** Add the base image (`kind`, hashes, `sitemap_digest`, provenance). `reviewed_by` stays null until a person reviews it. | `whip/fwadapter/ledger.json` | `identify` says `known-base` |
| 7 | **Plan features.** `probe.fwadapter plan <image> --recipe <profile> --explain-tier`. Start with the smallest profile (rate only), then the Gesture profile. Record which edits have physically run on this body (`ran_on`). | `whip/fwadapter/recipes/` | plans with no refusal; matrix cells become `PLANNED` |
| 8 | **Build and prove.** `probe.fwadapter build …`; every static and emulated proof passes and the mutation self-test kills every mutant. Add golden and signal-contract entries if the image goes into `firmware/`. | tests | full adapter suite green; `reproduce --all` unchanged |
| 9 | **Human decisions.** Review the base row, approve the helper placement, admit the template, record any device trial. | `ledger.json`, `templates/*.json` | tier `OFFLINE_PROVEN`, `explain-tier` empty |
| 10 | **Device.** Owner's go; battery gate; pre-flash fingerprint `base`; flash (init type 4 for rebuilt containers); post-flash fingerprint `target`; stream still and worn; Health after Gesture; rollback drill. Add the hash to the flash lock first. | `probe.flash`, `whip/flashing.py`, [UNIFIED_ADAPTER_PHASE2.md §13](UNIFIED_ADAPTER_PHASE2.md) | 25 Hz, < 2 % loss, no frozen run; ring re-advertises after every flash |
| 11 | **App.** Add the version and a byte-check covering every changed byte; route to the right gesture path and signal profile (axis rotation per family, `whip/ring_profile.py` and the Swift mirror). | `ios/R02Ring/Health/FirmwareSwitching.swift`, `AppModel.swift` | iOS suite green; app shows "verified" on the ring |

Steps 1–9 are entirely offline. Step 10 is the only one that can lose a ring.

## 2. Per-family plan, in recommended order

### 2.1 RT02R / RT02R12 (`RT02R_V3.1`; retail R02) — next, smallest step
- **Why first:** public sources say it is the same body as RT02CR, the same size and the
  same patch offsets [S Nosh118]; the published "RT02CR 3.12.07" low-latency image is an
  RT02R body with its strings rewritten [S]. Expect layout A, STK8321 [I].
- **Image:** vendor `RT02R_V3.1/RT02R_3.12.00_251125.bin` (sha `06a942ee…`) and Nosh118's
  stock restore [S].
- **Work:** steps 1–9; probably only a family alias and ledger rows. Check that
  `RT02R12_V3.1` is a runtime alias, not a separate board.
- **Risk:** low, but no D507-style device evidence until a ring is available.

### 2.2 RT09 (`RT09_V3.1`; retail R09)
- **Facts:** `e5c3bd81` wrapper, same 0x50/0x450 layout and flags `0x0981` as RT02R; GATT
  set DIS, UART, HID, DFU, FEE7, the same as RT02CR/RT12COL [S]. Accelerometer reported as
  an ST "LIS2DOC" [weak S]; skin temperature sensor [S].
- **Image:** vendor `RT09_V3.1/RT09_3.10.21_251107.bin` (sha `ac833c69…`) [S].
- **Work:** steps 1–9. If the part is LIS2DW12-compatible, the existing LIS driver may
  apply; otherwise a new driver. A new code layout is likely (different firmware line, 3.10).
- **Risk:** medium. Some retail R09s ship SmartHealth firmware (out of scope); check the
  hardware string first.

### 2.3 RY03CR (`RY03CR_V1.0`; retail R10)
- **Facts:** RTL8762E family [S]; STK8321 + VC30F [S, marketing]; raw timer at file
  `0x1e0e` with the same `125<<3` idiom [S]. **Strict boot validation:** builds with a
  stale digest transferred, reported CHECK ok, and silently reverted to stock [S].
- **Image:** vendor `RY03CR_V1.0/RY03CR_1.00.06_241212.bin` (sha `1633f8e8…`) [S].
- **Work:** steps 1–9; probably a new code layout. The container must carry a correct
  three-region SHA-256 (the adapter can verify it; confirm the writer emits it for this
  family). Add `boot_validation: strict` to the family row and a post-flash check that
  the version actually changed (the fingerprint already does this).
- **Risk:** medium; a revert is safe but looks like success unless fingerprinted.

### 2.4 RY02 (`RY02_V3.0`; retail R02, 2025)
- **Facts:** Realtek container but app base `0x824000`, not `0x826400` [O]; driver source
  path `lis3dh_spi.c`, so an ST LIS3DH-class part on **SPI** [I]; lenient boot validation;
  public 40 ms patches ran on hardware [S forgering]; static analysis and a symbol map [S aimindseye].
- **Images:** `RY02_3.00.33_250117` (atc1441) and vendor `.38_250403` [S].
- **Work:** the port's base address must become per-family (`families.py` `app_base`
  instead of a constant); a new **LIS3DH/SPI driver** (register writes, wake/idle,
  chip ID `0x33`); new signatures. Use forgering's patch recipe as an oracle for the rate
  edit, as RT02CR used the upstream images.
- **Risk:** medium-high (new driver and bus).

### 2.5 RT11CR (`RT11CR_V1.0`; retail R12, has a display)
- **Facts:** `0x826400` load address; strict SHA-256; dual-bank ROM bootloader [S luki];
  RTL8762C vs E unresolved; "LIS2DOC" accelerometer [S]. A public repo holds stock OTA,
  hooked builds, ROM dump, Ghidra project and a mini SDK [S].
- **Work:** steps 1–9 with the display code protected (add it to the protected set);
  dual-bank may give a real recovery path; worth confirming, because it would make this
  the safest family to experiment on.
- **Risk:** medium; larger image, more code to protect.

### 2.6 RY02R, RY02KA, RY10HCR (Ring 2 Pro), R02_V1.0
- **No public image** (RY02R/RY02KA are not even rows yet; add them when a source documents
  them). RY10HCR is reported as Realtek + LIS3DH [S]. R02_V1.0 is a 2021 Realtek
  wristband-lineage image with PSRAM [O]; it may not be a ring at all.
- **Work:** step 1 only, then decide. The LIS3DH driver from RY02 would carry over.

### 2.7 BlueX RF03 (`R02_V3.0`, `R01_V1.0`; older R02/R03/R06)
- **Facts:** different SoC (BlueX RF03, Cortex-M0), container `78563412` with CRC32, load
  base `0x128000`; STK8321 + VC30F (R02_V3.0); public OTA images, full flash and ROM
  dumps, SDKs, a decompiled reconstruction, and a ~4 Hz raw mod [S atc1441, themrzmaster].
  **Documented SWD recovery path** [S], unlike every Realtek family.
- **Work:** a second port: a BlueX container codec, a BlueX code map and signatures, an
  emulation harness for its ROM, and its own startup/advertising proofs. The feature
  definitions (rate, accel-only, Gesture/Health semantics) and the STK8321 driver logic
  carry over; the sites and helper code do not.
- **Risk:** low for the ring (SWD recovery), high in effort, comparable to all the work so far.

### 2.8 Out of scope
SmartHealth-firmware rings (`R99 …`, Yucheng YCBT protocol, JieLi chip) do not speak the
QRing protocol this project is built on.

## 3. Framework work that unlocks several families at once

1. **Per-family app base** (`families.py` → `container`/`locate`): needed for RY02 and
   possibly others; today the port assumes `0x826400`.
2. **LIS3DH driver** (SPI): RY02, R02_V1.0, RY10HCR.
3. **Boot-validation attribute** per family (lenient/strict) driving the digest the
   writer emits and a post-flash "version really changed" check.
4. **Register adapter builds as ledger rows** (`kind: derived`, `base_row`) once they run on
   hardware, so a ring running one can be attested and rebuilt from (D507 `3.12.94`/`.95`
   are the first candidates). Record hardware measurements in `rate25.RAN_ON` and
   `signal_contract.HOLD_FREE_MEASURED` as reviewed edits.
5. **Vendor image fetcher** (`last-ota` API) as an offline-safe tool, so step 1 is one
   command for every family.
6. **App capability manifest consumption**: let the iOS app read the adapter's
   `capabilities.json` instead of hard-coding each version and byte check.

## 4. Device sessions still owed on ported families

- D507 `3.12.95`: Health (HR, SpO2, steps, sleep) after a Gesture session, Health default
  after reboot, worn gesture accuracy (`probe.livetest`), battery drain, one rollback flash.
- RT12COL: a forward adapter build of the sleep-fix session flashed and compared with V6/V7.
- Model transfer: re-measure gesture accuracy per family; the model was trained on RT02CR
  data and transferred worse to RT12COL V7.
