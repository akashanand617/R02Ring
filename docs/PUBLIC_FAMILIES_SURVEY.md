# Publicly documented Colmi R02-family (QRing protocol) hardware/firmware families

Research date: 2026-12-16. Web/GitHub only; no repo files edited, no Bluetooth.
Legend: **[S]** = stated by the cited source. **[O]** = observed by me directly in a
public file (header bytes / strings of images in atc1441's repo). **[I]** = my inference.

The family key is the **hardware string** the ring reports (DIS 0x2A27 and OTA header
offset 0x30). Retail model names (R02/R06/R10...) do NOT identify a family: the same
retail "R02" ships at least five different hardware strings on two SoC vendors.

---

## 0. Cross-family structure (what the evidence supports)

Three OTA container generations exist:

| Container | Magic (file bytes) | Header | Integrity | SoC | Families seen |
|---|---|---|---|---|---|
| BlueX "0x12345678" | `78 56 34 12` | 0x100 bytes; CRC32, len, len, fw string @0x10, hw string @0x30 | CRC32 of payload; unsigned, unencrypted | BlueX RF03 | R01_V1.0, R02_V3.0 |
| QRing wrapper + Realtek image header | `e5 c3 bd 81` (LE 0x81BDC3E5) | 0x50 wrapper (len @4 and @8, byte-sum32 @0x0c over [0x50,EOF), fw @0x10, hw @0x30) + 0x400 Realtek header @0x50 + payload @0x450 | outer byte-sum + inner Realtek SHA-256 @0x1c4 + `not_ready` bit (ctrl flags @0x52) | Realtek RTL8762 family | R02_V1.0, RY02_V3.0, RY03CR_V1.0, RT02R_V3.1, RT02CR_V3.1, RT09_V3.1, RT11CR_V1.0 (and by the project's own work RT12COL_V1.0) |
| Unrelated | `70 51 aa ff` | — | — | unknown | SR1 (non-Colmi "Smart_Ring", in atc1441's corpus) |

- All QRing families share the same BLE surface **[S, several]**: UART-like service
  `6e40fff0-…` (write `6e400002`, notify `6e400003`), 16-byte checksum packets; DFU service
  `de5bf728-…` (notify `…729`, write `…72a`), frames `BC cmd len crc16 payload`,
  commands START/INIT/DATA/CHECK/END, 1024-byte chunks. The BlueX R02_V3.0 and the Realtek
  families use the same DFU service/framing (atc1441's web writer is reused for RY02 and
  RY03CR by aimindseye and forgering) **[S]**.
- Raw streaming command is the same everywhere it has been tested: `A1 04` (written
  `A10404` by several sources) starts; `A1 02` stops; notifications `A1 01` (SpO2/optical),
  `A1 02` (PPG), `A1 03` (accel). Stock rate ~1 Hz on every family; the rate is the
  `movs rN,#125 ; lsls rN,#3` timer idiom on every Realtek family (file offsets below).
- **Important disagreement with the private project's notes**: two independent sources
  (luki34567780 `image_scripts/r12_sha256.py`, derived from Realtek's
  `update_bee2_code_image_header()`; languel/forgering `docs/ring-firmware.md`, derived from
  the Realtek packaging tool in atc1441/ATC_RTL_BLE_OEPL) say the inner SHA-256 is NOT a
  plain hash of `0x450..EOF`. It covers three regions relative to the Realtek header start
  (file 0x50): `[0x0c,0x174)`, `[0x194,0x2f0)`, `[0x3f0,end)`, with the CRC16 field (+0x06)
  and the SHA field (+0x174 = file 0x1c4) zeroed. forgering reports this reproduces the stock
  digest on stock R02 (RY02) and stock R10 (RY03CR) images. Worth checking against
  `whip/fwbuild.py`, which the project notes describe as "SHA-256 of the payload at 0x450→EOF".
  Also relevant: forgering's RY02 builds booted with a stale digest but `not_ready` cleared,
  whereas its RY03CR (R10) build did not boot until the digest was correct (and it kept the
  stock readiness flag). So boot validation strictness differs by family.
- Vendor OTA API **[S: Nosh118 docs/research.md, JohnnySn0w notes, luki `tools/qring_ota_fetch.py`]**:
  bases `https://api1.qcwxkjvip.com/qcwx/`, `http://api2.qcwxkjvip.com/qcwx/`,
  `https://china.qcwxwire.com/qcwx/`; `GET token/getToken?key=qcwx_android`;
  `POST app-update/last-ota` (JSON: appId, uid, hardwareVersion, romVersion, os, mac,
  country, dev; token in a header). Response has `downloadUrl`. Direct URL pattern:
  `http://api2.qcwxkjvip.com/download/ota/<HW>/<FW>.bin`. Sending a lower `romVersion`
  makes the server offer the current image. Directory listing is not allowed. The QRing
  Android app caches the image at `/sdcard/Android/data/com.app.cq.ring/files/dfu/`.

---

## 1. BlueX RF03 families

### 1a. `R02_V3.0` — firmware `R02_3.00.xx_YYMMDD`
- SoC: BlueX Micro RF03, Cortex-M0, 200 KB RAM, 512 KB flash; SWD on P00/P01 **[S: atc1441 README]**.
- Accelerometer STK8321; optical VCare VC30F; 17 mAh **[S: atc1441]**. String `spo2_vc30f_int_FV003`, `BX-BLE-5.0`, `SDK3-…` in the image **[O]**.
- Known versions: 3.00.02 (flash dump), 3.00.06_240523, 3.00.10, 3.00.17_240903 **[S: atc1441 files, Gadgetbridge page, wrcrooks]**.
- Container: magic `78563412`, 0x100 header, CRC32; payload is a byte-for-byte slice of the
  flash; full-flash dump has a `BX24` 24-byte header, load base `0x00128000`, RAM at
  `0x00100000` **[S: wrcrooks firmware-re/notes/header-formats.md]**. Unsigned, unencrypted **[S: Hackaday/Hackster, PulseLoop]**.
- Public images: atc1441 `OTA_firmwares/` (3.00.06), `Firmware_Dump/` (3.0.02, 3.0.06 full
  flash + 128 KB ROM), vendor URLs for 3.00.06 and 3.00.17 in `Firmware_URLs.txt`. SDKs
  (BLE_SDK_V2.1, SDK3 3.3.6, SDK3_Demo) are in the repo.
- Custom firmware: `R02_3.00.06_FasterRawValuesMOD.bin` (atc1441; re-hosted by
  edgeimpulse/example-data-collection-colmi-r02; "4 messages per second" per
  DavidWAbrahams/ha-colmi-ble; Edge Impulse CSV shows ~240 ms spacing). themrzmaster/R02_3.00.06_240523
  is a decompiled-to-C reconstruction of this image (HAL, VC30F, OTA, BLE handlers).
  Flasher: https://atc1441.github.io/ATC_RF03_Writer.html
- Ships in: R02, and per CitizenOneX "R02–R06 (BlueX RF03)"; wrcrooks observed 3.00.17 on
  an **R06**; Gadgetbridge says R03 reaches "3.0.0.10". luki's protocol doc calls R02/R03/R06
  "Gen 1 / RF03".

### 1b. `R01_V1.0` — firmware `R01_1.00.01_231229`
- BlueX: same `78563412` container, `BX-BLE-5.0`, `SDK3`, `spo2_vc30f_int_FV003` strings **[O]**. 110,396 bytes.
- Public image: atc1441 `OTA_firmwares/` + vendor URL.
- No public patches. Retail model presumably Colmi R01 **[I]**.
- Gadgetbridge says R06 firmware "1.00.06" exists (HRV added from 1.00.01): this is a
  `1.00.xx` line on some R06 units; its hardware string is not public. Could be an
  `R06_V1.0`-style BlueX family like R01_V1.0 **[I, unverified]**.

---

## 2. Realtek families (all use the `e5c3bd81` wrapper)

### 2a. `RY02_V3.0` — firmware `RY02_3.00.xx_YYMMDD` (retail R02, newer BlueX-era replacement)
- Versions: 3.00.33_250117 (112,852 B, sha256 3eaad32f…), 3.00.38_250403 (118,116 B, sha256 dbf64e3d…) **[S: aimindseye, forgering, atc1441]**.
- Realtek image header at 0x50 (`0c 00 81 09`), `sdk#####` marker, entry vector `0x0082465d`
  => app image base **0x00824000** **[O; base also S: aimindseye]**. Note this differs from RT02CR's 0x00826400.
- Accelerometer: image contains source path `qc_code\app_module\gsensor\lis3dh_spi.c` **[O]**
  => an ST LIS3DH-class part on **SPI**, not STK8321/I2C **[I]**. Optical: `hr_module.c` only; part not named.
- Raw: `A1 04 04` start, `A1 02` stop; A101/A102/A103 each ~1.00 Hz stock **[S: aimindseye]**.
  Raw timer site payload offset 0x1DBE (.33) / 0x1DDE (.38) = file 0x1E2E in .38; A1 handler
  0x1CE2/0x1D02; timer wrapper 0x36B4/0x376C; callback 0x1B24/0x1B44. Here the delivered
  period is taken as `imm*8` ms by the author (static claim, not a measured rate).
- Public images: .33 in atc1441 repo; .38 at
  `https://api2.qcwxkjvip.com/download/ota/RY02_V3.0/RY02_3.00.38_250403.bin`; gdwrd/circa-health
  bundles `RY02_3.00.33_250117.bin` and a custom `RY02_3.00.33_fullaccel.bin`.
- Custom firmware: languel/forgering publishes patch recipes (`firmware/40ms-patches.json`)
  and hashes for 4/10/20/30/40/50/256 ms builds of .38; the 40 ms build changes byte-sum @0x0c,
  clears `not_ready` @0x52 (0x81→0x01), timer immediate @0x1e2e, and a NOP @0x1e32, and ran on
  hardware (~1% repeated reports). aimindseye/colmi-r02-firmware has static analysis, a
  symbol map (`analysis/ry02-v38-symbol-map.csv`), OTA/command-5 architecture notes, and
  guarded writer pages; it treats flashing as unvalidated and halted.
- aimindseye labels RY02 "RF03-family" and analyses a BlueX SDK contract; the image itself is
  Realtek-format **[O]**. Treat the "RF03" label there as wrong **[I]**.

### 2b. `RY03CR_V1.0` — firmware `RY03CR_1.00.06_241212` (retail **COLMI R10**, name `COLMI R10_xxxx`)
- **[S: languel/forgering docs/ring-firmware.md]** RTL8762E family (author matched ROM calls
  `check_image_chksum`, `dfu_set_ready` against the RTL8762E ROM map from atc1441/ATC_RTL_BLE_OEPL).
  Inner app length 109,744 B. Only one vendor release found.
- Sensors per PulseLoop/Colmi marketing: R10 = "RTL8762 ESF", VC30F + STK8321 **[S: PulseLoop docs/hardware/colmi.md; not verified against the image]**.
- Raw timer immediate at file 0x1e0e (same `125<<3` idiom); stock 1 packet/s.
- Public image: `https://api2.qcwxkjvip.com/download/ota/RY03CR_V1.0/RY03CR_1.00.06_241212.bin` (sha256 1633f8e8…).
- Custom firmware: forgering `RY03CR_1.00.06_T040H1` (40 ms; needed the correct 3-region
  SHA-256; booted on 2026-11-15, rate not yet measured). Earlier builds with a stale digest
  transferred, got CHECK status 00, and silently reverted to stock.

### 2c. `RT02R_V3.1` / `RT02R12_V3.1` — firmware `RT02R_3.11.00_250611`, `RT02R12_3.12.00_251125` (retail R02)
- **[S: Nosh118/colmi-ring-tools]** "newer 3.1 firmware family". API version name
  `RT02R_3.12.00_251125`, header fw string `RT02R12_3.12.00_251125`, header hw `RT02R_V3.1`;
  137,540 B; sha256 06a942ee…; URL
  `http://api2.qcwxkjvip.com/download/ota/RT02R_V3.1/RT02R_3.12.00_251125.bin`.
  Runtime strings inside the body are `RT02R12_V3.1` / `RT02R12_…`.
- Same file size and same patch offsets as RT02CR (0x2248 raw timer, 0x7ed4 DFU reassembly
  do-not-patch, 0x1e58/0x1eb2/0x1f74 A101/A102/A105 sends, 0x7c60/0x7c68/0x7cb6/0x7cba notify
  queue retry, 0x9480 conn-param update call, 0x126d0 maintenance timer 60000 ms).
- Init type 0x01 = hardware-string compare on first data chunk; 0x04 skips it.
- Public images in the repo (`site/public/firmware/`): `rt02r-stock-restore.bin`,
  `rt02r-low-latency.bin` (sha256 971acab7…), `rt02r-recovery.bin` (hw string rewritten to
  `RT02R12_V3.1`, init type 1), plus a Web Bluetooth flasher at https://nosh118.github.io/colmi-ring-tools/.
- Sensors not stated by Nosh118. Site decodes accel as "raw 12-bit axis values".
- SoC not named by Nosh118 beyond "Realtek"; same body as RT02CR => RTL8762E **[I]**.

### 2d. `RT02CR_V3.1` — firmware `RT02CR_3.12.00_251205` (the project's family)
- **[S: Nosh118]** The published `rt02cr-low-latency.bin` (sha256 2ea1bb08…) is the RT02R
  low-latency body with identity strings rewritten (`RT02R12_V3.1`→`RT02CR_V3.1` at 0x1f1c,
  0x772c, 0x84d4, 0x8d38; fw prefixes at 0x773c, 0x9138; runtime marker set to
  `RT02CR_3.12.07_260514`; outer fw string `RT02CR_3.12.00_251205`). So the "3.12.07" seen
  on the project's ring is Nosh118's marker, not a vendor release, and **no public source
  hosts a vendor-stock RT02CR image** — the manifest lists compatible current firmware
  `RT02CR_3.12.00_251205` and `RT02R12_3.12.06_260514`.
- **[S: lachlanmcalpine/colmi-ring]** RTL8762E, ARMv6-M (no movw/movt); STK8321; true distinct
  output ~270 Hz filtered / ~352 Hz unfiltered (DATASETUP reg 0x13 bit 7); on-chip FIFO
  "effectively dead". Published complete images: `rt02cr-low-latency.bin`,
  `rt02cr-burst5.bin`, `rt02cr-odr-all.bin`, `rt02cr-flagship.bin`, with `build.py`,
  `manifest.json`, `findings.md`. It removed the rt02r images to avoid mis-flash.
- anikbharadwaj129/Colmi: iOS app + protocol notes for "R02 (Realtek RT02CR)".

### 2e. `RT12COL_V1.0` (retail R02-like, tighter fit)
- Only public mention: lachlanmcalpine README. **[S]** Author flashed an RT02CR image onto
  it; it rebooted reporting `RT02CR_V3.1` ("cosmetic firmware label on identical RTL8762E
  silicon"), but the accelerometer never ACKed at the expected address, retargeting two
  other addresses failed, and an in-firmware I2C sweep build **bricked the ring**.
- This is consistent with the project's private finding that RT12COL uses a LIS2DW12 **[I]**.
  No public stock image, no public patches. Public lesson: cross-flashing RT02CR→RT12COL
  boots but loses the accelerometer.

### 2f. `RT09_V3.1` — firmware `RT09_3.10.16`, `RT09_3.10.21_251107`, `RT09_3.10.22_260420` (retail **R09**)
- **[S: JohnnySn0w/sseed-presence-public notes 2026-09-22]** Image 137,492 B, sha256 ac833c69…;
  wrapper magic, 0x50/0x450 layout and ctrl flags 0x0981 identical to RT02R. 3.10.22 is a
  factory build not on the OTA channel. URL
  `http://api2.qcwxkjvip.com/download/ota/RT09_V3.1/RT09_3.10.21_251107.bin`.
  GATT: DIS, UART, HID 0x1812 (with Boot Mouse Input), DFU, FEE7 (fec9/fea1/fea2) — the same
  service set as RT02CR/RT12COL.
- stansz/smart-ring confirms `RT09_3.10.21_251107` / `RT09_V3.1` on an R09 but calls the SoC
  "BlueX RF03" (copied from atc1441) — contradicted by the image format **[I]**.
- Sensors: skin temperature (R05/R09 only per Gadgetbridge); an R09 manual lists
  "ST LIS2DOCTR" accelerometer **[S: manuals.plus via search; weak source]**; Colmi says
  "RTL8762 ESF" for R09 and above **[S: review sites]**.
- Gestures: Gadgetbridge notes R09 adds gestures (not implemented there).
- No public custom firmware. Also: some retail R09 units ship SmartHealth firmware (name
  `R99 xxxx`, Yucheng YCBT protocol on service `be940…`, JieLi chip) — a completely different
  platform, out of scope **[S: PulseLoop]**.

### 2g. `RT11CR_V1.0` — firmware `RT11CR_1.00.08_250514` (retail **Colmi R12**, has a display)
- **[S: luki34567780/colmi_r11cr_reverse_engineering]** "Colmi r11cr (officially called the
  Colmi R12)"; treated as RTL8762C / "Bee2"; OTA 141,268 B; load addr `0x00826400`, exe/base
  `0x00826000`, ctrl header `0x0981000c`; ROM bootloader validates SHA-256, dual-bank.
  Repo holds the stock OTA, many hooked variants (`hook37`, `hookrw`, `lolhook*`), a ROM dump,
  flash/RAM dumps, Ghidra decompilation, a mini SDK (`sdk/ld/firmware.ld` with stock entry
  points such as `fw_send_ble_packet 0x0082db19`, `fw_malloc`, `fw_le_adv_set_param`), a DFU
  flasher, the 3-region SHA tool, and `tools/qring_ota_fetch.py`.
- Sensors: VC30F + "ST LIS2DOC" **[S: PulseLoop, Medium review]**. Whether that is really
  LIS2DOC or LIS2DW12 is unverified.
- Also: JakobLeander/colmi-ring and SneakyZippy/Colmi_Rxx_flutter_companion are R12 protocol
  clients (no firmware work). stansz says "R12: different hardware, LCD, different SoC".
- Whether RTL8762C vs RTL8762E is correct for RT11CR is unresolved (same base addresses as
  the project's RTL8762E image) **[I]**.

### 2h. `R02_V1.0` — firmware `R02_1.00.05_211220`
- In atc1441's corpus and on the vendor server. **[O]** `e5c3bd81` wrapper, Realtek header
  (`09 00 81 09`), 280,324 B, entry `0x0082c60f`, strings `lis3dh_spi.c`,
  `wristband\sensor_hub\hub_hrm.c`, `smartband_set_ancs`, PSRAM. A 2021 Realtek
  wristband-lineage product named "R02" — likely not the ring, or a much older design **[I]**.
  It shows the `qc_code` Realtek codebase predates the BlueX rings.

### 2i. `RY10HCR_*` — COLMI **Ring 2 Pro**
- **[S: PulseLoop docs/hardware/colmi.md]** "Realtek Bee (firmware `RY10HCR_*`)", LIS3DH + PPG,
  advertises `COLMI Ring 2 Pro`, on-demand HRV/stress/temperature via `69 <type> 25`; sleep
  stages reportedly generated with `rand()`. No public image or patches.

---

## 3. Models with no public hardware string
- **R03, R07**: Gadgetbridge "same hardware as R02"; R03 firmware "3.0.0.10". No string published. Probably R02_V3.0 (BlueX) for older units **[I]**.
- **R06**: 3.00.17 observed (BlueX, wrcrooks) and a 1.00.01→1.00.06 line (Gadgetbridge). Strings unknown.
- **Yawell R05** (≈R09), **Yawell R10** (≈Colmi R10), **Yawell/Colmi R11** (≈R12; PulseLoop says "Realtek AB2026" — AB20xx is a Bluetrum part number, so this is probably an error **[I]**; luki's naming "R11CR = R12" suggests R11/R12 share RT11CR), **R08**, **H59 band**, and ~90 OEM rebrands (atc1441 `Known_BLE_OEM_Ring_Names.txt`: R01–R08, R10, VK-5098, MERLIN, Hello Ring, RING1, boAtring, TR-R02, SE, EVOLVEO, GL-SR2, Blaupunkt, KSIX RING, iGET, Kogan, FITNESS, Fyri, OneRing SR01, BOK, 9FSM, STF, Newgen, SSR, SEEKEN, MXSR).
- DavidWAbrahams/ha-colmi-ble: "newer realtek chipset (R08, R09, R10, ?)".

---

## 4. Family table

| Hardware string | FW pattern / known versions | SoC | Accel | Optical | Container | App base | Public stock image | Public custom FW | Retail |
|---|---|---|---|---|---|---|---|---|---|
| `R01_V1.0` | `R01_1.00.01_231229` | BlueX RF03 [O strings] | ? | VC30F [O string] | `78563412`, 0x100, CRC32 | ? | atc1441 + vendor URL | none | R01 |
| `R02_V3.0` | `R02_3.00.02/.06/.10/.17` | BlueX RF03 | STK8321 | VC30F | `78563412`, 0x100, CRC32 | flash 0x128000 | atc1441 (OTA + flash + ROM dumps) | atc1441 FasterRawValuesMOD (~4 Hz); decompile by themrzmaster | R02, R03?, R06 |
| `R02_V1.0` | `R02_1.00.05_211220` | Realtek [O] | LIS3DH/SPI [O string] | ? | `e5c3bd81` | 0x82c60f entry | atc1441 + vendor URL | none | unclear (wristband lineage) |
| `RY02_V3.0` | `RY02_3.00.33_250117`, `.38_250403` | Realtek [O] | LIS3DH-class/SPI [O string, I] | ? | `e5c3bd81` | 0x824000 | atc1441 (.33), vendor URL (.38) | forgering 4–256 ms; circa-health "fullaccel"; aimindseye analysis | R02 |
| `RY03CR_V1.0` | `RY03CR_1.00.06_241212` | RTL8762E family [S] | STK8321 [S marketing] | VC30F [S] | `e5c3bd81`, strict SHA | ? | vendor URL | forgering T040H1 (40 ms) | R10 |
| `RT02R_V3.1` (`RT02R12_V3.1`) | `RT02R_3.11.00_250611`, `RT02R12_3.12.00_251125` (+ .06/.19/.55/.67 markers) | Realtek (RTL8762E [I]) | ? | ? | `e5c3bd81` | 0x826400 [I, same body] | Nosh118 repo + vendor URL | Nosh118 low-latency/recovery | R02 |
| `RT02CR_V3.1` | `RT02CR_3.12.00_251205` (3.12.07 = Nosh118 marker) | RTL8762E | STK8321 | VC30F | `e5c3bd81` | 0x826400 | **none vendor-stock public** | Nosh118 low-latency; lachlanmcalpine burst5/odr-all/flagship | R02 |
| `RT12COL_V1.0` | `RT12COL_1.00.00` (private) | RTL8762E [S lachlan] | not STK8321 at expected address [S]; LIS2DW12 (private) | ? | `e5c3bd81` [I] | ? | none | none (one public brick) | R02-like |
| `RT09_V3.1` | `RT09_3.10.16`, `.21_251107`, `.22_260420` | Realtek (RTL8762 "ESF" per marketing) | LIS2DOC? [weak S] | VC30F? + temp | `e5c3bd81`, flags 0x0981 | ? | vendor URL (.21) | none | R09 (Yawell R05?) |
| `RT11CR_V1.0` | `RT11CR_1.00.08_250514` | RTL8762C per luki (E vs C unresolved) | LIS2DOC [S PulseLoop] | VC30F | `e5c3bd81`, strict SHA, dual-bank | 0x826000 / load 0x826400 | luki repo | luki hook builds + mini SDK | R12 (R11?) |
| `RY10HCR_*` | `RY10HCR_*` | Realtek Bee [S] | LIS3DH [S] | PPG | ? | ? | none | none | Ring 2 Pro |
| SmartHealth `R99 …` | YCBT protocol | JieLi [S] | ? | ? | different platform | — | — | — | some R09/R10 |

Naming pattern **[I]**: `R<nn>` = BlueX; `RY<nn>` = first Realtek generation (3.00/1.00
numbering, LIS3DH-type SPI accel on RY02); `RT<nn>` = second Realtek generation (3.1x / 1.00
numbering); suffix `CR`/`R`/`COL`/`HCR` = board/sensor variant. `RT02R` vs `RT02CR` run the
same body, so that suffix is not a code-level difference; `COL` is (accelerometer).

---

## 5. Implications for a "features × families" framework **[I]**
- One container codec covers every Realtek family (wrapper byte-sum, 3-region SHA-256,
  `not_ready`, init type 0x01 vs 0x04); a second trivial codec covers BlueX (CRC32).
- Features locatable by signature rather than address on every Realtek family: raw timer
  `125<<3` idiom (0x2248 on RT02R/CR, 0x1e2e on RY02 .38, 0x1e0e on RY03CR), A1 handler,
  DFU reassembly timer to exclude.
- Accelerometer driver is the main per-family axis: STK8321/I2C (R02_V3.0, RT02CR, RY03CR?),
  LIS3DH-class/SPI (RY02, R02_V1.0, RY10HCR), LIS2DW12/LIS2DOC (RT12COL, RT09?, RT11CR?).
- Boot validation strictness is a per-family attribute (RY02 lenient; RY03CR and RT11CR strict).
- HID + FEE7 services are publicly confirmed on RT09 as well, so HID-bridge features are
  plausible there; no public data on HID for RY02/RY03CR/RT02R.

## 6. Unknowns worth resolving
1. Does the project's SHA-256 routine match the 3-region scheme? If it hashes only
   `0x450..EOF`, it works on RT02CR only because that family (like RY02) tolerates a stale
   digest — it would fail on RY03CR/RT11CR.
2. A vendor-stock `RT02CR_V3.1` image: query `last-ota` with `hardwareVersion=RT02CR_V3.1`
   and a low `romVersion`. Same for `RT12COL_V1.0`, `RT02R12_V3.1`, `RY10HCR_*`, and guesses
   for R03/R06/R07/R05/R11 strings.
3. Accelerometer part and bus on RT02R, RT09, RT11CR, RY03CR, RY02 (LIS3DH vs LIS2DW12 behind
   `lis3dh_spi.c`), and the optical part on all `RY`/`RT09` families.
4. RTL8762C vs RTL8762E for RT11CR/RT09; app image base for RT09, RY03CR, RT02R.
5. Hardware strings for R03, R06 (1.00.xx line), R07, R08, Yawell R05/R10/R11, and whether
   R11 = RT11CR.
6. Is `RT02R12_V3.1` a distinct board or just the runtime string of RT02R firmware ≥3.12?
7. What `R02_V1.0` (2021, 280 KB, PSRAM, wristband strings) physically is.
8. Whether RT12COL's stock OTA exists on the channel and whether its byte layout is
   offset-compatible with RT02CR (lachlan's cross-flash booted, so the bootloader accepts it).
9. Measured (not static) raw rates after patching on RY02 and RY03CR; whether the
   `imm*10` ms effect seen on RT02CR appears there.
10. Recovery routes: only R02_V3.0 has a documented SWD path; none is published for any
    Realtek family.

## 7. Sources
- https://github.com/atc1441/ATC_RF03_Ring (README, `OTA_firmwares/`, `Firmware_URLs.txt`, `Firmware_Dump/`, `Known_BLE_OEM_Ring_Names.txt`)
- https://github.com/Nosh118/colmi-ring-tools (`README.md`, `docs/findings.md`, `docs/research.md`, `site/public/firmware/manifest.json`)
- https://github.com/lachlanmcalpine/colmi-ring (`README.md`, `firmware/README.md`, `firmware/manifest.json`)
- https://github.com/aimindseye/colmi-r02-firmware (`README.md`, `docs/FINDINGS-2026-07-10.md`, `docs/FIRMWARE-PROVENANCE.md`)
- https://github.com/languel/forgering (`docs/ring-firmware.md`, `firmware/40ms-patches.json`, `firmware/SHA256SUMS`)
- https://github.com/luki34567780/colmi_r11cr_reverse_engineering (`image_scripts/r12_ota_patcher.py`, `r12_sha256.py`, `tools/qring_ota_fetch.py`, `sdk/`, `qring_ble_protocol_detailed.md`)
- https://github.com/JohnnySn0w/sseed-presence-public (`notes/2026-09-22-r09-stock-firmware-pull.md`, `…-r09-internals-ble-recon.md`)
- https://github.com/wrcrooks/Colmi-Smart-Ring-Tools (`firmware-re/README.md`, `firmware-re/notes/header-formats.md`)
- https://github.com/themrzmaster/R02_3.00.06_240523
- https://github.com/stansz/smart-ring (`README.md`, `docs/RESEARCH.md`, `docs/RING_BEHAVIOR.md`)
- https://github.com/saksham2001/PulseLoopiOS (`docs/hardware/colmi.md`, `r10m.md`)
- https://github.com/tahnok/colmi_r02_client , https://github.com/Puxtril/colmi-docs
- https://github.com/edgeimpulse/example-data-collection-colmi-r02
- https://github.com/CitizenOneX/colmi_r06_fbp , https://github.com/CitizenOneX/colmi_r0x_controller
- https://github.com/DavidWAbrahams/ha-colmi-ble , https://github.com/gdwrd/circa-health , https://github.com/anikbharadwaj129/Colmi
- https://gadgetbridge.org/gadgets/rings/yawell/ ; https://codeberg.org/Freeyourgadget/Gadgetbridge/pulls/3896
- https://hackaday.com/2024/06/16/new-part-day-a-hackable-smart-ring ; https://www.hackster.io/news/this-hack-has-a-nice-ring-to-it-c71182e2cdc0
- https://github.com/busssard/OpenRing/issues/418

Not reached / not verified: the tahnok docs site was read only via the repository
README; Gadgetbridge source was not read (only its device page); several GitHub code
searches returned nothing, so missing `R06_`/`R10_`/`R03_` strings are not evidence that
those families do not exist.

**Checked against this repository (2026-12-17):** the three-region SHA-256 claim in §0 is
correct for vendor images (stock 3.12.02, flags `0x981`); the adapter now verifies both
schemes (`whip/fwadapter/container.py`). The rest of this survey is as stated by its
sources and has not been reproduced here.
