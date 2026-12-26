# Ring families, identity and images

## Identifying a ring

- **Hardware string** (DIS `0x2A27`; OTA wrapper offset `0x30`) is the family key. Retail
  names (R02, R06, R10…) are not: "R02" ships ≥ 5 hardware strings on two SoC vendors.
- **Firmware string** (DIS `0x2A26`; wrapper `0x10`) is `<HW>_<M.mm.pp>_<YYMMDD>`. Builds in
  this repo keep the factory date and change only the release (`RT02CR_3.12.95_260428`),
  so lineage locks match `RT02CR_*_260428`.
- The hardware string does **not** prove the sensor wiring. Init type `0x04` skips the
  bootloader's hardware check, so a ring can boot another family's image and lose its
  accelerometer (one public RT12COL was bricked trying). Identify by code
  (`probe.fwadapter identify` / `locate`) and by the chip ID read on the ring.
- Advertised name `COLMI R02_<xxxx>` or `R02_<xxxx>`; the name may only be in the
  advertisement's local name. MAC is also in manufacturer data (`fee7` + 6 bytes).
- macOS shows a CoreBluetooth UUID, not the MAC; it is stable per Mac.

## Known rings

| Name | MAC | Hardware | Notes |
|---|---|---|---|
| `R02_D507` | `30:32:41:33:D5:07` | RT02CR_V3.1, STK8321 0x23 | proof-of-concept ring; factory 3.12.01; runs adapter `3.12.95` |
| `R02_DE07` | — | RT12COL_V1.0, LIS2DW12 0x44 | RT12COL work, V7–V10 lineage |
| `R02_CC07` | `30:32:41:33:CC:07` | RT02CR_V3.1 | lost after revoked unified V1 |

## RT02CR (`RT02CR_V3.1`) — Realtek RTL8762E (Cortex-M0+), STK8321 (I2C 0x1f, chip 0x23), VC30F optical (I2C 0x33, ID 0x25/0x27)

- App image at file `0x450` = `0x826400` (entry vector `ldr r0,[pc]; bx r0; .word 0x826665`).
  `.data` file `0x20ae8` → RAM `0x207c00`. APP partition 144 KiB. Last 200 bytes are a
  relocated boot overlay: never "spare space". ROM symbols match the RTL8762E table.
- **Layout A** (3.12.07 lineage, community "upstream"): `rt02cr-25hz.bin` (#4, 25 Hz,
  `f13e63d3…`), `rt02cr-33hz.bin` (#3), `rt02cr-low-latency.bin` (#2, 50 Hz),
  optical-off v1/v2. "3.12.07" is a community marker on an RT02R body.
- **Layout B** (vendor): `rt02cr-stock-3.12.02.bin` (`b58fd303…`, flags 0x981, three-region
  SHA), D507 factory `rt02cr-d507-stock-3.12.01-restore.bin` (`e68515bf…`).
- D507 lineage: `3.12.91` = rate only (`98e7d048…`); `3.12.92` = rate + subtype 1/2/5 notify
  NOPs (`eb7a540d…`); adapter `3.12.94` = lean Gesture (`3d5624dd…`); adapter `3.12.95` =
  lean + no connection-parameter request (`d6ffac6f…`, current). Adapter images and
  evidence: `firmware/research/2026-12-17/d507-adapter-flash/`.
- **Revoked**: unified V1 `b1070bed…2dc4` (disabled the UART registration call `0x749A`
  instead of FEE7 `0x74B6`; the ring that took it went silent). Never rebuild or send.

## RT12COL (`RT12COL_V1.0`) — same RTL8762E, LIS2DW12 (device ID 0x44)

- Stock `RT12COL_1.00.00_260520` (`b180b27a…`) reconstructed from a CD01 partition read.
  Code shifted `+0x20` around the notify/DFU queue vs RT02CR.
- Signal axes: model sample = `[x, z, -y]` of the raw packet (proper rotation, det +1).
- V1 stock source (17 % duplicates) · V2 superseded · **V3/V4/V5 revoked** (wrong LP mode,
  ~49 % paired duplicates) · **V6 sleep fix: physically passed, preferred baseline** ·
  V7 100 Hz comparison · V8–V10 HID bridges (Health↔Gesture works; ring-sent HID keys,
  media, scroll and swipes gave no working phone control).

## Unported families (details: docs/PUBLIC_FAMILIES_SURVEY.md, plan: docs/FAMILY_ROADMAP.md)

| Hardware | Retail | Facts ([S] public source, [I] inference) | Blocker |
|---|---|---|---|
| `RT02R_V3.1` (`RT02R12_V3.1`) | R02 | same body/size/offsets as RT02CR [S]; vendor `RT02R_3.12.00_251125` `06a942ee…` | none known: next to port |
| `RT09_V3.1` | R09 | same container and GATT set [S]; "LIS2DOC" [weak S]; skin temp | new layout/driver? |
| `RY03CR_V1.0` | R10 | RTL8762E, STK8321 [S]; strict SHA; stale-digest builds CHECK ok then silently revert | strict boot |
| `RY02_V3.0` | R02 (2025) | app base `0x824000`; `lis3dh_spi.c` → LIS3DH on SPI [I]; public 40 ms patches | base + driver |
| `RT11CR_V1.0` | R12 | strict SHA, dual-bank [S]; display; public mini SDK | protect display |
| `RY10HCR_*` | Ring 2 Pro | Realtek, LIS3DH [S]; no image | image |
| `R02_V1.0` | ? | 2021 Realtek wristband-lineage image [O] | probably not a ring |
| `R02_V3.0`, `R01_V1.0` | older R02/R03/R06, R01 | BlueX RF03, container `78563412` + CRC32, SWD recovery | separate port |
| SmartHealth `R99` | some R09/R10 | YCBT protocol, JieLi | out of scope |

Vendor images: `http://api2.qcwxkjvip.com/download/ota/<HW>/<FW>.bin`, or the `last-ota`
API with a low `romVersion` (token from `token/getToken?key=qcwx_android`).
