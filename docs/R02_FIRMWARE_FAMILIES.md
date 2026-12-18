# R02 firmware families: lookup reference

Compiled 2026-12-16 at commit `6bf61d8` (clean tree). Entirely offline: files read,
archived images disassembled, pure-Python builders and tests run. No BLE connection,
no DFU, no phone deploy, no ring touched. Nothing here is physical validation unless a
row is explicitly tagged `[H]`, and `[H]` rows are observations recorded by earlier
sessions, not repeated now.

This is the single place to look up what is known about each Colmi R02-type firmware
image the project has seen: identity, container, code map, sensors, commands, patch
sites, signatures, validation status and revocations. It exists to support one goal:
a unified firmware adapter that identifies any image, locates every patch site by
structural signature, and refuses when a signature is missing, ambiguous or unsafe.

**Scope warning.** Three code maps are known (two RT02CR builds, one RT12COL build).
The proof-of-concept ring reports `RT02CR_3.12.92_260428`. That image is not in the
repo. Every offset, RAM address and signature result below is **unknown for 3.12.92**
until its image is acquired and each signature is shown to match exactly once.

## Evidence tags

| Tag | Meaning |
|---|---|
| `[B]` | Re-checked by the compiler of this document on 2026-12-16 against the archived `.bin` files (hashing, byte search, capstone disassembly, importing `whip` modules read-only). |
| `[N]` | Taken from one of the ten research notes (section 16), each of which verified it against the binaries or sources in its own run. |
| `[D]` | Stated by a repo document or source comment; not re-derived. |
| `[H]` | Hardware observation recorded in repo docs or archived captures (ring `R02_CC07` or `COLMI R02_DE07`, September 2026). |
| `[T]` | Given in the task statement for this work; not observed by me. |
| `[I]` | Inference. A lead, not a fact. |
| `[U]` | Unknown. |

Conventions: all offsets are **file offsets** into the OTA container unless marked
`abs` or RAM. Runtime address = file offset + `0x825FB0` (file `0x450` = `0x00826400`)
in every archived image `[B]`. Function names of the form `sub_<offset>` are file
offsets. Role names attached to code are interpretation; the bytes are what was
verified. Line numbers in citations are as of commit `6bf61d8`.

---

## 1. Rings and images

### 1.1 Physical rings

| Ring name | Hardware (DIS 2A27) | Firmware (DIS 2A26) | State | Source |
|---|---|---|---|---|
| `R02_CC07` (was `COLMI R02_CC07` on stock; MAC `30:32:41:33:CC:07`) | `RT02CR_V3.1` | last attested `RT02CR_3.12.07_260514` (V2 optical-off) | Accepted the revoked unified V1 through DFU CHECK/END on 2026-09-24, then never returned a usable advertisement. Unreachable. Cause not proven. | `[D]` CLAUDE.md, `docs/BLE_RECOVERY.md` |
| `COLMI R02_DE07` (CoreBluetooth id `D8697CFC-...`) | `RT12COL_V1.0` | stock `RT12COL_1.00.00_260520` when acquired; later V1, V4, V5, V6, V7, V9 | Currently installed revision `[U]`: docs disagree (section 15). | `[N]` acquisition, rt12col-unified |
| `COLMI R02_D507` | `RT02CR_V3.1` | `RT02CR_3.12.92_260428`, battery 77% | Proof-of-concept target. Image not acquired. `whip/protocol.py:64-68` records an earlier accidental session against this ring ("stock firmware ... the stream carried nothing"). | `[T]`, `[B]` for the protocol.py comment |

### 1.2 Image ledger

All use container magic `e5 c3 bd 81`, nested UUID `f94c6b7e11c5eb118282f74a0c0cef5b`,
entry stub `00 48 00 47 65 66 82 00` at file `0x450`, valid body sum at `0x0C` `[B]`.
"Embedded version" is the release/date record that the ring reports over DIS; it
occurs exactly three times per image `[B]`.

**RT02CR, hardware string `RT02CR_V3.1`**

| File under `firmware/` | Size | Whole-file SHA-256 | Container string `0x10` | Embedded version (offsets) | Flags `0x52` | Stored payload SHA valid | DFU crc16 / sum16 | Status |
|---|---|---|---|---|---|---|---|---|
| `rt02cr-stock-3.12.02.bin` | 138,016 (`0x21B20`) | `b58fd30355d9c88ff7a8331c83e4c3d2808fa0463d8f03f27f4d7191a5b750b0` | `RT02CR_3.12.02_260824` | `3.12.02_` / `260824` at `0x1F50, 0x7968, 0x9354` | `0x0981` (`not_ready` set) | no (stored `ad01e3c9...`, computed `0df31ca7...`) | `0x6203` / `0x222d` | Vendor stock from the CDN. Init type 1. Measured 1.00 Hz raw motion `[H]`. |
| `rt02cr-low-latency.bin` (`#2`) | 137,540 (`0x21944`) | `2ea1bb08826891604fb714a3820c859d77f52f8d22f1d9a870db10cd5fbffe34` | `RT02CR_3.12.00_251205` | `3.12.07_` / `260514` at `0x1F04, 0x7744, 0x9140` | `0x0901` | yes | `0xd833` / `0x7b58` | Upstream published image. 50.00 Hz, 25.94% loss `[H]`. |
| `rt02cr-33hz.bin` (`#3`) | 137,540 | `a3b160f8fc366fa1cb3b6d0048559c0ab2a4c1ecbcd5397e2bb08fdd8290b67a` | same | same | `0x0901` | yes | `0x4496` / `0x7f97` | 33.33 Hz, 2.99% / 1.96% loss `[H]`. |
| `rt02cr-25hz.bin` (`#4`) | 137,540 | `f13e63d3fdef3b10aa20fd4e0672077b66f60bb19c689ef64053840e4d35d3d9` | same | same | `0x0901` | yes | `0x6e11` / `0x7d50` | Strict patch base. 25.00 Hz, 0.24% loss, 10 min worn `[H]`. |
| `rt02cr-25hz-optical-off-experimental.bin` (V1 optical-off) | 137,540 | `f862e5bb1b65ff43d6133524d20fd82bcbc072bd8a1245a9927367993a213f27` | same | same | `0x0901` | yes | `0x517d` / `0x7dda` | Superseded, never flashed `[D]`. Not in `SHA256SUMS`. |
| `rt02cr-25hz-optical-off-v2-experimental.bin` (V2) | 137,540 | `0d18a0fa860d58ab8f984b5f542f45dac105241f47bf1c2af41321eb0431e14c` | same | same | `0x0901` | yes | `0x5eac` / `0x7d49` | Flashed on `R02_CC07` 2026-09-22 `[H]`. Not Health-default. |
| `rt02cr-25hz-health-default-gesture-v1-experimental.bin` | 137,540 | **REVOKED** `b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4` | same | same | `0x0901` | yes | `0x3f3c` / `0xafa1` | Never install, copy or rebundle. Section 12. |
| (no file) corrected compact unified candidate | 137,540 | `7e2b3e2e61906031f5b79262ca39022fc34518ab421f814a586f9e49f8691243` | same | same | `0x0901` | yes | not computed | Output of `whip.fwoptical_unified.build(rt02cr-25hz.bin)` only. Never flashed, not flash-approved. |

Payload (`0x450..EOF`) SHA-256 `[N rt02cr-map]`: stock `0df31ca7bee864e0d9a91ae243c6d36d2685f95a83af8ec87c38c293e6b79dc7`;
low-latency `12a469787a54f970345720a4298a1c6443b11a8fafcc53e36952257e808d53a2`;
33 Hz `f104c80ea561f0fc6dcab88f5cc86ef89ca2b826dfa3467502fe53449761d41a`;
25 Hz `2a8840709c624b34ca68db82cccdfdc6d54d2e6f1781461949ecd3d05c841fa0`;
V2 `95baa4e8c9c20fca35d6aaa9aed305eabb64523afad57fc4ce366fff601d6536`.

Lineage facts `[B]`: low-latency, 33 Hz and 25 Hz differ in exactly one payload byte,
file `0x2248` (`02` / `03` / `04`), plus the derived body sum and SHA fields. Stock
3.12.02 is a different build: payload 476 bytes longer, every function shifted, RAM
layout different. The unmodified vendor `RT02CR_3.12.00_251205` (or vendor 3.12.07)
is not in the repo `[N]`.

**RT12COL, hardware string `RT12COL_V1.0`, all 137,996 bytes (`0x21B0C`), flags `0x0901`**

| Revision | Version (container `0x10` = embedded = DIS) | Whole-file SHA-256 | Status |
|---|---|---|---|
| stock | `RT12COL_1.00.00_260520` | `b180b27a3fddd24db8a49de7c6b0041b94621062187300ceeb79af3d7908c639` | Reconstructed from a CD01 partition read (section 5.4). DFU crc16/sum16 `0xe4a1` / `0xcbbe`. |
| V1 | `RT12COL_1.00.01_260927` | `52736f328dd2ea60e284a25438284447b54837e93a0dbcc2da88737968b4483b` | Flashed. Boots; 17.46% duplicates `[H]`. |
| V2 | `RT12COL_1.00.02_260927` | `cca729f1b36543bea9d1076c8cf7a39542db608df40e24b9ce2920753e2efab4` | Off-ring draft, never deployed `[D]`. |
| V3 | `RT12COL_1.00.03_260927` | `ea5b7a61041d7c64213307018a29f7dc6d803a135afd94d1f1a25178c0ab5026` | **Revoked** (section 12). |
| V4-LP2 | `RT12COL_1.00.04_260927` | `21de9507955e102e846932f1d3c1b16e736a73d9d355560af8cf89cc61093d78` | **Revoked** after 49.4% duplicates `[H]`. |
| V5-LP1 | `RT12COL_1.00.05_260927` | `23267b5e25e65591349861048c24b72b5cdbc60ea2d583a58315b4cd33d38217` | **Revoked** after 49.0% duplicates `[H]`. |
| V6 sleep fix | `RT12COL_1.00.06_260927` | `e92c5bc0d2751c3348aeea56ece4e5b5693baf1f6ba45c2a869c2d79729e134d` | Physically passed source freshness `[H]`. crc16/sum16 `0x4ddf` / `0xcfe2`. |
| V7 100 Hz | `RT12COL_1.00.07_260927` | `cb815abea8d0ed0b4734b83790a45f632113e0bed4184de606b897727d4e9bd5` | Flashed; fresh; no model gain `[H]`. |
| V8 HID | `RT12COL_1.00.08_260929` | `a8be4e97051b25adffaadfd7f23632c54f396c6711960edf7dd0bfce9d683fc6` | No flash record found. crc16/sum16 `0xb412` / `0xc33f`. |
| V9 HID | `RT12COL_1.00.09_260929` | `27fdfa741407da90def1a1124f8f551503d519d8ef730d30e61fa195476339ef` | Docs disagree on whether installed (section 15). Contains a wrong call target (section 5.4.6). `0x190b` / `0xd094`. |
| V10 HID keyboard-primary | `RT12COL_1.00.10_260929` | `7e04ae9973341233d2dbbe06fc6eb4c228aab625b1c3687462416edbe7d21ce2` | Never flashed `[D]`. Same wrong call target. `0x15ff` / `0xd41b`. |

Embedded version sites for every RT12COL build: release at `0x1EF4, 0x7764, 0x9164`,
date at `0x1F00, 0x7770, 0x9170` `[B]`. All ten builds reproduce byte-identically
from the stock image with `whip/fwrt12col_unified.py` `[N rt12col-unified]`.
All 17 entries of `firmware/SHA256SUMS` match the files on disk `[B]`.

**Not archived**

| Family | What is known | Source |
|---|---|---|
| `RT02CR_3.12.92_260428` | DIS strings only. Whether the vendor CDN (`http://api2.qcwxkjvip.com/download/ota/<HARDWARE>/<FIRMWARE>.bin`) serves it is `[U]`; not attempted. | `[T]`, `firmware/PROVENANCE.md:39-48` |
| RT02R / RT02R12 (`RT02R_V3.1`, `RT02R12_V3.1`) | Listed in `firmware/upstream-manifest.json`: `rt02r-low-latency`, `rt02r-stock-restore`, `rt02r-recovery` (all 137,540 bytes), firmware strings such as `RT02R_3.11.00_250611`, `RT02R12_3.12.55_260513`, `RT02R12_3.12.67_260514`, `RT02R12_3.12.06_260514`. No bytes in the repo. Never examined. | `[B]` manifest read |
| `R02_V3.0` lineage | Different container: magic `78 56 34 12`, payload at `0x100`, CRC32 at `0x04`. "Do not work on RT02CR hardware." No builder or DFU support. An adapter must detect and refuse it. | `whip/fwimage.py:17-18,37-39`, `firmware/PROVENANCE.md:239-242` |

---

## 2. Platform facts common to every archived image

| Fact | Value | Tag |
|---|---|---|
| SoC | Realtek RTL8762E family, Cortex-M0+. 79 distinct ROM `bl` targets, all 79 common to the three code maps, all matching `rom_symbol_gcc.axf`. Family identification, not an exact SKU. | `[N]` |
| Load base | file `0x450` = `0x00826400`; bias `0x825FB0` | `[B]` |
| Entry | `ldr r0,[pc]; bx r0; .word 0x00826665` at file `0x450` (entry = file `0x6B4`) | `[B]` |
| Payload | plain ARM Thumb, not encrypted | `whip/fwimage.py:22-25` |
| Last 12 bytes | `e7 47 00 00 fc 15 80 08 01 01 10 23` | `[B]` |
| Setup function caller | one `bl` at file `0x9FC` in all three maps | `[N]` |

### 2.1 Container (magic `e5 c3 bd 81`)

Outer wrapper, file `0x00..0x4F`:

| Offset | Field |
|---|---|
| `0x00` | magic |
| `0x04`, `0x08` | u32 LE body length = `filesize - 0x50`, twice. `fwimage.inspect` misreads `0x04` as a CRC32; ignore `crc32_verifies` for this container. |
| `0x0C` | u32 LE sum of bytes `0x50..EOF` |
| `0x10` | firmware string, 32 bytes NUL padded (transport metadata, not identity) |
| `0x30` | hardware string, 32 bytes NUL padded |

Nested Realtek header, file `0x50..0x44F` (flash `0x826000`):

| File | Nested | Field |
|---|---|---|
| `0x50` | `+0x00` | `0c 00` in every image; meaning `[U]` |
| `0x52` | `+0x02` | u16 flags; bit 7 (`0x0080`) = `not_ready` |
| `0x54` | `+0x04` | `93 27` (image id `0x2793`, application) |
| `0x58` | `+0x08` | u32 payload length = `filesize - 0x450` |
| `0x5C` | `+0x0C` | UUID `f94c6b7e11c5eb118282f74a0c0cef5b` |
| `0x6C`, `0x70` | `+0x1C`, `+0x20` | `0x00826400` |
| `0x78` | `+0x28` | `0x00826000` |
| `0x1C4` | `+0x174` | SHA-256 of `0x450..EOF` |
| `0x228` | `+0x1D8` | `01 d1 85 0e` + a u32 that differs per build (stock `0x00845a68`, low-latency `0x0084588c`, RT12COL `0x00845a2c`); meaning `[U]`; no builder touches it |

Sources: `whip/fwbuild.py:34-44`, `whip/fwrt12col.py:25-44`, `[N container-dfu]`.

Build order (`whip/fwbuild.py:96-111`): patch payload, write SHA-256, clear
`not_ready`, recompute the body sum **last**. `fwbuild.refresh` never rewrites
`0x04`/`0x08`, so every build must stay size-preserving; `fwrt12col.patch_ota` does
rewrite them. `refresh(low_latency) == low_latency` byte-for-byte, which is the proof
that these rules reproduce upstream's independent implementation
(`tests/test_fwbuild.py:17-27`).

Vendor RT02CR stock ships with `not_ready` set and a stored SHA that is not the hash
of its payload `[B]`. It is sent with DFU init type 1; everything else, including the
RT12COL stock restore, uses type 4. What the ring's installer does with a `not_ready`
image is `[U]`.

Offset-convention trap: `fwimage.PAYLOAD_OFFSETS[MAGIC_REALTEK] = 0x50`, while
`fwbuild.PAYLOAD_START = 0x450`. `fwimage.TimerSite.offset` and
`find_optical_start_site` return offsets relative to `0x50`. Everything in
`fwbuild`, `fwidentity`, `fwoptical*`, `fwrt12col*` uses file offsets.

### 2.2 Three different "versions"

1. Wrapper string at file `0x10`. The upstream low-latency image and everything built
   from it say `RT02CR_3.12.00_251205`.
2. Embedded release + date in the payload (8 chars, NUL, 3 pad NULs, 6-char date),
   three copies. The first copy sits in the raw producer's literal pool and is
   followed by the hardware string.
3. What DIS returns: built at runtime from the embedded pieces. The 25 Hz lineage
   therefore reports **`RT02CR_3.12.07_260514`** while its container says 3.12.00.

RT12COL builders stamp both the wrapper and the three embedded copies, so each
revision has a distinct DIS version. RT02CR builders stamp neither, so original
25 Hz, V2 and both unified builds are indistinguishable by DIS and need the CD01
fingerprint (section 10). By the same record shape, a 3.12.92 image would be expected
to carry `3.12.92_` / `260428` three times `[I]`.

### 2.3 Flash and RAM layout

Measured by CD01 on `R02_CC07` while it ran V2 `[H]`
(`firmware/research/2026-09-23/bank0-descriptor/report.json`, `docs/UNIFIED_WORKFLOW_3.md:172-227`,
`docs/UNIFIED_CAPACITY_GATE.md:240-250`):

| Partition | Address | Size |
|---|---|---|
| ROM patch | `0x803000` | `0xA000` |
| Secure boot | `0x80D000` | `0x1000` |
| Upper stack | `0x80E000` | `0x18000` |
| **Application** | **`0x826000`** | **`0x24000` (144 KiB)** |
| FTL | `0x84A000..0x84E000` | 16 KiB |
| OTA temp | `0x84E000..0x872000` | 144 KiB |
| Bank1 | absent (single bank) | |

OEM INIT caps the OTA file at `0x24050` bytes. For RT12COL the application header was
read at `0x826000` and the same window used, but the partition size was not measured
on that ring. For `R02_D507` the layout is an inference from the equal hardware string
`[I]`.

Reset-copy pool at file `0x768` (`len, flash src, RAM dst` twice, then BSS `len, start`) `[B]`:

| | Stock 3.12.02 | 25 Hz lineage | RT12COL stock |
|---|---|---|---|
| RAM code | `0x8B0` from `0x846C78` (file `0x20CC8`) to `0x207C00` | `0x8B0` from `0x846A98` (file `0x20AE8`) | `0x8B0` from `0x846C38` (file `0x20C88`) |
| Initialized data | `0x4E0` from file `0x21578` to `0x2084B0` | `0x4E4` from file `0x21398` | `0x50C` from file `0x21538` |
| BSS | `0x5DA4` at `0x208990` (ends `0x20E734`) | `0x5D80` at `0x208994` (ends `0x20E714`) | `0x5E1C` at `0x2089BC` (ends `0x20E7D8`) |
| Boot overlay descriptor (file) | `0x21578` | `0x21398` | `0x21538` |
| Overlay `code_load` / exec RAM | `0x847A08` / `0x20E734` | `0x84782C` / `0x20E714` | `0x8479F4` / `0x20E7D8` |

The **last `0xC8` (200) file bytes are a boot-only overlay** (signature string
`BootOnce`) in all three maps: exactly one 36-byte descriptor has lengths
`0xC8, 0, 0` and `code_load + 0xC8 - 0x825FB0 == len(file)` `[B]`. Only stock's
overlay was executed/identified in the docs; the other two are the same structure
`[I]`. The image tail is never spare space, and a size-changing build would
invalidate the descriptor's absolute pointers.

Capacity margin to 144 KiB: stock 9,520 bytes, 25 Hz lineage 9,996, RT12COL 9,540
(arithmetic). This is a configured limit, not approved expansion. Approved reclaimed
flash anywhere: zero. Data heap on V2: 264 bytes free, 104 minimum-ever `[H]`; no
owned RAM exists for new state (`docs/UNIFIED_RESOURCE_BUDGET.md:464-474`,
`docs/UNIFIED_RAM_OWNERSHIP.md`).

Recovery: no non-BLE recovery route is known or authorised for `RT02CR_V3.1`. Every
stock archive is an application OTA restore only and cannot recover a ring whose
application stops advertising (`firmware/PROVENANCE.md:25-29`,
`docs/UNIFIED_VENDOR_RECOVERY_LEADS.md`).

---

## 3. Cross-family correspondence table

Three code maps: **stock** = `rt02cr-stock-3.12.02.bin`; **25 Hz** =
`rt02cr-25hz.bin` (same offsets in low-latency, 33 Hz, and V1/V2 outside their patch
sites); **RT12** = `rt12col-stock-1.00.00.bin` (same offsets in V1..V10 outside
patch sites). Source: the binary-portability note, cross-checked against the
rt02cr-map, rt12col-hid, acquisition and unified-research notes; rows marked `[B]`
were re-checked here.

The three images are one codebase: 92.5 to 93.6% of instruction tokens align between
any pair. **Offset deltas are piecewise, not constant** (25 Hz to stock ranges over
`+0x0, +0x48, +0x52, +0x58, +0xC4, +0x198, +0x1A4, +0x1E8, +0x224, +0x248`; RT12 to
25 Hz ranges from `-0x160` to `+0x1A0`). Never derive a site by adding a constant.

### 3.1 Code sites

| Site | Stock 3.12.02 | 25 Hz lineage | RT12COL 1.00.00 | Notes |
|---|---|---|---|---|
| Service setup function | `0x76B8` | `0x7490` | `0x74AC` | 52-byte masked signature, 1 match each `[B]` anchor `10 b5 05 20` |
| `server_init(5)` call | `0x76BC -> 0x1580A` | `0x7494 -> 0x15666` | `0x74B0 -> 0x15786` | five slots, no sixth |
| Shared service-add wrapper | `0x15824` | `0x15680` | `0x157A0` | |
| UART add call -> fn; database | `0x76C2 -> 0x7B40`; `0x1F25C` | `0x749A -> 0x791C`; `0x1F074` | **`0x74B6`** `-> 0x793C`; `0x1F208` | `[B]` row 0 points at UUID `6e40fff0-...` |
| DFU add call -> fn; database | `0x76CE -> 0x7A2A`; `0x1F198` | `0x74A6 -> 0x7806`; `0x1EFB0` | `0x74C2 -> 0x7826`; `0x1F144` | `[B]` UUID `de5bf728-...` |
| DIS add call -> fn; database | `0x76D6 -> 0x7918`; `0x1F080` | `0x74AE -> 0x76EA`; `0x1EE98` | `0x74CA -> 0x770A`; `0x1F02C` | `[B]` row 0 `02 08 00 28 0a 18` |
| **FEE7 add call** -> fn; database | `0x76DE -> 0x7D5E`; `0x1F310` | **`0x74B6`** `-> 0x7B3A`; `0x1F128` | `0x74D2 -> 0x7B5A`; `0x1F2BC` | `[B]` row 0 `02 08 00 28 e7 fe`; 252-byte DB identical in all |
| HID add call -> fn; table | `0x76E6 -> 0x1445C`; `0x1FF70` | `0x74BE -> 0x142B8`; `0x1FD94` | `0x74DA -> 0x14160`; `0x1FF34` | `[B]` row 0 `02 08 00 28 12 18` |
| Common GATT app callback | `0x6F28` | `0x6D00` | `0x6D1C` | two literal roots: `0x7788, 0x77AC` / `0x755C, 0x7580` / `0x757C, 0x75A0` |
| FEE7 callback table; callbacks | `0x1F40C`; `0x7BF6, 0x7CA0, 0x7D0E` | `0x1F224`; `0x79D2, 0x7A7C, 0x7AEA` | `0x1F3B8`; `0x79F2, 0x7A9C, 0x7B0A` | only literal into the DB: `0x7DC0` / `0x7B9C` / `0x7BBC` (= cb table + 4) |
| FEE7 advertising stores; length sites | `0x749C..`; `0x74E6, 0x75FE` | `0x7274..`; `0x72BE, 0x73D6` | `0x7290..`; `0x72DA, 0x73F2` | byte match only outside stock |
| UART write callback; legacy gate | `0x7ACE`; `0x5C22` | `0x78AA`; `0x59D8` | `0x78CA`; `0x5A16` | gate caller BL `0x7B0A` / `0x78E6` / `0x7906` |
| Fast UART dispatcher | `0x5882` | `0x564A` | `0x5686` | |
| Receive prelude; state getter; policy helper | `0x8112`; `0x96E0`; `0x948A` | `0x7EEE`; `0x94CC`; `0x9276` | `0x7F0E`; `0x94F0`; `0x929A` | runs before every command except `0x43`, `0x48` |
| Queued dispatcher; `cmp r1,#0xa1` -> A1 call | `0x657C`; `0x65DC -> 0x6688` | `0x6334`; `0x6394 -> 0x6440` | `0x6370`; `0x63D0 -> 0x647C` | |
| 3B dispatch pair `cmp r1,#0x3b; beq`; handler | `0x658A`; `0x5E8E` | `0x6342`; `0x5C44` | `0x637E`; `0x5C82` | `[B]` 16-byte signature, 1 match each |
| CD handler | `0x4C36` | `0x4B16` | `0x4B42` | `[B]` signature `cd 21 6a 46 11 70` at handler+12 |
| Packet checksum; UART notify enqueue | `0x3FE8`; `0x7E30` | `0x3EEC`; `0x7C0C` | `0x3EF4`; `0x7C2C` | |
| **A1 handler** | `0x2104..0x2348` | `0x20BC..0x22F6` | `0x20AC..0x22F0` | 66-byte entry signature, 1 match each |
| Charging gate | `0x2DAE` | `0x2D4E` | `0x2D4A` | |
| A1 arms 01 / 02 / 03 | `0x2166 / 0x21D8 / 0x2340` | `0x211E / 0x2190 / 0x22EE` | `0x210E / 0x2180 / 0x22E8` | |
| **A1 04 arm**; state layout | `0x2220`; B | `0x21D6`; A | `0x21C8`; B | section 3.3 |
| A1 05 arm; stop call | `0x2238`; `0x2248` | `0x21E8`; `0x21F6` | `0x21E0`; `0x21F0` | |
| A1 arms 06 / 07 / 08 | `0x224E / 0x22AA / 0x22EA` | `0x21FC / 0x2258 / 0x2298` | `0x21F6 / 0x2252 / 0x2292` | |
| **Raw timer immediate (A1 04 path)** | `0x229A` = `0x7D` | `0x2248` = `0x04` | `0x2242` = `0x7D` | `[B]`; second look-alike (arm 07) at `0x22B8` / `0x2266` / `0x2260`, always 125 |
| One-shot producer call (handler tail) | `0x2342` | `0x22F0` | `0x22EA` | |
| Raw producer (timer callback) | `0x1E4A` | `0x1DFE` | `0x1DEE` | first 22 bytes identical `[B]` |
| Accelerometer (`A1 03`) notify call | `0x1F7A` | `0x1F32` | `0x1F22` | kept |
| Other producer notify calls (subtypes 1, 2, 5) | `0x1EA4, 0x1EFE, 0x1FBC` | `0x1E58, 0x1EB2, 0x1F74` (already `00bf 00bf`) | `0x1E48, 0x1EA2, 0x1F64` | |
| Mode-4 tail calling a `bx lr` stub; epilogue | `0x2020`; `0x202A` | `0x1FD8`; `0x1FE2` | `0x1FC8`; `0x1FD2` | RT12 lease hook site |
| Raw-mode accessor; DLPS veto | `0x1E42`; `0xA762` | `0x1DF6`; `0xA54E` | `0x1DE6`; `0xA572` | mode 4 vetoes deep sleep |
| Timer create/restart; stop+delete wrappers | `0x3E04`; `0x3E30` | `0x3D0C`; `0x3D38` | `0x3D14`; `0x3D40` | token-identical |
| UART queue retry limits | `0x7E84, 0x7E8C, 0x7EDA, 0x7EDE` = `0x14` | `0x7C60, 0x7C68, 0x7CB6, 0x7CBA` = `0x02` | `0x7C80, 0x7C88, 0x7CD6, 0x7CDA` = `0x14` | `[B]` |
| Connection-parameter call | `0x9694` (BL) | `0x9480` (`00bf 00bf`) | `0x94A4` (BL to `0x15D44`) | `[B]` |
| Maintenance timer literal; function | `0x12874` = 60000; `0x124EE` | `0x126D0` = 600000; `0x12356` | `0x1257C` = 60000; `0x121F6` | `[B]` |
| Disconnect handler; hook BL; cleanup fn | `0x6B06`; `0x6B3A`; `0x726A` | `0x68EA`; `0x691E`; `0x7042` | `0x68FA`; `0x692E`; `0x705E` | cleanup has one caller |
| **DFU reassembly timer function; immediate (never patch)** | `0x80EE`; **`0x80F8`** | `0x7ECA`; **`0x7ED4`** | `0x7EEA`; **`0x7EF4`** | `[B]`; BL after it targets ROM `0x13694` |
| DFU write callback; reassembly fn | `0x79B6`; `0x823E` | `0x7792`; `0x801A` | `0x77B2`; `0x803A` | call-graph route to the timer |
| Post `disable(bits)`; post `enable(bits)` to hub | `0xDCEA`; `0xDD04` | `0xDC82`; `0xDC9C` | `0xDB18`; `0xDB32` | hub message `{3, 2 or 1, bits}` |
| `sensor_enable` (hub side); its sole caller | `0xF824`; `0xDD78` | `0xF68C`; `0xDD10` | `0xF5EA`; `0xDBA6` | entry signature differs (one extra `subs`) |
| Raw optical arm; `ldr` halfword; return tail; `pop` | `0xF89C`; `0xF8AA` = `4c48`; `0xF872`; `0xF878` | `0xF702`; `0xF710` = `5148`; `0xF6D8`; `0xF6DE` | `0xF662`; `0xF670` = `4a48`; `0xF638`; `0xF63E` | portable anchor is the mid-function arm |
| `sensor_disable` (hub side) | `0xF8DA` | `0xF740` | `0xF6B6` | |
| Indicator cancel (first callee of enable) | `0x3CAC` | `0x3CA8` | `0x3CB0` | |
| VC30F full stop (RESET then STOP) | `0x10EAA` | `0x10D12` | `0x10CD4` | |
| VC30F control (reg `0x7B`); RUN immediate; write wrapper | `0x12496`; `0x124B2`; `0xEE12` | `0x122FE`; `0x1231A`; `0xECE2` | `0x1219E`; `0x121BA`; `0xEBAE` | 48-byte signature, 11 callers each |
| Optical library string `core30fx_v0.23` | `0x1F838` | `0x1F65C` | `0x1F7FC` | `[B]` |
| STK8321 active config (28 B); init (80 B) | `0xBF34`; `0xBF50` | `0xBEDC`; `0xBEF8` | `0xBF14`; `0xBF30` | byte-identical; dead only on a `0x44` board |
| STK `RANGESEL` write `(0x0F, 0x05)` | `0xBF62` | `0xBF0A` | `0xBF42` | |
| Chip-ID selector `cmp #0x23`; reset-path selector | `0xBFF8`; `0xC214` | `0xBFA0`; `0xC1BC` | `0xBFD8`; `0xC1F4` | branch bytes `21d0 / 24d0 / 3fd0` |
| LIS2DW12 config block (56 B); `CTRL1` write | `0xC04A`; `0xC06A` | `0xBFF2`; `0xC012` | `0xC02A`; `0xC04A` | byte-identical |
| `0x48`-sensor branch (104 B signature) | `0xC084` | `0xC02C` | `0xC064` | RT12 helper region |
| LIS2DW12 register write helper | `0xBD04` | `0xBCAC` | `0xBCE4` | I2C address `0x19` |
| Idle configuration; FIFO drain | `0xC8E0`; `0xC280` | `0xC888`; `0xC228` | `0xC8C0`; `0xC260` | |
| Accel driver state machine | `0xCAB8` | `0xCA60` | `0xCA98` | |
| **Idle-request consumer** `ldrb r0,[r4,#6]; cmp r0,#0` | **`0xCB2A`** | **`0xCAD2`** | `0xCB0A` | `[B]` exact bytes equal in all |
| Accel wake request | `0xCB5E` | `0xCB06` | `0xCB3E` | resets the Health cursor |
| Raw reader | `0xCC32` | `0xCBDA` | `0xCC12` | |
| Health (step/sleep) consumer | `0xCD60` | `0xCD08` | `[U]` | |
| 3B motion-state setter; idle inhibit; motion release | `0xD420`; `0xD4A2`; `0xC63C` | `0xD3BC`; `0xD43E`; `0xC5E4` | `0xD408`; `0xD48A`; `0xC61C` | |
| Inactivity predicate (count >= 125) | `0x1DB00` | `0x1D91C` | `0x1DA7C` | |
| HID mouse sender; Consumer press / release | `0x3E60`; `0x3F0E / 0x3F38` | `0x3D68`; `0x3E16 / 0x3E40` | `0x3D70`; `0x3E1E / 0x3E48` | bodies identical |
| HID notify wrapper (decode from the sender's BL) | `0x158EE` | `0x1574A` | `0x1586A` | `[B]` for RT12 |
| HID trajectory scheduler | `0x1265E` | `0x124C6` | `0x12366` | body differs on 25 Hz |
| HID report maps (147 B iPhone; 163 B touch) | `0x1FE38`; `0x1FECB` | `0x1FC5C`; `0x1FCEF` | `0x1FDFC`; `0x1FE8F` | byte-identical `[B]` |
| "Is connected" predicate | `0x71E6` | `0x6FBE` | `0x6FDA` | compares state byte with 2 |
| Minute dispatcher | `0x1202` | `0x1202` | `[U]` | region below `0x1234` has delta 0 |

### 3.2 RAM addresses

| Quantity | Stock 3.12.02 | 25 Hz lineage | RT12COL 1.00.00 |
|---|---|---|---|
| A1 raw-state base | `0x209CB0` | `0x209CAC` | `0x209CD4` |
| Raw mode byte | `0x209CB1` | `0x209CAC` | `0x209CD5` |
| Raw timer handle slot | `0x209CC0` | `0x209CBC` | `0x209CE4` |
| Charging flag (bit 0) | `0x209CE8` | `0x209CE4` | `[U]` |
| BLE connection-state byte (2 = connected) | `0x209E11` | `0x209E09` | `0x209E31` |
| Service-ID table (UART id first) | `0x209E1B` | `0x209E13` | `0x209E3B` |
| GATT routing selector | `0x209DF7`, `0x209DF8` | `0x209DEF` (`[0x209DEC+3]`) `[B]` | `[U]` |
| Sensor owner mask (u16) | `0x20C01C` | `0x20C018` | `0x20C040` |
| Accel driver base (chip-ID byte) | `0x20BD98` | `0x20BD94` | `0x20BDBC` |
| Accel sample-state block | `0x20BDC8` | `0x20BDC4` | `0x20BDEC` |
| Accel idle-request byte | `0x20BDCE` | `0x20BDCA` | `0x20BDF2` |
| 3B motion mode / sens / b2 | `0x20BFC4..6` | `0x20BFC0..2` | `[U]` |
| DFU timer flag; prelude activity flag | `0x20A66D`; `0x20A66C` | `0x20A665`; `0x20A664` | `0x20A68D`; `0x20A68C` |
| Operating-mode byte read by the legacy gate | `0x208C44` | `0x208C48` | `0x208C70` |
| Health control (schedule enable) byte | `0x208AAD` | `0x208AB1` | `[U]` |
| Time-set gate | `0x208C46` | `0x208C4A` | `[U]` |
| HID mouse / ID4 gate bytes | `0x20CC42 / 43` | `0x20CC32 / 33` | `0x20CC6E / 6F` |
| HID service id | `0x209E1F` | `0x209E17` | `0x209E3F` |
| Phone-OS byte (selects report map) | `0x208BF2` | `0x208BF6` | `0x208C1E` |

### 3.3 Raw-state layout differs between code generations

| | Stock 3.12.02 | 25 Hz (3.12.07) | RT12COL 1.00.00 |
|---|---|---|---|
| Layout | **B**: active at `[base+0]` = 1, mode at `[base+1]` = 4 | **A**: mode at `[base+0]` = 4, no active byte | **B** |
| A1 04 arm bytes | `5c48 <bl> 0120c002 <bl> 0420 7870 0120 3870 2fe0` | `5b48 <bl> 0120c002 <bl> 0420 2de0` | same shape as stock |
| Timer slot from the mode byte | mode address + `0x0F` | mode address + `0x10` | mode address + `0x0F` |
| A1 handler tokens | 258 / 258 identical to RT12 | 223 of 253 identical to stock | |

Stock 3.12.02 is structurally closer to RT12COL 1.00.00 than to the 3.12.07 lineage
on the A1 raw path. An adapter needs a layout discriminator and must refuse a third
form. The compact RT02CR helper blob hard-codes layout A plus seven absolute
addresses, none valid on another image.

### 3.4 Same offset, different code

| File offset | Meaning A | Meaning B |
|---|---|---|
| `0x74B6` | FEE7 add call on the 25 Hz lineage | **UART** add call on RT12COL `[B]` |
| `0x749A` | UART add call on the 25 Hz lineage (the revoked image disabled this) | |
| `0x7ED4` | DFU reassembly timer on the 25 Hz lineage | start of a UART queue-retry block on stock 3.12.02 `[B]` (`01 28 0c d0 70 78 14 28`) |
| `0x2248` | raw rate immediate on the 25 Hz lineage | A1 05 stop BL on stock 3.12.02 `[B]` (`01 f0 f2 fd`) |
| RAM `0x209CAC` | raw mode byte on the 25 Hz lineage | pending-seconds counter consumed by the minute dispatcher on stock 3.12.02 (`docs/UNIFIED_STOCK_SETTINGS.md:86`) |
| RAM `0x209CBC` | raw timer slot on the 25 Hz lineage | a different timer (commands 94/95/96) on stock 3.12.02 |

Also: stock `0x6B3A` and RT12 `0x692E` hold identical BL bytes (`00f096fb`) with
different targets. Equal bytes at a BL do not prove equal targets.

### 3.5 `rt02cr-25hz.bin` is not vendor code at five sites

It already carries the upstream low-latency patch set that the RT12COL builder
re-implements: three producer notify BLs NOP'd, four queue-retry limits `0x14 -> 0x02`,
the connection-parameter BL NOP'd, the maintenance literal 60000 -> 600000, and the
raw timer immediate `[B]`. A locator must recognise both vendor and upstream-patched
forms at these sites, or it will refuse every image of that lineage.

---

## 4. Structural signatures

Masking rule: a BL pair keeps only the opcode bits (`00f8 00d0` mask, because ROM
calls use J1/J2 != 1 and a `00f8 00f8` mask misses them); `ldr rN,[pc,#imm]` keeps
opcode and register; `b<cc>` and `b` wildcard the offset. Everything else exact.
Match counts are over `0x450..EOF` at even alignment, in stock / 25 Hz / RT12
`[N binary-portability]`.

| Site | Pattern (hex; `..` = masked) | Matches | Extra validation required |
|---|---|---|---|
| Service setup (52 B) | `10b50520 <bl> ..48 <bl> ..4c a41f 2070 ..48 <bl> 6070 ..48 <bl> a070 ..48 <bl> e070 ..48 <bl> 2071` | 1 / 1 / 1 | Classify each add call from its table's first row; never by position. |
| FEE7 database | exact `02 08 00 28 e7 fe`; 252 bytes, SHA-256 `661f30b250906d25208494dc54f911f301e31a48ad69328dee2124839b750de1` | 1 / 1 / 1 | No stored pointer to its start: the only literal points at callback table + 4. |
| A1 entry (66 B) | `f0b589b0 0026 0546 0096 0196 0296 0396 <bl> ..4f ff21 203f 0028 ..d1 6878 ..4c` then `cmp r0,#1..#8 / beq` ladder | 1 / 1 / 1 | Must agree with the `cmp r1,#0xa1; beq -> bl` route. |
| Raw timer start (14 B) | `..22 0123 d200 ..49 1038 <bl>` | 2 / 2 / 2 | Pick the one reached from arm 04's final `b`; callback literal = producer. |
| Producer entry (22 B exact) | `f0b589b000206c4620700190029003900490a1202071` | 1 / 1 / 1 | |
| Raw optical arm (16 B) | `c821 402c ..d0 0120 c002 8442 ..d1 ..48` | 1 / 1 / 1 | Return tail `2888 2043 2880 f8bd` exact within `0x80` before it. |
| VC30F control (48 B, final BL masked) | `08b500216a461170002805d0012805d0022805d0012008bd117003e05a2000e0a5201070012269467b20 <bl> 08bd` | 1 / 1 / 1 | |
| Idle request (20 B) | `f8bd a079 0028 ..d0 <bl> <bl> 0028 ..d0` | 1 / 1 / 1 | Applies only if the fitted accelerometer uses this path (a runtime fact). |
| Disconnect hook (18 B) | `1421 7976 b876 7874 <bl> 2046 ff38 1438` | 1 / 1 / 1 | The BL target must match the 28-byte cleanup signature; a masked BL hides retargeting. |
| DFU timer (16 B) | `2078 c007 ..d1 7d21 c900 e01c <bl>` | 1 / 1 / 1 | BL target is ROM `0x13694`; function is in the depth-2 caller closure of the DFU write callback. |
| CD handler | `cd 21 6a 46 11 70` at handler+12, handler starts `1f b5` | 1 in each of the 18 files | |
| Legacy gate (16 B) | `..4a 1278 012a 02d0 1029 00d1 ..e6 7047` | 1 / 1 / 1 | |
| 3B dispatch (16 B exact) | `00190179001d3b294bd015dc152935d0` (hook = +6) | 1 / 1 / 1 | The `beq` target must be `bl <handler>; b <tail>`. |
| Chip-ID selector | `232821d0442824d048283fd0ade0` | 1 / 1 / 1 (masked form: 2) | |
| STK init (80 B) / helper (28 B) | SHA-256 `06d31b32...a895ea` / `681121ff...ad6b47` | 1 / 1 / 1 | Live code on an STK8321 ring. |
| HID attribute table (756 B) | SHA-256 `2f7778f7ef7ef1655e203852aa9888cb063edf1ec24211a5a112350cf88baaf9` | 1 / 1 / 1 | |
| HID maps | SHA-256 `d38552ef...247267` (147 B), `8004d54c...6c7f7c` (163 B) | 1 / 1 / 1 | Lengths `0x93` / `0xA3` are code immediates. |
| Boot overlay descriptor | 9 words, words 6..8 = `0xC8, 0, 0`, `code_load + 0xC8` = image end | 1 / 1 / 1 `[B]` | |
| Embedded version | regex `\d\.\d\d\.\d\d_\x00{4}\d{6}` | 3 / 3 / 3 `[B]` | |

Signatures that do **not** port and why `[N]`:

- Sensor-enable *entry* (`fwoptical_unified.py:63`, `fwrt12col_unified.py:580`): 0 matches
  on two of three images because of one inserted `subs r1,#imm`.
- A1 04 arm exact forms: layout A vs B.
- `fwimage.OPTICAL_START_SIGNATURE` ends in the `ldr` displacement byte `51 48`;
  `find_optical_start_site` returns `None` on stock and RT12COL `[B]`.
- Value searches: the timer idiom `movs rN,#imm; lsls rN,rN,#3` occurs 39 / 38 / 41
  times `[B]`; bare `7d21c900` 6 / 6 / 7 times `[B]`; 60000 as an aligned word three
  times; `05 20` + BL three times in stock.
- A masked BL cannot see retargeting: the disconnect-hook pattern still matches
  RT12COL V2..V10, RT02CR V2 and the corrected compact candidate.
- Literal pools sit inside functions (the producer contains the version strings); a
  signature window must not span one.

Behaviour of vendor-form signatures on already-patched images: they refuse at every
modified site (RT02CR V1/V2 optical-off, the corrected candidate, RT12COL V1..V10),
which is the wanted behaviour for a builder that must start from vendor code.

Uniqueness was measured on three images of one codebase. It is a necessary
condition observed here, not a guarantee for an unseen image.

---

## 5. Per-family detail

### 5.1 RT02CR upstream lineage (container 3.12.00, DIS 3.12.07)

Advertises as `R02_XXXX` (name format string at file `0x7528`) `[N]`.

**A1 handler `sub_020bc`** (`dis` listing verified in the rt02cr-map note):

- Entry: `bl 0x2D4E` (charging). Charging or unknown sub-command: clear mode bytes,
  reply `A1 FF`, **timer not stopped**.
- `r7 = 0x209CAC`. Arm 04 at `0x21D6`: `disable(0xFFFF)`, `enable(0x800)`, mode 4,
  then the shared tail at `0x2244`: `strb r0,[r7]`, `movs r2,#N` at **`0x2248`**,
  `lsls r2,#3`, callback `sub_01dfe`, slot `0x209CBC`, `bl 0x3D0C`; then one
  immediate report.
- Arm 05 at `0x21E8`: `disable(0x800)`, mode 0, stop + delete the timer.
- Arm 02 at `0x2190`: `disable(0x40)` only, then the same timer stop. Leaves `0x800`.
- Arms 01 / 06 use the same `0x2244` tail, so the rate byte also sets their period.
  Arm 07 has its own period site at `0x2266` (`#125`).
- Instruction arithmetic is `N * 8`; the delivered period is `N * 10` ms `[H]`
  (50.00 / 33.33 / 25.00 Hz at N = 2 / 3 / 4). The 25% difference is unexplained.

**Optical ownership** (owner mask `0x20C018`):

- `sensor_enable` `sub_0f68c`: cancel indicator; if the mask already has `0x40`,
  return without recording; exact argument `0x40` or `0x800` with an empty mask
  selects **mode 7** (rate `0xC8`) at `0xF702`/`0xF710` and starts the VC30F;
  `mask |= bits` at `0xF6D8`.
- `sensor_disable` `sub_0f740`: `mask &= ~bits`; mask zero -> `sub_10d12`
  (`0x7B <- 0xA5, 0x00`). If `0xA0` owners leave while others remain: stop, then
  **restart in mode 0**.
- Mask bits: `0x40`, `0x800` raw A1 only; `1` realtime HR; `0x10` HR schedule;
  `0x80` SpO2 schedule; `0x100`, `0x200`, `0x1000` other schedules; `2`, `0x20`,
  `0x400`, `0x4000` others (`docs/FIRMWARE_RESEARCH.md:551-554`).
- Schedules: minute tick `0x1202` gated by time-set `0x208C4A`; enable bits 0..4 at
  `0x208AB1` for commands `0x16`, `0x2C`, `0x36`, `0x38`, `0x3A`.

**Stale-sample (freeze) mechanism, STK8321** (driver block `0x20BD94`, state
`S = 0x20BDC4`):

- `S+1` (`0x20BDC5`) = FIFO-consumer-active flag. When it is 0, the raw reader
  `sub_0cbda` rewrites the same cached sample on every 32 ms tick: packet rate and
  loss look perfect while motion is absent. 57 s frozen at 25 Hz was observed `[H]`.
- The state machine `sub_0ca60` consumes a pending idle request (`S+6`,
  `0x20BDCA`) at exactly one instruction pair, **`0xCAD2`**. The wake branch itself
  sets `S+6 = 1`, so blocking only the inactivity predicate cannot keep the chip
  awake; the guard must sit at the consumer.
- Idle producers: the wake branch (`0xCA7C`) and `sub_0cd08` when the inactivity
  count reaches 125 and the idle inhibit allows it.
- Wake `sub_0cb06` and full stop both copy the producer cursor onto the Health
  cursor, dropping pending step/sleep backlog.
- The optical path is a second consumer of acceleration (`sub_0ed20`), which masked
  the freeze while the LEDs ran.

**Patch sets** (all offsets in the 137,540-byte base only):

| Build | Edits |
|---|---|
| Upstream (in every image of the lineage) | `0x2248` rate; `0x1E58`, `0x1EB2`, `0x1F74` = `00bf 00bf`; retry limits `0x7C60, 0x7C68, 0x7CB6, 0x7CBA` = `02`; `0x9480` = `00bf 00bf`; `0x126D0` = 600000 |
| One-halfword experiments (never flashed) | `0xF710`: `51 48 -> e2 e7` or `e5 e7` |
| Optical-off V1 (`f862e5bb...`, never flashed) | V2 minus the disconnect hook/wrapper; 47 payload bytes |
| **Optical-off V2** (`0d18a0fa...`), 81 payload bytes `[B]` | `0x21DC` (8): `04 20 38 70 0a f0 91 fc` (mode 4 + `bl 0xCB06`); `0x691E` (4): `bl 0xF6B4`; `0xCAD2` (4): `bl 0xF690`; `0xF68C` (2): `70 47` (enable -> `bx lr`); `0xF690` (36): idle guard (mode == 4 and BLE state == 2); `0xF6B4` (32): disconnect wrapper; `0x1231A` (2): `5a 20 -> 00 20` (RUN -> STOP). Source `whip/fwoptical.py:34-68`. |
| **Corrected compact unified** (`7e2b3e2e...`), 195 payload bytes | `0x74B6` (4): `00 f0 40 fb -> ff 20 00 bf` (FEE7 add never called); `0x1F128` (184 of 252): helper blob over the FEE7 database; `0xF68C` (6): `mov r3,lr; bl helper+0x00`; `0xCAD2` (4): `bl helper+0x24`; `0x122FE` (6): `mov r3,lr; bl helper+0x48`; `0x21DC` (8): as V2; `0x691E` (4): `bl helper+0x90`. Source `whip/fwoptical_unified.py:86-95`. |

Compact helper blob (link address `0x8450D8`, source
`firmware/unified/experiments/unified_mode_helpers.S`): `sensor_enable_gate` (+0x00),
`idle_guard` (+0x24), `chip_control` (+0x48, RUN becomes STOP when mode == 4),
`disconnect_cleanup` (+0x90). Absolute literals: `0x209CAC`, `0x209E09`, `0x829C59`
(file `0x3CA8`), `0x835645` (`0xF694`), `0x834C93` (`0xECE2`), `0x82CFF3`
(`0x7042`), `0x829CE9` (`0x3D38`). Adds no RAM, no size, no GATT object.

Both strict builders accept only `rt02cr-25hz.bin` by whole-file SHA; the 33 Hz and
50 Hz siblings are refused although every signature matches.

Known static gaps of the corrected candidate (never booted on hardware):

- FEE7 is still advertised: `0x7270..0x727E` writes `[03, 03, e7, fe]`; lengths at
  `0x72BE`, `0x73D6`. No advertising fix exists for this map.
- The setup ID slot (`0x209E16`) is not the routing selector (`0x209DEF`).
- `server_init(5)` then four registrations, with `0xFF` in the FEE7 slot: stack
  tolerance unproven.
- The `0x748E` builder signature stops at `0x74AC` and does not cover the DIS, FEE7
  or HID calls; only the whole-file pin does.
- `r7 == 0x209CAC` at `0x21DE` is a test fixture, not proven from the code.
- `A1 04` wake resets the Health cursor; `disable(0xFFFF)` still runs first.
- Mode-4 optical gating has no link-state condition; the disconnect hook is the
  only cleanup.

### 5.2 RT02CR vendor stock 3.12.02

Advertises as `COLMI R02_%02X%02X` (format string at file `0x7750`) `[N]`.
Nearly every offset in the `docs/UNIFIED_*.md` series belongs to this image only.

- A1 route: UART callback `0x7ACE` -> gate `0x5C22` -> dispatcher `0x5882` ->
  prelude -> enqueue `0x4CBC` (ten-entry queue, RAM `0x209D50`) -> main loop
  `0x1366` -> `0x657C` -> `0x6688` -> handler `0x2104`.
- A1 04 at `0x2220`: `disable(0xFFFF)`, `enable(0x800)`, mode 4 at `[r7,#1]`,
  flag 1 at `[r7]`, `b 0x2298`. The timer setup at `0x2298` is **shared** with a
  mask-`0x40` path, so the immediate at `0x229A` also sets one PPG raw mode's period.
- The producer `0x1E4A` sends all four notifications before its charging check
  (`0x1FC0`) and mode checks: clearing the mode byte does not silence a retained
  callback.
- Scheduled jobs: HR `0xE420` (slot `0x20C0C4`, mask `0x10`); SpO2 `0xE168`
  (`0x20C0AC`, `0x80`); owner `0x200` `0xE8C2`; owner `0x100` `0xEA58`; owner
  `0x1000` `0xECBE`; realtime `69`/`6A` handler `0x52A0`; opcode `0x1E` handler
  `0x4E4A` (mask `0x4000`). Control bits at `0x208AAD`, interval `0x208AAC`, mode
  `0x208C44`, time-set `0x208C46`.
- Blocking only the optical start lets scheduled callbacks pass PRNG-generated
  values (generator `0x081C`) to the aggregation boundary. Emulated; persistence
  unproven (`docs/UNIFIED_HEALTH_LIFECYCLE.md:169-183`).
- Owner `0x800` does not stop a later SpO2 request (`0x80`) restarting optics.
  `0x10EAA` ignores both write results: mask zero is not proof the emitters are off.
- Driver: FIFO drain `0xC280` masks the overflow bit (`0xC36C`) and a failed burst
  read still publishes (`0xC39E`); status and burst reads use separate mutex scopes.
  Raw reads do not consume the Health cursor; a full lap of 82 frames aliases to
  empty.
- Health consumer `0xCD60` feeds every pending frame to `0x1D9D8`; the `#12`/`#25`
  at `0xCF8A`/`0xCF8E` are a step-confirmation threshold, not a sample rate.
- FEE7 retirement (emulator only, never flashed): setup ID slot `0x209E1E` is not the
  selector (`0x209DF7`/`0x209DF8`); two callback roots (`0x7788`, `0x77AC`);
  advertising needs 13 two-byte edits (`whip/fwwechat_advertising.py:21-29`),
  including **both** length sites `0x74E6` and `0x75FE`, and the manufacturer
  element's own `FE E7` must survive. Gross FEE7 footprint 790 bytes; approved
  reclaim zero.
- Never reclaim: raw reader `0xCC32..0xCCEE`; data island `0x1F42..0x1F70` (holds the
  identity strings); literal pool `0x238C..0x23A4`; `0x2348..0x238C`; indicator
  neighbours (`0x3CA8`, `0x3DE8..0x3E04`); timer wrappers; optical post wrappers; the
  STK driver; the `lis3dh` path at `0xD2DC` (live). Full preserved list:
  `whip/fwretirement.py:34-39`.
- `whip/fwcommands.py` is a stock-3.12.02-only dispatch walker (hash pinned).
- The stock-based C architecture needs at least 10,798 of 9,520 bytes plus 1,244
  bytes of RAM, has six open release gates and never produced an ELF.
  `whip/fwunified.py:111-113` `build()` raises unconditionally.

### 5.3 RT02CR 3.12.92 (`COLMI R02_D507`)

Everything is `[U]`: image, size, container string, flags, init type, code map, RAM
map, lineage (3.12.02-like or 3.12.00/07-like), which accelerometer is fitted,
whether `CD 01` exists and behaves as in the known builds, which unsolicited
notifications it emits, connection interval, and whether the low-latency image is
compatible. The `COLMI R02_` name prefix is consistent with a vendor-stock-style
build `[I]`.

What the current tools do with it `[N]`:

- iOS: routed to family `rt02cr`, but `isKnownInstalledVersion` knows only 3.12.02
  and 3.12.07, so the catalog is empty and mode is `.unknown`. No CD01 traffic.
  Correct refusal.
- Python flashing: **every RT02CR image passes the gates for this ring.** The
  hardware string is the only ring-specific check, and the low-latency manifest entry
  matches through the `RT02CR_3.12.` prefix. Nothing consults `detect_mode`.
- Every RT02CR read tool refuses it (firmware gate, `is_expected_ring` requires the
  name to end `R02_CC07`, pinned fingerprints).
- Both strict builders and `fwidentity` refuse any 3.12.92 image at the size or SHA
  gate. That is the correct behaviour.

Offline acceptance checks for an acquired dump (all structural): container fields of
section 2.1; entry vector; `3.12.92_` / `260428` exactly three times next to
`RT02CR_V3.1`; CD handler, dispatcher, prelude and DFU-timer signatures exactly
once; ROM targets resolve; boot overlay descriptor exactly once. Any miss is a
refusal. The staged acquisition plan (passive observation, battery command, one
self-validating header read, addressing proof, then two independent full reads) is
in the acquisition note, section 7.

### 5.4 RT12COL

#### 5.4.1 Stock acquisition

The vendor CDN returned no RT12COL image. Stock was read from `COLMI R02_DE07` over
`CD 01` on 2026-09-27: partition `0x826000`, header `0x400` read twice, payload
136,892 bytes, header re-read. Five sessions, 20 min 53 s, 20,535 requests; the
successful pass was 10,000 requests in 339.6 s (29.5/s, batch 8) `[H]`. Failures:
unbatched 1.62/s; two aborts on unsolicited `0x73` subtype `0x0C`; one on the stale
header SHA. Sessions 3+4 and session 5 give the same payload SHA-256
`ffb4cfe62eb34bb32a6a36bd31ff88e3937d155352f0336d84745c1937b08da5` `[N acquisition]`.
Raw partition SHA-256 `234718fd22419f96de0f6789a5ed60eb0630205407171871c68e107b494574b7`;
the file is at `data/rt12col-stock-acquisition-20260927-05/rt12col-installed-partition.bin`
(gitignored, this machine only) `[B]`. The installed header's SHA field was stale, so
`fwrt12col.reconstruct_stock_ota` required the second independent read, then
normalised the SHA and synthesised the `0x50` wrapper. Whether the reconstructed
stock container was ever flashed back is not stated in any file read.

#### 5.4.2 Stock anchors (`whip/fwrt12col_unified.py`)

| Constant | Offset | Stock bytes | Meaning |
|---|---|---|---|
| `SUPPRESSED_NOTIFY_CALLS` | `0x1E48, 0x1EA2, 0x1F64` | `bl 0x7C2C` | notifies for A1 subtypes 1, 2, 5 |
| `RAW_LEASE_BODY` | `0x1FC8` (10) | `ff21 f531 6420 <bl 0x14604>` | mode-4 tail; target is a `bx lr` stub |
| `RAW_START_GATE` | `0x21C8` (22) | `5c48 <bl 0xDB18> 0120 c002 <bl 0xDB32> 0420 7870 0120 3870` | A1 04 |
| `RAW_STOP_CALL` | `0x21F0` | `bl 0x3D40` | reached by A1 05 and A1 02 |
| `RAW_TIMER_IMMEDIATE` | `0x2242` | `7d` | |
| `RAW_START_ONESHOT_CALL` | `0x22EA` | `bl 0x1DEE` | |
| `DISCONNECT_HOOK` | `0x692E` | `bl 0x705E` | |
| `QUEUE_RETRY_LIMITS` | `0x7C80, 0x7C88, 0x7CD6, 0x7CDA` | `14` | |
| `CONNECTION_PARAMETER_CALL` | `0x94A4` | `bl 0x15D44` | |
| `MAINTENANCE_TIMER_LITERAL` | `0x1257C` | 60000 | |
| `RAW_OPTICAL_ARM` | `0xF670` | `4a48` | |
| `LIS2DW12_OTHER_SENSOR_BRANCH` | `0xBFE2` | `3fd0` | `beq 0xC064` (id `0x48`) |
| `LIS2DW12_ACTIVE_ODR` | `0xC04A` (8) | `3221 2020 <bl>` | `CTRL1 = 0x32` |
| helper region | `0xC064..0xC141` | `0x48`-branch code | dead on a `0x44` board; `0xC142` shared return |
| HID hook / bridge / wheel helper | `0x637E` / `0xBF30` (80) / `0xBF14` (28) | | STK init spans, dead on a `0x44` board |
| DFU timer (protected) | `0x7EF4..0x7EF5` | `7d 21` | `fwrt12col.py:37-38` |

The builder is an exact-SHA byte patcher: 21 fixed-offset "signatures" `[B]`, a closed
change allowlist, a pinned output digest per revision, required `--revision`,
existing outputs refused. `unified.build()` defaults to the revoked V4.

#### 5.4.3 Revisions

Common map (all): the three notify NOPs; `0x2242` `7d -> 04`; retry limits `14 -> 02`;
`0x94A4` NOP; maintenance 60000 -> 600000; `0xF670` `4a48 -> e2e7` (record the mask,
no optical start); embedded version and date. V1..V3 also change `0x21CE`
(`0120c002 -> 402000bf`: owner `0x800` becomes the exclusive owner `0x40`); V4 and
later drop that edit.

| Rev | Adds | Gesture sensor config | Differing payload bytes | Physical result |
|---|---|---|---|---|
| V1 | nothing beyond the common map; no lease, no disconnect cleanup, no start gate | stock (`CTRL1 0x32`, 25 Hz LP3) | 38 | 25.002/s, **17.46% consecutive duplicates** `[H]`. Rollback target for V4/V5. |
| V2 | ODR/start/stop/disconnect helpers at `0xC064..`; `0x21F0`, `0x22EA`, `0x692E` retargeted | `CTRL1 0x62` | 159 | never deployed |
| V3 | lease tick at `0x1FC8`; 192-byte helper | `CTRL6 0x10`, `CTRL1 0x62` (LP3, not the intended LP2) | 245 | revoked off-ring |
| V4-LP2 / V5-LP1 | start gate at `0x21C8`; 220-byte helper with `raw_first_entry`; lease 250 callbacks | `CTRL1 0x61` / `0x60` (200 Hz) | 289 | 49.4% / 49.0% paired duplicates `[H]`; revoked |
| **V6** | 212-byte helper; Gesture writes `WAKE_UP_THS 0x34 = 0x01` (SLEEP_ON cleared) before `CTRL6 0x25 = 0x10`, `CTRL1 0x20 = 0x61`; every exit restores `0x20 = 0x32`, `0x25 = 0x50`, `0x34 = 0x41` | 200 Hz LP2 | 288 | **0/249 duplicates at 25.0004 Hz; 0 duplicates at 7.09 g; 501/501 distinct across two renewals** `[H]` |
| V7 | one helper byte `0xC094` `0x61 -> 0x51` | 100 Hz LP2 | 288 | fresh (751 packets, 0 duplicates); snap events 4/10 and 5/10 vs V6's 12/15 `[H]` |
| V8 | hook `0x637E`; 80-byte bridge at `0xBF30`; selector edges `0xBFDA`, `0xC21A` NOP'd | as V6 | 372 | no flash record |
| V9 | wheel helper `0xBF14`; 82-byte sender at `0x3E1E`; two 81-byte ID4 maps (`0x1FE3E`, `0x1FEE1`); release retargets `0x12256, 0x122DA, 0x12454` | as V6 | 597 | see section 15 |
| V10 | full maps replaced at `0x1FDFC` (147) and `0x1FE8F` (163), keyboard first | as V6 | 761 | never flashed |

V6 helper layout: config `0xC064`, start `0xC072`, gesture config `0xC082`, restore
`0xC09E`, disconnect `0xC0EA`, lease tick `0xC102`, first entry `0xC11A`, literal
`0x209CD4` at `0xC134`. Start gate at `0x21C8`: active == 1 and mode == 4 -> zero
the lease byte and return (lease-only renewal); otherwise `bl raw_first_entry` and
continue to the stock timer create.

V6 was **not** tested for LED state, physical register restore, Health restart,
steps/sleep or OTA rollback (`deployment.json`: `led_state_tested=false`,
`exit_restore_tested=false`, `health_continuity_tested=false`).

#### 5.4.4 Undocumented findings in V4..V10 (static; physical effect unmeasured)

1. **First-entry owner release uses the wrong mask.** Stock A1 04 loads `0x0000FFFF`
   (literal at `0x233C`) and calls owner-release `0xDB18`. `raw_first_entry` loads
   `0x209CD4 + 0x20 = 0x209CF4` and calls the same function `[B]`. The dispatcher
   truncates with `uxth`, so the effective mask is `0x9CF4` and owner bits `0x630B`
   (`0x1, 0x2, 0x8, 0x100, 0x200, 0x2000, 0x4000`) are no longer cleared on Gesture
   entry. No test asserts the argument. V1..V3 keep the stock literal.
2. **The lease byte `RAW_STATE+4` is a stock 0..120 counter** in the non-mode-4
   callback path; separated from Gesture only by mode.
3. `A1 02` also reaches the patched `0x21F0`, so every `A1 02` on V3+ runs the full
   restore (real I2C writes).

#### 5.4.5 HID (A2) contract

Envelope: 16-byte UART packet, byte 0 `0xA2`, byte 1 action. Not authenticated and
not Gesture-gated in firmware; gating is app-side. Stock has no `0xA2` in its
dispatcher compare chain.

| Action | V8 | V9 / V10 |
|---|---|---|
| `0x00..0x03` | mouse drag up / down / left / right (scheduler, transport 1) | same |
| `0x04..0x08` | consumed | wheel +5..+1 |
| `0x09` | consumed | no mouse report |
| `0x0A..0x0E` | consumed | wheel -1..-5 |
| `0x20..0x29` | Consumer bits 0..9 | ID4 Consumer bits 0..9 |
| `0x2A..0x37` | Consumer bits 10..23 | no press |
| `0xA0..0xD2` | consumed | `0x80` OR-ed with a USB keycode in `0x20..0x52`: one Keyboard-Array press, then release |
| other | consumed, no HID call | no press |

V9/V10 attempt an all-zero ID4 release for **every** action >= 4, including `0x09`
and unknown codes (the bridge always calls the release entry), contrary to the docs.

Stock HID anatomy (RT12COL offsets): mouse sender `0x3D70` (6-byte report, attribute
index 4, gate `0x20CC6E`); Consumer press `0x3E1E` / release `0x3E48` (3 bytes,
index `0x18`, gate `0x20CC6F`); all five stock senders call the notify wrapper
**`0x1586A`**; trajectory scheduler `0x12366`; native Play/Pause and Volume-Down
press sites `0x12252, 0x122D6, 0x12450`. Report maps: iPhone 147 B = Mouse ID1 (66)
+ Consumer ID4 (81); touch 163 B = Digitizer ID1 (82) + Consumer ID4 (81), selected
when the phone-OS byte is 2. HID attribute table: 27 rows x 28 bytes, no pointers.

The same HID service, report maps, attribute table and sender bodies are present
byte-identically in RT02CR stock 3.12.02 and the 25/33/50 Hz and V2 images `[N]`.

#### 5.4.6 Defect in V9 and V10: wrong send target

The replacement ID4 sender's BL at file `0x3E68` is `0d f0 5f fe`, which decodes to
**`0x11B2A`** (`HID_REPORT_SEND`, `whip/fwrt12col_unified.py:389`) `[B]`. Every stock
HID sender calls `0x1586A` `[B]`. `0x11B2A` is mid-function inside the routine
entered at `0x11A92` (`push {r0-r7,lr}; sub sp,#0xc`), an I2C-slave-`0x33` routine
with a larger stack frame `[B]`. So whenever the ID4 gate byte is non-zero, control
does not return cleanly to the sender. Reached by every A2 action >= 4 and the three
native media paths; mouse drags `0x00..0x03` and V8 are unaffected. The correct
bytes would be `11 f0 ff fc`, which changes both pinned hashes and fingerprints.
`tests/test_rt12_hid_v9.py:238-240` compares the BL against the same constant, so
the 19 HID tests pass. No repo document attributes a physical symptom to this.

**Adapter rule:** derive the notify wrapper by decoding the BL inside the located
stock Consumer sender and assert all five senders agree. Never pin it.

---

## 6. Sensors and registers

The accelerometer driver is the **same multi-sensor code in all three maps** (3,760
bytes, 1,683 of 1,687 tokens identical). RT02CR images contain the complete
LIS2DW12 path; the RT12COL image contains the complete STK8321 init. Which sensor a
ring has is a runtime fact: the chip-ID byte at the driver base. Compares seen:
`0x11`, `0x28`, `0x23`, `0x44`, `0x48`, `0x33`, `0x15`. All three images also carry
the `core30fx_v0.23` string; the image does not prove which optical part is fitted.

| Part | Ring | Bus | Facts |
|---|---|---|---|
| STK8321 accelerometer | `R02_CC07` (observed chip ID `0x23` `[D]`) | I2C0 slave `0x1F`, INT P2_6 | Init: `0x14 = 0xB6` (soft reset), `0x0F = 0x05` (+/-4 g), `0x5E = 0xC0`, `0x34 = 0x04`, `0x20 = 0x05`, `0x1A = 0x02`, `0x17 = 0x40`, `0x3D = 0x20` (watermark 32), then active config `0x11 = 0x74`, `0x10 = 0x0F`, `0x3E = 0xC8`. Idle: `0x1A = 0`, registers `0x0F..0x11` go `05 0F 74 -> 05 0A 7C` `[H]`. FIFO status `0x0C`, data `0x3F`, <= 32 frames. Ring buffer 492 bytes = 82 six-byte samples. Decode: signed 16-bit big-endian, 8005 counts/g; packet axis order Y, Z, X (`w0,w1,w2`); model input `(w2, w0, w1)`. |
| LIS2DW12 accelerometer | `COLMI R02_DE07` (WHO_AM_I `0x44` asserted `[D]`; no archived raw read found) | I2C address `0x19` | Stock init: `CTRL6 0x25 = 0x10`, `CTRL7 0x3F = 0x00`, `CTRL6 = 0x50` (+/-4 g), `FIFO_CTRL 0x2E = 0xDF`, `CTRL1 0x20 = 0x32` (25 Hz, LP3), `0x23 = 0`, `0x22 = 0`. Activity: `WAKE_UP_DUR 0x35 = 0x40`, `WAKE_UP_THS 0x34 = 0x41` (SLEEP_ON), `CTRL7 = 0x20`. A second `CTRL1 = 0x62` write at `0xC9E2`. `CTRL1` low two bits are LP mode 1..4, so `0x32` and `0x62` are both LP3. Packet values are multiples of 4 (14-bit left-aligned). Model axes `[source0, source2, -source1]`. |
| VC30F optical (`core30fx_v0.23`) | `R02_CC07` | I2C0 slave `0x33`, INT P4_1, chip ID `0x25`/`0x27` | Control register `0x7B`: `0x5A` RUN, `0x00` STOP, `0xA5` RESET. Mode 7 = raw (LED currents `0x7F`, `0x7F`, slot 2 `0x0B`). |

Root causes of stale samples differ by sensor: on the STK8321 it is the driver-level
idle request (fix: guard at the consumer instruction, or the host `3B` hold); on the
LIS2DW12 it is on-chip inactivity (`SLEEP_ON` in `WAKE_UP_THS`; fix: V6). The
idle-request code is present and identical in RT12COL, but whether it contributes
there is not shown by the binary comparison.

A constant 25 Hz packet rate with 0% loss is compatible with frozen data. Freshness
must be tested on distinct XYZ, not rate.

---

## 7. Protocol commands and side effects

Transport: nRF-UART service `6e40fff0-b5a3-f393-e0a9-e50e24dcca9e`, write
`6e400002-...`, notify `6e400003-...`. 16-byte packets: command, up to 14 sub-data
bytes, checksum = sum of the first 15 bytes mod 256 (`whip/protocol.py`).

**Every command except `0x43` and `0x48` runs a stateful receive prelude first**: it
sets an activity flag and, in connection states 2/3, restarts the DFU reassembly
timer and calls a connection-policy helper. The legacy gate drops every command when
the operating-mode byte is 1 and requires length 16. No legacy command, including
`CD 01` and unknown opcodes, is side-effect-free. Never use an unknown command as a
capability probe.

| Command | Effect | Notes |
|---|---|---|
| `03` | battery: byte 1 percent, byte 2 charging | |
| `01` | clock; first-time set writes the time-set gate | CLAUDE.md describes the clock command as history-clearing; the app's history import before a firmware switch deliberately never sends it |
| `15`, `16`, `43` | HR history; HR settings; steps | `16 02 02 3c` clears HR-logging bit 0 only |
| `2C`, `36`, `38`, `3A` | SpO2 and three other schedules (bits 1..4) | `2c 02 02` clears bit 1 |
| `69` | `69 01 04` **starts** realtime HR; `69 06 04` disables it and stops its timer; `69 06 02` stops only the timer | |
| `6A` | legacy stop probes; not established as effective | |
| `3B 02 01 03` / `3B 02 01 00` | volatile motion hold (mode 3) / release | wakes the accelerometer and inhibits new idle requests while connected. Mode 1 can emit host input and is not interchangeable. Needed after `A1 04` on RT12COL builds; not on RT02CR V2. |
| `50` | find-ring indicator | starts the optical chip through the indicator path |
| `73` | **unsolicited** status notifications from the ring: subtype `0x12` (motion/Health consumer), `0x03` (SpO2 aggregation), `0x0C` (device state) | aborted fixed readers twice on RT12COL and twice on RT02CR |
| `9C` | stops the raw timer slot (stock) | |
| `A1 01 / 06 / 07` | PPG raw modes; owner bit `0x40` | |
| `A1 02 / 08` | stop those; clears `0x40` only | `A1 02` after `A1 04` leaves `0x800` set |
| `A1 03` | one synchronous report | |
| **`A1 04`** | `disable(0xFFFF)`, `enable(0x800)`, mode 4, producer timer | cancels running Health sensor jobs |
| **`A1 05`** | `disable(0x800)`, mode 0, stop + delete the timer | the real stop; send `A1 05` then `A1 02` |
| `A1 FF` | reply when charging or for an unknown sub-command | mode bytes cleared, **timer not stopped** |
| `A2 <action>` | HID bridge, RT12COL V8+ only | section 5.4.5 |
| `BF` | arbitrary RAM write: address bytes 1..4 big-endian, length byte 5 capped at 8 | no destination filter |
| `CD 01 <len> <addr BE32>` | memory read, clamped to 14 bytes; reply `CD <data> 00.. <sum>` | reply carries **no address, length or request id**; correlation by ordering only; no bounds check on the address |
| `CD 02` and unlisted ops | all-zero reply | ops `0x11/12/21/22` call `bx lr` stubs in the three known builds |
| `CE 01` / `CE 02` | packet-directed I2C read / write, GPIO recovery | `CE 02 33 7B 01 00` is the diagnostic VC30F STOP; bypasses sensor ownership |

Notifications tagged `A1`: subtype `0x01` SpO2, `0x02` PPG, `0x03` accelerometer,
`0x05` undocumented.

**Unified mode contract** (what the app expects, `ios/R02Ring/Health/UnifiedMode.swift`):
`A1 04` enters Gesture; entry is accepted after >= 3 checksum-valid `A1 03` packets
with >= 2 distinct payloads within 3 s; `A1 05` then `A1 02` (plus `3B 02 01 00` on
motion-hold families) returns to Health; lease is 0 or 10 s only; a repeated
`A1 04` must be lease-only where a lease exists. RT02CR unified gets lease 0 and no
motion hold today (hard-coded), so a faulted session is never auto-healed.

**CD01 reader rules** (`whip/fwcapacity_read.py`, `whip/fwrt12col_read.py`): fixed
allowlists; one deadline per request; any foreign, late or malformed packet poisons
the session; never retry or reconnect; returned data never becomes an address. The
RT12COL reader adds FIFO-ordered batching (1..32, default 8), quarantine of
checksum-valid `0x73` subtypes `{0x0C, 0x12}` (max 64) and transcript-prefix resume
(which cannot chain from a resumed transcript). Never read OTP/key fields, MMIO or
sensor FIFO data registers.

**DFU** (`whip/dfu.py`): service `de5bf728-d711-4e47-af26-65e3012a5dc7`, notify
`...f729...`, write `...f72a...`. Frame `BC | cmd | len16 | crc16 | payload`,
CRC-16/Modbus over the payload. START `01`, INIT `02` (`type | size u32 | crc16 |
sum16` of the whole file), DATA `03` (1-based index + up to 1024 bytes; 135 chunks
for every archived image), CHECK `04`, END `05`. 240-byte BLE segments. CHECK is the
commit frame; the ring normally never answers END. **A passed CHECK proves the
transfer arrived, not that the image boots.** Status codes: 0 ok, 1 data size,
2 data content, 3 command state, 4 command format, 5 inner error, 6 low battery.
Never filter DFU/BC frames by first byte: payload bytes can start with `BF`, `CE`
or `CD`.

---

## 8. GATT services

Registration order is UART, DFU, DIS, FEE7 (WeChat, `0xFEE7`), HID (`0x1812`) in all
three maps, classified from table content `[B]`. Attribute rows are 28 bytes. UART
and DFU databases are `0xA8` bytes (6 rows), DIS and FEE7 `0xFC` (9 rows), HID 756
(27 rows; length read from RAM).

- `server_init(5)`: no declared sixth slot. A failed add stores `0xFF` and setup
  continues.
- UART, DFU, DIS must stay. The user approved retiring **FEE7 only**; HID retirement
  is not approved, and RT12COL V8..V10 depend on HID.
- FEE7 must be identified by database content (SHA `661f30b2...`), never by call
  position: position is exactly the mistake that produced the revoked image.
- Sixteen bytes after the FEE7 callback table begin the CRC-16/Modbus lookup table
  (`0000 c1c0 81c1 4001 ...`); anything placed in the retired database must not
  exceed 252 bytes.
- RT12COL V6 (the physically passed build) did not retire FEE7 at all.

---

## 9. Never patch

| What | Where | Why |
|---|---|---|
| DFU reassembly timer immediate and its function | stock `0x80F8` / 25 Hz `0x7ED4` / RT12 `0x7EF4`; unknown for 3.12.92 | lowering it can break OTA recovery; locate by signature, refuse unless exactly one hit |
| Whole DFU receive path | reviewed region `0x7E00..0x81FF` on the 25 Hz lineage only | the only recovery route is BLE DFU |
| Receive prelude, OTA completion and bounds functions | stock `0x8112`, `0x2384` (called at `0x864A`), `0x10A2` | |
| BLE service setup block, except one proven FEE7 call | section 3.1 | the revoked image's defect was here |
| Boot overlay tail, descriptor table, vector table, RAM code, initialized data | section 2.3 | absolute pointers to image end |
| Container header | `0x00..0x44F` | only the derived fields change |
| STK8321 driver on an STK8321 ring | section 3.1 | the RT12COL bridge spans are the **live** accelerometer init there |

**`fwimage.DO_NOT_PATCH` filters nothing** `[B]`. Its key is the file offset
`0x7ED4`, but `TimerSite.offset` is relative to `0x50`. `raw_motion_candidates`
returns the DFU reassembly site as a rate candidate on all three maps (38 / 39 / 41
candidates, none filtered), and `tests/test_fwimage.py:97-106` passes vacuously.
`probe/build.py` is saved only by its `period_ms == 16` filter. Stock `0x80F8` is
named only in the stock-analysis modules (`whip/fwunified.py:86,103`,
`whip/fwretirement.py:38`, `whip/fwcontinuity.py:26`) `[B]`; nothing on a generic
patch or flash path (`fwbuild.patch`, `probe/build.py --nop`) excludes it.
`fwrt12col.patch_ota` protects only the two bytes `0x7EF4..0x7EF5`.

---

## 10. Identity and post-flash fingerprints

| Scheme | Where | Coverage |
|---|---|---|
| RT02CR Python (`whip/fwidentity.py:65-89`) | 9 ranges, **26 CD01 reads, 288 bytes**: `0x21D6+20`, `0x2244+16`, `0x6918+24`, `0x7498+44` (BLE service setup), `0x7ED0+20` (read-only), `0xBF04+16`, `0xCAD0+20`, `0xF68A+80`, `0x122FE+48` | Classes `original25Hz`, `optical_off_candidate`, `unified_candidate`, `mixed_or_unknown`. Does **not** sample the helper blob at `0x1F128`. |
| RT02CR iOS `sites` | 8 ranges, 22 reads, 244 bytes (no service-setup range) | covers all 81 changed bytes of V2 |
| RT02CR iOS `unifiedSites` | 9 sites, 72 bytes, first site `0x749A` | **describes the revoked layout**; the corrected build would read as `.unknown` |
| RT12COL iOS (no Python equivalent) | V1 11 ranges / 92 bytes (misses 12 changed bytes); V6 and V7 25 ranges / 41 reads / **335** bytes; V8 **423** / 50 reads; V9 **707** / 73; V10 **855** / 84 | From V6 on the list equals every patched span and covers every changed application byte. |

All fingerprints compare CD01 replies (address = file offset + `0x825FB0`, <= 14
bytes) against the exact built image. iOS spaces requests >= 0.35 s, so V10 costs
about 29 s per connect. A fingerprint authenticates "bytes equal the bundled image";
it faithfully authenticates a wrong byte too (section 5.4.6).

The earlier fixed-plan RT02CR readers were budgeted for 22 reads; with 26, 65
fake-transport tests fail on a +4 transaction drift `[N acquisition]`, and those CLIs
would abort themselves on a real ring.

---

## 11. Flashing gates and tool defects

iOS gate order: known mode, ring in Health, re-route, descriptor in catalog with the
same SHA, install enabled, single operation owner, history import must succeed, not
charging, battery >= 40%, bundle SHA-256 and header hardware/version, then DFU.
Post-flash proof is only reconnect and re-identification; success compares mode, not
version, and there is no timeout if the ring never returns.

Python (`whip/flashing.py`) gaps `[N container-dfu]`:

- Historical (true before 2026-12-16, no longer): the revoked RT02CR image was
  **not** in `REVOKED_IMAGE_REASONS` (only RT12COL V3, V4, V5 were) and passed
  `flashing.preflight`; only iOS disabled it. **Current:** `whip/flashing.py`
  lists it in `REVOKED_IMAGE_REASONS` and `preflight` also consults the
  adapter's file and payload deny-lists (section 12). It is still pinned at
  `firmware/SHA256SUMS` line 2 `[B]` and still on disk.
- A charging ring is not refused; the ack's command byte is not matched; any END
  failure is reported as the expected reboot silence.
- Container self-consistency (`fwbuild.verify`) is never called on the flash path.
- `probe/build.py` writes with `write_bytes` and will overwrite
  `firmware/rt02cr-25hz.bin` with default `--out`; `--nop <offset>` accepts any
  file offset that looks like a `bl`.
- `firmware/fetch.sh` downloads and overwrites files under `firmware/`; do not run.
- `docs/FLASHING.md` is stale (62.5 Hz, battery >= 50%); the code is authoritative.

The iOS RT02CR catalog is per-family, not per-installed-version: whitelisting
3.12.92 alone would offer that ring stock 3.12.02 and 3.12.07-based images.

---

## 12. Revoked images

| Image | SHA-256 | Why | Where enforced |
|---|---|---|---|
| RT02CR unified V1 | `b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4` | Builder defect: the stub `ff 20 00 bf` was written at **`0x749A`** (UART add call, `-> 0x791C`) instead of `0x74B6` (FEE7 add call, `-> 0x7B3A`). UART was never registered, while FEE7 was registered over 184 bytes of helper code at `0x1F128`. It differs from the corrected build only at those two sites plus the derived sum and SHA. Transferred through DFU CHECK/END; the ring then stopped advertising. Whether that defect caused the silent radio is **not proven** (a stock disconnect/advertising-state race is the other candidate; the on-ring active image was never attested). | iOS `installEnabled: false` only. Still on disk, in the iOS bundle and in `SHA256SUMS`. Was absent from the Python deny-list; since 2026-12-16 `whip/flashing.REVOKED_IMAGE_REASONS` lists it and `preflight` also consults the adapter's file and payload deny-lists (payload `15a5bf85…205c`). |
| RT12COL V3 | `ea5b7a61041d7c64213307018a29f7dc6d803a135afd94d1f1a25178c0ab5026` | `CTRL1 0x62` is LP3, not the intended LP2; no start gate, so a repeated `A1 04` re-enters setup, timer create and the one-shot producer. | `flashing.REVOKED_IMAGE_REASONS` |
| RT12COL V4-LP2 | `21de9507955e102e846932f1d3c1b16e736a73d9d355560af8cf89cc61093d78` | 123/249 = 49.4% paired duplicate payloads on hardware | same |
| RT12COL V5-LP1 | `23267b5e25e65591349861048c24b72b5cdbc60ea2d583a58315b4cd33d38217` | 98/200 = 49.0% | same |
| Unflashed V8 draft | bytes not found | omitted the 3B call (the hook displaces both `cmp r1,#0x3b` and its `beq`) and used touch transport 2 | rejected by the bridge fingerprint `[D]` |

Not revoked but must not be flashed as-is: RT12COL V9 and V10 (section 5.4.6);
RT02CR `--no-optical` one-halfword build (superseded: freezes when the wearer is
still; not archived, so no hash is listed for it); the archived optical-off V1
(`f862e5bb…`, 47 payload bytes changed vs the 25 Hz base, superseded, never flashed;
on the adapter's `DO_NOT_FLASH`); the corrected compact candidate (never booted).

The defective builder source is not in git history; the defect is reconstructed from
the binary diff. Do not reuse the revoked filename for a corrected artifact:
`probe/validate_unified_mode.py` and one test currently fail closed because the file
at that path is the revoked image `[B]`.

---

## 13. Physically validated vs offline-only

| Item | Physically observed `[H]` | Offline only / never tested |
|---|---|---|
| RT02CR raw rates | 1.00 / 50.00 / 33.33 / 25.00 Hz and loss figures on `R02_CC07` | |
| RT02CR host workaround (`A1 04`, `3B 02 01 03`, `CE 02` STOP) | 25.00 Hz, every frame distinct, LEDs dark for 120 s; 10 min at 0.20 %/min vs 0.30 %/min | runtime figure (needs a matched 3 h run) |
| RT02CR V2 optical-off | flashed 2026-09-22; 22-read identity; `A1 04` alone 699 distinct samples / 28.0 s at 24.997 Hz; later 1503 / 1501 distinct | battery benefit; that scheduled jobs do not log generated values |
| RT02CR flash layout, heap, ROM windows | CD01 reads on `R02_CC07` running V2 | the same on any other ring |
| RT02CR unified V1 (revoked) | passed DFU CHECK/END; ring then silent | which image became active; the failure mechanism |
| RT02CR corrected compact candidate | nothing | everything: boot, advertising, services, Health, Gesture, return, rollback |
| RT02CR stock-based C design | nothing | never produced an image |
| RT02CR stock restore (init type 1) | `flashing.py:45-47` says "measured, not guessed"; no archived record found | |
| RT12COL stock acquisition | five CD01 sessions | restore of the reconstructed container |
| RT12COL V1, V4, V5, V6, V7 | DFU, reboot, identity, duplicate statistics as in section 5.4.3 | V6: LEDs, register restore, Health/steps/sleep continuity, rollback |
| RT12COL V8, V10 | nothing | all HID behaviour |
| RT12COL V9 | iOS read the V9 map after a re-pair and logged `Ignoring service with secondary keyboard usage` (per two docs) | sender behaviour; keyboard delivery |
| RT02CR 3.12.92 | DIS strings and battery `[T]` | everything else |

Offline test status on 2026-12-16 `[B]`: 13 focused files
(`test_dfu, test_flash, test_fwbuild, test_fwidentity, test_fwimage, test_fwrt12col,
test_fwrt12col_unified, test_rt12_hid_bridge, test_rt12_hid_v9, test_rt12_hid_v10,
test_fwoptical, test_fwoptical_unified, test_validate_unified_mode`): **323 passed,
1 failed, 1 skipped**. The failure is
`test_local_unified_and_rollback_artifacts_are_exact` (the on-disk artifact is the
revoked image); the skip is the helper byte-exact rebuild (Zig 0.15.2 not installed).

---

## 14. Contradictions resolved here

Each was settled by reading the binary or source directly `[B]`.

| Disagreement | Resolution |
|---|---|
| CLAUDE.md says the connection-parameter request is "stubbed at `0x9614`"; two notes put it at `0x9480`. | Different things. `0x9480` holds `00bf 00bf`, the upstream NOP of the call (vendor stock has a BL at `0x9694`, RT12COL at `0x94A4`). `0x9614` is a one-instruction `bx lr` function that also exists in vendor stock (`0x9828`) and RT12COL stock (`0x9638`), so it is not an upstream edit. That it is the connection-parameter request is CLAUDE.md's label, not verified. |
| One note found no RT12COL match for a 24-byte producer-entry signature; another says the entry is exact everywhere. | The first 22 bytes are identical in all three. Bytes 22..23 are the first half of a BL (`0c f0` vs `0b f0`); the 24-byte window cut it in half. The 22-byte form is correct. |
| Service names for startup slots 1..4 on stock and RT12COL were "by position, inferred" in two notes. | Row 0 of each registered table: UART (pointer to UUID `6e40fff0-...`), DFU (`de5bf728-...`), DIS (`0a 18`), FEE7 (`e7 fe`), HID (`12 18`), in that order in all three. Established from content. |
| RT12COL builder has "21" vs "20" signatures. | `len(_SIGNATURES) == 21`. |
| Which stock producer notify is the accelerometer frame was "unknown". | `0x1F7A`: it follows the checksum call immediately after the data island, the same instruction sequence as `0x1F32` on the 25 Hz map. Role by structural analogy. |
| The 25 Hz routing selector was "unknown" in one note and `[0x209DEC+3]` in another. | `0x6D0E: ldr r3,=0x209DEC; ldrb r5,[r3,#3]`. Stock literal `0x209DF4`, i.e. `0x209DF7`. |
| Upstream queue-retry edit locations were "unknown" in one note. | `0x7C60, 0x7C68, 0x7CB6, 0x7CBA` hold `0x02` on the 25 Hz map; stock and RT12COL hold `0x14` at their sites. |
| Where the raw RT12COL partition read is archived was "unknown" in one note. | `data/rt12col-stock-acquisition-20260927-05/` (gitignored). |
| CLAUDE.md's older section says no optical-off candidate was flashed. | Superseded by CLAUDE.md's own later sections and `firmware/PROVENANCE.md:25`: V2 was installed. |
| CLAUDE.md WeChat notes give setup ID `0x209E1E`, selectors `0x209DF7/8`, advertising builder `0x7498..0x74A8`. | Those are stock 3.12.02 addresses. On the 25 Hz map `0x7498` is inside the service setup; the equivalents are `0x209E16`, `0x209DEF`, `0x7270..0x727E`. |
| One note says no constant in `whip/` names stock's DFU site `0x80F8`; two others cite `fwunified.py` and `fwretirement.py`. | The constant exists in `whip/fwunified.py:86,103`, `whip/fwretirement.py:38` and `whip/fwcontinuity.py:26`. None is wired into a generic patch or flash guard, which is the point the first note was making. |
| Different test totals in different notes (119, 211+1 skipped, 160+1+1, 62, 19). | Different file sets. This document's own run is in section 13. |

---

## 15. Unresolved contradictions and open questions

1. **Was V9 physically installed, and was V8?** `docs/RT12COL_FIRMWARE.md:105-106`
   says both are "not yet flashed"; `docs/RING_HID_RESEARCH.md:4` says "not flashed
   or physically validated", while lines 24-31 and 68 of the same file, and CLAUDE.md,
   describe V9 as physically installed and re-paired with iOS logs. No V8 flash
   record was found. No archived capture settles it.
2. **Which firmware `COLMI R02_DE07` runs now.** V7 "as of 2026-09-28" in one doc;
   V9 implied later by others.
3. **V9/V10 sender defect vs the documented diagnosis.** The docs call the proven V9
   defect "descriptor classification, not a demonstrated sender failure". The static
   analysis shows the sender cannot return cleanly when the ID4 gate is set. Whether
   that path ever executed on a ring, and with what result, is unknown.
   `ios/IMPLEMENTATION.md:5-8` (Instagram did not register Arrow/Page commands) is
   compatible with it but proves nothing.
4. **V4..V10 first-entry release mask.** `docs/RT12COL_FIRMWARE.md:242-244` says "the
   stock ownership path runs"; the code passes `0x209CF4` where stock passes
   `0xFFFF`. Intent and physical effect unknown.
5. **STK8321 source rate.** `whip/ring_profile.py` asserts `source_odr_hz=100` and
   every-fourth-frame retention; `docs/GESTURE_SIGNAL_CONTRACT.md:86` says this
   "does not establish an exact 100 Hz source clock"; the unified docs say the
   physical FIFO frame rate is not established and warn against assuming 75 Hz or
   3:1 decimation.
6. **`imm * 8` vs `imm * 10` ms.** The delivered raw period is 25% longer than the
   instruction arithmetic at three measured points. Cause unknown.
7. **Cause of the `R02_CC07` silent radio.** The UART/FEE7 defect or the stock
   disconnect/advertising-state race; neither physically proven.
8. **RT02CR stock restore with init type 1.** Asserted as measured in a code comment;
   no record. How the ring treats a `not_ready` container with a stale SHA, and what
   the bootloader validates, are unknown. The docs note the ROM header check rejects
   `not_ready`.
9. **Unsolicited `0x73` notifications.** Triggers unknown; two RT02CR aborted
   sessions have no recorded subtype.
10. **LIS2DW12 identity.** No archived raw WHO_AM_I read for the RT12COL ring.
11. **Nested header fields** `+0x00`, `+0x04`, `+0x06`, and the per-build u32 at
    `+0x1DC`: meaning unknown.
12. **FEE7 retirement on the 25 Hz map.** Phantom advertised service, stack
    tolerance of four registrations after `server_init(5)`, and `0xFF` in the ID
    slot are all untested. The 13 advertising "before" byte pairs match at a constant
    shift on the 25 Hz and RT12COL maps, but the edits were never executed there.
13. **Which service the routing selectors represent**, and the RT12COL equivalents.
14. **Purpose of the other driver chip IDs** (`0x11`, `0x28`, `0x48`, `0x33`, `0x15`)
    and whether any candidate "dead" sensor branch has indirect references.
15. **The unmatched ~7% of tokens** between image pairs (11 to 18 spans, 2.2 to
    3.4 KiB per pair) were not read.
16. **Vendor 3.12.07 / 3.12.00**: not in the repo, so "vendor form on that lineage"
    is inferred from the other two maps.
17. **RT12COL partition size and `R02_D507` flash layout**: measured on `R02_CC07`
    only.
18. **Everything about `RT02CR_3.12.92_260428`** (section 5.3), including whether
    flashing any other RT02CR image onto that ring is survivable.
19. **Stale documentation**: CLAUDE.md's ring table and tooling list (names a
    non-existent `rt02cr-31hz.bin`, calls 33 Hz "currently flashed");
    `docs/UNIFIED_MODE_V1.md:53-62` and `firmware/PROVENANCE.md:54-62` attribute the
    revoked hash to a builder that now emits `7e2b3e2e...`; `firmware/PROVENANCE.md:16`
    says no RT12COL revision has an app install route while the app catalog enables
    V8 and V10; `docs/RT12COL_FIRMWARE.md` lists five or six revisions where ten are
    pinned; `docs/FLASHING.md` figures.

---

## 16. Sources

Repo files read or executed for this document: `whip/protocol.py`,
`whip/flashing.py`, `whip/fwimage.py`, `whip/fwbuild.py`, `whip/dfu.py`,
`whip/ring_profile.py`, `whip/fwrt12col_unified.py` (imported), `firmware/SHA256SUMS`,
`firmware/PROVENANCE.md`, `firmware/upstream-manifest.json`,
`docs/RING_HID_RESEARCH.md`, `docs/RT12COL_FIRMWARE.md`,
`docs/GESTURE_SIGNAL_CONTRACT.md`, `docs/UNIFIED_STOCK_SETTINGS.md`,
`ios/IMPLEMENTATION.md`, CLAUDE.md, and all 18 `firmware/*.bin` (the revoked image
was hashed only, never disassembled, copied or emitted).

Primary sources behind the notes: `whip/fwoptical.py`, `whip/fwoptical_unified.py`,
`whip/fwidentity.py`, `whip/fwrt12col.py`, `whip/fwrt12col_read.py`,
`whip/fwcapacity_read.py`, `whip/fwcommands.py`, `whip/fwretirement.py`,
`whip/fwwechat_advertising.py`, `whip/fwunified.py`,
`firmware/rt12col_gesture_helpers*.S`, `firmware/rt12col_hid_*.S`,
`firmware/unified/experiments/unified_mode_helpers.S`,
`firmware/research/2026-09-22/fwmap.py`, `docs/FIRMWARE_RESEARCH.md`,
`docs/LED_FIX.md`, `docs/HARDWARE.md`, the `docs/UNIFIED_*.md` series,
`ios/R02Ring/Health/FirmwareSwitching.swift`, `ios/R02Ring/Model/AppModel.swift`,
`ios/R02Ring/Health/UnifiedMode.swift`, and the tests named in the text.

Research notes (ten, written 2026-12-16 by parallel read-only passes; they live in a
session scratch directory that may be cleared, so this document restates what it
needs): `container-dfu`, `rt02cr-map`, `rt02cr-compact-unified`, `rt12col-unified`,
`rt12col-hid`, `acquisition`, `unified-research-a`, `unified-research-b`,
`ios-integration`, `binary-portability`, under
`/private/tmp/claude-501/-Users-akashanand-Claude-Whip/0f7c2921-1c89-49c2-9611-7f6698c67b73/scratchpad/adapter/`.
The `[B]` re-checks are `families_doc/verify1.py` to `verify4.py` in the same
directory.
