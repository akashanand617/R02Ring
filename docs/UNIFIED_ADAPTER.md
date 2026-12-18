# Unified firmware adapter: final design

Written 2026-12-16 by the judging pass over three independent designs
(signature-first, risk-first, reuse-first). **Design only.** Entirely offline: repo
files and archived images were read, disassembled with capstone and executed in
Unicorn in memory; the compact helper was assembled with the system clang into a
scratch directory; the existing focused firmware tests were run. No BLE connection,
no DFU, no phone deploy, no ring touched. Nothing was written under `firmware/`,
`data/` or `ios/`. The revoked image (`b1070bed…2dc4`) was not opened by the judge.
This file is the only repo file written. Nothing here is physical validation.

Companion reference: [R02_FIRMWARE_FAMILIES.md](R02_FIRMWARE_FAMILIES.md).

## Implementation status (added 2026-12-16, review-fix pass)

**Current status, test counts, reproduced hashes, open items and the D507
runbook: sections 14 and 15 (final offline verification, 2026-12-16).** They
supersede any count or status statement earlier in this file.

> **Superseded for D507 (added 2026-12-17, phase-2 review d507-candidate-03).**
> Every statement in this file that `RT02CR_3.12.92_260428` is an unacquired or
> unknown vendor image (sections 0 item 6, 11, 14, 15) is wrong. 3.12.92 is this
> repository's own derived build for `COLMI R02_D507`
> (`firmware/rt02cr-d507-25hz-accel-3.12.92-experimental.bin`, ledger row
> `rt02cr/d507-accel-3.12.92`, `kind: derived`, `base_eligible: false`): the
> factory 3.12.01 body (`rt02cr/d507-stock-3.12.01`, read off the ring twice)
> plus the raw immediate #4 and the subtype 1/2/5 notify NOPs. The adapter now
> refuses 3.12.91 and 3.12.92 as bases (`R-ALREADY-PATCHED` at P2); the only D507
> base is the 3.12.01 restore image. The section 15 runbook's acquisition of
> 3.12.92 and its `RT02CR_3.12.92_<DATE6>` stamps are therefore superseded for
> this ring (docs/UNIFIED_ADAPTER_PHASE2.md item 6): a D507 forward plan is made
> from the 3.12.01 restore image, and its expected post-flash DIS is the release
> stamp the plan names (the in-memory candidate uses `RT02CR_3.12.93_260428`).
> Nothing about D507 is physically validated by the adapter; the candidate is
> ANALYSIS_ONLY and keeps the host 3B hold (section 17).

The paragraph above, and "no adapter code written" in section 13, describe the
design pass and are historical. The adapter is now implemented (untracked in
git): `whip/fwadapter/` (contracts, container/identify/registry/ledger, thumb,
codemap, sigdsl/signatures, locate/services/protect, helpers/templates, recipes,
plan, pipeline, proofs_static, mutation, fingerprint, manifest, paths, acquire,
partition, attest, align, onboard, emu/), the CLIs `probe/fwadapter.py`,
`probe/fwadapter_acquire.py`, `probe/fwadapter_onboard.py`, and
`tests/test_fwadapter_*.py`. Everything is offline; nothing here touched a ring,
deployed to a phone or ran a DFU. Nothing is physical validation.

Deviations from this design that the implementation made (recorded, not hidden):

- `VersionStamp.release` (adapter extension) so oracle-equivalent reproductions
  such as RT12COL V1 can be expressed; a forward stamp may not equal any ledger
  build's version (refused) and `VersionStamp.none()` caps the tier at
  `ANALYSIS_ONLY` because the post-flash DIS identity would equal the base's.
- `approved_placements` ledger field (decision 12.1 recorded per row).
- `input-container` onboarding auth for an OTA file given directly (no ring read).
- `write_bundle` writes analysis bundles for non-proven builds outside the
  repository: manifest, proof report, hashes, fingerprint plan and rollback
  containers of non-refused sessions. It does NOT write candidate image bytes
  (only `candidate.sha256`); image bytes are written only by `emit`, only for an
  `OFFLINE_PROVEN` manifest, as section 1.2 requires.
- Every read plan ends with one executor sentinel re-read of its first read
  (CD replies carry no address); the sentinel is in the transcript, not in the
  `ReadResult` replies.

Review-round fixes (2026-12-16): branches/pointers into a rewritten window's
interior refuse at P7 and fail P-BL-TARGETS; entry hooks are emulated with r3
different from lr plus `mov r3,lr` handoff mutants; D2 mutants retarget plan and
image together; E-STARTUP fails `server_init(N)` with fewer than N adds or
renumbered service IDs (so the reproduction-only `fee7-db` shape, `7e2b3e2e…`,
is still reproduced byte-for-byte by `materialise` but REFUSED by `build`), and
its hazards are named in `known_static_findings`; the DFU closure follows code
pointers (the timer-callback stub is protected); every service's callback table,
DIS included, is protected; the conn-param slot's callee is signature-checked;
link-state r7 provenance and a second (connected-compare) route; the
maintenance literal must have one user; evidenced-entry typing (E4); second
routes computed from independent evidence for the patch sites; unseen-image
exceptions become typed refusals; reviewed rows without `sitemap_digest` fail
closed and the five archived base rows carry seeded digests; attestations need
their executed read plan and result; the manifest pins the rollback P-ROLLBACK
checked and the expected post-flash DIS; `emit` checks the manifest itself;
one identity-based output-path guard for every writer; the RT02CR unified-V1
payload hash is denied (and `whip/flashing.py` now refuses the revoked file);
acquisition aborts on late/unsolicited traffic after the last batch, requires an
explicit opt-in naming the exact DIS string for a build whose handlers were never
read, requires the header hash with a payload witness, replays transcripts in
`load_dump`, accepts dual-read only from verified sessions and only with content
checks (and never writes a normalised "ready" container for it), and gates
rollback containers on the acquired payload's version record equal to the
ring's DIS. Remaining limits are listed in the final report of that pass.

Evidence tags:

| Tag | Meaning |
|---|---|
| `[J]` | Verified by the judge in this session with a command; scripts are listed in section 13. |
| `[R]` | Taken from `R02_FIRMWARE_FAMILIES.md` or from one of the three designs; not re-run by the judge. |
| `[D]` | Decision of this design. Not built, not tested. |
| `[U]` | Unknown. |

All offsets are **file offsets** into the OTA container (`0x50` wrapper + `0x400`
nested header + payload at `0x450`) unless marked RAM or abs. Runtime address = file
offset + `0x825FB0` on every archived image `[J]`. Offsets below appear only as
**test oracles** for the three known code maps; adapter code contains none (rule L1).

---

## 0. Bottom line

1. **Base:** reuse-first's two-tier structure, reframed so there is exactly **one
   forward build path**: every site located by structural signature, every address
   derived from located code. The existing exact-SHA builders
   (`whip/fwoptical_unified.py`, `whip/fwrt12col_unified.py`) become **oracles**,
   reachable only through `reproduce` and tests, and a portable stage is admitted
   only where it reproduces the oracle byte for byte.
2. **Grafted from signature-first:** the token signature compiler, anchor/shape
   classes with a pinned decoy-margin metric, the CodeMap, typed operands, closed
   form lists, cross-site constraints, pointer-hit adjudication, the offset lint and
   the alignment witness for unknown versions.
3. **Grafted from risk-first:** emulated startup registration as a mandatory proof,
   the table of real repo defects mapped to invariants and mutants, a per-build
   mutation self-test, eligibility tiers whose ceiling is `OFFLINE_PROVEN`, and no
   automatic registration of unknown images.
4. **The core claim holds, re-derived independently `[J]`:** a derivation with no site
   offsets reproduces `fwoptical_unified.patch_map()` and the pinned SHA-256
   `7e2b3e2e61906031f5b79262ca39022fc34518ab421f814a586f9e49f8691243` from
   `firmware/rt02cr-25hz.bin`. The same derivation locates every site exactly once on
   stock 3.12.02 and RT12COL 1.00.00 (layout B) and on the 33 Hz and 50 Hz siblings
   (layout A).
5. **Helper placement for new STK8321 builds** is the dead 222-byte `0x48`-sensor
   branch: one inbound edge, verified on all three maps `[J]`. BLE service setup stays
   byte-identical, so the revoked image's class of defect cannot be expressed by a
   forward recipe. FEE7-database placement exists only to reproduce `7e2b3e2e…` and
   is `REPRODUCTION_ONLY`. **This placement needs the user's approval** (section 12).
6. **3.12.92 (`COLMI R02_D507`) is unknown in every respect.** The adapter refuses it
   until it is acquired (B), authenticated, reconstructed, located, alignment-checked,
   registered by a human, and chip-ID attested (C).
7. **Work split:** A = adapter core, B = acquisition and reconstruction, C =
   onboarding, stand-in build and emulation proofs. The three are joined by one
   day-0 contract module (section 5) and the integration contracts of section 9.

---

## 1. Judgement

### 1.1 Scores

Scale 1 (weak) to 5 (strong). For implementation size, 5 means smallest.

| Criterion | Signature-first | Risk-first | Reuse-first |
|---|---|---|---|
| Correctness-risk (can it emit a dangerous image?) | 4: strong locator; no execution-level registration proof | **5**: defect-to-mutant table, E-STARTUP prototype, tier ceiling, no auto-registration | 3: static proofs only; its `recipe="auto"` routes pinned bases to hard-coded builders |
| Portability to unknown versions | **5**: alignment witness, closed forms, margins, form vectors | 3: deliberately gated behind reviewed registration | 4: portable stages proven on stock as a stand-in |
| Reuse / byte-identical reproduction | 3: re-expresses all ten RT12COL revisions through an unprototyped path | 3: same; only the compact build reproduced | **5**: all twelve pins reproduce today; tier-agreement rule; V1 and compact reproduced through a locator |
| Testability | 4: T1..T10 including offset lint | **5**: mutation self-test, defect mutants, negative controls | 4: tier agreement doubles as an oracle test |
| Implementation size | 2: ~30 modules (`sites/*`, replicas) | 2: heavy emulation, mutation, eligibility and onboarding machinery | **4**: ~14 modules around existing builders |
| **Total** | 18 | 18 | **20** |

Reuse-first is the base because it gives the shortest route to a tested system and
its tier-agreement rule is the cheapest strong correctness check available. Its two
weaknesses (no registration emulation; oracle builders reachable from `auto`) are
fixed by the risk-first and signature-first grafts.

### 1.2 What the final design takes from each

| Element | Source | Where |
|---|---|---|
| Oracle tier (12 pinned rows), tier agreement, payload-SHA-keyed registry, parameterised helper source, `rate25` and `stk_core` stage split, existing primitives reused (`fwbuild.refresh/verify`, `fwoptical_io._bl`) | reuse-first | 6.3, 6.7 |
| Token DSL with one masking table, anchor vs shape, margin rule, CodeMap, typed captures, closed forms, cross-site constraints, pointer adjudication, offset lint, determinism, alignment witness, fingerprint derived from the diff, `flash_blockers` | signature-first | 6.4, 6.5, 6.11, 8.3 |
| E-STARTUP and the other emulated proofs, defect classes D1..D10, mutation self-test, protected DFU closure, eligibility tiers, `physically_validated` constant false, reviewed registration, rollback drill as the recommended first write, flash-side contract | risk-first | 6.6, 6.9, 6.10, 8.2, 12 |

Rejected:

- Reuse-first `recipe="auto"` resolving a pinned base to an oracle builder. A forward
  build must never run code with hard-coded offsets.
- Signature-first's plan to rebuild all ten RT12COL revisions through the new path.
  The oracle covers provenance; only V6, V7 and V8 are re-expressed, because they
  are the forward-relevant LIS2DW12 and HID designs.
- Writing `ANALYSIS_ONLY` or reproduction images to disk. Only `OFFLINE_PROVEN`
  images are ever written.

### 1.3 Corrections found while verifying the designs

| Claim | Finding `[J]` |
|---|---|
| `0x48` region is 220 bytes (reuse-first) | It is **222 bytes**, `[x48_target, shared_return)`, on all three maps. Its last instruction is a BL that falls through into the shared return. |
| Coincidence word `00 20 83 00` at stock `0x1C8D4`, RT12 `0x1C850` (signature-first) | It is at stock **`0x1C8E4`**, 25 Hz `0x1C738`, RT12 **`0x1C860`**, as reuse-first says. Only the 25 Hz instance points into its own `0x48` region. |
| Decoy margins 19 / 5 / 9 / 7 for setup / idle / disconnect / DFU (signature-first) | Reproduced only when every byte with *any* mask bit is counted. Counting fully fixed bytes only gives 15 / 4 / 8 / 7, so an idle-request floor of 5 would fail. The metric is pinned in 6.4. |
| Risk-first protects the UART notify path and also edits queue-retry limits | The two retry blocks sit in a function with one BL caller (25 Hz `0x7C40`), outside the DFU closure. They become typed carve-outs (6.6), not a protected-set exception. |
| "Masked chip-ID selector matches twice" (signature-first, reuse-first) | Depends on the mask; the judge's masked form matched once per map. The design uses the exact 14-byte form, which is 1/1/1. |
| The FEE7 advertising builder is "protected in every recipe" (risk-first) | No portable signature exists for it `[R]`. No recipe edits advertising, and the exact-diff proof P-DIFF guarantees it stays untouched. It is not a locator requirement. |

---

## 2. Verified facts this design rests on

| # | Fact | Evidence |
|---|---|---|
| F1 | On seven archived images: magic `e5c3bd81`; both outer lengths `= size-0x50`; body sum valid; nested `0c 00`, `93 27 00 00`, UUID `f94c6b7e…`, `+0x1C = +0x20 = 0x826400`, `+0x28 = 0x826000`; entry `00 48 00 47 65 66 82 00` (entry file `0x6B4`). Stock 3.12.02: flags `0x0981`, stored SHA stale. All others: flags `0x0901`, SHA valid. | `[J]` v1 |
| F2 | Embedded version record `\d\.\d\d\.\d\d_\x00{4}\d{6}` occurs exactly three times per image, all equal. The first copy is followed by `00 00` and the hardware string. | `[J]` v1 |
| F3 | Tail chain: reset pool at `0x768` (8 words). RAM-code src + len = init-data src; init-data src + len = overlay `code_load` (descriptor word 1); `code_load + 0xC8` = image end (word 2). Exactly one descriptor with words 6..8 = `0xC8, 0, 0`, at the init-data source start: stock `0x21578`, 25 Hz `0x21398`, RT12 `0x21538`. | `[J]` v1 |
| F4 | Wrapper bytes `0x00..0x4F` are fully determined by the body, the firmware string and the hardware string on all seven images. The 25 Hz lineage needs its wrapper string `RT02CR_3.12.00_251205`, not its DIS string. | `[J]` v1 |
| F5 | Signature counts in table 6.5 (1/1/1 where stated; raw timer 2/2/2). The vendor-form hooks match 0 times on optical-off V2 at its patched sites. | `[J]` v2 |
| F6 | E-STARTUP: running the located setup function with the ROM trapped executes 235 distinct instructions. Gateway `0x4926` gets op `0x3100` (r1 = 5), then five `0x3102` adds classified UART, DFU, DIS, FEE7, HID by table content, sizes `a8, a8, fc, fc, 2f4`, on all three maps. In-memory `7e2b3e2e…` registers UART, DFU, DIS, HID. Negative control "stub at UART call only" loses UART; negative control "helper over FEE7 table, call intact" registers a non-service row. DIS, FEE7 and HID databases are byte-identical across maps; UART and DFU databases differ (embedded pointers). | `[J]` rf_startup_emu (risk-first script, read then run) |
| F7 | A1: state base = (`ldr r7` literal in the entry) − `0x20`: stock `0x209CB0`, 25 Hz `0x209CAC`, RT12 `0x209CD4`. Layout A stores mode at `[r7]` in the shared tail. Layout B stores mode at `[r7,#1]` and active at `[r7]` inside arm 04. Both raw-timer sites in each image use slot = tail literal − `0x10` = base + `0x10` and the producer as callback, so the arm-04 site must be chosen by control flow. | `[J]` |
| F8 | A1 second route: exactly one `cmp r1,#0xa1; beq T`, `T` is `bl handler`, and the handler has exactly one BL caller (stock `0x6688`, 25 Hz `0x6440`, RT12 `0x647C`). | `[J]` |
| F9 | Signature-only derivation (no site offsets) on 25 Hz equals `fwoptical_unified.patch_map()` and hashes to `7e2b3e2e…1243`. On stock, RT12, 33 Hz and 50 Hz every site is located once; symbols in table 6.5. | `[J]` v4 |
| F10 | Locator-driven `rate25` + V1 extras on RT12 stock equals `legacy_patch_map()` and hashes to `52736f32…483b`. On the 25 Hz map the connection-parameter pattern that requires a BL finds 0 hits; the 40-byte prefix form is 1/1/1. | `[J]` dr06 (reuse-first script, read then run); prefix `[J]` v2 |
| F11 | `clang --target=armv6m-none-eabi -mcpu=cortex-m0plus -mthumb -ffreestanding -c unified_mode_helpers.S` (Apple clang 21) gives four sections of 36/36/72/40 bytes and **zero relocation sections**. Their 4-aligned concatenation equals `HELPER_BLOB` (184 B). Ten literal slots: `0x18, 0x40, 0x88, 0xB0` mode byte; `0x1C` indicator cancel; `0x20` sensor-enable + 8; `0x44` link state; `0x8C` chip write; `0xAC` disconnect cleanup; `0xB4` timer stop/delete. | `[J]` |
| F12 | The parameterised source (reuse-first prototype) assembles to the pinned 184-byte blob with layout-A values, and to 188 bytes with layout-B values. Its disconnect path tests and clears `[base+1]`, clears `[base]` and stops `base+0x10`. Zero relocations. | `[J]` |
| F13 | `0x48` region: selector `2328 21d0 4428 24d0 4828 3fd0 ade0` (exact, 1/1/1); region `[x48_target, shared_return)` = 222 B; byte-identical on all three maps. The instruction before it is `b shared_return`. The only inbound branch is the selector `beq`. No word points into it on stock or RT12; on 25 Hz one 4-aligned word `0x00832000` at `0x1C738` with no Thumb bit and no `ldr` user. `3fd0 → 1cd0` lands on `b shared_return`; the selector's trailing `b` targets the same return. Region starts are 4-aligned. | `[J]` v3 |
| F14 | DFU timer window's BL targets ROM `0x13694` on all three maps. The forward BL closure of the three DFU service callbacks (taken from the DFU add function's callback table) has 17 functions on each map. It contains the reassembly-timer function (depth 2) and the receive prelude, plus shared utilities (timer create, GATT notify wrapper). It contains no site edited by `rate25`, `stk_core` or the V6/V8 designs. Closure computed with a heuristic linear walk; the CodeMap must confirm it. | `[J]` v5 |
| F15 | The accelerometer chip-ID byte is the same literal in three independent functions (selector function, wake, idle state machine): stock `0x20BD98`, 25 Hz `0x20BD94`, RT12 `0x20BDBC`. | `[J]` |
| F16 | Mouse, Consumer press and Consumer release senders all end in a BL to one wrapper per map (`0x158EE`, `0x1574A`, `0x1586A`). V9's BL at `0x3E68` goes to `0x11B2A`, which is mid-function (`cmp r4,#7`). | `[J]` |
| F17 | The installed RT12COL partition (`data/…/rt12col-installed-partition.bin`, read only) equals `rt12col-stock-1.00.00.bin[0x50:]` except the 32 header SHA bytes. Stored `19c302e8…fa92`; flags `0x0901`; partition SHA `234718fd…74b7`. `fwrt12col.reconstruct_stock_ota` with the dual-read SHA gives `b180b27a…c639`. | `[J]` |
| F18 | CRC-16/Modbus 512-byte table occurs once per map, at FEE7 callback table + 12 (`0x1F418`, `0x1F230`, `0x1F3C4`). FEE7 database SHA `661f30b2…`; HID 756-byte table SHA `2f7778f7…` on all three. | `[J]` v2 |
| F19 | Baseline: the 13 focused test files give **323 passed, 1 failed, 1 skipped**. The failure is `test_local_unified_and_rollback_artifacts_are_exact` (the revoked file on disk); the skip needs Zig. Tools: unicorn 2.1.4, capstone 5.0.7, pyelftools, `/usr/bin/clang`. Absent: Zig, `arm-none-eabi-*`, `llvm-mc`. | `[J]` |
| F20 | `fwrt12col_unified.build()` returns `build_lp2` (revoked V4). `flashing.REVOKED_IMAGE_REASONS` lacks the RT02CR unified V1 hash. | `[J]` |
| F21 | `whip/fwcapacity_read.py`, `whip/fwrt12col_read.py`, `whip/fwidentity.py` and `whip/protocol.py` import no `bleak`. `probe/rt12col_read.py` imports `whip.capture` (which imports `bleak`) at module top. | `[J]` |

---

## 3. Architecture

```
                 ┌──────────── B: acquisition (device, orchestrator-run) ────────────┐
 ring D507 ──CD01──> PartitionDump ──authenticate──> AuthenticatedPartition ──reconstruct──> RollbackContainer x2
                 └───────────────────────────────────────────┬──────────────────────┘
                                                              │ normalised container bytes
 C: onboarding ─── identify (A) ── locate (A) ── align.witness (C) ── propose ledger row ── human review
                                                              │
                     attest.plan_chip_id (C) ──ReadPlan──> B executes ──ReadResult──> SensorAttestation (C)
                                                              │
 A: pipeline   plan(recipe auto by layout+chip) → edits → apply → static proofs (A)
                                                 → emulated proofs (C, mandatory) → mutation self-test (A)
                                                 → manifest + fingerprint ReadPlan (A) → emit (OFFLINE_PROVEN only)
 Oracle tier   reproduce(row) via existing builders  ── compared in memory with the portable path (tier agreement)
```

Eligibility tiers `[D]`:

| Tier | Meaning | Written to disk |
|---|---|---|
| `REPRODUCTION_ONLY` | Output of an oracle row, or any build using `fee7-db` placement | never (compared in memory) |
| `ANALYSIS_ONLY` | Forward build whose base is not a reviewed ledger row (or whose reviewed row has no `sitemap_digest`), whose chip ID is assumed, whose template is not admitted, or whose post-flash version identity equals the base's | never (bytes available in memory to tests; an analysis bundle records only the hash) |
| `OFFLINE_PROVEN` | Registered base, attested chip ID, every static and emulated proof passes, every mutant killed, deterministic | yes, exclusive create |

`physically_validated` is always `false` in a manifest; the builder has no way to
write `true`. Anything higher than `OFFLINE_PROVEN` lives in separate, append-only
evidence records written by device tools, which are outside this design.

---

## 4. File ownership

New package `whip/fwadapter/` (no existing module has that name; `whip/fwhealth_adapter.py`
is unrelated). No existing file is modified by A, B or C. Every new file has exactly
one owner.

### A: adapter core

| File | Purpose |
|---|---|
| `whip/fwadapter/__init__.py` | Public API (6.1) |
| `whip/fwadapter/contracts.py` | Shared types, written on day 0 exactly as section 5; changes need A+B+C agreement |
| `whip/fwadapter/container.py` | OTA container parse/verify/refresh, tail chain, overlay, version records; refuses `78563412` |
| `whip/fwadapter/identify.py` | `identify()` stages I0..I8 |
| `whip/fwadapter/registry.py` | Families, `Ledger`, deny-lists, oracle row table |
| `whip/fwadapter/ledger.json` | Content-hash ledger (data; hashes only, no offsets) |
| `whip/fwadapter/thumb.py` | ARMv6-M decode/encode: BL (J1/J2), B, Bcc, LDR literal, register def/use |
| `whip/fwadapter/codemap.py` | Recursive-descent CodeMap, function extents, BL caller index, literal users, pointer adjudication |
| `whip/fwadapter/sigdsl.py` | Token compiler, masked search, margin metric |
| `whip/fwadapter/signatures.py` | Declarative signature catalogue (data) |
| `whip/fwadapter/locate.py` | `locate()`: routes, forms, constraints, SiteMap |
| `whip/fwadapter/services.py` | Static service classification (route 1: database → literal → add function → caller) |
| `whip/fwadapter/protect.py` | Protected set and typed carve-outs |
| `whip/fwadapter/helpers.py` | `HelperTemplate` loader, `instantiate()`, hook encoders |
| `whip/fwadapter/templates/stk_compact_a.json` | Layout-A template generated from `fwoptical_unified.HELPER_BLOB` plus the F11 slot table |
| `whip/fwadapter/templates/lis2dw12_v6.json` | Phase 2: generated from `fwrt12col_unified.V6_HELPER_TEMPLATE` with calls bound to symbols |
| `whip/fwadapter/templates/hid_bridge_v8.json` | Phase 3, optional |
| `whip/fwadapter/recipes/__init__.py` | Recipe registry, `auto` selection |
| `whip/fwadapter/recipes/rate25.py` | Five low-latency edits |
| `whip/fwadapter/recipes/stk_core.py` | STK8321 gesture hooks, both layouts, both placements |
| `whip/fwadapter/recipes/lis2dw12_core.py` | Phase 2: V6 design over located symbols |
| `whip/fwadapter/recipes/hid.py` | Phase 3: V8 design with derived notify wrapper |
| `whip/fwadapter/recipes/oracle.py` | Twelve oracle rows wrapping the existing builders |
| `whip/fwadapter/plan.py` | `Edit`, `BuildPlan`, `BuildResult`, `VersionStamp`, overlap/boundary/old-byte checks |
| `whip/fwadapter/pipeline.py` | Stages P0..P14 |
| `whip/fwadapter/proofs_static.py` | Static proofs (6.9) |
| `whip/fwadapter/mutation.py` | Per-build mutation self-test |
| `whip/fwadapter/fingerprint.py` | Fingerprint `ReadPlan` from the diff; classifier |
| `whip/fwadapter/manifest.py` | Canonical JSON manifest, self-hash |
| `probe/fwadapter.py` | Offline CLI (no BLE import) |
| `tests/data/fwadapter_golden.json` | Oracle symbol table (6.5) |
| `tests/test_fwadapter_container.py`, `_thumb.py`, `_sigdsl.py`, `_locate.py`, `_protect.py`, `_recipes.py`, `_pipeline.py`, `_mutation.py`, `_fingerprint.py`, `_manifest.py`, `_lint.py` | Section 10 |

### B: acquisition and partition reconstruction

| File | Purpose |
|---|---|
| `whip/fwadapter/acquire.py` | Pure fixed-plan CD01 reader (transport injected), header/partition collectors, `ReadPlan` executor |
| `whip/fwadapter/partition.py` | Partition parse, authentication tiers, wrapper synthesis, reconstruction of both rollback variants, family-neutral container verify |
| `probe/fwadapter_acquire.py` | The **only** new file that may reach `bleak`, and only inside device subcommands |
| `tests/fwadapter_fake_ring.py` | Simulated CD01 transport with fault injection (shared fixture; C imports it) |
| `tests/test_fwadapter_acquire.py`, `tests/test_fwadapter_partition.py`, `tests/test_fwadapter_acquire_cli.py` | Section 10 |

### C: onboarding, stand-in build, emulation and structural proofs

| File | Purpose |
|---|---|
| `whip/fwadapter/emu/__init__.py` | `run_required(ctx)` dispatch by recipe |
| `whip/fwadapter/emu/harness.py` | Unicorn Cortex-M0 machine: ROM trap, reset-copy, boundary stubs, fault policy |
| `whip/fwadapter/emu/startup.py` | E-STARTUP |
| `whip/fwadapter/emu/a1.py` | E-A1 |
| `whip/fwadapter/emu/hooks.py` | E-HOOK-EQUIV, E-GESTURE, E-DISCONNECT |
| `whip/fwadapter/emu/cdread.py` | E-CD |
| `whip/fwadapter/emu/lis.py` | Phase 2: E-LIS (port of the existing V6 suites to located addresses) |
| `whip/fwadapter/align.py` | Alignment witness for unknown versions |
| `whip/fwadapter/attest.py` | Chip-ID attestation `ReadPlan` and its parser |
| `whip/fwadapter/onboard.py` | Onboarding state machine, ledger-row proposal |
| `whip/fwadapter/helpers_src/stk_gesture_core.S` | Reviewed parameterised STK helper source (layout A and B) |
| `whip/fwadapter/templates/stk_gesture_b.json` | Pinned 188-byte layout-B template + slot table + reference symbols |
| `whip/fwadapter/tools/gen_template.py` | Developer tool: clang `-c` → sections → zero-relocation check → template JSON; never imported by the pipeline |
| `probe/fwadapter_onboard.py` | Offline onboarding CLI including `standin` |
| `tests/test_fwadapter_emu_startup.py`, `_emu_a1.py`, `_emu_hooks.py`, `_align.py`, `_attest.py`, `_template_b.py`, `_onboard.py`, `_standin.py` | Section 10 |

---

## 5. Day-0 contract module: `whip/fwadapter/contracts.py`

A writes this file first, with this content (docstrings may be expanded; names,
fields and types may not change without A+B+C agreement). B and C code against it
from day 0.

```python
"""Shared types for the unified firmware adapter (docs/UNIFIED_ADAPTER.md section 5).

Pure data. No I/O. Never imports bleak, capstone or unicorn.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Literal, Mapping, NewType

FileOffset = NewType("FileOffset", int)   # offset into the OTA container file
AbsAddr = NewType("AbsAddr", int)         # runtime address (flash or RAM)

OTA_MAGIC = bytes.fromhex("e5c3bd81")
FOREIGN_MAGIC = bytes.fromhex("78563412")       # R02_V3.0 lineage: detect and refuse
WRAPPER_SIZE = 0x50
NESTED_HEADER_SIZE = 0x400
PAYLOAD_START = 0x450
APP_PARTITION_ADDRESS = 0x826000
APP_PAYLOAD_ADDRESS = 0x826400
APP_PARTITION_SIZE = 0x24000                    # measured on R02_CC07 only
MAX_PAYLOAD_LENGTH = APP_PARTITION_SIZE - NESTED_HEADER_SIZE
HEADER_UUID = bytes.fromhex("f94c6b7e11c5eb118282f74a0c0cef5b")
NOT_READY_BIT = 0x0080
CD01_MAX_READ = 14
RAM_WINDOW = (0x200000, 0x210000)
REVOKED_SHA256 = frozenset({
    "b1070bed755ce14936501431e379c6c47570ce747265fe0b6af0e87553eb2dc4",  # RT02CR unified V1
    "ea5b7a61041d7c64213307018a29f7dc6d803a135afd94d1f1a25178c0ab5026",  # RT12COL V3
    "21de9507955e102e846932f1d3c1b16e736a73d9d355560af8cf89cc61093d78",  # RT12COL V4-LP2
    "23267b5e25e65591349861048c24b72b5cdbc60ea2d583a58315b4cd33d38217",  # RT12COL V5-LP1
})

Family = Literal["rt02cr", "rt12col"]
Layout = Literal["A", "B"]
ServiceKind = Literal["UART", "DFU", "DIS", "FEE7", "HID"]
Tier = Literal["REPRODUCTION_ONLY", "ANALYSIS_ONLY", "OFFLINE_PROVEN"]
Placement = Literal["x48-branch", "fee7-db"]

# Exact SiteMap.symbols keys. Code symbols are FileOffset; *_ram symbols are AbsAddr.
CODE_SYMBOLS = (
    "entry", "service_setup", "crc16_table", "dfu_timer_fn", "dfu_timer_imm",
    "rx_prelude", "cd_handler", "legacy_gate", "a1_handler", "a1_dispatch_call",
    "arm04", "arm05", "raw_start", "raw_timer_imm", "raw_timer_decoy", "raw_stop_call",
    "producer", "timer_create", "timer_stop_delete", "owner_release", "owner_request",
    "sensor_enable", "sensor_enable_resume", "indicator_cancel", "optical_arm",
    "optical_return_tail", "chip_control", "chip_write", "idle_site", "accel_wake",
    "chip_selector", "stk_branch", "lis_branch", "x48_start", "x48_end",
    "x48_redirect_island", "disc_hook", "disc_cleanup", "conn_param_call",
    "maintenance_fn", "maintenance_literal", "lease_body", "lease_epilogue",
    "notify_enqueue", "hid_notify", "reset_pool", "overlay_descriptor",
)
RAM_SYMBOLS = ("state_base_ram", "mode_byte_ram", "active_byte_ram", "timer_slot_ram",
               "link_state_ram", "accel_driver_base_ram")


class RefusalCode(str, Enum):
    # identification (A)
    DENY_REVOKED = "R-DENY-REVOKED"; CONTAINER_FOREIGN = "R-CONTAINER-FOREIGN"
    CONTAINER = "R-CONTAINER"; HEADER_STATE = "R-HEADER-STATE"; ENTRY_VECTOR = "R-ENTRY-VECTOR"
    TAIL_CHAIN = "R-TAIL-CHAIN"; FAMILY_UNKNOWN = "R-FAMILY-UNKNOWN"; VERSION_RECORD = "R-VERSION-RECORD"
    # locator (A)
    SIG_MISSING = "R-SIG-MISSING"; SIG_AMBIGUOUS = "R-SIG-AMBIGUOUS"; SIG_LOW_MARGIN = "R-SIG-LOW-MARGIN"
    ROUTE_DISAGREE = "R-ROUTE-DISAGREE"; FORM_UNKNOWN = "R-FORM-UNKNOWN"; FORM_MIXED = "R-FORM-MIXED"
    BAD_OPERAND = "R-BAD-OPERAND"; TARGET_SIG = "R-TARGET-SIG"; CONSTRAINT = "R-CONSTRAINT"
    ALREADY_PATCHED = "R-ALREADY-PATCHED"; LOCATE_REGRESSION = "R-LOCATE-REGRESSION"
    PROTECT_UNLOCATED = "R-PROTECT-UNLOCATED"
    # recipe / plan (A)
    RECIPE_NONE = "R-RECIPE-NONE"; ATTESTATION_MISSING = "R-ATTESTATION-MISSING"
    ATTESTATION_MISMATCH = "R-ATTESTATION-MISMATCH"; TEMPLATE_LAYOUT = "R-TEMPLATE-LAYOUT"
    HELPER_CAPACITY = "R-HELPER-CAPACITY"; HOST_NOT_RETIRED = "R-HOST-NOT-RETIRED"
    RELOC_RANGE = "R-RELOC-RANGE"; RELOC_UNBOUND = "R-RELOC-UNBOUND"; STAMP_UNDECIDED = "R-STAMP-UNDECIDED"
    EDIT_PROTECTED = "R-EDIT-PROTECTED"; EDIT_OVERLAP = "R-EDIT-OVERLAP"; EDIT_BOUNDARY = "R-EDIT-BOUNDARY"
    EDIT_OLD_MISMATCH = "R-EDIT-OLD-MISMATCH"; SIZE_CHANGE = "R-SIZE-CHANGE"
    # proofs (A runs; C supplies emulated ones)
    PROOF_FAILED = "R-PROOF-FAILED"; PROOF_MISSING = "R-PROOF-MISSING"; PROOF_WEAK = "R-PROOF-WEAK"
    EMU_FAULT = "R-EMU-FAULT"; NONDETERMINISTIC = "R-NONDETERMINISTIC"; DIGEST_DRIFT = "R-DIGEST-DRIFT"
    # output (A)
    IMAGE_UNREGISTERED = "R-IMAGE-UNREGISTERED"; OUT_EXISTS = "R-OUT-EXISTS"
    OUT_FORBIDDEN_PATH = "R-OUT-FORBIDDEN-PATH"; OUTPUT_DENIED = "R-OUTPUT-DENIED"
    # acquisition (B)
    ACQ_IDENTITY = "R-ACQ-IDENTITY"; ACQ_TEMPLATE = "R-ACQ-TEMPLATE"; ACQ_POISON = "R-ACQ-POISON"
    ACQ_BUDGET = "R-ACQ-BUDGET"; ACQ_UNAUTH = "R-ACQ-UNAUTH"; ACQ_DISAGREE = "R-ACQ-DISAGREE"
    ACQ_PLAN = "R-ACQ-PLAN"
    # onboarding / attestation (C)
    NOVEL_CODE = "R-NOVEL-CODE"; ATTEST_CHIP = "R-ATTEST-CHIP"; ONBOARD_STATE = "R-ONBOARD-STATE"


class Refusal(Exception):
    """Loud, typed refusal. `not_done` states what was NOT done (always non-empty)."""
    def __init__(self, code: RefusalCode, stage: str, detail: Mapping | None = None,
                 not_done: str = "nothing was built, written or sent"):
        super().__init__(f"{code.value} at {stage}: {dict(detail or {})}")
        self.code, self.stage, self.detail, self.not_done = code, stage, dict(detail or {}), not_done


def canonical_sha256(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class RingIdentity:
    address: str            # exact platform address / CoreBluetooth UUID
    name: str               # e.g. "COLMI R02_D507"
    dis_hardware: str       # DIS 2A27, e.g. "RT02CR_V3.1"
    dis_firmware: str       # DIS 2A26, e.g. "RT02CR_3.12.92_260428"


@dataclass(frozen=True)
class Identity:
    family: Family
    hardware: str
    wrapper_firmware: str
    embedded_release: str            # e.g. "3.12.92_"
    embedded_date: str               # e.g. "260428"
    dis_firmware: str                # family prefix + release + date
    size: int
    file_sha256: str
    payload_sha256: str
    flags: int
    header_sha_valid: bool
    bias: int                        # derived from the entry vector
    ledger_status: Literal["known-base", "known-derived", "unknown-version"]
    ledger_row: str | None


@dataclass(frozen=True)
class Site:
    role: str
    offset: int                      # FileOffset
    length: int
    form: str                        # "vendor" | "upstream" | "layout-A" | "layout-B" | ...
    routes: tuple[tuple[str, int], ...]   # (route name, offset); all offsets equal
    hits: int
    margin: int | None
    evidence_sha256: str


@dataclass(frozen=True)
class ServiceReg:
    kind: ServiceKind
    call_site: int                   # FileOffset of the BL inside service_setup
    add_fn: int
    database: int
    size: int
    callback_table: int | None


@dataclass(frozen=True)
class SiteMap:
    bias: int
    layout: Layout
    sites: Mapping[str, Site]
    symbols: Mapping[str, int]       # keys from CODE_SYMBOLS / RAM_SYMBOLS (active_byte_ram absent on layout A)
    notify_calls: tuple[tuple[int, int | None, str], ...]   # (site, subtype or None, "bl"|"nop")
    queue_retry_limits: tuple[int, int, int, int]
    version_records: tuple[tuple[int, int], ...]            # 3 x (release offset, date offset)
    services: tuple[ServiceReg, ...]                        # in call order as found
    dfu_closure: tuple[int, ...]                            # function entries
    protected: tuple[tuple[int, int, str], ...]             # [start, end), reason
    carve_outs: tuple[tuple[int, int, str], ...]            # typed exceptions inside protected ranges
    coincidences: tuple[tuple[int, str], ...]               # adjudicated pointer-scan hits
    digest: str                                             # canonical_sha256 of everything above


@dataclass(frozen=True)
class PartitionDump:                 # B -> C
    ring: RingIdentity
    partition: bytes                 # 0x400 header + exactly header-declared payload
    payload_length: int
    flags: int
    stored_header_sha256: str
    payload_sha256: str
    header_sha_valid: bool
    headers_equal: bool              # header read three times, all equal
    requests: int
    batch_size: int
    quarantined: int
    transcript_sha256: str


@dataclass(frozen=True)
class AuthenticatedPartition:        # B -> C
    dump: PartitionDump
    auth: Literal["header-sha256", "dual-read"]
    second_transcript_sha256: str | None


@dataclass(frozen=True)
class RollbackContainer:             # B -> C -> A (manifest)
    variant: Literal["as-installed", "normalised"]
    data: bytes
    sha256: str
    payload_sha256: str
    firmware_string: str
    hardware_string: str
    install_approved: bool = False   # always False; a device tool records approval elsewhere


@dataclass(frozen=True)
class ReadPlan:                      # C (attestation) or A (fingerprint) -> B executes
    purpose: Literal["chip-id-attestation", "post-flash-fingerprint", "base-fingerprint"]
    ring: RingIdentity
    reads: tuple[tuple[int, int], ...]          # (abs address, length 1..14), in order
    repeats: Literal[1, 2]
    expect_target: tuple[str | None, ...]       # hex per read, None = not predicted
    expect_base: tuple[str | None, ...]
    schema: str = "whip.fwadapter.readplan.v1"

    def max_requests(self) -> int:
        return len(self.reads) * self.repeats

    def sha256(self) -> str:
        return canonical_sha256({"schema": self.schema, "purpose": self.purpose,
                                 "ring": vars(self.ring), "reads": self.reads,
                                 "repeats": self.repeats, "expect_target": self.expect_target,
                                 "expect_base": self.expect_base})


@dataclass(frozen=True)
class ReadResult:                    # B -> C / A
    plan_sha256: str
    replies: tuple[bytes, ...]       # len == plan.max_requests(), in plan order
    transcript_sha256: str
    disconnect_confirmed: bool


@dataclass(frozen=True)
class SensorAttestation:             # C -> A
    ring: RingIdentity
    base_payload_sha256: str
    chip_id_addr: int                # AbsAddr in RAM_WINDOW
    chip_id: int                     # 0x23 (STK8321) or 0x44 (LIS2DW12); anything else refuses
    reads_equal: bool
    plan_sha256: str
    transcript_sha256: str


@dataclass(frozen=True)
class Slot:
    offset: int
    kind: Literal["lit_ram", "lit_thumb", "bl", "b11"]
    symbol: str                      # a CODE_SYMBOLS / RAM_SYMBOLS key
    addend: int = 0


@dataclass(frozen=True)
class HelperTemplate:                # A defines and loads; C supplies stk_gesture_b.json
    name: str
    requires: frozenset[str]         # e.g. {"layout:B", "chip:0x23"}
    code: bytes                      # slots zero-filled (lit) or 00bf00bf (bl markers)
    slots: tuple[Slot, ...]
    exports: Mapping[str, int]       # helper entry name -> offset in code
    align: int                       # 4 for literal-pool templates
    source: str                      # repo path of the .S
    source_sha256: str
    reference_symbols: Mapping[str, int]
    reference_sha256: str            # sha256(instantiate(reference_symbols))


@dataclass(frozen=True)
class ProofResult:
    id: str                          # "P-…" static (A) or "E-…" emulated (C)
    passed: bool
    detail: Mapping
    limits: str                      # what the proof does NOT show


@dataclass(frozen=True)
class EmuContext:                    # A -> C
    recipe: str
    layout: Layout
    base: bytes
    output: bytes
    base_sitemap: SiteMap
    helper_exports: Mapping[str, int]           # helper entry -> FileOffset in output
    expected_services_out: tuple[ServiceKind, ...]
    fingerprint: ReadPlan | None


EmuRunner = Callable[[EmuContext], "tuple[ProofResult, ...]"]

REQUIRED_EMU_PROOFS: Mapping[str, tuple[str, ...]] = {
    "rate25": ("E-STARTUP", "E-A1", "E-CD"),
    "stk_core": ("E-STARTUP", "E-A1", "E-HOOK-EQUIV", "E-GESTURE", "E-DISCONNECT", "E-CD"),
    "lis2dw12_core": ("E-STARTUP", "E-A1", "E-LIS", "E-CD"),
    "hid_v8": ("E-STARTUP", "E-HID", "E-CD"),
}


@dataclass(frozen=True)
class AlignmentReport:               # C
    reference_sha256s: tuple[str, ...]
    coverage: Mapping[str, float]                         # reference sha -> aligned token fraction
    site_mapping: Mapping[str, Mapping[str, int | None]]  # role -> reference sha -> mapped offset
    unmatched_roles: tuple[str, ...]
    floor: float
    passed: bool


@dataclass(frozen=True)
class OnboardingRecord:              # C
    state: Literal["ACQUIRED", "AUTHENTICATED", "ROLLBACK_BUILT", "LOCATED",
                   "COMPARED", "PROPOSED", "ATTESTED"]
    ring: RingIdentity
    identity: Identity | None
    auth: str | None
    rollback_sha256: Mapping[str, str]            # variant -> sha256
    sitemap_digest: str | None
    alignment: AlignmentReport | None
    attestation: SensorAttestation | None
    proposed_ledger_row: Mapping | None           # never applied automatically
    refusals: tuple[Mapping, ...] = field(default_factory=tuple)
```

---

## 6. Engineer A: adapter core

### 6.1 Public API (`whip/fwadapter/__init__.py`)

```python
def identify(data: bytes, *, ledger: Ledger | None = None) -> Identity
def locate(data: bytes, *, identity: Identity | None = None) -> SiteMap          # raises Refusal; never partial
def locate_report(data: bytes) -> dict[str, Site | Refusal]                      # diagnostic only; cannot feed plan()
def plan(data: bytes, *, recipe: str = "auto", placement: Placement = "x48-branch",
         attestation: SensorAttestation | None = None, assume_chip_id: int | None = None,
         stamp: VersionStamp, ledger: Ledger | None = None) -> BuildPlan
def build(plan: BuildPlan, *, emu: EmuRunner | None = None) -> BuildResult        # in memory; emu defaults to whip.fwadapter.emu.run_required
def emit(result: BuildResult, out_dir: Path) -> Path                              # refuses unless tier == OFFLINE_PROVEN
def prove(base: bytes, image: bytes, manifest: Mapping, *, emu: EmuRunner | None = None) -> tuple[ProofResult, ...]
def reproduce(row_id: str, base: bytes) -> bytes                                  # oracle tier, in memory
def fingerprint_plan(result: BuildResult, ring: RingIdentity) -> ReadPlan
def classify_fingerprint(plan: ReadPlan, result: ReadResult) -> Literal["target", "base", "unknown"]
```

A-internal types C also uses (defined in `plan.py` and `registry.py`):

```python
@dataclass(frozen=True)
class VersionStamp:                       # explicit for every forward build (decision 12.2)
    date: str | None                      # None = no stamp; else 6 digits replacing the 3 date copies
    wrapper: bool = True                  # also write the DIS-equivalent string into wrapper 0x10
    @staticmethod
    def none() -> "VersionStamp": ...

@dataclass(frozen=True)
class Edit:
    offset: int; old: bytes; new: bytes
    kind: Literal["hook", "imm", "nop", "literal", "helper", "redirect", "retire_call", "stamp"]
    role: str; reason: str

@dataclass(frozen=True)
class BuildPlan:
    identity: Identity; sitemap: SiteMap; recipe: str; placement: Placement
    template: str | None; edits: tuple[Edit, ...]
    facts: Mapping                        # layout, chip_id, chip_id_source ("attested"|"assumed")
    tier_ceiling: Tier

@dataclass(frozen=True)
class BuildResult:
    plan: BuildPlan; base: bytes; image: bytes; manifest: Mapping
    fingerprint: ReadPlan | None; proofs: tuple[ProofResult, ...]; tier: Tier

class Ledger:
    @classmethod
    def load_default(cls) -> "Ledger"
    def lookup(self, *, file_sha256: str, payload_sha256: str) -> Mapping | None
    def without(self, *shas: str) -> "Ledger"        # used by C's stand-in to mask 3.12.02
    def with_rows(self, *rows: Mapping) -> "Ledger"  # test-only registration
    def is_denied(self, sha256: str) -> bool
```

### 6.2 Identification (`identify.py`, `container.py`)

Refuse at the first failure; every stage takes only bytes.

| Stage | Check | Refusal |
|---|---|---|
| I0 | Whole-file SHA-256 against `REVOKED_SHA256` **before any parsing** | `DENY_REVOKED` |
| I1 | Magic `e5c3bd81`; `78563412` refused | `CONTAINER_FOREIGN`, `CONTAINER` |
| I2 | Size in `0x450+16 .. 0x24050`; both outer lengths `= size−0x50`; body sum; nested `0c 00`, `93 27 00 00`, UUID, payload length `= size−0x450` and `≤ MAX_PAYLOAD_LENGTH`; `+0x1C = +0x20 = 0x826400`; `+0x28 = 0x826000` (F1) | `CONTAINER` |
| I3 | Header state is one of: SHA valid and `not_ready` clear; or vendor form (SHA stale and/or `not_ready` set). Recorded, never repaired | `HEADER_STATE` |
| I4 | Entry stub `00 48 00 47 <word>`; bias = `word − 1 − entry_file_offset` gives file `0x450 = 0x826400`; target inside the payload on a `push` (F1) | `ENTRY_VECTOR` |
| I5 | Tail chain of F3: exactly one 8-word reset pool and one overlay descriptor, closing the chain to the image end | `TAIL_CHAIN` |
| I6 | Hardware string at `0x30` in the family table (`RT02CR_V3.1` → `rt02cr`, `RT12COL_V1.0` → `rt12col`); anything else, including `RT02R_V3.1` and `RT02R12_V3.1` | `FAMILY_UNKNOWN` |
| I7 | Version record exactly three times, equal, first copy followed by the hardware string (F2) | `VERSION_RECORD` |
| I8 | Ledger lookup by payload SHA, then file SHA: `known-base`, `known-derived` or `unknown-version` (a state, not a refusal) | |

The wrapper firmware string is recorded but is never identity (the 25 Hz lineage says
`3.12.00` while DIS says `3.12.07` `[R]`).

### 6.3 Registry, ledger, deny-lists (`registry.py`, `ledger.json`)

- **Families** (closed): `rt02cr` (`RT02CR_V3.1`, prefix `RT02CR_`, no non-BLE recovery
  known `[R]`), `rt12col` (`RT12COL_V1.0`, prefix `RT12COL_`). Family selects naming and
  warnings, never a recipe and never an offset.
- **Ledger rows** keyed by payload SHA-256 (a partition dump and an OTA file of one build
  share it) with file SHA as second key. Fields: `label, family, embedded_version, kind`
  (`vendor`, `vendor-installed`, `upstream`, `derived`, `reconstructed`), `base_eligible`,
  `sitemap_digest`, `provenance`, `reviewed_by`, `static_findings`. Seeded from
  `firmware/SHA256SUMS` hashes and `R02_FIRMWARE_FAMILIES.md` section 1.2. Hashes only;
  no offsets.
- **Deny-lists:** `REVOKED_SHA256` (contract) blocks analysis and output. `DO_NOT_FLASH`
  blocks tier `OFFLINE_PROVEN`: RT12COL V9 `27fdfa74…`, V10 `7e04ae99…` (F16), the
  compact FEE7 candidate `7e2b3e2e…` (never booted), and the one-halfword optical builds
  if they are ever archived.
- **Oracle rows** (`recipes/oracle.py`), compared in memory only:
  `rt02cr/compact-fee7` (`fwoptical_unified.build` → `7e2b3e2e…`),
  `rt02cr/optical-off-v2` (`fwoptical.build` → `0d18a0fa…`),
  `rt12col/v1 … v10` (`build_v1 … build_v10_hid` → the ten pins). Never call
  `fwrt12col_unified.build()` (defaults to revoked V4, F20).
- **No automatic registration.** A row with `reviewed_by: null` (as C proposes it) is
  `ANALYSIS_ONLY`; only a human edit of `ledger.json` sets `reviewed_by`. For a
  registered row, `locate()` must reproduce `sitemap_digest` (`LOCATE_REGRESSION`).

### 6.4 Locator engine (`thumb.py`, `codemap.py`, `sigdsl.py`, `locate.py`)

**Token DSL.** `sigdsl.compile("push {r4,lr}; movs r0,#5; bl @x; ldr r0,=@y; …")`, or the
hex-token form used in this document, gives `(pat, mask)` from one fixed table. No
signature is a hand-typed mask.

| Token | Mask |
|---|---|
| `bl @x` | `00 f8 00 d0` (ROM calls have J1/J2 ≠ 1; `00f8 00f8` misses them `[R]`) |
| `ldr rN,=@x` | `00 ff` |
| `b<cc> @x` | `00 ff` |
| `b @x` | `00 f8` |
| declared variable immediate | `00 ff` |
| everything else | exact |

**Margin metric (pinned).** For an anchor with exactly one hit, margin = minimum over
all other even offsets of the number of window bytes `i` with `mask[i] ≠ 0` and
`data[i] & mask[i] ≠ pat[i] & mask[i]`. With this metric the known values are service
setup 19, idle request 5, disconnect hook 9, DFU timer 7, on all three maps `[J]`.

**Engine rules.**

| Rule | Statement |
|---|---|
| E1 | Search the whole payload `0x450..EOF` at the pattern's alignment. All hits count, including data and literal pools. |
| E2 | An **anchor** is accepted only with `hits == expect` and margin ≥ `max(5, ceil(0.25 × bytes with any mask bit))`. A **shape** is never searched globally; it is evaluated only inside a window derived from an anchor (raw timer, queue retry, notify slots). |
| E3 | A hit must start and end on CodeMap instruction boundaries, inside one function, not overlapping a literal pool. A hit in an unreached span refuses. |
| E4 | Every masked operand is decoded and typed: `bl` → CodeMap function entry, or a ROM address in the image's ROM-import set; `lit_ram` → inside this image's data/BSS (from the reset pool); `lit_code` → Thumb bit set and a function entry or declared resume point. Otherwise `BAD_OPERAND`. A decoded BL target is validated by the callee's own signature (`TARGET_SIG`): a masked BL alone cannot see retargeting `[R]`. |
| E5 | Every PATCH and PROTECT site has ≥ 2 routes from disjoint evidence (anchor, call graph, data content, self-reference, or a mandatory emulation proof). All must agree (`ROUTE_DISAGREE`). |
| E6 | Every site body matches one form from a closed list (`FORM_UNKNOWN`); a group of sites must share one lineage (`FORM_MIXED`). Vendor-form signatures at a patched site give `ALREADY_PATCHED`. |
| E7 | Cross-site constraints (below) are checked after all sites (`CONSTRAINT`). |
| E8 | No partial result: `locate()` returns a complete SiteMap or raises. `locate_report()` is diagnostic only. |
| E9 | Pure function of the bytes: same bytes, same `SiteMap.digest`. |
| L1 | Lint test: no integer literal in `whip/fwadapter/**/*.py` lies in `0x450..0x24050`, `0x200000..0x210000` or `0x800000..0x900000`, except an allowlist (container constants, `0x826000`/`0x826400`, ROM import addresses, mask/opcode constants). Oracle offsets live only in `tests/data/fwadapter_golden.json`. |

**Pointer adjudication.** A word counts as a stored pointer into a region if it is a
literal-pool word with at least one `ldr` user, or has the Thumb bit and points to a
function entry, or lies in a span the CodeMap classifies as data. A 4-aligned word on
decoded instruction boundaries inside a function, with no Thumb bit and no `ldr` user,
is recorded in `SiteMap.coincidences` with its two decoded instructions. The one known
case is 25 Hz `0x1C738` (`00 20 83 00`) `[J]`. A hit in an unreached span refuses.

**Cross-site constraints.**

1. `producer` == raw-timer callback literal == one-shot BL target at the handler tail.
2. `timer_slot_ram` == (raw-tail `ldr r0` literal) − `0x10` == `state_base_ram + 0x10`, and arm 05's stop call passes the same value (F7).
3. Layout A ⇒ `mode_byte_ram == state_base_ram` and no active byte; layout B ⇒ `mode_byte_ram == state_base_ram + 1`, `active_byte_ram == state_base_ram`.
4. Five services classified, one each; all databases distinct; FEE7 database + 252 == FEE7 callback table; CRC table at callback table + 12 (F18).
5. `accel_driver_base_ram` identical from the selector function, `accel_wake` and the idle state machine (F15).
6. The CD handler's tail BL target == `notify_enqueue` == the target of every live producer notify BL.
7. The DFU timer's BL target is ROM `0x13694`; `dfu_timer_fn ∈ dfu_closure`; `rx_prelude ∈ dfu_closure` (F14).
8. `x48` region: exactly one inbound edge (the selector `beq`); the instruction before it is `b shared_return`; the redirect island decodes to `b shared_return`; region start 4-aligned (F13).
9. No two located windows overlap; every hook window lies inside one function.

### 6.5 Signature catalogue and oracle symbol table

Oracles are stock 3.12.02 / 25 Hz lineage / RT12COL 1.00.00. Every value marked `[J]`
was located by the judge's scripts. This table is the content of
`tests/data/fwadapter_golden.json`.

| Role | Anchor (hex tokens; `..` = masked byte) or derivation | Hits | Second route / check | Forms | Oracle stock / 25 Hz / RT12 |
|---|---|---|---|---|---|
| `service_setup` | `10b50520 <bl> ..48 <bl> ..4c a41f 2070 ..48 <bl> 6070 ..48 <bl> a070 ..48 <bl> e070 ..48 <bl> 2071` | 1/1/1 `[J]` | six BLs in window; each of five add functions found from its database (db → sole literal → `ldr` user → function → sole BL caller ∈ window) `[J for FEE7]`; E-STARTUP | vendor; `fee7-retired` (reproduction) | `0x76B8 / 0x7490 / 0x74AC` |
| `services[]` | derived (route 1 static, route 2 E-STARTUP) | 5 classes once each `[J]` | UART/DFU by 128-bit UUID pointer, DIS `0a18`, FEE7 `e7fe`, HID `1218`; **never by call order** | | FEE7 call `0x76DE / 0x74B6 / 0x74D2` `[J]`; UART call on 25 Hz `0x749A` `[J]` |
| `crc16_table` | full 512-byte CRC-16/Modbus table, exact | 1/1/1 `[J]` | = FEE7 callback table + 12 | | `0x1F418 / 0x1F230 / 0x1F3C4` |
| `dfu_timer_fn`, `dfu_timer_imm` | `2078 c007 ..d1 7d21 c900 e01c <bl>`; imm at +6 | 1/1/1 `[J]` | BL → ROM `0x13694`; function in DFU forward closure (depth 2) `[J]` | vendor only | fn `0x80EE / 0x7ECA / 0x7EEA`; imm `0x80F8 / 0x7ED4 / 0x7EF4` |
| `dfu_closure` | forward BL closure of the three DFU callbacks (callback table read from the DFU add function's literal, slots `+0x28/+0x2C/+0x30`) | 17 fns each `[J]` | contains `dfu_timer_fn` and `rx_prelude` | | callbacks `0x798C,0x79B6,0x7A0C / 0x7768,0x7792,0x77E8 / 0x7788,0x77B2,0x7808` |
| `cd_handler` | `cd216a461170` at handler+12, handler starts `1fb5` | 1/1/1 `[J]` | op-1 body token-identical to the pinned handler | | `0x4C36 / 0x4B16 / 0x4B42` |
| `legacy_gate` | `..4a 1278 012a 02d0 1029 00d1 ..e6 7047` | 1/1/1 `[J]` | | | `0x5C22 / 0x59D8 / 0x5A16` |
| `a1_handler` | `f0b589b0 0026 0546 0096 0196 0296 0396 <bl> ..4f ff21 203f 0028 ..d1 6878 ..4c` + ladder `0128 ..d0 … 0828 ..d0` | 1/1/1 `[J]` | sole `cmp r1,#0xa1; beq → bl handler`; one BL caller `[J]` | | `0x2104 / 0x20BC / 0x20AC`; dispatch call `0x6688 / 0x6440 / 0x647C` |
| `arm04`, `arm05` | ladder arms 4 and 5 | derived `[J]` | arm 04 body is layout A `..48 <bl> 0120 c002 <bl> 0420 ..e0` or layout B `..48 <bl> 0120 c002 <bl> 0420 7870 0120 3870 ..e0`; third form refuses | A, B | `0x2220,0x2238 / 0x21D6,0x21E8 / 0x21C8,0x21E0` |
| `raw_start` | arm04 + 6 (8 bytes `0120 c002 <bl owner_request>`) | derived `[J]` | `r7` provenance: no definition of `r7` between the entry pair and arm 04 (static), plus E-A1 | vendor | `0x2226 / 0x21DC / 0x21CE` |
| `raw_timer_imm` | shape `..22 0123 d200 ..49 1038 <bl>` inside the handler | 2/2/2 `[J]` (decoy distance 1 `[R]`) | the one at arm 04's tail; decoy keeps 125 | `7d` vendor; `02/03/04` upstream | `0x229A / 0x2248 / 0x2242`; decoy `0x22B8 / 0x2266 / 0x2260` |
| `producer` | `f0b589b000206c4620700190029003900490a1202071` exact | 1/1/1 `[J]` | = timer callback literal `[J]` | | `0x1E4A / 0x1DFE / 0x1DEE` |
| `notify_calls` | inside producer: `strb rX,[rN,#0x13]; add r0,sp,#4;` then BL or `00bf 00bf`; subtype from the `strb …,#5` immediate | exactly 4 `[J]` | live BLs all target `notify_enqueue` | all-BL (vendor) or 3 NOP + 1 BL (upstream); mixed refuses | stock `0x1EA4,0x1EFE,0x1F7A*,0x1FBC`; 25 Hz `0x1E58,0x1EB2,0x1F32*,0x1F74`; RT12 `0x1E48,0x1EA2,0x1F22*,0x1F64` (`*` kept accelerometer call) |
| `timer_create`, `timer_stop_delete` | BL targets at the raw tail and arm 05 stop | derived `[J]` | own masked signatures `[R]` | | `0x3E04,0x3E30 / 0x3D0C,0x3D38 / 0x3D14,0x3D40` |
| `owner_release`, `owner_request` | first and second BL of arm 04 | derived `[J]` | arm 04 first literal is `0xFFFF` | | `0xDCEA,0xDD04 / 0xDC82,0xDC9C / 0xDB18,0xDB32` |
| `optical_arm`, `optical_return_tail` | `c821 402c ..d0 0120 c002 8442 ..d1 ..48`; tail `2888 2043 2880 f8bd` within `0x80` before | 1/1/1 `[J]` | | | `0xF89C,0xF872 / 0xF702,0xF6D8 / 0xF662,0xF638` |
| `sensor_enable` | walk back from the tail to `f8b5 0446 <bl>`; never search the entry signature `[R]` | derived `[J]` | exactly one BL caller; first BL = `indicator_cancel`; resume = entry + 8 | entry with 0 or 1 extra `subs` | `0xF824 / 0xF68C / 0xF5EA`; cancel `0x3CAC / 0x3CA8 / 0x3CB0` |
| `chip_control`, `chip_write` | 48 B, only final BL masked (`08b500216a46…7b20 <bl> 08bd`) | 1/1/1 `[J]` | callee preceded by `movs r0,#0x7b` | vendor only | `0x12496,0xEE12 / 0x122FE,0xECE2 / 0x1219E,0xEBAE` |
| `idle_site` | `f8bd a079 0028 ..d0 <bl> <bl> 0028 ..d0`, site = +2 | 1/1/1 `[J]`, margin 5 | enclosing function has one BL caller; its `ldr r4` literal = `accel_driver_base_ram` `[J]` | vendor only | `0xCB2A / 0xCAD2 / 0xCB0A` |
| `accel_wake` | `70b5 ..4c 2078 0028 03d1 <bl> 0028 06d0 ..4c 0125 3034 a078 0028 ..d0 ..e0 6079 0a28 ..d2` | 1/1/1 `[J]` | both `ldr r4` literals = `accel_driver_base_ram` `[J]`; self-reference via `timer_create` `[R]` | | `0xCB5E / 0xCB06 / 0xCB3E` |
| `chip_selector` and branches | `232821d0442824d048283fd0ade0` exact | 1/1/1 `[J]` | `beq` targets: stk, lis, x48; trailing `b` → `shared_return` | | sel `0xBFF8 / 0xBFA0 / 0xBFD8`; x48 `[0xC084,0xC162) / [0xC02C,0xC10A) / [0xC064,0xC142)`; island `0xC03E / 0xBFE6 / 0xC01E` |
| `disc_hook`, `disc_cleanup` | `1421 7976 b876 7874 <bl> 2046 ff38 1438`, BL at +8 | 1/1/1 `[J]` | cleanup matches its 28-byte signature and has this one caller `[R]` | vendor only | `0x6B3A,0x726A / 0x691E,0x7042 / 0x692E,0x705E` |
| `link_state_ram` | (`ldr r7` literal before the hook) + `0x11`; hook window contains `strb r0,[r7,#0x11]` | derived `[J]` | four further accesses, three compared with 2 `[R]` | | `0x209E11 / 0x209E09 / 0x209E31` |
| `queue_retry_limits` | block A `0128 ..d0 7078 ..28 ..d2 401c 7070 ..20 <bl>` (+6, +14); block B `0128 ..d0 7078 ..28 ..d2 ..20 <bl> 7078 401c 7070` (+6, +10) | 1/1/1 each `[J]` | both outside `dfu_closure` `[J]` | all four `14` or all four `02` | stock `0x7E84,0x7E8C,0x7EDA,0x7EDE`; 25 Hz `0x7C60,0x7C68,0x7CB6,0x7CBA`; RT12 `0x7C80,0x7C88,0x7CD6,0x7CDA` |
| `conn_param_call` | 40 B prefix `feb5 ..4c ff23 6068 f533 c278 ..4d 5100 891e 8eb2 8178 0296 4f00 bf1e bfb2 0197 0093 0378 ..48 807c`; call slot at +40 | 1/1/1 `[J]` | slot is BL or `00bf 00bf` | vendor, upstream | `0x9694 / 0x9480 / 0x94A4` |
| `maintenance_fn`, `_literal` | `10b5 ..4c 607a 0028 ..d0 1e28 ..d9 0120 6072 <bl> 627a ..48 0023 4243 ..49 ..48 <bl> 10bd` | 1/1/1 `[J]` | literal from the `ldr r0` at +24; never by value | 60000, 600000 | fn `0x124EE / 0x12356 / 0x121F6`; literal `0x12874 / 0x126D0 / 0x1257C` `[R]` |
| `lease_body` | `0028 ..d0 ..e0 ff21 f531 6420 <bl> 09b0 f0bd`, body at +6 | 1/1/1 `[J]` | BL target is a `bx lr` stub `[R]` | | `0x2020 / 0x1FD8 / 0x1FC8` |
| `hid_notify` | last BL of mouse, Consumer press and release senders; all agree | `[J]` | never pinned (V9/V10 defect) | | `0x158EE / 0x1574A / 0x1586A` |
| version records | regex of I7 | 3/3/3 `[J]` | | | stock `0x1F50/0x1F5C, 0x7968/0x7974, 0x9354/0x9360`; 25 Hz `0x1F04/0x1F10, 0x7744/0x7750, 0x9140/0x914C`; RT12 `0x1EF4/0x1F00, 0x7764/0x7770, 0x9164/0x9170` |
| RAM | derived | `[J]` | | | `state_base` `0x209CB0 / 0x209CAC / 0x209CD4`; `mode_byte` `0x209CB1 / 0x209CAC / 0x209CD5`; `timer_slot` `0x209CC0 / 0x209CBC / 0x209CE4`; `accel_driver_base` `0x20BD98 / 0x20BD94 / 0x20BDBC` |

The LIS2DW12 config block, `lis_ctrl1_write`, 3B dispatch, STK init spans and the HID
anchors for phases 2 and 3 are taken from `R02_FIRMWARE_FAMILIES.md` section 4 and
section 3.1 `[R]`. They must be added to the golden file with `[J]`-quality tests before
those recipes are admitted.

### 6.6 Protected set (`protect.py`)

Computed per image; never numeric. Every range carries its SHA-256 in the manifest.
P-PROTECT requires equality of every range between input and output.

| Range | Located by |
|---|---|
| Header `0x00..0x44F` (only derived fields and, when stamping, the wrapper string may change) | container |
| Entry stub; reset routine function; reset pool; RAM-code and init-data source blocks (including the overlay descriptor); last `0xC8` bytes | I4, I5 |
| `service_setup` function, five add functions, shared add wrapper, all five databases, UUID bytes, callback tables, CRC-16 table | 6.5 services |
| `dfu_closure` (every function entry → CodeMap extent), DFU timer function and immediate | 6.5 |
| `cd_handler`, `legacy_gate`, fast dispatcher, packet checksum, `notify_enqueue` | 6.5 |
| HID service code, maps and attribute table | unless the HID recipe is selected on an attested `0x44` ring |
| On an attested STK8321 ring: STK init (80 B), STK active config (28 B), chip selector, reset selector | chip-ID attestation + 6.5 |

**Typed carve-outs** (the only edits allowed inside a protected range):

- `queue_retry_limits`: four single bytes, old value in `{0x14, 0x02}`, new value `0x02`
  (only if the CodeMap places the retry blocks inside a protected extent; on the known
  maps they sit outside every protected function `[J]`).
- `fee7_call`: the BL at the FEE7-classified call site → `ff20 00bf`, only for placement
  `fee7-db`, whose tier is fixed at `REPRODUCTION_ONLY`.

If any protected item cannot be located: `PROTECT_UNLOCATED`, nothing is built. The
DFU reassembly timer is therefore protected on every image at whatever offset it has,
and `fwimage.DO_NOT_PATCH` is never used (it filters nothing `[R]`).

### 6.7 Recipes, placements, helper templates, version stamp

**Recipe selection (`recipes/__init__.py`, `recipe="auto"`).**

| Located layout | Chip ID | Recipe | Notes |
|---|---|---|---|
| A or B | `0x23` (STK8321), attested | `rate25` + `stk_core` | default placement `x48-branch` |
| B | `0x44` (LIS2DW12), attested | `rate25` + `lis2dw12_core` | phase 2 |
| A | `0x44` | refuse `RECIPE_NONE` | no layout-A LIS template |
| any | missing | refuse `ATTESTATION_MISSING` unless `assume_chip_id` is given, then tier ≤ `ANALYSIS_ONLY` | |
| any | `0x48` or other | refuse `ATTESTATION_MISMATCH` | `x48-branch` needs a dead `0x48` branch |

**`rate25`** (shared by both families):

| Edit | Site | Old (accepted) | New |
|---|---|---|---|
| suppress A1 subtypes 1, 2, 5 | `notify_calls` with subtype 1/2/5 | live BL or `00bf 00bf` | `00bf 00bf` |
| queue retry | four limit bytes | `14` or `02` | `02` |
| connection parameter | `conn_param_call` | BL or `00bf 00bf` | `00bf 00bf` |
| maintenance period | `maintenance_literal` | 60000 or 600000 | 600000 |
| raw period | `raw_timer_imm` | `7d, 02, 03, 04` | `04` |

On the 25 Hz base this stage emits no edit; on RT12COL stock it is V1's common map minus
the optical and owner edits `[J]` (F10). The manifest records which sites were already in
upstream form and that the immediate also sets PPG raw-arm periods that share the tail
`[R]`. Physical status: this edit set has run on the 3.12.07 lineage and RT12COL V1..V7
`[R]`; never on 3.12.02 or 3.12.92.

**`stk_core`** (STK8321 rings; behaviour of the compact candidate `[R]`):

| Edit | Site | Bytes |
|---|---|---|
| sensor gate | `sensor_enable`, 6 B | `7346` + BL → `sensor_enable_gate` (helper recreates `push {r3-r7,lr}; mov r4,r0; bl indicator_cancel`, resumes at entry + 8) |
| idle guard | `idle_site`, 4 B | BL → `idle_guard` (helper replays `ldrb r0,[r4,#6]; cmp r0,#0`) |
| chip control | `chip_control`, 6 B | `7346` + BL → `chip_control` |
| raw start | `raw_start`, 8 B | layout A `0420 3870` + BL `accel_wake`; layout B `0420 7870` + BL `accel_wake` |
| disconnect | `disc_hook`, 4 B | BL → `disconnect_cleanup` |
| host `x48-branch` | selector `beq x48` (2 B) | retarget to `x48_redirect_island` (computed; equals `1cd0` on all three maps `[J]`) |
| | `x48_start`, ≤ 222 B | relocated template; remaining bytes unchanged |
| host `fee7-db` (reproduction only) | `fee7_call` (4 B) + `fee7_db` (≤ 252 B) | `ff20 00bf` + template |

Templates: `stk_compact_a` (184 B, `requires {"layout:A"}`) and `stk_gesture_b` (188 B,
`requires {"layout:B"}`, from C). A layout-A template on a layout-B image refuses
`TEMPLATE_LAYOUT`: its disconnect path computes the timer slot as `mode_byte + 0x10`,
which is only correct when `mode_byte == state_base` (F7). Behavioural gaps inherited
from the candidate, listed in every manifest `[R]`: `A1 04` still runs `disable(0xFFFF)`;
the wake resets the Health cursor; mode-4 optical gating has no link condition and the
disconnect hook is the only cleanup.

**Helper templates (`helpers.py`).** Pinned bytes are authoritative; building never runs
a toolchain.

- `instantiate(template, symbols) -> bytes`: writes only declared slots. `lit_ram` must
  lie in the image's data/BSS; `lit_thumb` must be a located function entry or the one
  declared resume point (`sensor_enable_resume`) with the Thumb bit; `bl`/`b11` markers
  are encoded per placement and re-decoded (`RELOC_RANGE`, `RELOC_UNBOUND`).
- Hook encoders reuse `whip.fwoptical_io._bl` (±16 MiB) and a short-`b` encoder
  equivalent to `fwrt12col_unified._short_b` (±2 KiB), each re-decoded by `thumb.py`.
- Property test: instantiating with two different symbol sets changes only slot bytes.
- `stk_compact_a.json` is generated by a test-verified function from
  `fwoptical_unified.HELPER_BLOB` and the F11 slot table; its `reference_sha256` is the
  blob's own hash with 25 Hz symbols.

**Version stamp.** `plan()` requires an explicit `VersionStamp` for every forward recipe
(`STAMP_UNDECIDED` otherwise). `VersionStamp.none()` keeps every byte; a date stamp
replaces the three located 6-digit date copies and, if `wrapper=True`, writes
`<prefix><release><date>` at `0x10`. Oracle rows stamp exactly what their pins have.
Whether a changed date is harmless on RT02CR is `[U]` (decision 12.2).

### 6.8 Pipeline (`pipeline.py`)

| Stage | Action | Refuses on |
|---|---|---|
| P0 | hash input; deny-list | `DENY_REVOKED` |
| P1 | `identify()` | identification codes |
| P2 | `locate()`; for a registered row compare `sitemap_digest` | locator codes |
| P3 | protected set + carve-outs | `PROTECT_UNLOCATED` |
| P4 | bind facts: layout, chip ID (attested must match identity payload SHA, ring and `accel_driver_base_ram`) | `ATTESTATION_*` |
| P5 | select recipe and placement; host retirement proof (P-CLOSURE on the input) | `RECIPE_NONE`, `HOST_NOT_RETIRED`, `HELPER_CAPACITY` |
| P6 | instantiate template; encode hooks | `RELOC_*` |
| P7 | emit ordered `Edit`s; every `old` re-read from input; no overlap; inside payload; instruction-boundary; not in protected set except typed carve-outs | `EDIT_*` |
| P8 | apply; stamp; refresh in the order SHA → clear `not_ready` → outer lengths → body sum (`fwbuild.refresh` + `fwrt12col.patch_ota` length rule); size unchanged | `SIZE_CHANGE` |
| P9 | static proofs (6.9) | `PROOF_FAILED` |
| P10 | emulated proofs: `emu(EmuContext)` must return every id in `REQUIRED_EMU_PROOFS[recipe]` passed; an absent runner is `PROOF_MISSING` | `PROOF_*`, `EMU_FAULT` |
| P11 | mutation self-test | `PROOF_WEAK` |
| P12 | determinism: rebuild P2..P8 in a fresh process; identical bytes and manifest. Tier agreement against the oracle where a row exists for (base, recipe, placement) | `NONDETERMINISTIC`, `DIGEST_DRIFT` |
| P13 | fingerprint `ReadPlan`; manifest; tier | |
| P14 | `emit()`: deny-list on the output hash; tier must be `OFFLINE_PROVEN`; directory must not exist and must not be under `firmware/`, `data/`, `ios/`; default root `build/adapter/` (gitignored `[J]`); files opened `xb`; image written last | `OUTPUT_DENIED`, `IMAGE_UNREGISTERED`, `OUT_*` |

### 6.9 Proofs

**Static (A, `proofs_static.py`).**

| Id | Statement |
|---|---|
| P-CONTAINER | Output verifies (SHA, `not_ready` clear, both lengths, body sum); size equal; DFU dry run re-assembles the file (crc16, sum16, chunk count recorded) |
| P-DIFF | Changed bytes **equal** the set of planned bytes whose value differs, plus derived fields (`0x0C..0x0F`, `0x52..0x53`, `0x1C4..0x1E3`, and `0x10..0x2F` when stamping) |
| P-PROTECT | Every protected range hashes equal, carve-outs excepted by type |
| P-DFU | `dfu_timer_fn` bytes and immediate unchanged; every `dfu_closure` function hash-identical |
| P-SVC-STATIC | Re-locate the output: the same five call sites decode to add functions whose databases classify identically; for `x48-branch` the whole setup function is byte-identical; for `fee7-db` the only changed call is the FEE7-classified one and it is not the UART call |
| P-BL-TARGETS | Table of every BL and code literal that differs; each target is a located function entry, a helper export or the declared resume point; none mid-function or in a literal pool |
| P-CLOSURE | Host region: one inbound edge (the redirected selector, now pointing at the island); terminator before the region; pointer words adjudicated; no BL into the region except the new hooks. Limit: register-indirect, computed, ROM and upper-stack references are not covered |
| P-LITERALS | Every slot equals its SiteMap symbol; RAM literals inside data/BSS; template `requires` satisfied |
| P-TYPED-IMM | Every immediate written is in its closed set (rate `{4}`, retry `{2}`, LIS `CTRL1 {0x61}`, …) |
| P-RAM-NEUTRAL | Reset pool, init data, BSS extent and RAM code unchanged; no new RAM address in any literal |
| P-RELOCATE | Re-running `locate()` on the output gives `ALREADY_PATCHED` exactly at the patched roles, and the same offsets and forms everywhere else |
| P-FP-COVER | Fingerprint reads cover every changed payload byte plus the guard ranges; JSON round trip reproduces the plan |
| P-DENY | Input and output hashes not denied |
| P-ROLLBACK | A rollback reference exists whose payload SHA equals the base payload SHA |

**Emulated (C; required per recipe by `REQUIRED_EMU_PROOFS`).** See 8.2.

**Defect classes and mutation self-test (A, `mutation.py`).** Each real defect from repo
history has an invariant, a proof and a mutant that must be refused, named in the
manifest. A surviving mutant blocks the build (`PROOF_WEAK`).

| # | Real defect `[R]` | Proof that must fire | Mutant |
|---|---|---|---|
| D1 | Revoked RT02CR V1: retirement stub at the UART call, chosen by position | P-SVC-STATIC, E-STARTUP | stub moved to each other add call (built without helper and without refresh; asserted **not** to hash to the revoked SHA); helper over FEE7 table with call intact |
| D2 | V9/V10 sender BL to mid-function `0x11B2A` | P-BL-TARGETS | each written BL retargeted +2, +4, into a literal pool, to another function |
| D3 | V4..V10 pass `0x209CF4` where stock passes `0xFFFF` | P-LITERALS, E-HOOK-EQUIV | swap two slots of different kind; RAM literal → other image's address |
| D4 | `fwimage.DO_NOT_PATCH` filters nothing | P-PROTECT, P-DFU | one edit one byte inside each protected range |
| D5 | Fingerprint missed the setup block and helper | P-FP-COVER | drop one fingerprint read |
| D6 | Python flash path lacks the revoked hash | P-DENY | input/output hash injected into the deny-list |
| D7 | V3 `CTRL1 0x62` is LP3 | P-TYPED-IMM | out-of-set immediate |
| D8 | Unflashed V8 draft dropped displaced `cmp`/`beq` | E-HOOK-EQUIV | remove one replayed instruction from a helper |
| D9 | Layout-A slot arithmetic on layout B | E-DISCONNECT, `TEMPLATE_LAYOUT` | layout-A template forced onto a layout-B image |
| D10 | Masked BL hides retargeting | `TARGET_SIG`, P-RELOCATE | every archived patched image fed as a base |

### 6.10 Fingerprint and manifest

**Fingerprint (`fingerprint.py`).** A `ReadPlan` (`purpose="post-flash-fingerprint"`,
`repeats=1`) whose reads are every changed payload byte, coalesced and split into reads
of ≤ 14 bytes, plus guard ranges located on this image: the 52-byte setup window, the
16-byte DFU-timer window, the raw-timer window, the first version record, the chip
selector, and any unchanged remainder of the helper host. Address = file offset + bias.
`expect_target` comes from the built image and `expect_base` from the base. Classification
is all-or-nothing: `target`, `base`, otherwise `unknown`. Stated limit: it authenticates
sampled bytes, a wrong byte as faithfully as a right one `[R]`. The same JSON is the
intended input for a later iOS change (out of scope here).

**Manifest (`manifest.py`).** Canonical JSON (sorted keys, no timestamps in the hashed
body, self-hash). Top-level keys: `schema` (`whip.fwadapter.manifest.v1`), `adapter`
(version, catalogue SHA, ledger SHA), `input` (identity, header state, ledger status,
provenance), `addressing` (bias and its derivation), `facts` (layout, chip ID and source,
attestation SHA), `sitemap` (digest, sites with routes, margins and forms, symbols,
coincidences), `protected` (ranges, reasons, SHA, carve-outs), `recipe` (name,
placement, template name/SHA, slot values, stamp), `edits`, `output` (SHA, payload SHA,
size, DFU init type, crc16, sum16, chunks), `fingerprint` (file name, SHA, reads,
bytes, coverage flag), `proofs` (every id, result, limits; mutation report),
`rollback` (variant, SHA, `install_approved: false`), `runtime_contract` (enter
`A1 04`; exit `A1 05`, `A1 02`; rate 25; lease 0 and no motion hold for `stk_core`,
lease 10 s / lease-only renewal / motion hold for `lis2dw12_core` `[R]`),
`known_static_findings`, `open_physical_gates`, `flash_blockers` (never empty offline:
at least "never booted on hardware"), `tier`, `physically_validated: false`.

### 6.11 CLI (`probe/fwadapter.py`)

```
python -m probe.fwadapter identify IMAGE
python -m probe.fwadapter locate IMAGE [--explain] [--json OUT]
python -m probe.fwadapter plan IMAGE --recipe auto|NAME [--placement x48-branch|fee7-db]
                                 (--attestation FILE | --assume-chip-id 0x23|0x44) --stamp none|date:NNNNNN
python -m probe.fwadapter build IMAGE ... --out NEW_DIR        # writes only OFFLINE_PROVEN
python -m probe.fwadapter prove IMAGE --manifest M.json
python -m probe.fwadapter reproduce --all                      # in memory, prints pinned vs computed hashes
python -m probe.fwadapter fingerprint --manifest M.json [--classify RESULT.json]
python -m probe.fwadapter selftest                             # catalogue census, margins, form grid over ledger images
```

Exit codes: 0 success, 2 refusal (code and stage on stderr), 3 proof failure. Every run
prints "No BLE connection, no flash performed". A test asserts `bleak` and
`whip.capture` are absent from `sys.modules` after importing this CLI.

---

## 7. Engineer B: acquisition and partition reconstruction

### 7.1 API

`whip/fwadapter/acquire.py` (pure; transport injected; never imports `bleak`):

```python
HEADER_CHUNKS: tuple[tuple[int, int], ...]        # chunks of (0x826000, 0x400): 73 x 14 + 1 x 2
def partition_budget(payload_length: int) -> int   # 3 * 74 + ceil(L / 14); <= 10_682 for L <= 0x23C00
def check_header_prefix(first14: bytes) -> int      # template 0c 00 ?? ?? 93 27 00 00 <L LE32> f9 4c; returns L
def check_header(header: bytes) -> int              # full template: UUID, +0x1C/+0x20/+0x28, L bound; returns L
def validate_read_plan(plan: ReadPlan) -> None      # raises Refusal(ACQ_PLAN)

class Cd01Reader:
    def __init__(self, client, emit, *, timeout: float = 3.0, spacing: float = 0.1,
                 batch_size: int = 1, quarantine: frozenset[int] = frozenset(),
                 max_quarantine: int = 64): ...
    poisoned: bool; closed: bool; requests_sent: int; quarantined: int
    def allow(self, reads: frozenset[tuple[int, int]]) -> None   # replaces the allowlist; only shrinks after first write
    def notify(self, sender, raw: bytes) -> None
    async def read_batch(self, requests) -> tuple[bytes, ...]
    async def window(self, address: int, length: int) -> bytes

async def collect_header(reader: Cd01Reader) -> bytes                     # first request batch 1, prefix-validated; then header twice, equal
async def collect_partition(reader: Cd01Reader, *, ring: RingIdentity,
                            expected_header: bytes | None = None) -> PartitionDump
async def execute_read_plan(reader: Cd01Reader, plan: ReadPlan) -> ReadResult
```

`whip/fwadapter/partition.py`:

```python
def parse_partition(partition: bytes) -> PartitionDump-like fields (length, flags, stored/computed SHA)
def authenticate(first: PartitionDump, second: PartitionDump | None = None) -> AuthenticatedPartition
def wrapper(body: bytes, firmware_string: str, hardware_string: str) -> bytes   # 0x50 bytes; body sum last
def reconstruct(auth: AuthenticatedPartition, *, firmware_string: str,
                hardware_string: str) -> tuple[RollbackContainer, RollbackContainer]   # (as-installed, normalised)
def verify_container(data: bytes, *, require_ready: bool) -> list[str]           # family-neutral fwrt12col.verify_ota
```

`Cd01Reader` generalises `fwrt12col_read.RT12COLReader` (FIFO-ordered batching, one
deadline per batch, poison on anything unexpected) without its RT12COL constants, and
`collect_partition` generalises `collect_stock_partition` without its hard-coded identity
report. Resume is **not** supported in this version.

### 7.2 Fixed plan and session discipline

| Rule | Statement |
|---|---|
| Identity gate | Before any UART write: exact `--address`, exact name suffix, exact DIS hardware and firmware. A missing DIS field fails closed (`ACQ_IDENTITY`). No prefix matching; `protocol.EXPECTED_RING` is not reused. |
| Operations | Only `CD 01 <len> <addr BE32>`. Never another CD op, `BF`, `CE`, sensor, settings or DFU commands. |
| Allowlist | Header phase: `HEADER_CHUNKS` only. Payload phase: chunks of `[0x826400, 0x826400 + L)`, `L` from the twice-read header, `16 ≤ L ≤ 0x23C00`. Read plans: the plan's reads only. Returned data never becomes an address. |
| First request | 14 bytes at `0x826000`, batch 1. Exactly one 16-byte `CD` reply with a valid checksum matching the prefix template. All-zero data (the known handler's reply to non-read ops `[R]`), a timeout, a second packet or another command byte: stop. |
| Budget | `partition_budget(L)` fixed before the first payload write; request `budget + 1` cannot be sent. 10,002 requests if the size equals 3.12.02's `[J]` arithmetic. |
| Poison | Timeout, bad length or checksum, a `CD` with nothing pending, any foreign packet, quarantine overflow. Poison is terminal: no further request, no reconnect, **no retry**. |
| Quarantine | Empty by default. A checksum-valid `0x73` subtype may be quarantined only by an explicit flag naming it, after the `observe` session showed it; a quarantined packet never consumes a read slot. The RT12COL set `{0x0C, 0x12}` is not assumed. |
| Batching | 1 until the header stage passes; then `--batch-size` (1..8). RT12COL read 10,000 requests loss-free at 8 `[R]`; RT02CR batching is untested `[U]`. |
| Ending | Disconnect confirmed before success is reported. Transcript JSONL is hash-chained; foreign packets are logged as redacted metadata only (`protocol.notification_metadata`). |

### 7.3 Authentication

| Result | Condition |
|---|---|
| `header-sha256` | `sha256(payload) ==` header `+0x174`, and the header was read three times with equal results. One session suffices. |
| `dual-read` | Header SHA stale; a second, separately confirmed, complete session gives identical header bytes and payload SHA. Two disagreeing reads raise `ACQ_DISAGREE` and both are discarded; there is no best-of-three. |
| unauthenticated | Header SHA stale and no second read: the dump, transcript and payload SHA go to `<out>/UNAUTHENTICATED/`, the CLI exits 4, no rollback container is produced, and nothing downstream accepts it (`ACQ_UNAUTH`). |

The stale case must be expected: the installed RT12COL header and the vendor 3.12.02
file both carry stale SHAs (F1, F17). The second session is a new decision by the
orchestrator and the user, never triggered by an abort.

### 7.4 Reconstruction

- `as-installed`: `wrapper(body)` + the partition body exactly as read (header verbatim).
- `normalised`: header SHA field ← computed payload SHA, `not_ready` cleared, then wrapper.
- Wrapper: magic, body length twice, body sum last, `firmware_string`, `hardware_string`
  (32-byte NUL-padded ASCII, 1..31 chars). For an acquired vendor image the
  `firmware_string` is the DIS firmware string. Both variants have
  `install_approved=False`.
- Checks: `verify_container(normalised, require_ready=True)` is empty; payload of both
  variants equals the authenticated payload; the header diff between variants is exactly
  the 32 SHA bytes plus the flag bit (if it was set).

Golden vectors (no `data/` read needed; the stale SHA is a 32-byte constant):

| Vector | Input | Expected |
|---|---|---|
| V-RT12 | `rt12col-stock-1.00.00.bin[0x50:]` with header `+0x174` ← `19c302e821a80f9655a31db88edb342381f2ff3629242b618968450fa5ddfa92` | partition SHA `234718fd…74b7`; `normalised` with `("RT12COL_1.00.00_260520", "RT12COL_V1.0")` = `b180b27a…c639` byte-for-byte `[J]` |
| V-STOCK | `rt02cr-stock-3.12.02.bin[0x50:]` (flags `0x0981`, stale SHA) | needs `dual-read`; `as-installed` with `("RT02CR_3.12.02_260824", "RT02CR_V3.1")` = the archived file byte-for-byte (F4); `normalised` passes `verify_container` |
| V-25 | `rt02cr-25hz.bin[0x50:]` | `header-sha256` in one pass; `as-installed` with the archived wrapper string = the archived file |

Not decidable offline: which variant and which DFU init type the ring's installer accepts
for a vendor image, and whether a restore works. A rollback container restores the
application only; it cannot recover a ring that stops advertising `[R]`.

### 7.5 Read-plan executor

`execute_read_plan` runs any `ReadPlan` that passes `validate_read_plan`: every read is
1..14 bytes; flash reads lie in `[0x826000, 0x826000 + 0x24000)`; RAM reads (inside
`RAM_WINDOW`) are allowed only for `purpose="chip-id-attestation"` and at most 4; at
most 128 reads; `repeats ∈ {1, 2}`; the CLI requires `--confirm-plan-sha256` equal to
`plan.sha256()`. The plan's ring identity is checked like the partition gate. With
`repeats=2`, both passes must be equal or the result is refused.

### 7.6 CLI (`probe/fwadapter_acquire.py`)

```
python -m probe.fwadapter_acquire plan --payload-length L            # offline; prints the fixed plan; never imports bleak
python -m probe.fwadapter_acquire observe   --address A --expected-name-suffix S --expected-hardware H --expected-firmware F --out NEW_DIR
python -m probe.fwadapter_acquire battery   (same gates)            # one 0x03; refuses if charging
python -m probe.fwadapter_acquire header    (same gates) --confirmed-idle-clients
python -m probe.fwadapter_acquire partition (same gates) --confirmed-idle-clients [--batch-size N]
                                             [--expected-payload-sha256 SHA --expected-header-sha256 SHA] [--quarantine-73 0xNN ...]
python -m probe.fwadapter_acquire read-plan (same gates) --plan PLAN.json --confirm-plan-sha256 SHA
```

`whip.capture` is imported **inside** the device subcommands only. `--out` must not exist
and must not be under `firmware/` or `ios/`; default `build/adapter/acquisitions/`.
These subcommands are run only by the orchestrator, with the user's explicit
confirmation; nothing in A, B or C runs them.

### 7.7 Fake ring (`tests/fwadapter_fake_ring.py`)

`FakeRing(memory: Mapping[int, bytes], *, faults: FaultPlan, dis: RingIdentity)` serves
`CD 01` from a sparse memory map (the partition at `0x826000`, optional RAM bytes such as
a chip-ID byte), replies through a registered notify callback, answers `03` with a
configurable battery/charging state, and records every write. `FaultPlan` options: drop,
duplicate, swap two replies, flip one bit, foreign `0x73` (with subtype), all-zero reply,
delay beyond deadline, header change between passes, wrong UUID. It is shared with C.

---

## 8. Engineer C: onboarding, stand-in build, emulation and structural proofs

### 8.1 API

```python
# whip/fwadapter/emu/__init__.py
def run_required(ctx: EmuContext) -> tuple[ProofResult, ...]     # exactly REQUIRED_EMU_PROOFS[ctx.recipe]

# whip/fwadapter/align.py
def witness(data: bytes, sitemap: SiteMap, references: Mapping[str, bytes], *, floor: float = 0.85) -> AlignmentReport

# whip/fwadapter/attest.py
def plan_chip_id(identity: Identity, sitemap: SiteMap, ring: RingIdentity) -> ReadPlan
def parse_chip_id(plan: ReadPlan, result: ReadResult, *, identity: Identity) -> SensorAttestation

# whip/fwadapter/onboard.py
def run_offline(acquisition_dirs: Sequence[Path], *, ring: RingIdentity, out_dir: Path,
                references: Mapping[str, bytes] | None = None, ledger: Ledger | None = None) -> OnboardingRecord
def apply_attestation(record: OnboardingRecord, attestation: SensorAttestation) -> OnboardingRecord
def propose_ledger_row(record: OnboardingRecord) -> Mapping       # reviewed_by is always None
```

### 8.2 Emulation harness and proofs (`emu/`)

Harness (Unicorn 2.1.4, Cortex-M0): ROM `0x0..0x200000` mapped as a trap region (each
execution there records `r0..r3`, four stack words and the return address, then returns
to `lr`); image mapped at the bias; RAM `0x200000..0x220000` populated from the image's
own reset pool. Boundary stubs are **located function entries** from the SiteMap, never
constants. Any fault, any execution outside mapped code, any call through a null RAM
pointer, and any run that does not return to the sentinel with a balanced stack is a
failure (`EMU_FAULT`), never a skip. Starting point: risk-first's
`rf_startup_emu.py` and the pinned-address Unicorn tests in
`tests/test_fwoptical_unified.py` (ported, not edited).

| Id | Executed and asserted |
|---|---|
| E-STARTUP | `service_setup` from entry to return, on base and output. Gateway `0x4926`: op `0x3100` with r1 = 5, then each `0x3102` gives (database, size, first callback); databases classified by content. Base must register UART, DFU, DIS, FEE7, HID with sizes `a8, a8, fc, fc, 2f4` (F6). Output must register `ctx.expected_services_out`; every registered database and callback equals the base; no gateway argument points into a helper or reclaimed span; the later gateway ops (`0x3104`, `0x3200`, `0x3202`) are unchanged. Negative controls of F6 are fixed test cases. |
| E-A1 | The A1 handler from entry with `A1 04`, `A1 04` again, `A1 05`, `A1 02` packets. Store addresses equal the located layout; timer-create receives `timer_slot_ram` and `producer`; the rate immediate is 4; after `A1 05` the mode byte is 0; on `stk_core` mode 4 is stored before the `accel_wake` boundary. `accel_wake` is a declared boundary stub (running past it reaches an uninitialised RAM function pointer `[R]`). |
| E-HOOK-EQUIV | For each hook, run the vendor function and the patched function from the function entry with raw mode in `{0, 1, 3, 5, 255}`: return value, flags at exit, call log, memory-write log and stack balance identical. |
| E-GESTURE | Mode 4: `sensor_enable` returns without an optical call and without touching the owner mask; chip-control RUN becomes STOP, STOP and RESET unchanged; idle guard returns Z only with link state 2. |
| E-DISCONNECT | Mode 4: vendor cleanup called first, mode (and on layout B active) byte cleared, stop/delete called with **the same address E-A1 saw passed to timer-create**. Other modes: identical to vendor. |
| E-CD | The CD handler executed on the output for every fingerprint read; replies equal the image bytes. |
| E-LIS | Phase 2: the existing V6 register-write sequences, lease tick, lease-only renewal, restore on stop and disconnect, over located addresses. |

Limits stated in every result: ROM, upper stack, RTOS, interrupts and peripherals are
stubs; service IDs are modelled sequentially; these proofs show what application code
asks for, not what the ring does.

### 8.3 Structural acceptance of an unknown image (`align.py`, `onboard.py`)

- **Alignment witness** `[R]` design: token-align the candidate against each reference on
  disk (25 Hz and RT12COL stock; stock 3.12.02 except when it is the masked stand-in).
  Each located role must fall inside an aligned segment of at least one reference and map
  onto that reference's same role; token coverage must be at least `floor`. Known pairs
  align at 92.5..93.6% `[R]`; the floor 0.85 is a proposal with no data from a genuinely
  new image `[D]`. Failure: `NOVEL_CODE`.
- **Dump acceptance:** identify passes; version triple equals the ring's DIS firmware
  string; overlay descriptor ends exactly at the image end (catches truncated or shifted
  reads); CD handler, dispatcher, prelude and DFU timer located once; every ROM BL target
  in the import set; the CD handler's op-1 body is the known form (the code that served
  the bytes is in the bytes).

### 8.4 Chip-ID attestation (`attest.py`)

`plan_chip_id` builds a `ReadPlan(purpose="chip-id-attestation", repeats=2)` with two
reads: the first 14 header bytes at `0x826000` (binds the session to the acquired image;
`expect_base` = those bytes) and one byte at `accel_driver_base_ram` (F15). Four requests
in total. `parse_chip_id` requires both passes equal, header equal to the acquired image,
and chip ID in `{0x23, 0x44}`; anything else is `ATTEST_CHIP`. Executed by B's
`read-plan` subcommand, on the device, by the orchestrator only.

### 8.5 Layout-B template (`helpers_src/stk_gesture_core.S`, `templates/stk_gesture_b.json`)

- Source: the reviewed form of reuse-first's parameterised prototype. Each absolute is a
  `-D` parameter; `LAYOUT_B=1` loads the state base, tests and clears `[base+1]`, also
  clears `[base]`, and stops `base+0x10` (F12).
- `tools/gen_template.py` (developer-only): clang `-c` with the flags of F11, refuse any
  relocation section, concatenate the four `.text.*` sections at section alignment,
  derive the slot table by assembling twice with distinct sentinel values per symbol and
  diffing, then write JSON with `reference_symbols` = stock 3.12.02 values and
  `reference_sha256`.
- Admission rule: the source is reviewed; with layout-A values it reproduces
  `HELPER_BLOB` exactly; the pinned B bytes match a fresh clang run (test skips with an
  explicit `toolchain-unavailable` message, never "pass", when clang is absent); E-HOOK-EQUIV,
  E-GESTURE and E-DISCONNECT pass on stock 3.12.02 **and** on RT12COL stock (two layout-B
  maps). Until admitted, any build using it is capped at `ANALYSIS_ONLY`.

### 8.6 Onboarding state machine (`onboard.py`)

| State | Where | Action | Artifact | Stops when |
|---|---|---|---|---|
| `ACQUIRED` | device (B) | observe, battery, header, partition (+ second partition if stale) | transcripts, dumps | any abort |
| `AUTHENTICATED` | offline | `partition.authenticate` | auth record | `ACQ_UNAUTH`, `ACQ_DISAGREE` |
| `ROLLBACK_BUILT` | offline | `partition.reconstruct` both variants | two containers + hashes | container checks fail |
| `LOCATED` | offline | `identify` (expect `unknown-version`), `locate`, dump acceptance (8.3) | SiteMap JSON | any refusal: **the expected outcome if 3.12.92 has a new form**; the response is a reviewed catalogue change with tests on all known maps, never a looser mask |
| `COMPARED` | offline | `align.witness`; E-STARTUP and E-A1 on the vendor image | alignment report, traces | `NOVEL_CODE`, emulation fault |
| `PROPOSED` | offline | `propose_ledger_row` written to the output dir | proposed row (`reviewed_by: null`) | |
| `ATTESTED` | device (B executes C's plan) | chip-ID read twice | `SensorAttestation` | not `0x23`/`0x44` |

After a human sets `reviewed_by` in `ledger.json`, A's pipeline can reach
`OFFLINE_PROVEN`. The state machine never edits `ledger.json` and never skips a state.

### 8.7 Stand-in build (stock 3.12.02 as an unknown version)

`tests/test_fwadapter_standin.py` and `probe/fwadapter_onboard.py standin` (in memory
by default):

1. `Ledger.load_default().without(<3.12.02 payload and file SHAs>)`.
2. `FakeRing` serves `rt02cr-stock-3.12.02.bin[0x50:]` (vendor header: `0x0981`, stale SHA)
   with DIS strings `RT02CR_V3.1` / `RT02CR_3.12.02_260824` and chip-ID byte `0x23` at the
   located `accel_driver_base_ram`.
3. B: `collect_partition` → unauthenticated; second fake session → `dual-read`;
   `reconstruct` → `as-installed` equals the archived file byte for byte (V-STOCK).
4. A: `identify(normalised)` → `unknown-version`, family `rt02cr`, layout B.
5. A: `locate` → every role equals the stock column of 6.5. The test also asserts that
   file `0x74B6`, `0x7ED4` and `0x2248` on this image are **not** the FEE7 call, DFU timer
   and rate immediate, and that `0x80F8` is protected while `0x7ED4` is a retry-block
   start.
6. C: `align.witness` against 25 Hz and RT12COL references passes.
7. C: attestation `ReadPlan` executed by B against the fake ring → `chip_id=0x23`.
8. A: `plan(recipe="auto", stamp=VersionStamp.none())` → `rate25 + stk_core`, placement
   `x48-branch`, template `stk_gesture_b`; `build()` → every static proof, every required
   emulated proof and the mutation self-test pass; BLE setup block byte-identical; tier
   `ANALYSIS_ONLY` (unregistered).
9. With a test-only `Ledger.with_rows(<proposed row with reviewed_by="test">)` the same
   build reaches `OFFLINE_PROVEN` **in memory**; the test never calls `emit()`.
10. B executes the fingerprint `ReadPlan` against a fake ring serving the **built** image
    → `classify_fingerprint` = `target`; against the base → `base`; against a one-byte
    mutant → `unknown`.
11. `compact-fee7` reproduction on this image refuses (`TEMPLATE_LAYOUT`): the layout-A
    template must not be relocated onto layout B.

No hash is pinned for the stand-in output; the test asserts invariants. The stand-in
proves the pipeline is coherent on a second code map. It proves nothing about 3.12.92.

### 8.8 CLI (`probe/fwadapter_onboard.py`)

```
python -m probe.fwadapter_onboard authenticate ACQ_DIR [ACQ_DIR2]
python -m probe.fwadapter_onboard reconstruct  AUTH.json --out NEW_DIR
python -m probe.fwadapter_onboard locate       CONTAINER --out NEW_DIR
python -m probe.fwadapter_onboard compare      CONTAINER --references 25hz,rt12col
python -m probe.fwadapter_onboard attest-plan  CONTAINER --ring RING.json --out PLAN.json
python -m probe.fwadapter_onboard attest-check PLAN.json RESULT.json
python -m probe.fwadapter_onboard propose      RECORD.json --out ROW.json
python -m probe.fwadapter_onboard standin                         # fully offline rehearsal (8.7)
```

No BLE import; same output-path rules as A.

---

## 9. Interface contracts between A, B and C

### 9.1 Producer → consumer table

| Contract | Producer | Consumer | Exact form | Acceptance test (owner) |
|---|---|---|---|---|
| K1 shared types | A (day 0) | B, C | `contracts.py` of section 5 | `test_fwadapter_lint.py` imports it without bleak/capstone/unicorn (A) |
| K2 `PartitionDump`, `AuthenticatedPartition` | B | C | 5; `partition` = header + exactly `L` payload bytes | V-RT12/V-STOCK/V-25 (B) |
| K3 `RollbackContainer` x2 | B | C → A (`manifest.rollback`) | 5; `install_approved=False` | V vectors (B); P-ROLLBACK (A) |
| K4 normalised container bytes → `identify()` | B | A (via C) | must pass I0..I7 | standin step 4 (C) |
| K5 `SiteMap` | A | C | 5; symbol keys from `CODE_SYMBOLS`/`RAM_SYMBOLS`; `digest` stable | golden JSON equality (A); emu tests consume golden JSON until `locate` lands (C) |
| K6 `EmuRunner` | C | A | `run_required(ctx)` returns exactly the ids of `REQUIRED_EMU_PROOFS[ctx.recipe]` | pipeline refuses `PROOF_MISSING` when C's module is absent (A); emu ids complete (C) |
| K7 `ReadPlan` (attestation) | C | B | 5; `validate_read_plan` rules of 7.5 | executes against `FakeRing` (C), rejects out-of-rule plans (B) |
| K8 `ReadPlan` (fingerprint) | A | B | same schema, flash reads only | standin step 10 (C) |
| K9 `ReadResult` | B | C, A | replies in plan order; `disconnect_confirmed` | fake-ring tests (B) |
| K10 `SensorAttestation` | C | A | chip ID `0x23`/`0x44`; payload SHA and ring must match the build input | P4 refusal tests (A) |
| K11 `HelperTemplate` JSON | C (`stk_gesture_b.json`) | A (`helpers.py` loader) | fields of 5; `code` with slots zero-filled; `reference_sha256` = instantiate(reference_symbols) | loader self-check (A); generator round trip (C) |
| K12 `Ledger` API | A | C | 6.1 (`without`, `with_rows`, `lookup`) | standin steps 1 and 9 (C) |
| K13 `OnboardingRecord` / proposed row | C | human → A | `reviewed_by: None`; never applied automatically | `test_fwadapter_onboard.py` (C) |
| K14 `FakeRing` | B | C | 7.7 | used by standin (C) |

### 9.2 Rules all three follow

- One offset convention: file offsets everywhere; `AbsAddr` only for runtime addresses.
- No module under `whip/fwadapter/` imports `bleak` or `whip.capture`; only
  `probe/fwadapter_acquire.py` does, inside device subcommands.
- No file under `firmware/`, `data/`, `ios/` is written by any code or test; a session
  fixture fails the run if `git status --porcelain firmware data ios` changes.
- No code path reads the revoked image past hashing it; no test constructs it.
- Contract changes: proposed in a PR touching only `contracts.py` and this section,
  approved by all three owners.

### 9.3 Milestones

| Milestone | A | B | C |
|---|---|---|---|
| M0 (day 0) | `contracts.py`, `tests/data/fwadapter_golden.json` | start | start |
| M1 | container, identify, thumb, codemap, sigdsl, locate: golden table on the three maps + siblings; lint | `acquire.py`, `partition.py`, fake ring; V vectors | harness, E-STARTUP, E-A1 on the three vendor maps using golden symbols |
| M2 | `rate25`, `stk_core` (template A), pipeline, static proofs, oracle tier, tier agreement: `7e2b3e2e…` via portable `fee7-db`, V1 via `rate25` + V1 extras | read-plan executor, acquisition CLI with `plan` offline | template B, E-HOOK-EQUIV, E-GESTURE, E-DISCONNECT, E-CD |
| M3 | mutation self-test, fingerprint, manifest, emit, CLI | CLI tests | align, attest, onboard, stand-in end to end |
| M4 (phase 2) | `lis2dw12_core` = V6 and V7 pins; optional `hid` = V8 pin | | E-LIS |

---

## 10. Test plan

All offline: `.venv/bin/python -m pytest tests/test_fwadapter_*.py -q`. No network, no BLE.

**A**

- `test_fwadapter_container.py`: seven archived images parse with the expected header
  state; `78563412` → `CONTAINER_FOREIGN`; truncation, wrong UUID, open tail chain, two
  descriptors, two or four version records each refuse with their code; deny-list by
  injected hash, plus a check that hashing the on-disk revoked file refuses at I0 before
  parsing.
- `test_fwadapter_thumb.py`: BL/B/Bcc/LDR round trips against capstone over every
  instruction of the three maps; `_bl` parity with `whip.fwoptical_io._bl`; ROM-target
  BLs (J1/J2 ≠ 1) decode.
- `test_fwadapter_sigdsl.py`: masks per token; margin metric reproduces 19 / 5 / 9 / 7.
- `test_fwadapter_locate.py`: golden equality on stock, 25 Hz, RT12, 33 Hz, 50 Hz;
  `ALREADY_PATCHED` on optical-off V1/V2, RT12COL V1..V10 and in-memory `7e2b3e2e…`
  (disconnect-hook retargeting asserted specifically); per anchor: one flipped fixed
  byte → `SIG_MISSING`, window copied elsewhere → `SIG_AMBIGUOUS`, flipped BL
  displacement → `TARGET_SIG`/`BAD_OPERAND`; third arm-04 form → `FORM_UNKNOWN`; one
  notify NOP only → `FORM_MIXED`; raw immediate 7 → `FORM_UNKNOWN`; the `0x1C738`
  coincidence adjudicated, the same word placed in a literal pool with an `ldr` user
  refused.
- `test_fwadapter_protect.py`: one edit inside each protected range → `EDIT_PROTECTED`;
  DFU timer signature broken → `PROTECT_UNLOCATED` and no build; on stock, `0x80F8`
  protected and `0x7ED4` not.
- `test_fwadapter_recipes.py`: tier agreement (portable `stk_core` + `fee7-db` on 25 Hz =
  `patch_map()` and `7e2b3e2e…`; `rate25` + V1 extras on RT12 = V1 pin); `rate25` on the
  33 Hz and 50 Hz bases sets the immediate to 4 and nothing else; `reproduce --all`
  equals every oracle pin and `firmware/SHA256SUMS` where listed.
- `test_fwadapter_pipeline.py`: determinism; `PROOF_MISSING` when no EmuRunner;
  `IMAGE_UNREGISTERED` for unknown versions; `emit()` refuses existing or forbidden paths
  and non-`OFFLINE_PROVEN` tiers; `STAMP_UNDECIDED`.
- `test_fwadapter_mutation.py`: every D1..D10 mutant refused by its named proof; the D1
  mutants do not hash to the revoked SHA.
- `test_fwadapter_fingerprint.py`, `test_fwadapter_manifest.py`: coverage equality, JSON
  round trip, schema, self-hash stability across two builds.
- `test_fwadapter_lint.py`: rule L1; no `bleak`/`whip.capture` after importing every
  `whip.fwadapter` module and `probe.fwadapter`.

**B**

- `test_fwadapter_partition.py`: V-RT12, V-STOCK, V-25; authentication outcomes;
  `ACQ_DISAGREE` on differing second read; wrapper string bounds.
- `test_fwadapter_acquire.py` (fake ring): first-reply outcomes (all-zero, wrong command,
  timeout, second packet); every `FaultPlan` aborts with the exact number of writes
  asserted and no artifact; quarantine opt-in and overflow; budget + 1 unsendable;
  batching with injected reorder caught; header change between passes; read-plan rules
  (RAM read in a fingerprint plan, 15-byte read, 129 reads, wrong plan hash) refused.
- `test_fwadapter_acquire_cli.py`: `plan` subcommand leaves `bleak` unimported; identity
  gates refuse on any mismatch before the first write (fake client); output-path rules.

**C**

- `test_fwadapter_emu_startup.py`: F6 results and both negative controls as fixed
  assertions on the three maps.
- `test_fwadapter_emu_a1.py`: store addresses and timer slot per layout (F7).
- `test_fwadapter_emu_hooks.py`: E-HOOK-EQUIV, E-GESTURE, E-DISCONNECT for template A on
  25 Hz (must agree with the existing pinned tests) and template B on stock and RT12.
- `test_fwadapter_template_b.py`: layout-A parameters reproduce `HELPER_BLOB`; pinned B
  bytes match clang (or `toolchain-unavailable`); slot property test.
- `test_fwadapter_align.py`, `test_fwadapter_attest.py`, `test_fwadapter_onboard.py`,
  `test_fwadapter_standin.py` (8.7).

**Regression.** The 13 focused files must still give 323 passed / 1 failed / 1 skipped
(F19). The failing test concerns the revoked file at the old artifact path and must not
be "fixed" by overwriting that file.

---

## 11. Not provable offline

| Goal element | Why it cannot be shown offline |
|---|---|
| Anything about `RT02CR_3.12.92_260428` | The image is not in the repo. Its size, header state, layout, site forms, signature uniqueness and RAM map are unknown until acquired. |
| "Any Colmi R02-type image, every family/version" | Three code maps of one codebase are known. RT02R / RT02R12 have no bytes here; `R02_V3.0` uses another container. The adapter can guarantee refusal of what it cannot locate, not success on an unseen image. Uniqueness and margins on three maps do not bound a fourth. |
| Which accelerometer D507 carries | The chip ID is a RAM byte set at runtime; both driver paths are in every image. Whether the `0x48` branch can ever run on that ring (for example a transient chip ID) is not decidable statically. |
| CD01 exists and is read-only on 3.12.92 | The first `CD 01` reaches unread code, and in the known builds every command runs a stateful prelude first `[R]`. |
| Header-SHA self-authentication | Stale in both vendor-origin samples; the scope of the stored value is unknown `[R]`. |
| Boot, advertising, GATT acceptance | E-STARTUP shows what the application asks the stack to register, not that the upper stack accepts it or that the ring advertises. A passed DFU CHECK does not prove boot `[R]`. |
| 25 Hz on 3.12.92 | The delivered period was `N × 10` ms where the instruction says `N × 8` on one lineage `[R]`; never measured on 3.12.02 or 3.12.92. |
| Fresh motion, no stale-sample freeze | Freshness is distinct XYZ on a worn ring; rate and loss are compatible with frozen data `[R]`. |
| `A1 04` / `A1 05` + `A1 02` return to Health | Emulation covers application paths with stubbed callees; optical restart, Health jobs, steps and sleep continuity, LEDs and battery are physical. |
| UART/DFU/DIS/HID preserved | Offline: byte identity plus emulated registration. On-ring service availability is physical. |
| Dead-branch reuse safety | Static scans cannot see register-indirect, computed, ROM or upper-stack references. |
| Helper stack and interrupt behaviour | Static push counts only; real headroom and interrupt interaction are physical. |
| Alignment floor | 0.85 has no data from a genuinely different image. |
| CD01 batching on RT02CR | Only RT12COL batching was exercised `[R]`. |
| Version-date stamp harmlessness on RT02CR | RT12COL stamped builds booted `[R]`; no RT02CR evidence. |
| Rollback | Installer acceptance of `as-installed` vs `normalised`, DFU init type 1 vs 4, and restore success are unknown for both families. No non-BLE recovery route exists if the application stops advertising `[R]`. |
| Post-flash fingerprint | Executing it is a device action, and it authenticates sampled bytes only. |

---

## 12. Decisions needed from the user

1. **Dead `0x48`-branch placement on RT02CR.** The recorded approval covers retiring FEE7
   only. This design recommends the dead branch because it leaves all BLE code
   untouched, and its failure mode on a mis-attested ring (accelerometer config skipped
   for an unexpected ID) still leaves DFU reachable, whereas a service-setup failure does
   not. It needs an explicit yes before any forward RT02CR build leaves `ANALYSIS_ONLY`.
2. **Version stamp for RT02CR forward builds**: none, or a date stamp (for example
   `9NNNNN`) so DIS distinguishes the build from stock. Unproven on RT02CR.
3. **Rollback drill as the first write on D507**: flash the ring's own `normalised`
   reconstructed container before any unified image. It is the smallest possible first
   write and tests DFU acceptance and boot; its risk is not zero.
4. **Vendor CDN lookup** for `RT02CR_V3.1/RT02CR_3.12.92_260428.bin` (a network action
   `[U]` whether served). A vendor file would be an independent witness of the payload.
5. **Write and review the layout-B STK template.** New helper bytes; the stand-in build
   depends on it.
6. **Corrected RT12COL variants** (V6 with the vendor `0xFFFF` mask; HID with the derived
   notify wrapper). They change pinned digests and are out of scope until requested.

**Flash-side contract (outside A, B and C).** The adapter emits; a flash tool must
enforce. Required of any tool that flashes an adapter image: manifest whose
`output.sha256` matches; tier `OFFLINE_PROVEN`; hash on no deny-list; ring DIS identity
equals the base's and the base fingerprint read from the ring matches; a
`SensorAttestation` for this ring matching the manifest; this ring's rollback container
present and pinned, with a rollback-drill evidence record; battery ≥ 40%, not charging,
Health mode, history saved, dry run passed, typed confirmation; after reboot, DIS version
then the full fingerprint before any command is enabled. Today's `whip/flashing.py` does
not meet this. Historical (F20, fixed 2026-12-16): its deny-list lacked the RT02CR
revoked hash; it now lists it and `preflight` consults the adapter's file and payload
deny-lists. Remaining gaps: a charging ring is not refused, and no adapter-manifest
check exists under `--allow-unpinned`.

---

## 12a. Review round 2 fixes (2026-12-16)

Offline only: no ring, BLE connection, DFU or phone deploy. Every item below has a
regression test in `tests/test_fwadapter_review_r2.py` (or an updated existing
test) that fails on the pre-change code and passes now; none of it is physical
validation. The pinned outputs are unchanged: the RT02CR compact candidate
`7e2b3e2e…`, the RT12COL V1 plan output and every oracle row still reproduce byte
for byte, and every known plan produces the same image as before.

- **Data reads into a helper host (thumb-correctness-r2-01).** Constraint 8,
  P-CLOSURE (on the output) and P7 (every `helper` edit, `fee7-db` included) refuse
  when an instruction outside the host reads data inside it through
  `ldr rX,[pc,#imm]` or `adr`. Clause mutant D12 "outside ldr into the host".
- **RAM-executed code (thumb-correctness-r2-02).** `codemap.build(ram_code=...)`
  decodes the reset pool's RAM-image block linearly at its execution address; its
  BLs into flash are CodeMap roots and `ram` inbound edges (`ram_callers`). They
  feed P7 interior edges, constraint 8, P-CLOSURE, P-BL-TARGETS and every
  callers()-uniqueness check. LIMIT: RAM code is decoded linearly, not by control
  flow (data words may add spurious edges: more refusals, never fewer).
- **Cortex-M0+ ISA and alignment (thumb-correctness-r2-03).** Templates are
  linearly decoded at load (slots skipped); P-BL-TARGETS has an `isa` clause over
  every code edit and helper span (`thumb.isa_problems`: invalid, UDF, SVC, BKPT,
  any 32-bit form other than BL/MSR/MRS/DSB/DMB/ISB). The emulator faults on any
  executed non-ARMv6-M encoding and on any unaligned halfword/word access.
- **Boot path (boot-services-r2-01).** Locator group `boot` (a protect group):
  service setup must have exactly one static call; the BFS path from the entry
  vector to `main()` (BL, tail call, literal code pointer), `main()` and its direct
  init callees are protected. P-SVC-STATIC re-checks the boot call (`boot` clause,
  D12 mutant).
- **DFU command state machine (boot-services-r2-02).** New anchor
  `dfu_init_handler`; its sole caller's function is the BC-frame dispatcher (route
  2: it shares the RAM frame buffer literal with the callback closure's frame
  copier). The DFU closure now holds the dispatcher's BL closure (START..END
  handlers), the reply callback found through the one setter that stores the DFU
  state struct's reply field, the setter and its boot registrar, plus bounded flash
  data spans those functions load (`protect.flash_data_reads`). On the known maps
  the DFU closure grows from 19 to 139/140 functions; no plan edit lies in it.
  UNRESOLVED: no E-DFU emulation drives START/INIT/DATA/CHECK/END yet; the state
  machine is protected statically (P7, P-PROTECT, P-DFU, D4 mutants) only.
- **Setup buffers (boot-services-r2-03).** E-STARTUP compares every pointer
  argument as a buffer (Thumb pointer: the function's spans; data pointer: the
  flash data extent). Setup's complete call closure, the tables it loads (e.g. the
  GATT client callback table) and functions those tables point at are protected.
- **rate25 roles (boot-services-r2-04).** Roles `queue_retry_uart_limit`,
  `queue_retry_uart_delay`, `queue_retry_dfu_limit`, `queue_retry_dfu_delay` with
  separate closed sets for limits and delay arguments; a known static finding notes
  that rate25 on vendor bases changes the DFU-service 0xBC queue retry limit and
  delay argument (20 -> 2). Decision: that queue drain is NOT protected (upstream
  lineage images already change it; DFU command replies bypass it).
- **Signature soundness.** Patched forms of `sensor_enable` count only at a called
  function entry; `disc_hook` is ALREADY_PATCHED only when its target wraps the
  vendor cleanup, else TARGET_SIG; a protect group that failed for another reason
  refuses PROTECT_UNLOCATED even when other groups look patched. Every masked `<bl>`
  of a matched anchor is typed (evidenced entry, RAM code, or a ROM import some
  other BL also calls). Twelve roles whose "second route" could never disagree are
  now declared single-route (`locate.SINGLE_ROUTE_ROLES`): rule E5 is NOT met for
  them and the SiteMap says so.
- **Acquisition.** `check_transcript` binds a dump to THE head after its
  `partition_complete` row, that row's values, the payload phase's batch size and
  the identity rows; `authenticate` refuses two dumps with one transcript genesis.
  `acquire.load_read_result` binds read-plan results to their transcript;
  P4, `attest-check`, `container --attestation` and fingerprint classification
  accept only session-bound results. Batch sizes above 1 need
  `--accept-untested-batching`; the stand-in now rehearses batch 1. A revoked
  payload is never written as `partition.bin`.
- **Safety gates.** Output paths are resolved (symlinks before `..`) and the
  resolved path is written; the onboarding CLI and every locator entry point
  deny-check the image; reserved DIS identities (revoked RT12COL V3/V4/V5,
  `RT02CR_3.12.00_251205`) refuse as stamps; the nested-header flags word may change
  only by the not_ready bit (P-DIFF/P-CONTAINER, recorded in the manifest);
  `materialise` re-checks the plan against its base (deny-list, SiteMap identity,
  P7) and denies revoked outputs; `emit` writes only results issued by `build` in
  this process with an unchanged manifest; a dual-read build pins the as-installed
  rollback it writes, records `content_authenticated: false` and a flash blocker,
  and P-ROLLBACK fails on a withheld variant.
- **Self-tests.** E-GESTURE and E-A1 run their checks on negative controls (the
  vendor base; a charging run that replies `A1 FF`) and fail if a check stays
  silent. D7 mutants are consistent (plan and image agree); D12 clause mutants
  must be killed by their named clause (`mutation.REQUIRED_CLAUSES`).
- **Ledger.** The five base rows' `sitemap_digest` values were re-seeded after a
  script showed every site, symbol, service and notify slot identical to the
  pre-change locator (the protected set, DFU closure and routes changed).

## 12b. Review round 3 fixes (2026-12-16)

Offline only: no ring, BLE connection, DFU or phone deploy. Each item has a
regression test in `tests/test_fwadapter_review_r3.py` (or an updated existing
test). The pinned outputs are unchanged: no image byte of any plan changed; the
RT02CR compact candidate `7e2b3e2e…`, the RT12COL V1 output and every oracle row
reproduce byte for byte (`tests/test_fwadapter_recipes.py`). None of this is
physical validation.

- **Removed calls (thumb-correctness-r3-01).** P7 refuses `CONSTRAINT` for any
  `nop` edit that removes a BL unless `liveness.removed_call_problems` shows r0..r3
  and the flags written before read on every static path (callees analysed to a
  bounded depth; r0/r1 tracked through later calls; any unknown flow is a read).
  Pure Python, no capstone. Stated limits: r2/r3 are taken as AAPCS-clobbered
  after a later call, and only r0 counts as a result at the caller's return.
- **Helper edges (thumb-correctness-r3-02).** Template admission refuses any
  bl/b/bcc, ldr literal or adr leaving the template outside a declared slot;
  P-CLOSURE decodes the placed helper and has the clause "undeclared edges leaving
  the helper" (required D12 clause mutant).
- **DFU reassembly timer lifecycle (boot-services-r3-01).** Every function that
  loads `dfu_timer_fn`'s one RAM state literal, the Thumb pointers they load (the
  timeout callback) and their BL closures join the DFU closure: creator, callback,
  stop and disconnect reset on all three maps. D11 mutant "DFU timer-create BL
  nop'd" is killed by P-DFU. `ROM_TIMER_CREATE_DEFAULT` was a misnomer: 0x13694 is
  the restart call (`ROM_TIMER_RESTART`).
- **Advertising lifecycle (boot-services-r3-02).** New protect group `gap`, derived
  from `disc_hook`: the GAP dispatcher, its handlers, the advertising (re)start
  routine, its leaf gateway wrappers and every function calling them (advertising
  data builder with the 16-bit UUID list, GAP init); the connection-state handler
  except the 4-byte `disc_hook` slot. UNRESOLVED: no E-ADV emulation drives the
  stack-ready and disconnect paths; the lifecycle is protected statically only
  (P7, P-PROTECT, D4 mutants). (Since closed by the emulated proof E-ADV: see
  UNIFIED_ADAPTER_PHASE2.md section 12.8.)
- **Locator soundness (signature-soundness-r3).** raw_start refuses any edge into
  the r7 path except the ladder's arm-4 beq; notify subtypes come from backward
  dataflow over every predecessor path (paths that disagree refuse); `a1_handler`
  and `producer` second routes are computed independently and compared by
  `add_site`; `service_call_*` are declared single-route.
- **Acquisition (acquisition-safety-r3-01..03).** Every authentication tier needs a
  verified session; reconstruct checks the embedded version against DIS for
  `header-sha256` too. Device evidence is opt-in: only a client registered by the
  real BLE connector is a device; the CLI writes `device_evidence` into the
  transcript's device row and `load_read_result`/`load_dump` re-tag from it; fake
  ring sessions stay simulated. Onboarding records `simulated_session`; a build on
  it is capped at ANALYSIS_ONLY. Quarantine evidence subtypes come from the observe
  transcript's notification rows, never from `report.json`.
- **Safety gates (safety-gates-r3-01..03).** A recipe whose required emulation has
  no behaviour proof (E-GESTURE, E-HOOK-EQUIV or E-LIS), e.g. bare `rate25`, is
  capped at ANALYSIS_ONLY. `RT02CR_3.12.92_260428` (the PoC ring's stock DIS) is a
  reserved identity; a forward stamp with `wrapper=False` is capped. `fingerprint
  --manifest` verifies the manifest and the plan hash, and `--classify` needs
  `--base/--image` and re-derives coverage.
- **Test quality.** E-GESTURE clauses are checked by single-clause synthetic
  controls; byte mutants 0x01/0x11/0xff are killed; the preflight adapter deny-list,
  the transcript reply-row clause and the rewrapped revoked RT12COL payload have
  killing tests; the late-reply test no longer races a timer.
- **Ledger.** The five base rows' `sitemap_digest` values were re-seeded: the
  protected set, DFU closure and some routes changed; sites, symbols, services
  and notify slots did not.

## 13. Evidence produced by the judge

Scratch directory (read-only on the repo; images analysed in memory; no artifact
written to disk except clang objects):
`/private/tmp/claude-501/-Users-akashanand-Claude-Whip/0f7c2921-1c89-49c2-9611-7f6698c67b73/scratchpad/adapter/judge_opus/`.

| Script / command | Shows |
|---|---|
| `jlib.py` | Judge's BL/B/LDR decoders, masked search, guards against reading the revoked file |
| `v1_container.py` (+ inline overlay check) | F1..F4 |
| `v2_sigs.py` | F5, F18, coincidence offsets, retry/conn-param/maintenance/lease anchors |
| inline numpy margin checks | margin metric (1.3, 6.4) |
| `../risk_first/rf_startup_emu.py` (read, then run) | F6 |
| inline disassembly | F7, link-state derivation, `0x7E30` role on 25 Hz |
| inline A1 route check | F8 |
| `v4_repro.py` | F9 (signature-only derivation, `7e2b3e2e…` reproduced, symbols on five images) |
| `../design_reuse/dr06_portable_rt12_v1.py` (read, then run) | F10 |
| clang `-c` + pyelftools (inline), `helpers_j.o` | F11 |
| clang `-c` of `../design_reuse/stk_gesture_core.S` with A and B parameters, `core_A.o`, `core_B.o` | F12 |
| `v3_x48.py` | F13, DFU timer target |
| `v5_dfu_closure.py` + retry-block check | F14, carve-out finding |
| inline chip-ID literal check | F15 |
| inline HID sender check | F16 |
| inline partition check (reads `data/…/report.json` and the partition read-only) | F17 |
| 13-file pytest run | F19 |

Not done by the judge: no adapter code written; no test added to the repo; no image
written to disk; no layout-B build or emulation; no RT12COL V6..V10 re-expression
through a locator; no alignment-witness implementation; nothing learned about
`RT02CR_3.12.92_260428`. `git status` before this file was written showed only the
untracked `docs/R02_FIRMWARE_FAMILIES.md`.

---

## 14. Status and evidence (final offline verification, 2026-12-16)

One fresh verification pass that trusted no earlier report. Entirely offline: no BLE
scan or connection, no DFU, no flash, no phone deploy; no ring was touched. Repository
HEAD `6bf61d8`; the adapter is untracked in the working tree. Scratch output lives in
`/tmp/claude_fwadapter_verify/` (outside the repository). Nothing was written under
`firmware/`, `data/` or `ios/`. **Nothing in this section is physical validation.**

### 14.1 Tests

| Run | Result |
|---|---|
| `.venv/bin/python -m pytest tests/test_fwadapter_*.py -q -p no:cacheprovider` (27 files) | **767 passed, 0 failed, 0 skipped**, 594.16 s |
| `.venv/bin/python -m pytest tests -q -p no:cacheprovider -rfEs` (whole suite, 5481 collected) | **3941 passed, 130 failed, 979 skipped, 431 errors**, 725.07 s; the process completed (no Unicorn illegal-instruction crash occurred in this run) |

Adapter tests per file (collected = passed): acquire 116, acquire_cli 90, align 9,
attest 13, c_lint 8, container 30, emu_a1 8, emu_hooks 10, emu_startup 10,
fingerprint 7, lint 8, locate 70, manifest 5, mutation 6, onboard 50, partition 78,
pipeline 27, protect 8, recipes 20, review_r1 38, review_r1_acq 16, review_r2 64,
review_r3 41, sigdsl 11, standin 9, template_b 8, thumb 7.

Whole-suite failures and errors lie in 34 files, none an adapter file. All 34 are
tracked, unchanged against HEAD (`git diff --quiet HEAD`), and none imports
`whip.flashing`, `probe.flash` or `whip.fwadapter`. Causes, from the log:

| Cause | Count |
|---|---|
| A pinned/reviewed Clang, Zig or Swift toolchain is required ("never skip"): `test_control_mailbox`, `test_control_owner`, `test_supervisor_wake`, `test_stock_*`, `test_unified_discovery`, `test_wechat_startup`, `test_discovery_budget`, `test_indicator_relocation`, `test_raw_relocation_trial`, `test_runtime_stamp16`, … | 280 |
| `ProofIntegrityError: proof file unavailable: _ops.py`: those fixtures hash every `sys.modules` file under the repo root; `torch.ops` has the relative `__file__` `_ops.py`, and torch is imported earlier in a whole-suite run by the tracked `tests/test_audit.py`, `test_model.py` and `test_realtime.py` | 85 |
| CD01 diagnostic readers (`test_fwboot_*`, `test_fwcapacity_*`, `test_fwrom_*`, `test_fwram_read`, `test_fwstack_gateway`): "fixed diagnostic/gateway transaction budget exceeded" | 16 |
| The same readers: request packet `cd010e0082d4…` where `cd010e0082de…` is expected | 10 |
| `unified archive differs from the strict unified build` | 1 |
| Other assertion forms in the same 34 files (not classified individually) | 169 |
| **Total failed + errors** | **561** |

Whether these exist without the adapter was checked by running the whole suite on a
`git archive HEAD` export in `/tmp` (revoked RT02CR image excluded, never copied):
158 failed, 3130 passed, 963 skipped, 459 errors (4710 tests: no adapter tests and no
untracked `test_gesture_accuracy.py`). **All 561 failing or erroring test ids of the
working-tree run also fail or error at HEAD; zero are new.** The export has 56
additional ones, caused by files a bare export lacks (`web/`, `ios/` fixtures,
ignored `firmware/unified/build-*/manifest.json`). The failures therefore predate the
adapter and the `whip/flashing.py` change. They are environment and archive issues of
the existing firmware-research suite: toolchains not installed, module-order
sensitivity, and diagnostic-reader expectations. They were not fixed here.

### 14.2 Rebuilds through the CLI

Run from the clean directory `/tmp/claude_fwadapter_verify/cli` with `PYTHONPATH` set
to the repository.

**Oracle tier**, `python -m probe.fwadapter reproduce --all`, run twice: 12/12 rows
`OK` both times (computed equals pinned, and equals `firmware/SHA256SUMS` where listed).
Full digests, recomputed in memory twice each (equal both times):

| Row | SHA-256 | In SHA256SUMS |
|---|---|---|
| rt02cr/compact-fee7 | `7e2b3e2e61906031f5b79262ca39022fc34518ab421f814a586f9e49f8691243` | not listed |
| rt02cr/optical-off-v2 | `0d18a0fa860d58ab8f984b5f542f45dac105241f47bf1c2af41321eb0431e14c` | equal |
| rt12col/v1 | `52736f328dd2ea60e284a25438284447b54837e93a0dbcc2da88737968b4483b` | equal |
| rt12col/v2 | `cca729f1b36543bea9d1076c8cf7a39542db608df40e24b9ce2920753e2efab4` | equal |
| rt12col/v3 (revoked: digest only) | `ea5b7a61041d7c64213307018a29f7dc6d803a135afd94d1f1a25178c0ab5026` | equal |
| rt12col/v4-lp2 (revoked: digest only) | `21de9507955e102e846932f1d3c1b16e736a73d9d355560af8cf89cc61093d78` | equal |
| rt12col/v5-lp1 (revoked: digest only) | `23267b5e25e65591349861048c24b72b5cdbc60ea2d583a58315b4cd33d38217` | equal |
| rt12col/v6 | `e92c5bc0d2751c3348aeea56ece4e5b5693baf1f6ba45c2a869c2d79729e134d` | equal |
| rt12col/v7 | `cb815abea8d0ed0b4734b83790a45f632113e0bed4184de606b897727d4e9bd5` | equal |
| rt12col/v8 | `a8be4e97051b25adffaadfd7f23632c54f396c6711960edf7dd0bfce9d683fc6` | equal |
| rt12col/v9 | `27fdfa741407da90def1a1124f8f551503d519d8ef730d30e61fa195476339ef` | equal |
| rt12col/v10 | `7e04ae9973341233d2dbbe06fc6eb4c228aab625b1c3687462416edbe7d21ce2` | equal |

**Signature-located reproductions** (in memory, API; the CLI `--stamp` has no
`release` field, so RT12COL V1 cannot be expressed through `build`):

- `stk_core` + `fee7-db` on `rt02cr-25hz.bin`: 7 edits, output `7e2b3e2e…1243` (equals
  the pin), ceiling `REPRODUCTION_ONLY`. `build()` refuses it with `R-PROOF-FAILED` at P10
  (`E-STARTUP`), as designed (boot-services-r1-01).
- `rt12col_v1` (release `1.00.01_`, date `260927`) on `rt12col-stock-1.00.00.bin`:
  18 edits, output `52736f32…483b`, byte-for-byte the archived V1 file; ceiling
  `REPRODUCTION_ONLY`.

**Forward builds**, `python -m probe.fwadapter build BASE … --stamp none` (in memory, no
`--out`), each run twice:

| Base | Options | Result |
|---|---|---|
| `rt02cr-25hz.bin` | `--recipe stk_core --placement x48-branch --assume-chip-id 0x23` | `ANALYSIS_ONLY`, `86ecb810de37107f79666dc1e41eb67c8ce33f5141563d93342fb202c7ed7848` both runs |
| `rt02cr-stock-3.12.02.bin` | same | `ANALYSIS_ONLY`, `f4eb7ba24ec54a31e8277bba22553cfb34ae456cee5ded5cba79c5355d40f2be` both runs |
| `rt02cr-25hz.bin` | `--placement fee7-db` | exit 2: `R-PROOF-FAILED at P10: ['E-STARTUP']` |
| `rt12col-stock-1.00.00.bin` | `--recipe auto --assume-chip-id 0x44` | exit 2 both runs: `R-RECIPE-NONE at P5`, `lis2dw12_v6` phase 2 not admitted ("use the oracle tier for V6..V10") |
| `rt02cr-25hz.bin` | the x48 build with `--out /tmp/…/emit_should_refuse` | exit 2: `R-IMAGE-UNREGISTERED at P14 {'tier': 'ANALYSIS_ONLY'}`; the directory was not created |

In memory, `stk_core` x48 on `rt02cr-33hz.bin` and `rt02cr-low-latency.bin` also give
`86ecb810…7848` (after `rate25` their payloads equal the 25 Hz payload). No forward x48
build has a pin, because none has ever been pinned, emitted or booted. Every forward
build is `ANALYSIS_ONLY`: no ledger row has `reviewed_by`, the chip ID was assumed,
`--stamp none` keeps the base DIS identity, RT02CR x48 placement has no recorded
approval, and on layout B `stk_gesture_b` is not admitted. Each successful `build`
also passed its in-build P12 fresh-process determinism check.

**Stand-in** (`python -m probe.fwadapter_onboard standin`, run twice, identical
output): single read `R-ACQ-UNAUTH`; second session `dual-read`; state `ATTESTED`;
chip `0x23`; tier `ANALYSIS_ONLY`; `proofs_failed: []`; SHA-256 `f4eb7ba2…f2be`. That
equals the direct CLI build of the archived vendor container: the vendor and
normalised containers locate to the same SiteMap digest (`098b65da…`), and `apply`
refreshes the header. Fingerprint verdicts: target `target`, base `base`, one-byte
mutant `unknown`. `compact_on_layout_b` gives `R-TEMPLATE-LAYOUT`; the fee7-db variant
gives `R-PROOF-FAILED`. The stand-in uses the simulated ring of
`tests/fwadapter_fake_ring.py`; it proves nothing about 3.12.92.

**`selftest` census.** Located: 25 Hz, 33 Hz, low-latency, stock 3.12.02, RT12COL stock
1.00.00, each anchor exactly once. `R-ALREADY-PATCHED`: optical-off V1 and V2, RT12COL
V1, V2, V6, V7, V8, V9 and V10. Revoked (hashed only, not parsed): the RT02CR unified-V1
file (`b1070bed…`) and RT12COL V3, V4-LP2 and V5-LP1.

### 14.3 Runbook rehearsal (simulated ring only)

`/tmp/claude_fwadapter_verify/rehearse.sh` ran the command shapes of section 15 with
`tests/fwadapter_fake_ring.py` serving stock 3.12.02. The acquisition CLI was called
in-process with the fake connector; `bleak` was never loaded. Observed:

- `header`: 148 CD01 requests.
- `partition`: 10,002 requests per session. Session 1 exited 4 (stale header SHA); the
  second session matched as witness.
- `onboard`: state `PROPOSED`, auth `dual-read`. Only the as-installed rollback was
  written, named `…DUAL-READ-CONTENT-UNAUTHENTICATED…`.
- `attest-plan`: reads (0x826000, 14) and (0x20bd98, 1). Its attestation `read-plan`
  sent 5 requests (4 + sentinel), and `attest-check` gave chip `0x23`.
- CLI `build`: `ANALYSIS_ONLY`; `--out` was refused at P14.
- Ring-bound fingerprint plans (R13 below): 46 requests each (45 reads + sentinel).
  They classified `base` before and `target` after on the simulated ring, and `base`
  when the post-flash plan was served the base image.
- `probe.flash ROLLBACK --dry-run --allow-unpinned --init-type 1`: 135 chunks, 674 BLE
  writes, "no connection attempted".

This shows that the commands fit together. It does not show that a ring behaves this
way.

### 14.4 Repository state

`git status --short -- firmware data` prints nothing: `firmware/*.bin`,
`firmware/SHA256SUMS` and `data/` are unchanged. The only tracked change is
`whip/flashing.py` (+13 lines: the revoked RT02CR hash and the adapter deny-list
lookup; see safety-gates-r1-09 in 14.8).

Untracked: `whip/fwadapter/`, `probe/fwadapter.py`, `probe/fwadapter_acquire.py`,
`probe/fwadapter_onboard.py`, 27 `tests/test_fwadapter_*.py` files,
`tests/fwadapter_fake_ring.py`, `tests/data/fwadapter_golden.json`, this file and
`docs/R02_FIRMWARE_FAMILIES.md`. `tests/test_gesture_accuracy.py` is also untracked
but is not part of the adapter.

The revoked image was only hashed. It was never copied, emitted or rebundled.

### 14.5 Proven offline

This covers only the three known code maps: the RT02CR 3.12.07 lineage, RT02CR stock
3.12.02 and RT12COL 1.00.00.

- **Location.** Every role is located exactly once by structural signature on the five
  base images, with no site offset in adapter code (lint test). Every derived image is
  refused as already patched or revoked.
- **Reproduction.** The signature-located plans reproduce the pinned compact candidate
  and RT12COL V1 byte for byte. All 12 oracle rows reproduce their pins.
- **Forward x48 builds on 25 Hz and stock 3.12.02.** They are deterministic (two CLI runs
  plus the in-build fresh-process check). BLE setup and every service database stay
  byte-identical. They pass every static proof, every emulated proof their recipe
  requires, and the mutation self-test.
- **Refusals.** The adapter refuses:
  - the fee7-db shape (E-STARTUP);
  - RT12COL forward LIS2DW12 builds (not admitted);
  - the layout-A template on layout B;
  - emit of anything below `OFFLINE_PROVEN`;
  - revoked inputs and outputs.
- **Pipeline.** Acquisition → onboarding → attestation → build → fingerprint is coherent
  end to end against the simulated ring.

"Emulated" means application code run under Unicorn with ROM, upper stack, RTOS,
interrupts and peripherals stubbed. It shows what the application asks for, not what
a ring does.

### 14.6 Not proven

Everything in section 11 and in `onboard.NOT_PROVEN`, in particular:

- Anything about `RT02CR_3.12.92_260428` (COLMI R02_D507). Its image has not been
  acquired; its layout, signatures, header state and accelerometer are unknown.
- Boot, advertising and GATT acceptance.
- The delivered 25 Hz rate and fresh motion.
- `A1 04` and `A1 05` + `A1 02` behaviour on a ring.
- Health return, steps, sleep, LEDs and battery.
- UART/DFU/DIS/HID availability.
- Rollback acceptance and restore.
- RT02CR CD01 batching.

No image built by the adapter has ever been flashed or booted. V10, the compact
candidate `7e2b3e2e…` and any 3.12.92 build remain unproven on hardware.

### 14.7 New findings of this verification

These are not fixed, and they constrain section 15.

- **V-1: the manifest's fingerprint plan is unbound.** `probe.fwadapter build` calls
  `build()` without a ring, so the manifest's fingerprint plan and the emitted
  `fingerprint.json` name the ring `UNBOUND`.
  - `probe.fwadapter_acquire read-plan` refuses that plan before connecting
    (`R-ACQ-IDENTITY`, exit 2). Checked offline with a connector that raises if called:
    it was not called.
  - `probe.fwadapter fingerprint --classify` classifies only against that unbound plan.
  - **The CLI post-flash check therefore cannot run against a real ring.**
  - Workaround (R13): `whip.fwadapter.fingerprint_plan(result, ring)` after an
    in-process rebuild. Checked: same reads as the manifest plan, `covers` true, JSON
    round trip equal.
- **V-2: the emit path loses rollback provenance.** `probe.fwadapter build` passes no
  rollback. For a ledger base, `_rollback_ref` records `archived-base`, auth `ledger`,
  `content_authenticated: true`, and the dual-read flash blocker is absent, even when
  the base is a dual-read as-installed container. Checked in memory with a test-only
  reviewed row. The human ledger row must carry the dual-read limit (R11).
- **V-3: `fwadapter_onboard container --build` relabels a dual-read file.** On the
  dual-read as-installed file it records auth `input-container` and writes a normalised
  rollback container into its bundle. In the rehearsal: `rollback-normalised-017cc100….bin`,
  manifest `content_authenticated: true`. That is the variant acquisition-safety-r1-03
  withholds for dual-read. `onboard` output is the provenance record; treat any
  `container` bundle as analysis only.
- **V-4: `attest-plan` misreports its request count.** It prints `"requests": 4`; the
  executor sends 5 (sentinel).
- **V-5: `stk_gesture_b` is not admitted** (`admitted: false`, decision 12.5). If D507
  locates as layout B, as stock 3.12.02 does, every STK build stays `ANALYSIS_ONLY` until
  a human admits it.
- **V-6: no RT12COL forward recipe is admitted.** `lis2dw12_core` refuses at P5. RT12COL
  coverage through the adapter is oracle reproduction of V1..V10 plus the `rt12col_v1`
  reproduction recipe.
- **V-7: the flash path does not check the adapter manifest** (also in section 12).
  `probe.flash` never reads it. An emitted image is not in `SHA256SUMS`, so it needs
  `--allow-unpinned`. `flash_connected` does not refuse a charging ring. These gates
  are the orchestrator's (R16).

### 14.8 Unresolved items carried from the review rounds

- signature-soundness-r1-e5 (partial): these sites still have a second route computed
  from the same evidence as the first, so `ROUTE_DISAGREE` cannot fire for them:
  `entry`, `cd_handler`, `legacy_gate`, `arm04`, `optical_arm`, `accel_wake`,
  `chip_selector`, `rx_prelude`. `service_setup` and `service_call_*` are only partly
  independent: both routes come from the same BL instruction, and E-STARTUP is the
  real route 2 at build time. These are anchor and protect sites; none is rewritten
  directly. They are guarded by unique anchors with margin, evidenced-entry typing,
  function-span protection and P-PROTECT. `lease_body`'s epilogue-walkback route is
  only weakly independent.
- acquisition-safety-r1-03 (partial): dual-read still cannot detect a deterministic
  misread of payload bytes outside the checked structure and version record.
  Onboarding additionally needs locate, alignment and vendor emulation before writing
  anything. The as-installed rollback is labelled CONTENT-UNAUTHENTICATED and the
  normalised variant is never written for dual-read, but a misread inside unanchored
  code would still pass. (V-2 and V-3 above are paths that lose this label.)
- The transcript hash chain is unkeyed. `load_dump` now catches a copied session with
  an edited `transcript_sha256` and any poison row. A deliberately forged, fully
  re-chained transcript would not be detected.
- acquisition-safety-r1-06 (partial): the first CD01 probe still reads the
  boot-critical application header at `0x826000`. Only the explicit opt-in gate and the
  format check were added; the suggested first read of a known-content immutable
  address was not implemented.
- acquisition-safety-r1-02 (limit): the sentinel misses a shift only when the plan's
  last and first reads hold equal bytes. No spacing floor was added, and `--spacing 0`
  is still accepted.
- boot-services-r1-01 consequence: the pinned candidate `7e2b3e2e…` (rt02cr/compact-fee7)
  still reproduces byte-identically in memory (`materialise` and `reproduce --all`),
  but every fee7-db `build()` now refuses at P10. The stand-in fee7-db variant is
  reported as refused. This is the requested "refuse and report" outcome for a
  pinned-candidate defect.
- safety-gates-r1-09 needs the user's explicit decision. `whip/flashing.py` is a
  tracked, pre-existing file outside the adapter. The revoked V1 hash and the adapter
  deny-list lookup were added there because the change is strictly more restrictive and
  matches CLAUDE.md ("Never install or rebundle that hash"). `tests/test_flash.py`
  still passes. Revert it if out of scope.
- signature-soundness-r1-e4: no callee signatures were added for `chip_write` or
  `indicator_cancel`; the evidenced-entry rule was used instead. A BL retargeted to a
  different real function entry is therefore still caught only where a callee
  signature exists (`disc_cleanup`, `timer_stop_delete`, `conn_param_request`).
- In-process `collect_partition` dumps are marked verified when they return. A late
  packet arriving after that point is caught by the CLI's post-session check, but not
  for in-process callers that skip `acquire.post_session_problem`.
- Nothing was physically validated. The `RT02CR_3.12.92_260428` (COLMI R02_D507) image
  has not been acquired, and nothing here proves the signatures generalise to it. No BLE
  connection, DFU, phone deploy or ring write occurred.
- boot-services-r2-02 (partial): no E-DFU emulation was written. Nothing drives
  START/INIT(type 4)/DATA/CHECK/END on base and output to compare replies and ROM flash
  calls. The DFU command state machine is protected statically only (P7, P-PROTECT,
  P-DFU, per-range D4 mutants, plus an explicit INIT-handler mutant test). The limit is
  stated in P-DFU's limits text, `onboard.NOT_PROVEN` and section 12a.
- signature-soundness-r2-anchor-masked-bl-untyped (partial): a ROM target of an anchor
  `<bl>` is accepted when ANOTHER BL of the same image calls it, not checked against the
  reference images' ROM-import set. This keeps `locate()` a pure function of the bytes.
  The reference-set check still runs only in onboarding's `dump_acceptance`
  (`NOVEL_CODE`).
- signature-soundness-r2-tautological-second-routes (partial): the twelve tautological
  roles were declared single-route rather than given independent second routes, so
  rule E5 is NOT met for them; the SiteMap and docs say so. Dedicated "mutation makes
  the routes disagree" tests exist only for the roles that already had them from r1
  (`idle_site`, `chip_control`, `queue_retry`, `conn_param_call`, `link_state_ram`,
  `disc_hook`, `dfu_timer_imm`, service database), not for every multi-route role.
- The E-GESTURE negative control covers the three gesture rules. The "idle guard
  unconnected mode 4 equals base" comparison has no in-proof negative control, so
  deleting that check would not fail the proof.
- acquisition-safety-r2-03 residual: a simulated fake-ring session is session-bound by
  construction because it runs the real `execute_read_plan` in-process. It is tagged
  simulated and emit refuses it, but such a build can still reach tier `OFFLINE_PROVEN`
  in memory (stand-in step 9, by design). Any client that does not declare
  `simulated=True` is treated as a device session.
- Ledger: the `sitemap_digest` of the five base rows was re-seeded, with the reason
  recorded in `ledger.json`'s note, after a script showed every site, symbol, service and
  notify slot unchanged versus the pre-change locator. The ledger note says digest
  changes must be re-reviewed; no human review has happened.
- Behaviour change for unseen images such as RT02CR_3.12.92 (D507): the protected set
  grew (boot chain, setup closure and tables, DFU state machine closure of 139-140
  functions, flash data spans). A hook site on an unseen image that falls in those
  regions will now refuse `EDIT_PROTECTED` (refuse-loudly, intended). The 3.12.92 image
  has not been acquired, so whether it locates is unknown.
- Nothing here is physical validation. No BLE connection, DFU, flash or phone deploy
  was performed. Everything is offline proof on the three known code maps.
- boot-services-r3-02 (partial): no E-ADV emulation proof was added. The stack-ready and
  disconnect advertising paths and the `le_adv_set_param`/`le_adv_start` argument buffers
  are protected statically only (P7, P-PROTECT, D4 mutants); they are not emulated.
  E-STARTUP still runs only `service_setup`. (Since closed by E-ADV, UNIFIED_ADAPTER_PHASE2.md
  section 12.8; ROM and radio remain traps.)
- thumb-correctness-r3-01 limits of the liveness analysis: after a LATER call, r2/r3
  are treated as clobbered by AAPCS. An image whose compiler relies on a callee
  preserving r2/r3 across that later call is not modelled. At the caller's own return
  only r0 counts as a result, so a 64-bit result whose high word alone comes from the
  removed call is not modelled. Anything else unknown refuses.
- safety-gates-r3-02 (partial): only the observed PoC string `RT02CR_3.12.92_260428` is
  reserved. No adapter-only version namespace (e.g. `9NNNNN`) is enforced, so other
  vendor DIS strings that were never observed could still be taken by a forward stamp.
- acquisition-safety-r3-02 (residual): device evidence is an in-process registration
  plus a `device_evidence` field in an unkeyed SHA-256 transcript chain. Code that calls
  `register_device_client`, or a hand-assembled transcript claiming
  `device_evidence: true`, is still not distinguishable from a device session.
  Quarantine evidence from a simulated observe session is still accepted.
- safety-gates-r3-03 (partial): the fingerprint CLI re-derives coverage with
  `host=None`. It checks every changed payload byte, but not the helper-host guard
  ranges, because the manifest does not record the host.
- Nothing was physically validated. No BLE connection, DFU, flash or phone deploy
  occurred. V10, the compact candidate and any 3.12.92 build remain unproven on
  hardware.

---

## 15. D507 runbook (for the orchestrator)

> **Superseded for this ring (2026-12-17).** Its 3.12.92 acquisition and
> `RT02CR_3.12.92_<DATE6>` build steps assumed 3.12.92 was an unknown vendor
> image. It is this repository's derived build; see the note under
> "Implementation status" at the top of this file. Do not follow R1-R14 below
> for COLMI R02_D507 without a new plan based on the 3.12.01 restore image.

**Tags.**
- `[DEVICE]` touches the ring's radio. It needs the user's explicit confirmation
  immediately before it is run.
- `[OFFLINE]` uses no radio.
- `[HUMAN]` is a reviewed decision or edit that no tool makes.

**Rules.**
- Any refusal, abort, non-zero exit or unexpected value stops the runbook.
- Nothing is retried automatically. A second session after an abort is a new user
  decision.

Each device step shows its CD01 request count. Durations are estimates extrapolated
from one archived RT02CR session at batch 1
(`firmware/research/2026-09-23/rom-integration/transcript.jsonl`: 974 requests in
about 134.8 s monotonic, about 0.14 s each). The adapter reader's own pace on RT02CR,
and anything on D507, is unmeasured.

**Preconditions (all device steps).**
- D507 is the proof-of-concept ring. Ask before flashing it.
- Only one BLE client: QRing, the iPhone R02 app and every other client are closed.
- No stale macOS bond for this ring.
- The ring is not charging.
- Battery is at least 40% for any flash (77% was last reported).

```sh
cd /Users/akashanand/Claude_Whip
PY=.venv/bin/python
ADDR='<D507 identifier from R1>'
FW=RT02CR_3.12.92_260428
ACQ=build/adapter/acquisitions
GATES=(--address "$ADDR" --expected-name-suffix R02_D507 --expected-hardware RT02CR_V3.1
       --expected-firmware "$FW" --confirmed-idle-clients --accept-unread-cd-handler "$FW")
```

`--accept-unread-cd-handler` is the explicit opt-in for sending commands to the unread
3.12.92 handlers. Once a ledger row for 3.12.92 exists (R11), it is no longer required
and is ignored.

**R0 [OFFLINE] Re-verify at the commit used.**

```sh
git status --short -- firmware data                         # must print nothing
$PY -m pytest tests/test_fwadapter_*.py -q -p no:cacheprovider   # 767 passed at this verification
$PY -m probe.fwadapter reproduce --all                      # 12 rows OK
```

**R1 [DEVICE: radio scan only; no connection, no write] Find the address.**

```sh
$PY -m probe.scan --all --timeout 15
```

- About 15 s.
- Set `ADDR` to the identifier listed beside `COLMI R02_D507` (or `R02_D507`).
- Do not run `probe.scan` without `--all`: it connects and queries the battery.

**R2 [DEVICE: connect and subscribe; zero writes] Passive observe.**

```sh
$PY -m probe.fwadapter_acquire observe "${GATES[@]}" --seconds 60 --out $ACQ/d507-observe-1
```

- Takes scan (up to 20 s) + connect + 60 s.
- If the transcript shows checksum-valid `0x73` notifications, later partition sessions
  abort on them unless their subtypes are quarantined with
  `--quarantine-73 0xNN --quarantine-evidence $ACQ/d507-observe-1` (a user decision).

**R3 [DEVICE: one `03` write] Battery and identity.**

```sh
$PY -m probe.fwadapter_acquire battery "${GATES[@]}" --out $ACQ/d507-battery-1
```

- Exit 2 if charging; stop.
- Stop below 40%.
- The `03` reaches unread 3.12.92 code.

**R4 [DEVICE: 148 CD01 reads, batch 1] Header.**

```sh
$PY -m probe.fwadapter_acquire header "${GATES[@]}" --out $ACQ/d507-header-1
$PY -c "import json;print(json.load(open('$ACQ/d507-header-1/report.json'))['header'])"   # [OFFLINE]
$PY -m probe.fwadapter_acquire plan --payload-length <payload_length>                     # [OFFLINE] prints the budget
```

- About 20 s + connect.
- The first request reads the boot-critical header at `0x826000` on unread code
  (acquisition-safety-r1-06).
- Record `payload_length` L, `not_ready` and `partition_budget`.

**R5 [DEVICE: exactly budget(L) CD01 reads, batch 1] Partition, session 1.**

```sh
$PY -m probe.fwadapter_acquire partition "${GATES[@]}" --batch-size 1 --out $ACQ/d507-partition-1
```

- Requests: `3*74 + ceil(L/14)`, at most 10,682 (10,002 if L equals 3.12.02's 136,912).
- About 23–25 min. The default `--session-timeout` is 3600 s.
- Exit 0: header SHA valid; auth will be `header-sha256`; skip R6.
- Exit 4: stale header SHA; written under `UNAUTHENTICATED/`. Expected for a vendor
  image, as with 3.12.02.
- Exit 2: abort. Stop; no retry.

**R6 [DEVICE: same count; only after exit 4, as a new user decision] Partition, session 2 (witness).**

```sh
P1=$ACQ/d507-partition-1/UNAUTHENTICATED
PAY=$($PY -c "import json;print(json.load(open('$P1/payload.sha256.json'))['payload_sha256'])")
HDR=$($PY -c "import hashlib;print(hashlib.sha256(open('$P1/partition.bin','rb').read()[:0x400]).hexdigest())")
$PY -m probe.fwadapter_acquire partition "${GATES[@]}" --batch-size 1 \
    --expected-payload-sha256 "$PAY" --expected-header-sha256 "$HDR" --out $ACQ/d507-partition-2
```

- Expect exit 0 with `second-session-witness-matched`.
- Dual-read cannot detect a deterministic misread (acquisition-safety-r1-03).

**R7 [OFFLINE] Onboard.**

```sh
LAST=$ACQ/d507-partition-2          # $ACQ/d507-partition-1 if R5 exited 0
$PY -c "import json;print(json.dumps(json.load(open('$LAST/report.json'))['ring']))" > build/adapter/d507-ring.json
$PY -m probe.fwadapter_onboard onboard $ACQ/d507-partition-1 $ACQ/d507-partition-2 \
    --ring build/adapter/d507-ring.json --out build/adapter/onboarding/d507-1   # only partition-1 if R5 exited 0
ls build/adapter/onboarding/d507-1
CONT=build/adapter/onboarding/d507-1/rollback-as-installed-<exact name from ls>.bin
$PY -m probe.fwadapter identify "$CONT"
$PY -m probe.fwadapter_onboard compare "$CONT"
```

- Exit 0 means state `PROPOSED`. Exit 2 means the record names the failed group and
  signature.
- For an unseen version, a refusal at LOCATED or COMPARED is a legitimate outcome:
  stop. The response is a reviewed catalogue change, tested on all known maps, never a
  looser mask.
- Files written:
  - `onboarding-record.json`, `sitemap.json`, `proposed-ledger-row.json`;
  - after dual-read, only `rollback-as-installed-DUAL-READ-CONTENT-UNAUTHENTICATED-<sha16>.bin`;
  - after `header-sha256`, `rollback-as-installed-<sha16>.bin` and
    `rollback-normalised-<sha16>.bin`.
- Use the as-installed container below: its header bytes are the ring's. On stock
  3.12.02 both containers locate to the same SiteMap digest and build the same image.
- Do not use `fwadapter_onboard container --build` for provenance (V-3).

**R8 [OFFLINE] Attestation plan.**

```sh
$PY -m probe.fwadapter_onboard attest-plan "$CONT" --ring build/adapter/d507-ring.json \
    --out build/adapter/d507-attest-plan.json
APLAN=<plan_sha256 printed above>
```

**R9 [DEVICE: 5 CD01 reads (4 + sentinel), one a 1-byte RAM read] Chip-ID attestation.**

```sh
$PY -m probe.fwadapter_acquire read-plan "${GATES[@]}" --plan build/adapter/d507-attest-plan.json \
    --confirm-plan-sha256 "$APLAN" --out $ACQ/d507-attest-1
```

**R10 [OFFLINE] Check the attestation and review the plan.**

```sh
$PY -m probe.fwadapter_onboard attest-check build/adapter/d507-attest-plan.json \
    $ACQ/d507-attest-1/result.json --container "$CONT"
$PY -m probe.fwadapter plan "$CONT" --recipe auto --placement x48-branch \
    --attestation build/adapter/d507-attest-plan.json $ACQ/d507-attest-1/result.json --stamp date:<DATE6>
```

- `chip_id` 35 (0x23, STK8321) selects `stk_core`.
- `chip_id` 68 (0x44) has no admitted RT02CR recipe: stop.
- Anything else refuses `ATTEST_CHIP`: stop.
- `plan` prints `tier_ceiling` and `tier_reasons`: the exact list of what is still
  missing.

**R11 [HUMAN; reviewed edits, never automated] Decisions before any build can be `OFFLINE_PROVEN`.**

1. Review `onboarding-record.json`, `sitemap.json`, the `compare` output and
   `proposed-ledger-row.json`.
2. Add the proposed row to `whip/fwadapter/ledger.json`:
   - set `reviewed_by`;
   - set `approved_placements: ["x48-branch"]` (decision 12.1);
   - keep `sitemap_digest`;
   - when R6 ran, add a `static_findings` entry "dual-read: rollback content-unauthenticated",
     because the emit path drops that label (V-2).
3. If `plan` reports layout B, review and admit `stk_gesture_b` (decision 12.5).
   Otherwise every build stays `ANALYSIS_ONLY` (V-5).
4. Choose the stamp (decision 12.2): `date:<DATE6>`, six digits. The resulting
   `RT02CR_3.12.92_<DATE6>` must differ from `RT02CR_3.12.92_260428` and from every ledger
   or reserved identity; the adapter refuses those.
5. Decide whether the rollback drill (decision 12.3, R15) comes first.

Then re-run R0's adapter tests. A ledger or template edit can change pinned
expectations; any failure stops.

**R12 [OFFLINE] Build, emit, prove, dry-run.**

```sh
$PY -m probe.fwadapter plan "$CONT" --recipe auto --placement x48-branch \
    --attestation build/adapter/d507-attest-plan.json $ACQ/d507-attest-1/result.json --stamp date:<DATE6>
#   tier_ceiling must be OFFLINE_PROVEN and tier_reasons []
$PY -m probe.fwadapter build "$CONT" --recipe auto --placement x48-branch \
    --attestation build/adapter/d507-attest-plan.json $ACQ/d507-attest-1/result.json \
    --stamp date:<DATE6> --out build/adapter/builds/d507-1
IMG=<path printed by build: build/adapter/builds/d507-1/rt02cr-adapter-<sha16>.bin>
$PY -m probe.fwadapter prove "$IMG" --base "$CONT" --manifest build/adapter/builds/d507-1/manifest.json
shasum -a 256 "$IMG"            # must equal the manifest's output.sha256
$PY -m probe.flash "$IMG" --dry-run --allow-unpinned
$PY -m probe.flash "$CONT" --dry-run --allow-unpinned --init-type 1
```

- `emit` writes only an `OFFLINE_PROVEN` result: chip attested from a device session,
  default emulation runner, no tier reasons. Otherwise it exits 2
  (`R-IMAGE-UNREGISTERED at P14`) and writes nothing.
- `prove` exits 0 when every static proof passes, 3 on failure.
- Do not use the emitted `fingerprint.json` with `read-plan`: it is bound to `UNBOUND`
  (V-1).

**R13 [OFFLINE] Bind the fingerprint plans to D507 (workaround for V-1).**

```sh
SHA=$($PY -c "import json;print(json.load(open('build/adapter/builds/d507-1/manifest.json'))['output']['sha256'])")
$PY - "$CONT" build/adapter/d507-attest-plan.json $ACQ/d507-attest-1 <DATE6> \
      build/adapter/d507-ring.json "$SHA" build/adapter/builds/d507-1 <<'EOF'
import hashlib, json, sys
from dataclasses import replace
from pathlib import Path
import whip.fwadapter as fa
from whip.fwadapter import acquire, attest
from whip.fwadapter.contracts import RingIdentity
cont, aplan, ares, date6, ring_json, expect_sha, out_dir = sys.argv[1:8]
data = Path(cont).read_bytes()
ap = acquire.read_plan_from_json(json.loads(Path(aplan).read_text()))
ar = acquire.load_read_result(Path(ares), ap)
att = attest.parse_chip_id(ap, ar, identity=fa.identify(data))
stamp = fa.VersionStamp.none() if date6 == "none" else fa.VersionStamp(date=date6, wrapper=True)
p = fa.plan(data, recipe="auto", placement="x48-branch", attestation=att,
            attestation_evidence=(ap, ar), stamp=stamp)
r = fa.build(p)
sha = hashlib.sha256(r.image).hexdigest()
if sha != expect_sha:
    raise SystemExit(f"rebuilt {sha} != expected {expect_sha}: stop")
ring = RingIdentity(**json.loads(Path(ring_json).read_text()))
reads = tuple(tuple(x) for x in r.manifest["fingerprint"]["plan"]["reads"])
for tag, dis in (("pre", ring.dis_firmware), ("post", r.manifest["expected_post_flash_dis"])):
    bp = fa.fingerprint_plan(r, replace(ring, dis_firmware=dis))
    assert bp.reads == reads, "bound plan reads differ from the manifest's plan"
    with open(Path(out_dir) / f"fingerprint-bound-{tag}.json", "x") as f:
        json.dump(acquire.read_plan_to_json(bp), f, indent=1, sort_keys=True)
    print(tag, dis, bp.sha256(), len(bp.reads) * bp.repeats + 1, "CD01 requests incl. sentinel")
print("tier", r.tier)
EOF
PRE_FP=<"pre" SHA-256 printed above>; POST_FP=<"post" SHA-256 printed above>
```

- Must print `tier OFFLINE_PROVEN`.
- Request counts are reads + 1, at most 129 (46 for the 3.12.02 stand-in-shaped build).

The classify helper used in R14, R15, R18 and R19 (`[OFFLINE]`):

```sh
classify() { $PY - "$1" "$2" <<'EOF'
import json, sys
from pathlib import Path
from whip.fwadapter import acquire, fingerprint as fp
plan = acquire.read_plan_from_json(json.loads(Path(sys.argv[1]).read_text()))
print(fp.classify(plan, acquire.load_read_result(Path(sys.argv[2]), plan)))
EOF
}
```

**R14 [DEVICE: reads+1 CD01 reads] Pre-flash base fingerprint.**

```sh
$PY -m probe.fwadapter_acquire read-plan "${GATES[@]}" \
    --plan build/adapter/builds/d507-1/fingerprint-bound-pre.json \
    --confirm-plan-sha256 "$PRE_FP" --out $ACQ/d507-fp-pre-1
classify build/adapter/builds/d507-1/fingerprint-bound-pre.json $ACQ/d507-fp-pre-1   # must print: base
```

**R15 [DEVICE: DFU write; only if decision 12.3 approves] Rollback drill: flash the ring's own container first.**

```sh
$PY -m probe.flash "$CONT" --address "$ADDR" --allow-unpinned --init-type 1   # typed FLASH confirmation
```

Then repeat R3 with a new `--out` (DIS must still be `RT02CR_3.12.92_260428`), and R14
with a new `--out` (must print `base`). Init type 1 follows the repository's documented
vendor-restore command (`probe/flash.py` docstring). Unknown: whether D507's installer
accepts it, and whether it accepts an as-installed container with `not_ready` set.

**R16 [HUMAN + DEVICE] Pre-flash gates. All must hold; otherwise stop.**

```sh
$PY -c "import json;from whip.fwadapter import manifest as m;d=json.load(open('build/adapter/builds/d507-1/manifest.json'));print(m.verify(d), d['tier'], d['tier_reasons'], d['expected_post_flash_dis'], d['flash_blockers'])"
```

- `verify` returns `[]`; tier `OFFLINE_PROVEN`; `tier_reasons` `[]`; the expected
  post-flash DIS is `RT02CR_3.12.92_<DATE6>`.
- The `shasum` of `IMG` equals `output.sha256`. `probe.flash` preflight re-checks the
  deny-lists.
- The attestation (R9/R10) is for this ring and payload; P4 re-checked it at build.
- R14 printed `base` in this session.
- R3 shows at least 40% and not charging. `probe.flash` itself does not refuse a
  charging ring (V-7).
- The rollback container `CONT` exists, and its SHA-256 equals
  `onboarding-record.json` `rollback_sha256`.
- Any Health history the user wants is saved (section 12 flash-side contract).
- Both R12 dry runs passed.
- `flash_blockers` is never empty offline ("never booted on hardware"). Flashing is the
  user's explicit decision against those blockers and the open physical gates.

**R17 [DEVICE: DFU write] Flash.**

```sh
$PY -m probe.flash "$IMG" --address "$ADDR" --allow-unpinned --init-type 4   # typed FLASH confirmation
```

- Init type 4 is the manifest's `output.dfu_init_type`.
- CHECK confirms receipt. The ring does not acknowledge END; it reboots.

**R18 [DEVICE: reads+1 CD01 reads] Post-flash identity and fingerprint, before any other command (no `A1`/`3B`, no app).**

```sh
POST=RT02CR_3.12.92_<DATE6>       # the manifest's expected_post_flash_dis
GATES_POST=(--address "$ADDR" --expected-name-suffix R02_D507 --expected-hardware RT02CR_V3.1
            --expected-firmware "$POST" --confirmed-idle-clients --accept-unread-cd-handler "$POST")
$PY -m probe.fwadapter_acquire read-plan "${GATES_POST[@]}" \
    --plan build/adapter/builds/d507-1/fingerprint-bound-post.json \
    --confirm-plan-sha256 "$POST_FP" --out $ACQ/d507-fp-post-1
classify build/adapter/builds/d507-1/fingerprint-bound-post.json $ACQ/d507-fp-post-1   # must print: target
```

- The identity gate (DIS equals `$POST`) runs before any write. A gate refusal means the
  DIS did not change: stop.
- `base`: the image is not installed. `unknown`: stop, then R19.
- Only after `target` may the physical gates of section 11 begin, each as a separate
  decision.
- If the ring cannot be found after the reboot, re-run R1. Check for a stale macOS bond
  (CLAUDE.md "Operational traps").

**R19 [DEVICE: DFU write] Rollback.**

Run this when R18 is not `target`, or on any later failure, while the ring still
advertises DFU.

```sh
$PY -m probe.flash "$CONT" --address "$ADDR" --allow-unpinned --init-type 1   # typed FLASH confirmation
```

Then repeat R3 with a new `--out` (DIS must be `RT02CR_3.12.92_260428`), and R14 with a
new `--out` (must print `base`).

A rollback restores the application only. If the ring stops advertising, there is no
BLE recovery route.

---

## 16. Phase 2: feature x family matrix, signal contract, capability manifest (E6)

Everything here is offline. Nothing was connected, flashed or deployed, and nothing is
physically validated. Full design: [UNIFIED_ADAPTER_PHASE2.md](UNIFIED_ADAPTER_PHASE2.md).

**Matrix** (`whip/fwadapter/matrix.py`, `python -m probe.fwadapter matrix [--json]`).
One cell per registered feature x documented family row (10 features x 12 rows = 120).
A ported family x feature cell is evaluated by `plan()` only (no build, no proofs, no
image) on every `base_eligible` ledger image of that family, with a synthetic profile that
holds just that feature, the family's documented sensor part (chip ID ASSUMED, so the
ceiling is at most ANALYSIS_ONLY), `VersionStamp.none()` and `x48-branch`. The worst
per-image outcome wins; a plan that changes no byte is `already-satisfied`. Statuses:
`PLANNED`, `REPRODUCES` (reproduction-only feature whose pin matches), `PART_ABSENT`,
`REFUSED` (code, stage and detail per image), `NOT_PORTED`, and the family statuses
`NO_IMAGE`, `NO_PORT`, `FOREIGN_CONTAINER`, `OUT_OF_SCOPE` with the reason recorded in
`families.py`. Current result: 10 PLANNED, 2 REPRODUCES, 3 PART_ABSENT, 4 NOT_PORTED
(HID on both ported families; the two STK gesture features on RT12COL), 1 REFUSED
(`optical_record` on the layout-A RT02CR bases: no layout-A template), 100 for unported
families. Snapshot: `tests/data/fwadapter_matrix_expected.json`; one test per cell.
HID is `NOT_PORTED` in every family. PLANNED is not built, emulated, booted or measured.

**Signal contract** (`whip/fwadapter/signal_contract.py`, `... signal IMAGE --base B --part P`).
Static byte checks of docs/GESTURE_SIGNAL_CONTRACT.md for one image against its locatable
base: C1 raw period immediate is 4 (the delivered 25 Hz is a measurement, not derived from
the instruction); C2 the STK RANGESEL write (register 0x0f, value 5) found in the run of
register-write triples containing the soft reset, or the LIS2DW12 CTRL6 values the init
function and the Gesture helper write (full scale +/-4 g), plus `COUNTS_PER_G == 8005`; C3
the span from the subtype-2 to the subtype-3 notify call (queue-retry immediates and
embedded version strings masked, since rate25 and a stamp change them on purpose) and the
sample getter's instruction bodies are identical to the base; C4 `host_hold_required` is
false only when both E-IDLE-HOLD and E-GESTURE passed. Archived outcomes are a reviewed
table in `tests/test_fwadapter_signal_contract.py`: 33 Hz, 50 Hz and the factory-125
images fail C1 by design; every other archived image passes C1..C3. Sites come from the
locatable base, so patched archived images (V2 optical-off, RT12COL V1-V10) are checked
at the same offsets. This says bytes match the reviewed code; it does not say any ring
delivers 25 Hz or fresh samples.

**Capability manifest** (`whip/fwadapter/capabilities.py`, `schemas/capabilities.v1.json`).
`emit` now also writes `capabilities.json` after the image (computed before anything is
written; a capabilities failure writes nothing). `capabilities --reproduction ROW --out DIR`
writes only a `capabilities.json` for an archived feature-path reproduction (tier
REPRODUCTION_ONLY, `manifest_sha256` null); `capabilities --verify FILE [--manifest M]`
validates schema, self-hash and invariants. `physically_validated` is always false, HID is
`not ported`, and the D507 3.12.91/92 documents report `host_3b_hold_required: true`
(matching `ring_profile`). Section 9 of the phase-2 design (iOS consumption) is unchanged;
no Swift was changed.

Not proven: any physical behaviour; that `PLANNED` cells build or pass emulation; that
the one-feature synthetic profiles reflect how the reviewed profiles compose; that the
C3 "first call in the span is the sample getter" structural rule identifies the getter on
a family other than the two examined; the LIS C2 extent rule (CTRL6 writes inside the
chip-selector's owning function) beyond RT12COL.


## 17. Phase-2 review fixes (2026-12-17)

Entirely offline: no BLE, DFU, flash or phone deploy. Reproductions unchanged.
Nothing here is physical validation.

- **Emulated-proof selection fails closed** (regression-and-safety-01). An
  unknown profile `emu_key` refuses `R-RECIPE-NONE` at P5
  (`features.required_emu_proofs`), feature discovery rejects it, and
  `pipeline.required_emu` refuses `R-PROOF-MISSING` at P10 for an empty or
  undeclared set, so a plan can never require zero emulated proofs.
- **Driver-located symbols are pinned** (regression-and-safety-02). Ledger rows
  may carry `driver_sites_digest` (part -> `DriverSites.digest`); a mismatch
  refuses `R-LOCATE-REGRESSION` at P5 and a reviewed, base-eligible row without
  one is capped at ANALYSIS_ONLY. Seeded for `rt12col/stock-1.00.00` LIS2DW12.
- **Family-part gate** (regression-and-safety-03). A profile that uses the
  sensor driver (hooks, a required part or a helper template) refuses
  `R-RECIPE-NONE` at P5 when the image's hardware family does not document the
  chip's part. STK8321 profiles no longer plan on RT12COL, and the RT12COL
  `rt12col_v1` reproduction profile no longer plans on RT02CR. The matrix's
  NOT_PORTED reason for STK features on RT12COL is now what `plan()` enforces.
  Part-neutral `rate25` is unaffected.
- **Derived ledger rows refuse as bases** (regression-and-safety-04).
  `kind: derived` rows that are not base-eligible refuse `R-ALREADY-PATCHED` at
  P2, including D507 3.12.91 / 3.12.92. Not closed: an UNLEDGERED image patched
  only at rate-view sites is structurally the same as accepted bases
  (`rt02cr/25hz`, `rt02cr/low-latency` carry the same upstream forms), so it
  still plans, capped at ANALYSIS_ONLY by the unledgered-base reason.
- **D507 lineage lock** (regression-and-safety-05, `whip/flashing.py`). Any
  `RT02CR_*_260428` DIS is locked to the D507 images, and the generic
  `FLASH_TARGETS` images refuse a ring whose DIS is not a known generic lineage
  (`RT02CR_3.12.02_260824`, `RT02CR_3.12.07_260514`, `RT02CR_3.12.00_251205`),
  including a re-dated adapter build or an empty DIS.
- **Host 3B hold kept** (d507-candidate-01). `host_3b_hold_required` is false
  only when E-IDLE-HOLD and E-GESTURE passed AND the image's SHA-256 is in
  `signal_contract.HOLD_FREE_MEASURED`, a hand-reviewed record of a hardware
  measurement without the hold. It is empty, so every image (including the
  D507 stk_core candidate) keeps the hold; the STK8321 runtime contract and
  driver runtime now say `motion_hold: true`.
- **Physical provenance of rate25 edits** (d507-candidate-02/04). `Feature.ran_on`
  records, per edit role, the bases on whose code the edit physically ran.
  rate25: all roles on `rt12col/stock-1.00.00` (RT12COL V1..V7); only
  `raw_timer_imm` and `notify_call_1/2/5` on `rt02cr/d507-stock-3.12.01`
  (3.12.91 / 3.12.92). A plan emitting any other role on its base gets the tier
  reason "edits never physically ran on this base's code (...)" and is capped at
  ANALYSIS_ONLY. The D507 candidate names its six: both notify-queue retry
  pairs (UART and DFU-service), the connection-parameter NOP and the
  maintenance literal. Stock 3.12.02 plans name all ten.

