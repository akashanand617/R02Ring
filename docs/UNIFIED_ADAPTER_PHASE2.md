# Unified firmware adapter, phase 2: ports, features, sensor drivers, matrix, capability manifest

Written 2026-12-16 by the phase-2 architect pass. **Design only.** Entirely offline:
repository files were read and a few in-memory checks were run with `.venv/bin/python`
(listed in section 1). No BLE scan or connection, no DFU, no flash, no phone deploy;
no ring was touched. Nothing was written under `firmware/`, `data/` or `ios/`; the git
index was not touched. This file is the only repository file written by this pass.
**Nothing here is physical validation.**

Read first: [UNIFIED_ADAPTER.md](UNIFIED_ADAPTER.md) (sections 5, 6, 14, 15),
[R02_FIRMWARE_FAMILIES.md](R02_FIRMWARE_FAMILIES.md),
[GESTURE_SIGNAL_CONTRACT.md](GESTURE_SIGNAL_CONTRACT.md), and the scratch notes
`build/adapter-work/notes/public-families.md` and `ios-integration.md`.

Tags as in UNIFIED_ADAPTER.md: `[J]` verified by a command in this pass, `[R]` read
from a repo file or note and not re-run, `[D]` decision of this design, `[U]` unknown.

---

## 0. Bottom line

1. **The smallest change that reaches the user's goal is a re-labelling of what already
   exists, plus four registries.** The adapter already has the "port" (identify + locate
   for the Realtek QRing container on RTL8762E) and two family-neutral "features"
   (`rate25`, the neutral part of `stk_core`). Phase 2 adds:
   `whip/fwadapter/features.py` (feature registry), `whip/fwadapter/drivers/`
   (one sensor driver per accelerometer **part**, selected by attested chip ID),
   `whip/fwadapter/families.py` (one row per documented family, ported or not),
   and, in the last wave, `matrix.py`, `signal_contract.py` and `capabilities.py`.
2. **Refactor in place.** Reviewed implementation stays in `whip/fwadapter/recipes/*.py`.
   Each recipe module additionally *declares* its features and profiles; the registries
   discover them. Recipe names, oracle rows, template bytes, `REQUIRED_EMU_PROOFS` keys,
   `SiteMap` contents and every ledger `sitemap_digest` stay unchanged. The only code
   that moves is the two STK8321-specific hooks of `stk_core` (idle guard, raw-start
   wake), which move into `drivers/stk8321.py`.
3. **Driver symbols never enter the `SiteMap`.** A driver locates its own part-specific
   symbols into a separate `DriverSites` object with its own digest. This keeps every
   pinned `sitemap_digest` (ledger, LOCATE_REGRESSION) byte-stable.
4. **New features are views, not copies.** `raw_rate_25hz` and `accel_only_notify` are
   role-filtered views of the reviewed `rate25` stage (section 1, F2-2 shows this
   reproduces both D507 images byte for byte). No edit logic is written twice.
5. **Vendor digest.** Vendor-shipped images store a three-region SHA-256 (section 1,
   F2-4). E3 makes the adapter verify both schemes and authenticate a vendor-form
   partition from a **single** read; dual-read remains only when neither scheme verifies.
   The writer (`container.refresh`) is unchanged, so every pinned reproduction stays
   byte-identical.
6. **D507 correction.** `RT02CR_3.12.92_260428` is not vendor stock. It is this
   repository's accel-only build of factory `3.12.01`
   (`whip/fwrt02cr_d507.ACCEL_ONLY_VERSION`); `registry.RESERVED_DIS` mislabels it.
   E2 replaces that entry with ledger rows. The D507 runbook in UNIFIED_ADAPTER.md
   section 15 (which assumed an unknown vendor 3.12.92 and a 10,000-read acquisition)
   is superseded for this ring: the factory partition is already in the repository.
7. **HID is not ported.** V8-V10 stay oracle reproductions only; the matrix marks HID
   `NOT_PORTED` with its reason in every family.
8. **Six engineers in three waves** with disjoint file ownership inside each wave
   (section 8). Ownership changes only at a wave boundary and every hand-off is listed.

---

## 1. Facts this design rests on

| # | Fact | Evidence |
|---|---|---|
| F2-1 | `identify` + `locate` on `firmware/rt02cr-d507-stock-3.12.01-restore.bin`, `…-25hz-3.12.91-…` and `…-25hz-accel-3.12.92-…`: family `rt02cr`, DIS `RT02CR_3.12.01/.91/.92_260428`, ledger status `unknown-version`, flags `0x901`, header SHA valid (payload scheme), **layout B**, every site located. Notify calls at `0x1e50` (1), `0x1eaa` (2), `0x1f26` (3), `0x1f68` (5); on .92 subtypes 1, 2, 5 are `nop`, 3 is `bl`. Raw immediate at `0x2246` = 125 (.01) / 4 (.91, .92, form `upstream`). | `[J]` |
| F2-2 | On the 3.12.01 restore container, the located `rate25.stage` emits roles `notify_call_1/2/5`, four `queue_retry_*`, `conn_param_call`, `maintenance_literal`, `raw_timer_imm`. Keeping only `raw_timer_imm` plus `VersionStamp(date=None, wrapper=True, release="3.12.91_")` passes `check_edits` (P7) and `apply` gives SHA-256 `98e7d048…5dc6` (4 edits); adding `notify_call_1/2/5` with release `3.12.92_` gives `eb7a540d…232c` (7 edits; P7's removed-call liveness check passed). Both equal `firmware/SHA256SUMS`. | `[J]` |
| F2-3 | `fa.plan(3.12.01 restore, recipe="stk_core", placement="x48-branch", assume_chip_id=0x23, stamp=VersionStamp(None, True, "3.12.93_"))`: 20 edits, template `stk_gesture_b`, expected post-flash DIS `RT02CR_3.12.93_260428`, ceiling `ANALYSIS_ONLY` with exactly four reasons: chip ID assumed; base not a reviewed base-eligible ledger row; template `stk_gesture_b` not admitted; x48-branch not approved for this row (decision 12.1). `build()` was **not** run in this pass. | `[J]` |
| F2-4 | Stored-SHA scheme per file. **Vendor three-region** (`sha256(h[0x0c:0x174] + h[0x194:0x2f0] + h[0x3f0:])`, `h` = file from `0x50`): `rt02cr-stock-3.12.02.bin` (flags `0x981`); the D507 installed partition `firmware/research/2026-10-10/rt02cr-d507-read/rt02cr-installed-partition.bin` (flags `0x901`); `data/rt12col-stock-acquisition-20260927-05/rt12col-installed-partition.bin` (flags `0x901`, read only). **Payload scheme** (`sha256(file[0x450:])`): every other `firmware/*.bin` (all flags `0x901`), including the three D507 images and `rt12col-stock-1.00.00.bin`. No file verified under neither. (The glob also read and hashed the revoked RT02CR V1 file; it was not copied or written.) | `[J]` |
| F2-5 | `locate(rt12col-stock-1.00.00.bin)` already gives most V6 sites: `x48_start 0xc064` (= V6 helper host `LIS2DW12_CONFIG_HELPER`), `x48_end 0xc142`, `x48_beq 0xbfe2` (= V6 edit `1cd0`), `raw_start 0x21ce`, `raw_stop_call 0x21f0`, `lease_body 0x1fc8`, `disc_hook 0x692e`, `producer 0x1dee`, `owner_release 0xdb18`, `owner_request 0xdb32`, `timer_stop_delete 0x3d40`, `optical_arm 0xf662`. Not located: the LIS register writer (`0xBCE4` in `V6_HELPER_CALLS`), the active-ODR site `0xC04A`, the one-shot call `0x22EA`, the gate site `0x21C8` and its branch targets `0x22EE`/`0x2240`, and helper callees `0xD408`, `0xC61C`, `0x705E`. | `[J]` locate; `[R]` `whip/fwrt12col_unified.py` |
| F2-6 | `v6_patch_map()` = `_common_patch_map` (rate25 five classes + optical record + stamp) **minus** the raw-owner edit, plus: lease gate (22 B at `RAW_START_GATE`), `x48_beq`→`1cd0`, active-ODR BL + 2 NOP, one-shot BL, raw-stop BL, disconnect BL, lease-body BL, 212-byte helper at `0xC064`. V7 = V6 with `CTRL1 0x61→0x51` in the helper and release `1.00.07_`. | `[R]` |
| F2-7 | `registry.RESERVED_DIS["rt02cr"]["RT02CR_3.12.92_260428"]` says "vendor stock reported by the D507 proof-of-concept ring; no ledger row". `whip/fwrt02cr_d507.py` builds that exact string as `ACCEL_ONLY_VERSION` from factory `RT02CR_3.12.01_260428`; `whip/ring_profile.py` lists `.91` and `.92` as D507 builds needing the host `3B` hold. | `[R]` |
| F2-8 | Consumers of recipe identity: `pipeline.plan` (stages, `emu_key`, `REQUIRED_EMU_PROOFS`), `emu/a1.py` branches on `ctx.recipe == "stk_core"`, `oracle.for_recipe` matches on recipe name, P-LITERALS resolves template slots through `sitemap.symbols`. Tests pin recipe names and refusal codes (`tests/test_fwadapter_recipes.py`), not `plan_digest`. | `[R]` |
| F2-9 | RT02CR sample rate rule (`imm*10` ms) was measured on the 3.12.00/07 lineage only (CLAUDE.md). For D507 `.91`, `whip/ring_profile.py` records 139/143 distinct at 25.1 Hz **with** the host `3B` hold and 1 distinct value in 15 s without it. | `[R]` |

The adapter suite count (767 passing) and `reproduce --all` 12/12 are taken from the
task and UNIFIED_ADAPTER.md 14.1/14.2; they were **not** re-run in this pass.

---

## 2. Constraints every engineer follows

1. **Pins.** `python -m probe.fwadapter reproduce --all` stays 12/12 (oracle rows are not
   added to or removed from `recipes/oracle.ROWS`). Every in-memory forward hash in
   UNIFIED_ADAPTER.md 14.2 (`86ecb810…7848`, `f4eb7ba2…f2be`) and the signature-located
   reproductions (`7e2b3e2e…1243`, `52736f32…483b`) stay byte-identical.
2. **Digests.** No change to `SiteMap` fields or `locate()` output on any archived image.
   Every ledger `sitemap_digest` stays valid. A digest change is a refusal of the change,
   never a re-seed.
3. **Names.** Recipe names (`rate25`, `stk_core`, `lis2dw12_core`, `rt12col_v1`), stage
   names, template names and `REQUIRED_EMU_PROOFS` keys stay valid. New names are added.
4. **Tiers and gates.** No change to tier rules, emit rules, deny-lists, `DO_NOT_FLASH`,
   P7, P-PROTECT, P-DFU or the protected set. No template is admitted, no ledger row gets
   `reviewed_by`, no placement is approved: those are human decisions.
5. **Patch surface.** No feature or driver edits DFU, boot, advertising or service
   registration code. The only modelled service change remains the reproduction-only
   FEE7 retirement (`fee7-db`), which still refuses at P10.
6. **Rule L1.** No file offsets in adapter code (features, drivers, families, matrix,
   capabilities, signal_contract). Offsets appear only in tests as oracles.
7. **Output.** Scratch and analysis bundles go only under `build/adapter-work/`. Image
   bytes are written only by `emit`, only for `OFFLINE_PROVEN`. Nothing under
   `firmware/`, `data/`, `ios/`. No git add/commit/stash/checkout/reset.
8. **Honesty.** Every family without an image is `NO_IMAGE`/`NO_PORT`, never inferred.
   Every manifest and capability file keeps `physically_validated: false`.

---

## 3. Architecture

```
            ┌──────────────── family registry (families.py) ────────────────┐
 image ───> │ FamilyRow: hardware string, container, SoC, documented parts,  │
            │ status ported | NO_IMAGE | NO_PORT | FOREIGN_CONTAINER          │
            │ port (ported rows only) = container codec + identify + locate   │
            └──────────────┬─────────────────────────────────────────────────┘
                           │ SiteMap (unchanged, family-neutral symbol names)
  attestation ── chip ID ──┼──> drivers/ : SensorDriver per PART (STK8321, LIS2DW12;
                           │     LIS3DH documented only) ── DriverSites (own digest)
                           ▼
            features.py : Feature = located stage over SiteMap (+ DriverSites via ctx)
                           │  profiles (= recipes) are ordered feature lists + driver
                           ▼
            pipeline P0..P14 (unchanged gates) ── manifest ── capabilities.json (E6)
                           │
            matrix.py : features x families, evaluated by plan() on reference images
            signal_contract.py : per-image gesture signal contract (rate, range, frame, hold)
```

Mapping of today's code to the layers:

| Layer | Today | Phase 2 |
|---|---|---|
| Family port | `container`, `identify`, `locate`, `registry.FAMILIES` (2 rows) | unchanged code; `families.py` adds one row per documented family and names the port each ported row uses (`realtek-qring-rtl8762e`) |
| Feature | `recipes/rate25.py`, `recipes/stk_core.py` (neutral part), `recipes/lis2dw12_core.py` | same files; each declares `FEATURES`; registry in `features.py` |
| Sensor driver | STK hooks inside `stk_core.stage`; chip check inside `recipes.select` | `drivers/stk8321.py`, `drivers/lis2dw12.py`; `drivers.for_chip()` |
| Profile | `recipes.RECIPES` | same dict, built from each module's `PROFILES` |
| Matrix | none | `families.static_matrix()` (E1 skeleton), `matrix.py` (E6) |
| Capability manifest | `manifest.runtime_contract` | `capabilities.py` + JSON schema (E6) |

---

## 4. Interfaces (exact)

All new types are frozen dataclasses. None of these modules imports `bleak`,
`whip.capture`, `capstone` or `unicorn` at module level (the emu runners already do so
lazily inside `emu/`).

### 4.1 Context additions (E1, `recipes/__init__.py` and `contracts.py`)

```python
# recipes/__init__.py: existing RecipeContext, two fields appended with defaults
@dataclass(frozen=True)
class RecipeContext:
    data: bytes; sitemap: SiteMap; identity: Identity; facts: Mapping
    placement: str; template: HelperTemplate | None; cm: object; ram_range: tuple[int, int]
    driver: "SensorDriver | None" = None            # NEW: selected by chip ID at P5
    driver_sites: "DriverSites | None" = None       # NEW: driver-only symbols, never in SiteMap

# contracts.py: EmuContext, two fields appended with defaults (contract change, E1 only)
    required: tuple[str, ...] = ()                  # proofs to run; () = REQUIRED_EMU_PROOFS[recipe]
    driver_symbols: Mapping[str, int] = field(default_factory=dict)
```

`StageOut` is unchanged. `RecipeContext` keeps its name; `features.FeatureContext` is an
alias of it.

### 4.2 Feature registry (E1, `whip/fwadapter/features.py`)

```python
FeatureContext = RecipeContext

@dataclass(frozen=True)
class Feature:
    name: str                                   # registry key, unique
    summary: str                                # one line, user-facing
    stage: Callable[[FeatureContext], StageOut] | None   # None only when status != "ported"
    requires_symbols: frozenset[str] = frozenset()       # SiteMap or DriverSites keys
    requires_parts: frozenset[str] = frozenset()         # e.g. {"STK8321"}; empty = part-neutral
    layouts: frozenset[str] = frozenset({"A", "B"})
    needs_template: bool = False
    emu_proofs: tuple[str, ...] = ()            # added to the profile's required set
    runtime: Mapping = field(default_factory=dict)       # contribution to runtime_contract
    conflicts: frozenset[str] = frozenset()     # features whose edits it overlaps
    reproduction_only: bool = False
    status: Literal["ported", "not-ported"] = "ported"
    not_ported_reason: str | None = None        # required when status == "not-ported"
    module: str = ""                            # declaring module, filled by register()

def register(f: Feature) -> Feature                  # duplicate name -> ValueError at import
def get(name: str) -> Feature                        # unknown -> Refusal(RECIPE_NONE, "P5")
def all_features() -> tuple[Feature, ...]            # discovery: imports every recipes/*.py
def run(names: Sequence[str], ctx: FeatureContext) -> StageOut
    # runs stages in the given order; merges edits/exports/bl_targets/carve_kinds/notes;
    # refuses RECIPE_NONE {"conflict": [a, b]} if two selected features conflict,
    # {"missing_symbols": [...]} if a required symbol is absent from SiteMap+DriverSites,
    # {"part": ...} if requires_parts excludes ctx.driver.part, and
    # {"status": "not-ported", "reason": ...} for a not-ported feature.
def required_emu_proofs(names: Sequence[str], driver: "SensorDriver | None",
                        base_key: str) -> tuple[str, ...]
    # REQUIRED_EMU_PROOFS[base_key] + feature.emu_proofs + driver.emu_proofs,
    # de-duplicated, in the fixed order EMU_ORDER = ("E-STARTUP", "E-A1", "E-HOOK-EQUIV",
    # "E-GESTURE", "E-IDLE-HOLD", "E-DISCONNECT", "E-LIS", "E-HID", "E-CD").
def symbols(sitemap: SiteMap, driver_sites: "DriverSites | None") -> Mapping[str, int]
    # SiteMap.symbols ∪ DriverSites.symbols; a shared key refuses CONSTRAINT.
```

Discovery contract: every module `whip/fwadapter/recipes/<name>.py` other than `oracle.py`
may define three module-level tuples, `FEATURES: tuple[Feature, ...]`,
`PROFILES: tuple[Recipe, ...]` and `REPRODUCTIONS: tuple[FeatureReproduction, ...]`.
Discovery imports the modules in sorted file-name order, so registration is
deterministic. A module that fails to import fails discovery loudly (no silent skip).

### 4.3 Profiles and feature-path reproductions (E1, `recipes/__init__.py`)

```python
@dataclass(frozen=True)
class Recipe:                                  # existing fields unchanged, two appended
    name: str; stages: tuple[str, ...]; emu_key: str; needs_template: bool
    reproduction_only: bool; chip_ids: frozenset[int]; layouts: frozenset[str]
    runtime_contract: Mapping
    features: tuple[str, ...] = ()             # NEW; () means features == stages
    stamp: "VersionStamp | None" = None        # NEW; fixed stamp of a reproduction profile

@dataclass(frozen=True)
class FeatureReproduction:
    row_id: str                 # e.g. "rt02cr/d507-25hz-3.12.91"; never an oracle.ROWS id
    base_file: str              # repo-relative path of the base container (read-only)
    base_sha256: str
    profile: str                # Recipe name (reproduction_only)
    chip_id: int                # assumed for planning (reproduction tier only)
    placement: str
    pin: str                    # expected output SHA-256
    pin_source: str             # "firmware/SHA256SUMS" or "<module>:<constant>"
    oracle_builder: str | None  # "module:function" that must agree byte for byte

RECIPES: dict[str, Recipe]                     # built from every module's PROFILES
def stage_fn(name: str) -> Callable            # resolves through features.get(name).stage
def select(recipe: str, layout: str, chip_id: int) -> Recipe     # same codes as today
def default_template(recipe: Recipe, layout: str, driver=None) -> str | None
def reproductions() -> tuple[FeatureReproduction, ...]
def reproduce_feature(row_id: str) -> tuple[str, bool]          # (sha256, equals pin), in memory
```

`select` keeps today's refusal codes exactly: unknown chip `ATTESTATION_MISMATCH`, layout
A + `0x44` `RECIPE_NONE`. It now resolves `auto` through
`drivers.for_chip(chip_id).default_profile`.

### 4.4 Sensor drivers (E1 creates `drivers/__init__.py`, `drivers/stk8321.py`)

```python
@dataclass(frozen=True)
class DriverSites:
    part: str
    symbols: Mapping[str, int]          # FileOffset (code) or AbsAddr (*_ram)
    sites: Mapping[str, Site]           # contracts.Site, same meaning as in SiteMap
    digest: str                         # canonical_sha256 of the above

@dataclass(frozen=True)
class SensorDriver:
    part: str                           # "STK8321", "LIS2DW12", "LIS3DH", ...
    chip_id: int | None                 # value of the attested chip-ID byte; None = [U]
    bus: str | None                     # as documented, e.g. "I2C 0x1f"; None = [U]
    status: Literal["ported", "documented"]
    evidence: str                       # where the part/bus/chip ID facts come from
    locate: Callable[[bytes, SiteMap, object], DriverSites] | None   # (data, sitemap, cm)
    hooks: Callable[[FeatureContext, Mapping[str, int]], StageOut] | None
        # part-specific edits given the helper exports of the selected template
    templates: Mapping[str, str]        # layout -> helper template name
    default_profile: str | None         # profile `auto` selects for this part
    emu_proofs: tuple[str, ...] = ()
    runtime: Mapping = field(default_factory=dict)   # e.g. {"motion_hold": False}
    dead_branch_role: str | None = None # chip-selector branch that is dead when this part is fitted

DRIVERS: Mapping[str, SensorDriver]       # by part, built by discovery of drivers/*.py
def for_chip(chip_id: int) -> SensorDriver
    # ported driver whose chip_id matches; otherwise Refusal(ATTESTATION_MISMATCH, "P5")
def by_part(part: str) -> SensorDriver
def locate_driver(driver, data, sitemap, cm) -> DriverSites | None
    # runs driver.locate; refuses SIG_* exactly like locate(); result is NOT merged into SiteMap
```

Rules: one driver per part, never per ring. A driver may consume existing `SiteMap`
symbols (it lists them) but may never add keys to `SiteMap`. `DriverSites.digest` is
recorded in the manifest facts (`driver_sites_digest`) and becomes part of
`plan_digest` only through the edits it produces.

`drivers/stk8321.py` (E1, then E2): `part="STK8321"`, `chip_id=0x23`, `bus="I2C 0x1f"`
(CLAUDE.md), `templates={"A": "stk_compact_a", "B": "stk_gesture_b"}`,
`default_profile="stk_core"`, `dead_branch_role="x48"`, `runtime={"motion_hold": False}`,
`locate=None` in W1 (it consumes `idle_site`, `accel_wake`, `accel_driver_base_ram`,
`chip_selector` from the SiteMap), `hooks` = the two edits moved out of
`stk_core.stage`:

| edit | site | bytes | exports used |
|---|---|---|---|
| idle guard | `idle_site`, 4 B | BL `idle_guard` | `idle_guard` |
| raw start | `raw_start`, 8 B | `movs r0,#4; strb r0,[mode]` + BL `accel_wake` | none |

`stk_core.stage` keeps the template, placement redirect, `sensor_enable`, `chip_control`
and `disc_hook` edits and calls `ctx.driver.hooks(ctx, exports)`. It must insert the two
driver edits at their current positions, so the edit list is **identical in content and
order** to today's (pinned by a golden captured before the change, section 8 E1).

`drivers/lis2dw12.py` (E4): `part="LIS2DW12"`, `chip_id=0x44`, `templates={"B":
"lis2dw12_v6"}`, `default_profile="lis2dw12_core"`, `dead_branch_role="x48"`,
`runtime={"motion_hold": True, "lease_s": 10, "lease_renewal": "lease-only"}`
(today's `RUNTIME_LIS`), `emu_proofs=("E-LIS",)`, `locate` = LIS register writer and the
V6 call/branch targets of F2-5.

`drivers/__init__.py` also declares documented-only parts (`status="documented"`,
`locate=hooks=None`): `LIS3DH` (bus "SPI" from the `lis3dh_spi.c` string in RY02/R02_V1.0
images `[R public-families]`, chip ID `[U]`), and `LIS2DOC` (RT09/RT11CR per weak public
sources, part identity unverified, chip ID `[U]`). `for_chip` never returns a documented
driver.

### 4.5 Family registry (E1, `whip/fwadapter/families.py`)

```python
@dataclass(frozen=True)
class FamilyRow:
    hardware: str                       # DIS 2A27 / OTA 0x30 string; the family key
    aliases: tuple[str, ...]            # e.g. ("RT02R12_V3.1",)
    firmware_pattern: str               # e.g. "RT02CR_3.12.xx_YYMMDD"
    known_versions: tuple[str, ...]     # only as documented
    soc: str | None
    container: Literal["e5c3bd81", "78563412", "other", "unknown"]
    app_base: int | None                # None = [U]
    accel_parts: tuple[str, ...]        # documented parts; () = [U]
    optical: str | None
    retail: tuple[str, ...]
    status: Literal["ported", "NO_IMAGE", "NO_PORT", "FOREIGN_CONTAINER", "OUT_OF_SCOPE"]
    port: str | None                    # "realtek-qring-rtl8762e" for ported rows only
    images_in_repo: tuple[str, ...]     # ledger row ids
    evidence: tuple[str, ...]           # "[S] <source>", "[O] ...", "[I] ...", "[J] ..."
    reason: str | None                  # required unless status == "ported"

FAMILY_ROWS: tuple[FamilyRow, ...]
def row(hardware: str) -> FamilyRow | None          # matches hardware or an alias
def ported() -> tuple[FamilyRow, ...]
def static_matrix(features: Sequence[Feature]) -> list[dict]
    # declared statuses only (no planning): ported family x ported feature -> "DECLARED",
    # otherwise the family/feature reason. E6 replaces it with the evaluated matrix.
```

`registry.FAMILIES` (two rows) and `registry.family_for_hardware` stay as they are and
are used by the pipeline; a test asserts every `registry.FAMILIES` key is a `ported`
`FamilyRow` and vice versa.

### 4.6 Emulation runner registry (E1, `emu/__init__.py`)

```python
EMU_RUNNERS: dict[str, Callable[[EmuContext, object], ProofResult]]   # (ctx, codemap)
def register_runner(proof_id: str, fn) -> None        # duplicate id -> ValueError
def run_required(ctx: EmuContext) -> tuple[ProofResult, ...]
    # need = ctx.required or REQUIRED_EMU_PROOFS.get(ctx.recipe); unknown key -> as today;
    # runs registered runners in order; an id without a runner returns a FAILED result
    # ("not implemented"), exactly as E-LIS/E-HID do today.
```

The six existing runners register themselves unchanged. Discovery imports every module
of the `emu` package, so `emu/idle_hold.py` (E2) and `emu/lis.py` (E4) register without
editing `emu/__init__.py`. `tests/test_fwadapter_c_lint.py` already globs `emu/*.py`.

### 4.7 Pipeline changes (E1)

`plan()`:

1. P4 unchanged. P5: `driver = drivers.for_chip(facts["chip_id"])` (same refusal codes as
   today); `rec = recipes.select(...)`; template = `driver.templates[layout]` unless given;
   `driver_sites = drivers.locate_driver(driver, data, sm, c.cm)`.
2. P6: `features.run(rec.features or rec.stages, ctx)` with `ctx.driver`/`ctx.driver_sites`.
3. Facts gain `driver_part`, `driver_sites_digest`, `driver_symbols` (dict),
   `features` (list), `required_emu` (tuple from `features.required_emu_proofs`).
   `stages` and `emu_key` keep their current values for existing recipes.
4. The `UNIFIED_BEHAVIOUR_PROOFS` ceiling test uses `facts["required_emu"]`.
5. A profile with a fixed `stamp` refuses any other stamp (`STAMP_UNDECIDED`).

`build()`: `EmuContext(..., required=facts["required_emu"], driver_symbols=facts["driver_symbols"])`;
every `REQUIRED_EMU_PROOFS[...]` lookup in `build`, `emit` and the P10 checks uses
`facts["required_emu"]`. `proofs_static.p_literals` resolves slots through
`features.symbols(sm, driver_sites)` (rebuilt from facts). Nothing else in P7..P14 changes.

### 4.8 Matrix (E6, `whip/fwadapter/matrix.py`)

```python
CellStatus = Literal["PLANNED", "REPRODUCES", "PART_ABSENT", "REFUSED",
                     "NOT_PORTED", "NO_IMAGE", "NO_PORT", "FOREIGN_CONTAINER", "OUT_OF_SCOPE"]

@dataclass(frozen=True)
class Cell:
    feature: str
    family: str                         # FamilyRow.hardware
    status: CellStatus
    tier_ceiling: str | None            # PLANNED / REPRODUCES only
    images: tuple[tuple[str, str], ...] # (ledger row id, per-image outcome)
    reason: str | None                  # required unless PLANNED or REPRODUCES

def evaluate(feature: str, family: str, *, ledger=None) -> Cell
def compute(*, ledger=None) -> tuple[Cell, ...]       # every Feature x every FamilyRow
def to_json(cells) -> dict                            # schema "whip.fwadapter.matrix.v1"
def render(cells) -> str                              # fixed-width table for the CLI
```

Evaluation rule for a ported family: build a synthetic profile containing only this
feature (plus the driver of the family's documented part; `reproduction_only` inherited
from the feature) and run `plan()` only (no build) on every `base_eligible` ledger image
of that family, with `assume_chip_id` = that part's chip ID (recorded as an assumption;
ceiling therefore at most `ANALYSIS_ONLY`), `VersionStamp.none()`, placement
`x48-branch`. Per image, a `RECIPE_NONE` at P7 with reason "the plan changes no payload
byte" is recorded as `already-satisfied` (e.g. `raw_rate_25hz` on the 25 Hz base) and does
not count as a failure. Worst remaining outcome wins. A `Refusal` becomes `REFUSED` with
its code and stage.
A feature whose `requires_parts` excludes the family's documented part is `PART_ABSENT`
without planning. Reproduction features report `REPRODUCES` only when their
`FeatureReproduction` pin matches. Unported families never plan; their status and reason
come from `FamilyRow`.

### 4.9 Capability manifest (E6, `whip/fwadapter/capabilities.py`, `schemas/capabilities.v1.json`)

```python
SCHEMA = "whip.fwadapter.capabilities.v1"
def from_result(result: BuildResult, *, signal: "SignalReport") -> dict
def from_reproduction(rep: FeatureReproduction, image: bytes, *, signal) -> dict
    # archived images the app already meets (e.g. D507 3.12.91/.92); tier REPRODUCTION_ONLY
def verify(doc: Mapping) -> list[str]       # JSON-schema + self-hash + invariants
def dumps(doc: Mapping) -> str              # canonical, sorted, self-hashed
```

Shape (every key required; `null` only where stated):

```json
{
  "schema": "whip.fwadapter.capabilities.v1",
  "capabilities_sha256": "<canonical sha256 of every other key>",
  "physically_validated": false,
  "tier": "OFFLINE_PROVEN | ANALYSIS_ONLY | REPRODUCTION_ONLY",
  "flash_blockers": ["never booted on hardware", "..."],
  "manifest_sha256": "<build manifest self-hash, or null for a reproduction>",
  "image": {"sha256": "", "payload_sha256": "", "size": 0, "dfu_init_type": 4,
            "family": "rt02cr", "hardware": "RT02CR_V3.1",
            "wrapper_firmware": "", "expected_post_flash_dis": "", "chunks": 0},
  "base": {"sha256": "", "dis_firmware": "", "ledger_row": "", "sha_scheme": "payload | vendor-3region"},
  "features": ["rate25", "gesture_core"],
  "driver": {"part": "STK8321", "chip_id": 35, "chip_id_source": "attested | assumed"},
  "gesture_stream": {"supported": true, "enter": "A1 04", "exit": ["A1 05", "A1 02"],
                     "charging_refusal": "A1 FF", "raw_period_immediate": 4,
                     "rate_hz_claim": 25, "rate_basis": "imm*10 ms measured on the RT02CR 3.12.00/07 lineage",
                     "a1_subtypes_streamed": [3]},
  "signal": {"axis_map": "rt02cr | rt12col", "counts_per_g": 8005, "full_scale_g": 4,
             "range_register": {"register": "0x0f", "value": "0x05"},
             "frame_builder_unchanged": true},
  "motion_hold": {"host_3b_hold_required": false,
                  "basis": "E-IDLE-HOLD and E-GESTURE passed on this image | no firmware idle guard | runtime contract"},
  "lease": {"seconds": 0, "renewal": null},
  "health_default": true,
  "hid": {"status": "not ported", "version": 0},
  "fingerprint": {"reads": 0, "bytes": 0, "plan_sha256": "", "ring_bound": false},
  "rollback": {"sha256": "", "auth": "", "content_authenticated": true},
  "open_physical_gates": ["..."]
}
```

Invariants checked by `verify`: `physically_validated` is false; `flash_blockers` non-empty;
`tier` equals the manifest's tier; `motion_hold.host_3b_hold_required` is false only when
the manifest lists passed `E-IDLE-HOLD` and `E-GESTURE` results; `lease.seconds` in {0, 10};
`rate_hz_claim` is 25 only when `raw_period_immediate == 4`.

### 4.10 Signal contract (E6, `whip/fwadapter/signal_contract.py`)

```python
@dataclass(frozen=True)
class SignalReport:
    image_sha256: str
    part: str
    raw_period_immediate: int           # C1
    range_register: tuple[int, int] | None    # C2: (register, value) written at init
    full_scale_g: int | None
    frame_span: tuple[int, int]         # C3: [start, end) of the subtype-3 frame block
    frame_unchanged: bool               # vs the family reference base
    sample_getter_unchanged: bool
    host_hold_required: bool            # C4
    problems: tuple[str, ...]

def check(image: bytes, *, reference_base: bytes, part: str,
          emu_results: Sequence[ProofResult] = ()) -> SignalReport
```

Checks (each a named test, section 8 E6):

- **C1 rate:** located `raw_timer_imm` byte == 4. Contract text: delivered 25 Hz is a
  measurement on one lineage (F2-9), not derived from the instruction.
- **C2 range:** STK8321: exactly one register-0x0F write in the STK init sequence located
  from the soft-reset write `(0x14, 0xB6)` (the run-of-`movs; movs; bl` method of
  `probe/accelrange.py`, re-implemented without importing `probe`), value 0x05 (±4 g);
  LIS2DW12: every CTRL6 (0x25) value written by stock and by the helper has FS bits [5:4]
  == 01 (±4 g). Plus `whip.accel.COUNTS_PER_G == 8005`.
- **C3 frame:** the span from the end of the subtype-2 notify call to the end of the
  subtype-3 notify call (from `SiteMap.notify_calls`) is byte-identical to the reference
  base, contains the subtype-3 notify `bl`, and the BL target that supplies the sample
  (the accel sample getter, a new located symbol in `signal_contract`, not in SiteMap)
  has a byte-identical function body. This pins axis order Y,Z,X and the
  `signed16_be` encoding to the reviewed code; `ring_profile` supplies the rotation.
- **C4 hold:** `host_hold_required` is false only if `E-IDLE-HOLD` and `E-GESTURE` passed
  on this image; true when the idle site is in vendor form; for LIS2DW12 it follows the
  driver runtime (`motion_hold: True`). Cross-checked against
  `ring_profile.needs_host_motion_hold` for every DIS `ring_profile` knows.

---

## 5. Feature catalogue after phase 2

| Feature | Declared in | Owner | Parts | Symbols (all located) | Emu proofs added | Status |
|---|---|---|---|---|---|---|
| `rate25` | `recipes/rate25.py` | E1 | neutral | notify_calls, queue_retry_limits, conn_param_call, maintenance_literal, raw_timer_imm | (rate25 key) | ported, unchanged code |
| `raw_rate_25hz` | `recipes/rt02cr_d507.py` | E2 | neutral | raw_timer_imm | — | view of `rate25`, conflicts `rate25` |
| `accel_only_notify` | `recipes/rt02cr_d507.py` | E2 | neutral | notify_calls (1, 2, 3, 5) | — | view of `rate25`, conflicts `rate25` |
| `gesture_core` | `recipes/stk_core.py` | E1 | needs a driver with hooks | sensor_enable, chip_control, disc_hook, x48 symbols | E-HOOK-EQUIV, E-GESTURE, E-DISCONNECT (stk_core key) | ported; STK hooks via driver |
| `rt12col_v1_extras` | `recipes/lis2dw12_core.py` | E1→E4 | LIS2DW12 | raw_start, optical_arm, optical_return_tail | — | reproduction only |
| `optical_record` | `recipes/lis2dw12_core.py` | E4 | neutral | optical_arm, optical_return_tail | — | split out of `rt12col_v1_extras` for V6 |
| `lis_gesture_session` | `recipes/lis2dw12_core.py` | E4 | LIS2DW12 | SiteMap: raw_start, raw_stop_call, lease_body, disc_hook, x48 symbols, producer, owner_*; DriverSites: LIS writer, ODR site, gate targets, helper callees | E-LIS | ported to ANALYSIS_ONLY ceiling |
| `hid` | `recipes/lis2dw12_core.py` | E4 (declaration only) | — | — | — | **not ported**: "ring-sent HID gave no working control on the phone; V8-V10 are oracle reproductions only" |

Profiles (recipe names) after phase 2:

| Profile | Features | Driver | Stamp | Tier ceiling | Owner |
|---|---|---|---|---|---|
| `rate25` | rate25 | any ported | caller | ANALYSIS_ONLY (no freshness proof) | E1 |
| `stk_core` | rate25, gesture_core | STK8321 | caller | per pipeline rules | E1 (driver proofs E2) |
| `rt12col_v1` | rate25, rt12col_v1_extras | LIS2DW12 | caller | REPRODUCTION_ONLY | E1→E4 |
| `d507_rate` | raw_rate_25hz | STK8321 | release `3.12.91_` | REPRODUCTION_ONLY | E2 |
| `d507_accel` | raw_rate_25hz, accel_only_notify | STK8321 | release `3.12.92_` | REPRODUCTION_ONLY | E2 |
| `lis2dw12_core` | rate25, optical_record, lis_gesture_session | LIS2DW12 | caller | per pipeline rules | E4 |
| `rt12col_v6` / `rt12col_v7` | as `lis2dw12_core`, ODR 200 / 100 Hz | LIS2DW12 | `1.00.06_`/`1.00.07_` + `260927` | REPRODUCTION_ONLY | E4 |

---

## 6. Family registry rows (source: `build/adapter-work/notes/public-families.md` section 4)

| Hardware | Container | SoC | Accel (documented) | Status | Reason |
|---|---|---|---|---|---|
| `RT02CR_V3.1` | e5c3bd81 | RTL8762E | STK8321 | ported | images: stock 3.12.02, 3.12.07 lineage (25/33/50 Hz), D507 3.12.01 lineage (after E2) |
| `RT12COL_V1.0` | e5c3bd81 | RTL8762E | LIS2DW12 (repo) | ported | image: stock 1.00.00 reconstructed |
| `RT02R_V3.1` (alias `RT02R12_V3.1`) | e5c3bd81 | Realtek | [U] | NO_IMAGE | no image in repo; public notes say same body as RT02CR `[S Nosh118]`, not assumed |
| `RT09_V3.1` | e5c3bd81 | Realtek | LIS2DOC? (weak) | NO_IMAGE | no image in repo |
| `RT11CR_V1.0` | e5c3bd81 | RTL8762C/E [U] | LIS2DOC? | NO_IMAGE | no image in repo; public boot validation reported strict |
| `RY02_V3.0` | e5c3bd81 | Realtek | LIS3DH-class, SPI [O string] | NO_IMAGE | no image in repo; app base 0x824000 differs from the port's 0x826400 |
| `RY03CR_V1.0` | e5c3bd81 | RTL8762E family | STK8321 [S marketing] | NO_IMAGE | no image in repo; public reports strict SHA |
| `R02_V1.0` | e5c3bd81 | Realtek | LIS3DH/SPI [O string] | NO_IMAGE | no image in repo; wristband lineage, unclear product |
| `RY10HCR_*` | [U] | Realtek Bee | LIS3DH [S] | NO_IMAGE | no public or repo image |
| `R02_V3.0` | 78563412 | BlueX RF03 | STK8321 | FOREIGN_CONTAINER | BlueX container; the port refuses `R-CONTAINER-FOREIGN`; no codec |
| `R01_V1.0` | 78563412 | BlueX RF03 [O] | [U] | FOREIGN_CONTAINER | as above |
| SmartHealth `R99 …` | other | JieLi | [U] | OUT_OF_SCOPE | different protocol and platform |

Rows carry the evidence tags of the note verbatim. Nothing in an unported row is used by
any build path.

---

## 7. Vendor digest, D507 and RT12COL details

### 7.1 Vendor digest (E3)

- `container.py`: add
  `VENDOR_SHA_REGIONS = ((0x0c, 0x174), (0x194, 0x2f0), (0x3f0, None))` (relative to the
  nested header at file `0x50`; all values are below `0x450`, outside the L1 banned
  ranges, so the lint test needs no allowlist change),
  `def sha_scheme(data: bytes) -> Literal["payload", "vendor-3region"] | None`,
  and make `header_state(...)[2]` ("valid") true when `sha_scheme` is not None.
  `verify()` reports "payload SHA-256 stale" only when neither scheme verifies.
  `refresh()` is **unchanged** (it still writes the payload scheme; pins depend on it).
- `partition.py`: `PartitionFields` gains `sha_scheme`; `header_sha_valid` = scheme is not
  None. `authenticate`: `header-sha256` whenever either scheme verifies (single session);
  `dual-read` only when neither verifies; all existing refusals stay.
  `def auth_scheme(auth: AuthenticatedPartition) -> str` returns the scheme used.
  `reconstruct` is unchanged (the normalised variant keeps writing the payload scheme and
  clearing `not_ready`).
- `acquire.py` / `probe/fwadapter_acquire.py`: exit 4 ("UNAUTHENTICATED") only when
  neither scheme verifies; reports gain `"sha_scheme"`.
- `onboard.py` / `probe/fwadapter_onboard.py` `standin`: stock 3.12.02 now authenticates
  from one session (`header-sha256`, scheme `vendor-3region`) and writes both rollback
  variants. The dual-read path stays covered by a new fake-ring fixture whose stored SHA
  verifies under neither scheme.
- Not changed: `whip/fwbuild.py` and `whip/fwrt02cr_d507.py` (outside the adapter;
  `fwbuild.verify` still calls a vendor-form image stale; recorded as a follow-up).
- Recorded per family (in `families.py` by E1, value from E3): `sha_scheme_written =
  "payload"` for RT02CR and RT12COL (images with that scheme are archived as installed
  builds; booting them is recorded in CLAUDE.md for RT02CR 3.12.07 and RT12COL V1/V6/V7);
  `[U]` for every unported family. Public notes report stricter boot validation on
  RY03CR/RT11CR; nothing here writes the vendor scheme.

### 7.2 D507 lineage (E2)

- Ledger rows (hashes only): `rt02cr/d507-stock-3.12.01` (`e68515bf…d38b`, kind
  `reconstructed`, `base_eligible: true`, `sitemap_digest` = `locate()` digest computed
  and recorded by E2, `reviewed_by: null`, `acquisition_auth` = the scheme-derived tier of
  the archived reads), `rt02cr/d507-25hz-3.12.91` (`98e7d048…5dc6`, derived) and
  `rt02cr/d507-accel-3.12.92` (`eb7a540d…232c`, derived). Payload hashes from the files.
- `registry.RESERVED_DIS`: remove the `RT02CR_3.12.92_260428` "vendor stock" entry (F2-7).
  The ledger row now blocks forward stamps to that identity through the existing
  "impersonates a known image" refusal. A test asserts a forward stamp of `3.12.92_` on
  3.12.01 still refuses `STAMP_UNDECIDED`.
- Features `raw_rate_25hz` and `accel_only_notify` (section 5) are computed by running the
  reviewed `rate25` stage and keeping edits by role (`raw_timer_imm`; `notify_call_1/2/5`).
  `accel_only_notify` adds two preconditions, each a `FORM_UNKNOWN` refusal: exactly one
  notify call with subtype 3 and kind `bl`; it and every dropped call target the same
  function. The removed-call liveness check is the existing P7 rule.
- `REPRODUCTIONS`: `d507_rate` and `d507_accel` on the 3.12.01 restore container must
  equal the SHA256SUMS pins **and** `whip.fwrt02cr_d507.hz25_ota/accel_only_ota` of the
  archived partition (oracle agreement in memory; F2-2 already shows the first equality).
- Candidate: `stk_core` (`x48-branch`, assumed chip `0x23`,
  `VersionStamp(None, True, "3.12.93_")`) built from the 3.12.01 restore container with
  all static proofs, every required emulated proof including `E-IDLE-HOLD`, the mutation
  self-test and determinism. Output: an analysis bundle (manifest, proof report,
  capability JSON, `candidate.sha256`) under `build/adapter-work/out/d507-stk-core/`.
  Expected tier `ANALYSIS_ONLY` with the four reasons of F2-3, reported verbatim. Image
  bytes are **not** written (`emit` refuses below `OFFLINE_PROVEN`; that rule is not
  weakened). Any refusal is reported with code, stage and detail, not worked around.
- `E-IDLE-HOLD` (`emu/idle_hold.py`, registered; added to `drivers/stk8321.emu_proofs`):
  drive from `idle_site` to the return of its enclosing function with `r4 =
  accel_driver_base_ram`, every BL callee a recording boundary. Rules:
  (a) output with mode 4, link 2, pending 1 equals base with pending 0 (calls and writes
  in the accelerometer driver block); (b) negative control: base with pending 1 differs
  from base with pending 0, else the proof is vacuous and fails; (c) for mode ≠ 4 or
  link ≠ 2, output equals base for every pending value; (d) mutant: the idle-site BL
  replaced by the base bytes makes (a) fail. Limits: shows the application does not take
  its low-power path while Gesture is active and connected; it does not show that the
  STK8321 delivers fresh samples (physical gate).
- Rollback and fingerprint note for any later flash: D507 currently runs `.92`
  (`ring_profile`), not `.01`. A pre-flash fingerprint of a `.01`-based build must expect
  the installed `.92` bytes; this is E5's `installed=` parameter (section 8 E5).

### 7.3 RT12COL sleep fix (E4)

- `drivers/lis2dw12.py` locates, by structural signature with golden values on
  `rt12col-stock-1.00.00.bin` and a "0 hits or refusal" check on every RT02CR base: the LIS
  register writer, the active-ODR call site, the raw one-shot call, the A1 lease-gate
  window and its two branch targets, and the helper callees at `0xD408`, `0xC61C`,
  `0x705E` (roles to be named by E4 from the code; this design does not guess them).
- `templates/lis2dw12_v6.json`: generated by a developer tool
  `whip/fwadapter/tools/gen_lis_template.py` from `fwrt12col_unified.V6_HELPER_TEMPLATE`
  and `V6_HELPER_CALLS` (17 BL slots, one `b11` tail branch, and literal slots for every
  literal word in the blob, at least the state-base word `0x209cd4`; E4 enumerates them);
  `reference_sha256` must equal `sha256(V6_HELPER_BYTES)`; `admitted: false`.
  A V7 variant is a template parameter (`CTRL1 0x61 → 0x51`), not a second blob.
- `lis_gesture_session` stage emits the V6 edits of F2-6 over located symbols, the
  `x48_beq` redirect reusing the existing island, and the helper at `x48_start`.
  `optical_record` is the second half of today's `v1_extras_stage`.
- `REPRODUCTIONS`: `rt12col_v6` must equal `e92c5bc0…134d` and `build_v6`; `rt12col_v7`
  `cb815abe…9bd5` and `build_v7`. V2 only if its separate helper layout falls out with no
  extra code; otherwise its cell says why not.
- `E-LIS` (`emu/lis.py`): port of `tests/test_fwrt12col_unified.py::_HelperHarness` cases to
  located symbols: first `A1 04` writes CTRL1 0x61, CTRL6 0x10, WAKE_UP_THS 0x01 through
  the located writer; repeated `A1 04` is lease-only; `A1 05`/`A1 02`, disconnect and lease
  expiry (250 producer ticks) restore exact stock 0x32, 0x50, 0x41; with mode ≠ 4 every
  hooked span equals the base. In-proof negative controls as in E-GESTURE.
- Forward `lis2dw12_core` planned on stock 1.00.00 reaches at most `ANALYSIS_ONLY`
  (template not admitted, chip assumed offline). Admission is a human decision.

---

## 8. Engineers, waves and file ownership

Waves: **W1** = E1 ∥ E3. **W2** = E2 ∥ E4 ∥ E5 (all start after E1 and E3 pass their
gates). **W3** = E6. Inside a wave every file has exactly one owner; nobody edits a file
they do not own. A file changes owner only at a wave boundary (table at the end).
Every engineer: re-run the full adapter suite and `reproduce --all` before handing back,
report exact counts, and never commit.

### E1 foundation (W1)

Create:
- `whip/fwadapter/features.py` (4.2)
- `whip/fwadapter/drivers/__init__.py` (4.4, incl. documented-only LIS3DH, LIS2DOC)
- `whip/fwadapter/drivers/stk8321.py` (4.4; hooks moved from `stk_core.stage`)
- `whip/fwadapter/families.py` (4.5, section 6 rows, `static_matrix`)
- `tests/test_fwadapter_features.py`, `tests/test_fwadapter_drivers.py`, `tests/test_fwadapter_families.py`
- `tests/data/fwadapter_split_golden.json`: **captured before any code change**: for
  every archived base x {rate25, stk_core x48, stk_core fee7-db where it planned before}
  the exact `edits` list (as_json), template, required emu proofs and plan ceiling/reasons.

Modify:
- `whip/fwadapter/recipes/__init__.py` (4.1, 4.3, discovery, `select` via drivers)
- `whip/fwadapter/recipes/rate25.py` (add `FEATURES`, `PROFILES`; stage code untouched)
- `whip/fwadapter/recipes/stk_core.py` (delegate the two STK hooks to `ctx.driver.hooks`;
  `FEATURES` = `gesture_core` plus a `stk_core` stage alias; `PROFILES`)
- `whip/fwadapter/recipes/lis2dw12_core.py` (move the `lis2dw12_core` and `rt12col_v1`
  Recipe definitions here as `PROFILES`; `FEATURES` for `rt12col_v1_extras`; no logic change)
- `whip/fwadapter/contracts.py` (only the two `EmuContext` fields of 4.1)
- `whip/fwadapter/pipeline.py` (4.7), `whip/fwadapter/proofs_static.py` (P-LITERALS symbol source only)
- `whip/fwadapter/emu/__init__.py` (4.6)
- `probe/fwadapter.py`: `matrix` subcommand (prints `families.static_matrix`), and
  `reproduce --features` (prints `recipes.reproductions()`; `--all` unchanged: 12 rows)
- `tests/test_fwadapter_lint.py`: L1 scope adds `features.py`, `families.py`,
  `drivers/*.py`, and (if present) `matrix.py`, `capabilities.py`, `signal_contract.py`
- `tests/test_fwadapter_review_r1.py`, `_review_r2.py`, `_review_r3.py`: only where a
  name moved; no assertion is weakened

Gate: golden equality (content and order of edits, template, emu set, ceiling, reasons)
for every captured case; all 12 oracle rows; `86ecb810…`/`f4eb7ba2…`/`7e2b3e2e…`/
`52736f32…` unchanged; every ledger `sitemap_digest` unchanged; full adapter suite green.

### E3 vendor digest (W1)

Modify: `whip/fwadapter/container.py`, `whip/fwadapter/partition.py`,
`whip/fwadapter/acquire.py`, `whip/fwadapter/onboard.py`, `probe/fwadapter_acquire.py`,
`probe/fwadapter_onboard.py` (standin only), `tests/fwadapter_fake_ring.py` (neither-scheme
fixture), `tests/test_fwadapter_container.py`, `_partition.py`, `_acquire.py`,
`_acquire_cli.py`, `_onboard.py`, `_standin.py`, `_review_r1_acq.py`.
Create: `tests/test_fwadapter_vendor_digest.py`.

Gate: every file of F2-4 classified exactly as listed (data file test skips with a reason
when absent); single-session auth of stock 3.12.02 and of the D507 installed partition;
dual-read still required for the neither-scheme fixture; `refresh` output unchanged on
every archived image; stand-in still builds `f4eb7ba2…`; 12/12; suite green. E3 must not
edit `contracts.py`, `pipeline.py` or E1's review files; a needed change there is
reported to the orchestrator.

### E2 D507 lineage (W2)

Create: `whip/fwadapter/recipes/rt02cr_d507.py` (features, profiles, reproductions of 7.2),
`whip/fwadapter/emu/idle_hold.py`, `tests/test_fwadapter_d507.py`; scratch only
`build/adapter-work/scripts/d507_candidate.py` and `build/adapter-work/out/d507-stk-core/`.
Modify: `whip/fwadapter/drivers/stk8321.py` (`emu_proofs=("E-IDLE-HOLD",)`),
`whip/fwadapter/ledger.json` (three rows), `whip/fwadapter/registry.py` (RESERVED_DIS),
`tests/test_fwadapter_review_r1.py`, `_r2.py`, `_r3.py` (only row-count pins, if any).

Gate: both D507 pins equal through features and through `fwrt02cr_d507`; subset-of-rate25
test on every located base; `E-IDLE-HOLD` passes on the 25 Hz, stock 3.12.02 and D507
candidates and its negative control and mutant fire; the D507 candidate report states the
tier and reasons exactly; adding `E-IDLE-HOLD` does not change any earlier image hash.

### E4 RT12COL sleep fix (W2)

Create: `whip/fwadapter/drivers/lis2dw12.py`, `whip/fwadapter/templates/lis2dw12_v6.json`,
`whip/fwadapter/tools/gen_lis_template.py`, `whip/fwadapter/emu/lis.py`,
`tests/test_fwadapter_lis.py`.
Modify: `whip/fwadapter/recipes/lis2dw12_core.py`.

Gate: V6 (and V7) byte-for-byte through features and equal to the oracle builders; every
new driver symbol has a golden test on RT12COL and a non-match/refusal on RT02CR bases;
`E-LIS` passes with negative controls; the RT02CR forward and reproduction hashes are
unchanged; `hid` declared `not-ported`.

### E5 CLI gaps (W2)

Modify: `whip/fwadapter/pipeline.py`, `whip/fwadapter/fingerprint.py`,
`whip/fwadapter/onboard.py`, `probe/fwadapter.py`, `probe/fwadapter_onboard.py`,
`probe/fwadapter_acquire.py`. Create: `tests/test_fwadapter_cli_gaps.py`.

| Finding (UNIFIED_ADAPTER.md 14.7) | Fix |
|---|---|
| V-1 unbound fingerprint plans | `build --ring RING.json [--installed IMAGE]` binds both plans; new `fingerprint --bind RING.json --manifest M --base B --image I [--installed X] --out DIR` re-plans, checks `materialise == I`, writes `fingerprint-bound-pre.json`/`-post.json` with exclusive create. `fingerprint.build_plan(..., installed=None)`: `expect_base` from the installed image when given (D507: `.92`). Test: `read-plan` gate accepts the bound plan against the fake ring. |
| V-2 rollback provenance lost on emit | `build --rollback C --rollback-auth {header-sha256,dual-read,input-container}`; `_rollback_ref` for an archived base reads the row's `acquisition_auth` (dual-read → `content_authenticated: false` + the dual-read blocker). |
| V-3 `container --build` relabels dual-read | label from `container.sha_scheme` (E3): either scheme → `input-container`; neither → refuse to write a normalised container and label `dual-read`. |
| V-4 `attest-plan` request count | print `len(reads) * repeats + 1` (sentinel), one shared helper. |
| V-5 `stk_gesture_b` not admitted | no auto-admit (decision 12.5). `plan --explain-tier` prints each reason with the human decision that would clear it. |
| V-6 no RT12COL forward recipe | resolved by E4's profile; E5 only surfaces it in `--explain-tier`. |
| Stamp release field | `--stamp none` or `--stamp release:N.NN.NN_[,date:DDDDDD][,nowrapper]`; parsed into `VersionStamp`. |

V-7 (the flash path does not read the manifest) is out of scope: it is `probe/flash.py` /
`whip/flashing.py`, outside the adapter.

### E6 matrix, contract, manifest (W3)

Create: `whip/fwadapter/matrix.py` (4.8), `whip/fwadapter/signal_contract.py` (4.10),
`whip/fwadapter/capabilities.py` and `whip/fwadapter/schemas/capabilities.v1.json` (4.9),
`tests/test_fwadapter_matrix.py`, `tests/test_fwadapter_signal_contract.py`,
`tests/test_fwadapter_capabilities.py`, `tests/data/fwadapter_matrix_expected.json`.
Modify: `probe/fwadapter.py` (`matrix` uses `matrix.compute`; new `capabilities` subcommand
writing only outside forbidden roots), `whip/fwadapter/pipeline.py` (`emit` writes
`capabilities.json` after the image, exclusive create; nothing else),
`docs/UNIFIED_ADAPTER.md` (new section 16: phase-2 status and counts),
`docs/UNIFIED_ADAPTER_PHASE2.md` (append "Implementation status" and section 9 as built).

Tests:
- **One test per matrix cell** (`pytest.mark.parametrize` over `features.all_features() x
  families.FAMILY_ROWS`), asserting status, tier ceiling and reason equal the reviewed
  `fwadapter_matrix_expected.json`; a separate test asserts the expected file covers
  exactly that cross product and every non-`PLANNED`/`REPRODUCES` cell has a reason.
- **Signal contract per image**: C1..C4 over every gesture image in `firmware/` (25 Hz,
  33 Hz, 50 Hz, optical-off V2, D507 `.91`/`.92`, RT12COL V1/V2/V6/V7, V8-V10 as oracle
  images) and the in-memory candidates (25 Hz x48, stock 3.12.02 x48, D507 candidate,
  RT12COL V6 feature path). Expected outcomes are a reviewed table (33 Hz and 50 Hz fail C1
  by design: they are not the training contract). `whip.accel.COUNTS_PER_G == 8005` is
  asserted as in `tests/test_gesture_accuracy.py`.
- Capability files validate against the schema and `verify`; D507 `.91`/`.92` report
  `host_3b_hold_required: true`, matching `ring_profile`.

### Ownership hand-offs at wave boundaries

| File | W1 | W2 | W3 |
|---|---|---|---|
| `drivers/stk8321.py` | E1 | E2 | — |
| `recipes/lis2dw12_core.py` | E1 (move only) | E4 | — |
| `pipeline.py` | E1 | E5 | E6 (emit only) |
| `probe/fwadapter.py` | E1 | E5 | E6 |
| `onboard.py`, `probe/fwadapter_onboard.py`, `probe/fwadapter_acquire.py` | E3 | E5 | — |
| `tests/test_fwadapter_review_r1/2/3.py` | E1 | E2 | — |

Every other file named above has a single owner for the whole phase.

---

## 9. iOS consumption of the capability manifest (normative for a later Swift change; no Swift is changed in phase 2)

1. Bundle `capabilities.json` beside each image. Before offering an image: verify
   `capabilities_sha256`, `physically_validated == false` handling (never treat an image
   as validated), the image's whole-file SHA-256 against `image.sha256`, the hardware
   string at file `0x30` against `image.hardware` and the DIS hardware, and
   `image.size`/`chunks`.
2. Install gating: offer installation only when `tier == "OFFLINE_PROVEN"` **and** a human
   enabled it; show `flash_blockers` verbatim as the disabled reason otherwise. Use
   `image.dfu_init_type` for INIT.
3. Identity: treat the ring as running this image only when DIS firmware equals
   `image.expected_post_flash_dis` **and** the fingerprint (`fingerprint.plan_sha256`
   resolved from the manifest) classifies `target`.
4. Runtime mapping into `A1UnifiedModeTransport`: `requiresMotionHold =
   motion_hold.host_3b_hold_required`; `firmwareLeaseSeconds = lease.seconds` (0 or 10);
   `sampleRate = gesture_stream.rate_hz_claim` (refuse anything but 25); enter/exit/charging
   strings from `gesture_stream`; signal adapter from `signal.axis_map`; HID disabled when
   `hid.status == "not ported"`. This replaces the hard-coded DIS lists described in
   `build/adapter-work/notes/ios-integration.md` section 6.
5. Health: `health_default == true` is required for the unified mode; Health sync rules
   are unchanged.
6. Rollback: offer `rollback.sha256` only for rings whose DIS equals `base.dis_firmware` or
   `image.expected_post_flash_dis`; warn when `rollback.content_authenticated` is false.

---

## 10. Not proven and open decisions

- Everything in UNIFIED_ADAPTER.md sections 11 and 14.6 still holds. No adapter-built image
  has been flashed or booted. Emulation shows what application code asks for, not what a
  ring does.
- `E-IDLE-HOLD` cannot show fresh STK8321 samples; the D507 still-ring freeze must be
  re-measured on hardware before `ring_profile` drops the host hold for any new image.
- The vendor three-region scheme is verified on three files (F2-4); it is not shown that
  RT02CR or RT12COL boot code checks either scheme, or which one. Images with the payload
  scheme have booted on RT02CR (3.12.07 lineage) and RT12COL (V1, V6, V7) per CLAUDE.md.
- Decisions that stay with the user: admitting `stk_gesture_b` and `lis2dw12_v6`
  (12.5); approving `x48-branch` per ledger row (12.1); reviewing ledger rows; the D507
  stamp identity; any flash. Phase 2 makes none of them.
- Public family data is second-hand (`[S]`/`[O]`/`[I]` in the note). A family moves out of
  `NO_IMAGE` only when an image is in the repository and passes identify/locate with a
  reviewed signature change.

---

## 11. Implementation status (E6, matrix / signal contract / capability manifest)

As built (offline only; no BLE, flash or deploy):

- `whip/fwadapter/matrix.py` (4.8 as specified; `to_json` schema `whip.fwadapter.matrix.v1`,
  `render`, `evaluate`, `compute`), snapshot `tests/data/fwadapter_matrix_expected.json`,
  `tests/test_fwadapter_matrix.py` (255 tests, one per cell plus independent checks and
  negative controls).
- `whip/fwadapter/signal_contract.py` (4.10). Deviations from the text: sites are located on
  the REFERENCE BASE (the image the locator accepts) and read in the image under test at
  the same offsets, so patched images can be checked; the C3 span comparison masks the
  queue-retry immediates and the embedded version-record strings that lie inside it; the
  sample getter is the first BL in the span (a structural rule, not a new locator symbol);
  C4 for LIS2DW12 is the driver runtime (`motion_hold` True means the host holds). The C2
  LIS check reads CTRL6 values written through the located writer inside the chip-selector's
  owning function (stock low-power paths write CTRL6 = 0 elsewhere and are excluded).
  `tests/test_fwadapter_signal_contract.py` (37 tests).
- `whip/fwadapter/capabilities.py` + `schemas/capabilities.v1.json` (4.9). Extensions: a
  `proofs_passed` list (so `verify` can check the C4 invariant without the manifest), a
  `signal.problems` list, nullable `rate_hz_claim`, `manifest_sha256`,
  `fingerprint.plan_sha256`, `rollback.sha256/auth`. `gesture_stream.supported` means the
  subtype-3 frame is streamed; `health_default` means a gesture feature is in the image.
  `pipeline.emit` writes `capabilities.json` (exclusive create, after the image).
  `probe/fwadapter.py`: `matrix` uses `matrix.compute`; new `signal` and `capabilities`
  subcommands. `tests/test_fwadapter_capabilities.py` (31 tests).

---

## 12. Status and evidence (final phase-2 verification, 2026-12-17)

Everything in this section was run offline: no BLE scan or connection, no DFU, no flash,
no phone deploy. No ring was touched. The git index and every `firmware/` and `data/`
file are unchanged. Nothing here is physical validation.

### 12.1 Test suites (from the last agent that changed code; not re-run here)

The last code change was followed by one full run. Its report, verbatim:

> Everything was run offline: no BLE, DFU, flash or ring access. Neither the git index nor
> any firmware/ file was touched.
>
> Full run, once after all source changes: the adapter suite (tests/test_fwadapter_*.py)
> plus tests/test_flash.py and tests/test_fwrt02cr_d507.py, with -n 10 --dist loadfile.
> Result: 1414 passed, 1 failed, 8 errors. The failure and the errors came from two test
> files that still encoded the old behaviour: test_fwadapter_standin step 9, where stock
> 3.12.02 now carries the provenance reason, and the test_fwadapter_emu_hooks fixture,
> which planned STK on RT12COL. I updated both (test-only provenance registration; a
> test-only family row plus an assertion that the real plan refuses). The rerun of
> tests/test_fwadapter_emu_hooks.py, tests/test_fwadapter_standin.py and
> tests/test_fwadapter_review_p2.py gave 63 passed. No source file changed after the full
> run.
>
> Reproductions:
> - `probe.fwadapter reproduce --all`: 12/12 OK and byte-identical (compact-fee7,
>   optical-off-v2, RT12COL V1-V10).
> - `reproduce --features`: 5/5 OK, oracle-equal (rt12col v1/v6/v7 feature paths, D507
>   3.12.91 and 3.12.92).
>
> The in-memory D507 candidate SHA is unchanged; test_fwadapter_d507 passed.
>
> [...]
>
> Separate observation: tests/test_fwram_read.py and tests/test_fwrom_hook_archive.py fail
> (19, transaction budget +4). These files do not import any module I changed.

Read that with its own limit: after the full run, only the three repaired files were
re-run (63 passed). The repaired standin and emu_hooks cases were not re-run inside a
second full run. `tests/test_flash.py` and `tests/test_fwrt02cr_d507.py` were part of
that full run and were not run again here.

### 12.2 Commands run in this verification

| Command | Result |
|---|---|
| `.venv/bin/python -m probe.fwadapter reproduce --features` | 5/5 OK, oracle-equal; exit 0 |
| `recipes.reproduce_feature("rt02cr/d507-25hz-3.12.91")` | `98e7d0485e4494040a9dd2e9ff14931fefd6bbf6ab270f25b451546d3ccd5dc6`, equals pin and `firmware/SHA256SUMS` line 19 |
| `recipes.reproduce_feature("rt02cr/d507-accel-3.12.92")` | `eb7a540d94cd01a2bab454a199ab6b1d5292be8fff5787ece1c8a43ef3c7232c`, equals pin and `firmware/SHA256SUMS` line 20 |
| `build/adapter-work/scripts/d507_candidate.py` into `out/d507-stk-core-final-1` and `-final-2` | both exit 0; same image SHA-256; `manifest.json` byte-identical (`46b9e586…0af6`) |
| `probe.fwadapter build <restore> --recipe stk_core --assume-chip-id 0x23 --stamp release:3.12.93_ --ring <hypothetical .92 ring> --installed <3.12.92 image> --out …` | same SHA-256; bound plans pre `d84219b2…` / post `c600e2ca…`, 46 CD01 requests each; then `REFUSED R-IMAGE-UNREGISTERED at P14`, nothing written; exit 2 |
| `probe.fwadapter plan <restore> --recipe stk_core --assume-chip-id 0x23 --stamp release:3.12.93_ --explain-tier` | ANALYSIS_ONLY with five reasons (12.3) |
| `probe.fwadapter matrix` | 120 cells; exit 0 (12.4) |
| `probe.flash <D507 restore / 3.12.92> --dry-run` | preflight OK, catalogue `local:… sha256 OK`, 134 chunks -> 669 BLE writes; no connection |
| `git status --short -- firmware data` | only the staged d507-branch additions (12.5) |
| `cd firmware && shasum -a 256 -c SHA256SUMS` | 20/20 OK |

The hypothetical ring JSON files used above (`build/adapter-work/out/ring-d507-hypothetical-*.json`)
carry the address `X`; they only exercise the offline code path and are not ring evidence.

### 12.3 D507 unified candidate (`stk_core` on the 3.12.01 restore image)

- Base: `firmware/rt02cr-d507-stock-3.12.01-restore.bin`, SHA-256
  `e68515bf4f010bb7b6a386f8ce78fd9f315a33a8dc6f1cd22f6ba109e8cdd38b`, ledger row
  `rt02cr/d507-stock-3.12.01`, layout B.
- Recipe `stk_core` (`rate25` + `stk_core` features), placement `x48-branch`, template
  `stk_gesture_b`, chip ID **assumed** `0x23`, stamp release `3.12.93_` (wrapper on).
  Expected post-flash DIS `RT02CR_3.12.93_260428`. 20 edits.
- Output (in memory only; no image file exists):
  **SHA-256 `8731b255a1650b2573475310d72ae0e8c18785441f6519373e78e6f745aa4760`**,
  payload SHA-256 `99fcd63612542db15019fedaab90593329013a5378caa9e942c329374d360f90`,
  137,036 bytes, 134 chunks, DFU init type 4, flags `0x901` (base `& ~not_ready`).
  Deterministic: two separate processes produced the same SHA-256 and the same manifest
  bytes; the manifest SHA-256 field is `f65005034d2381f50346a4b1d699ac997d9be6a44f2601d86593e6eeee0b5ae4`.
- **Tier: `ANALYSIS_ONLY`.** `emit` refuses `R-IMAGE-UNREGISTERED` at P14.
- Proofs, all passed: P-CONTAINER, P-DIFF, P-PROTECT, P-DFU, P-SVC-STATIC, P-BL-TARGETS,
  P-CLOSURE, P-LITERALS, P-TYPED-IMM, P-RAM-NEUTRAL, P-RELOCATE, P-FP-COVER, P-DENY,
  P-ROLLBACK, E-STARTUP, E-A1, E-HOOK-EQUIV, E-GESTURE, E-IDLE-HOLD, E-DISCONNECT, E-CD.
  Mutation self-test: 540 rows, none survived. `manifest.verify` returned no problems.
- Runtime contract in the manifest: enter `A1 04`; exit `A1 05`, `A1 02`; lease 0 s;
  `motion_hold: true` (the host `3B` hold stays required); rate claim 25 Hz.
- Rollback recorded in the manifest: the archived base itself (`e68515bf…d38b`, auth
  `ledger`, acquisition `header-sha256`, `install_approved: false`).
- `flash_blockers` (verbatim): "never booted on hardware"; "edits never physically ran on
  this base's code (rt02cr/d507-stock-3.12.01): conn_param_call, maintenance_literal,
  queue_retry_dfu_delay, queue_retry_dfu_limit, queue_retry_uart_delay,
  queue_retry_uart_limit"; "chip ID assumed, not attested"; "base is not a human-reviewed,
  base-eligible ledger row"; "template stk_gesture_b not admitted"; "x48-branch placement
  on RT02CR not approved for this row (decision 12.1)".
- `open_physical_gates` (verbatim): boot, advertising and GATT acceptance on the ring;
  25 Hz delivered rate on this firmware version; fresh motion (distinct XYZ) with no
  stale-sample freeze on a worn ring; A1 04 enters Gesture; A1 05 then A1 02 returns to
  Health (optical restart, steps, sleep); UART/DFU/DIS/HID service availability on the
  ring; helper stack and interrupt headroom; rollback installer acceptance and restore;
  battery impact.
- `known_static_findings` (verbatim): rate25 on a vendor base changes the DFU-service 0xBC
  notification queue's retry limit and the r0 argument after it (20 -> 2), not only the
  UART queue; DFU command replies bypass that queue. Raw immediate also sets PPG raw-arm
  periods sharing the A1 tail. A1 04 still runs disable(0xFFFF). The accelerometer wake
  resets the Health cursor. Mode-4 optical gating has no link condition; the disconnect
  hook is the only cleanup.

**Blockers to flashing found in this verification, beyond the manifest's list** (each
checked offline with the commands shown):

1. **Chip-ID attestation cannot run while D507 reports 3.12.92.** *(Superseded
   2026-12-17: a ring on a ledgered derived build of the base is now accepted; see
   runbook O2a. The original finding follows.)*
   `attest.plan_chip_id` on the 3.12.01 container with a ring whose DIS is
   `RT02CR_3.12.92_260428` refuses `R-ATTEST-CHIP` ("ring DIS firmware differs from the
   image's version record"). Planning on the 3.12.92 image instead refuses
   `R-ALREADY-PATCHED` at P2 (derived, non-base-eligible row). The attestation therefore
   needs the ring on 3.12.01 first, which is a DFU write of the restore image (runbook D3).
   The same plan with a DIS of `RT02CR_3.12.01_260428` is accepted: 2 reads x 2 + sentinel
   = 5 CD01 requests.
2. **The flash path's D507 lineage lock refuses the candidate.**
   `whip.flashing.lineage_locked_images` returns the three D507 images for
   `RT02CR_3.12.92_260428`, `RT02CR_3.12.01_260428` and `RT02CR_3.12.93_260428`; the
   candidate SHA-256 is not among them, so `probe.flash` would abort before any DFU frame.
   Admitting an emitted image means a reviewed edit of `whip/flashing._D507_IMAGES`.
3. **The six unmeasured `rate25` roles have no offline route to clear.** The reason is
   cleared only by recording a device measurement of those edits on this code lineage in
   `rate25.RAN_ON`. `stk_core` is the profile `("rate25", "stk_core")`, so every D507
   gesture build carries those six edits. No existing profile builds `stk_core` on D507
   without them. Either the user accepts a measurement session for them, or a reviewed
   profile drops them. That is a design decision, not made here.
4. **The DFU init type used for the earlier D507 3.12.91/3.12.92 transfers is not
   recorded in the repository.** The restore, 3.12.91, 3.12.92 and candidate containers
   all carry flags `0x901` (`not_ready` clear). The repository's documented path for
   such rebuilt containers is init type 4 (CLAUDE.md "Container"; `probe.flash`'s
   default; the manifest's `output.dfu_init_type`). Init type 1 is the documented
   restore path for vendor stock 3.12.02 (`0x981`). Neither is measured on D507.

### 12.4 Matrix

`.venv/bin/python -m probe.fwadapter matrix` prints 120 cells (10 features x 12 family rows):
10 PLANNED, 2 REPRODUCES, 3 PART_ABSENT, 4 NOT_PORTED, 1 REFUSED (`optical_record` on the
layout-A RT02CR bases), and 100 cells for unported families (70 NO_IMAGE, 20
FOREIGN_CONTAINER, 10 OUT_OF_SCOPE). HID is NOT_PORTED on both ported families, with the
reason "ring-sent HID gave no working control on the phone; V8-V10 are oracle
reproductions only". The STK gesture features on RT12COL are NOT_PORTED ("feature needs
sensor-driver hooks; the LIS2DW12 driver has none"). PLANNED means `plan()` accepted the
edits on the archived bases; nothing in a PLANNED cell was built, emulated, booted or
measured. RY02R and RY02KA are not rows: no repository note (`families.py`,
`docs/R02_FIRMWARE_FAMILIES.md`, `build/adapter-work/notes/public-families.md`)
documents them, so none was invented. RT02R12 is an alias of the `RT02R_V3.1` row.

### 12.5 Repository state

`git status --short -- firmware data` lists only the staged d507-branch additions:
`M firmware/SHA256SUMS` (three added lines, no removed lines, no unstaged change), the
three D507 images and nine files under `firmware/research/2026-10-10/`. There are no unstaged
or untracked paths under `firmware/` or `data/`. `shasum -a 256 -c SHA256SUMS` in
`firmware/` gives 20/20 OK.

### 12.6 Unresolved from the phase-2 review

- **regression-and-safety-04, partly open.** An unledgered image patched only at rate-view
  sites still plans, capped at ANALYSIS_ONLY by the unledgered-base reason. Its forms (raw
  immediate #4, NOP'd subtype 1/2/5 notify calls) are byte-identical to accepted base
  forms (`rt02cr/25hz`, `rt02cr/low-latency`). A structural ALREADY_PATCHED refusal would
  therefore also reject legitimate bases. The protection for the archived .91/.92 images
  comes from the ledger.
- **regression-and-safety-05, partly open.** The D507 lock keys on the factory date suffix
  `_260428`. A D507-body build re-dated by a date stamp is caught only for the generic
  FLASH_TARGETS images, which refuse any unknown DIS. Other SHA256SUMS-pinned RT02CR
  images flashed through `probe.flash` (e.g. `rt02cr-25hz.bin`, 33 Hz, low-latency) are
  still gated only by the hardware match. Only offline unit tests cover this.
- **d507-candidate-01, physical gate.** `HOLD_FREE_MEASURED` is empty. Dropping the host
  `3B` hold for any STK8321 image needs a hardware measurement of a still ring without the
  hold, recorded by a human.
- **d507-candidate-02, physical gate.** The six D507 `rate25` edits that never ran (UART
  and DFU-service notify-queue retry bytes, conn-param NOP, maintenance literal) remain
  unmeasured on that body. The plan names them and stays ANALYSIS_ONLY until a device
  measurement is recorded in `rate25.RAN_ON`.
- **Not from this change.** `tests/test_fwram_read.py` and
  `tests/test_fwrom_hook_archive.py` fail (19 total): the transaction budget is exceeded by
  4 (e.g. 272 vs 268). These tests do not import `whip/flashing` or `whip/fwadapter`. Not
  investigated; the staged d507-branch changes are a likely but unconfirmed cause.

### 12.7 Proven and not proven

Proven offline: both D507 archived images rebuild byte for byte through features and
through the `whip.fwrt02cr_d507` oracle. The D507 candidate is deterministic, passes
every static and emulated proof the plan requires, and has no surviving mutant. The
lineage lock and emit gate refuse the candidate. Every matrix cell has a status, and every
non-PLANNED/REPRODUCES cell has a reason.

Not proven: anything physical. No adapter-built image has been flashed or booted.
Emulation shows what the application code requests, not what a ring does. E-IDLE-HOLD
does not show fresh STK8321 samples. The chip ID on D507 is unattested. Whether D507's
installer accepts the restore container or the candidate is unknown, and so is which
init type it needs.

### 12.8 E-ADV: emulated advertising restart (closes the boot-services-r3-02 gap)

A build that stops the ring advertising leaves it unreachable for DFU, so it can never
be reflashed. Until now the GAP lifecycle was protected statically only. `emu/adv.py`
adds the emulated proof `E-ADV`. It is required by the `rate25`, `stk_core` (including
`d507_gesture_lean`) and `lis2dw12_core` emu keys, so it applies to forward builds and to
reproductions. Requiring it changes no image byte and no plan digest. Every non-revoked
archived reproduction (compact-fee7, optical-off-v2, D507 .91/.92 and RT12COL V1, V2, V6
to V10) passes it. The revoked V3 to V5 images are not emulated.

What it runs: functions are derived from `locate.gap_lifecycle` (the same `_g_gap`
structure the protected set uses). It runs these paths on both the base and the output,
each from reset RAM with the ROM trapped:

- GAP init: the `adv_users` that main() calls directly. GAP init sets the advertising
  parameters, the advertising data and the scan response.
- The stack-ready handler, once for each of the 256 values of its state byte.
- The connection-state handler for every combination of connection state 0..3 and 7 HCI
  causes, from reset RAM and again with the raw-mode byte set to 4. In hooked builds this
  runs the real `disc_hook` helper before the restart.

An "advertising call" is a trapped ROM call that returns into an advertising gateway
wrapper. E-ADV compares the op and the registers the wrapper itself writes. For the
set-parameter shape (`r2` = length, `r3` = pointer) it also compares the `r2` bytes read
at the call.

When it passes:

- No run faults on either image. Faults include unmapped access, a null or unknown ROM
  pointer and a non-ARMv6-M encoding. Each run is capped at the harness instruction limit.
- For every input, the output's advertising-call sequence equals the base's, and so does
  whether the `disc_hook` slot ran. The only exceptions are buffer changes declared in
  `EmuContext.adv_changes` (`plan.facts["adv_changes"]`). No recipe declares one, and the
  current stk_core, lean D507, rate25 and lis2dw12_core builds have no advertising
  difference.
- The base is not vacuous: GAP init makes a buffer-carrying call, and stack-ready and
  disconnect each reach every wrapper the restart routine calls.

Negative controls run inside the proof and must be detected:

- the restart routine's BL to the advertising-start wrapper replaced by `nop`;
- one byte of the first image-backed GAP-init advertising buffer flipped.

The mutation self-test adds row D13: the same NOP mutant, which E-ADV must kill. That row
runs only with the default runner and is `not-run` otherwise.

Tests in `tests/test_fwadapter_emu_adv.py`:

- the four base maps pass;
- the forward builds pass with no declared change;
- both controls fail;
- a declared change is the only difference accepted;
- a `disc_hook` helper that returns past the restart fails;
- a null function pointer in the helper fails.

The lean D507 candidate still builds with every proof passing, E-ADV included. Its
SHA-256 is unchanged (`3d5624dd…0c2990`).

Limits:

- ROM, the upper stack and the radio are traps. E-ADV proves that the application asks
  the stack for the same advertising parameters, data and start on these paths. It does
  not prove that the stack accepts the request or that the radio transmits.
- ROM library calls (`memcpy` and similar) are trapped. Buffers they would fill keep
  their reset contents in both images.
- Flash below the image (OEM configuration, for example the BD address) is modelled as
  erased (0xFF).
- Advertising restarts on paths not listed above, such as an advertising timeout or other
  callers of the start wrapper, are not run. Disconnects are emulated from reset RAM, not
  after a modelled connection.
- Nothing here is physical validation.

---

## 13. D507 runbook

This replaces UNIFIED_ADAPTER.md section 15 for `COLMI R02_D507`. Section 15 assumed
3.12.92 was an unknown vendor image. 3.12.92 is this repository's derived build of the
factory 3.12.01 body, so the base is the 3.12.01 restore image.

**Tags.**
- `[OFFLINE]` uses no radio.
- `[DEVICE]` touches the ring's radio and needs the user's explicit confirmation
  immediately before it runs.
- `[HUMAN]` is a reviewed decision or edit that no tool makes.

**Rules.**
- Any refusal, abort, non-zero exit or unexpected value stops the runbook.
- Nothing is retried automatically. A second session after an abort is a new user decision.
- D507 is the proof-of-concept ring: ask before every flash (user memory).

**Preconditions for every device step.**
- One BLE client only: close QRing, the iPhone R02 app and every other client.
- No stale macOS bond.
- The ring is not charging.
- Battery is at least 40% for any flash.

**Status today.** The ring reports `RT02CR_3.12.92_260428`
(`firmware/rt02cr-d507-25hz-accel-3.12.92-experimental.bin`). The candidate cannot reach
`OFFLINE_PROVEN` until steps D3-D7 and H1-H7 are done, and the flash path refuses it
until H6.

```sh
cd /Users/akashanand/Claude_Whip
PY=.venv/bin/python
ACQ=build/adapter/acquisitions
RESTORE=firmware/rt02cr-d507-stock-3.12.01-restore.bin
G92=firmware/rt02cr-d507-25hz-accel-3.12.92-experimental.bin
ADDR='<identifier from D1>'
gates() {  # $1 = exact DIS firmware string the ring must report
  GATES=(--address "$ADDR" --expected-name-suffix R02_D507 --expected-hardware RT02CR_V3.1
         --expected-firmware "$1" --confirmed-idle-clients); }
classify() { $PY - "$1" "$2" <<'EOF'
import json, sys
from pathlib import Path
from whip.fwadapter import acquire, fingerprint as fp
plan = acquire.read_plan_from_json(json.loads(Path(sys.argv[1]).read_text()))
print(fp.classify(plan, acquire.load_read_result(Path(sys.argv[2]), plan)))
EOF
}
```

`--accept-unread-cd-handler` is needed only for a DIS outside
`probe.fwadapter_acquire.known_cd_builds("RT02CR_V3.1")`. Today that set contains
`RT02CR_3.12.01/.91/.92_260428`, `3.12.02_260824` and `3.12.07_260514`. It does not contain
the candidate's `RT02CR_3.12.93_260428`, so D10 passes the flag.

**O1 [OFFLINE] Re-verify at the commit used.**

```sh
git status --short -- firmware data          # only reviewed, expected entries
(cd firmware && shasum -a 256 -c SHA256SUMS) # all OK
$PY -m pytest tests/test_fwadapter_*.py tests/test_flash.py tests/test_fwrt02cr_d507.py -q -p no:cacheprovider
$PY -m probe.fwadapter reproduce --all       # 12 rows OK
$PY -m probe.fwadapter reproduce --features  # 5 rows OK
```

**O2 [OFFLINE] Candidate analysis bundle and tier.**

```sh
PYTHONPATH=. $PY build/adapter-work/scripts/d507_candidate.py build/adapter-work/out/d507-stk-core-<new>
$PY -m probe.fwadapter plan "$RESTORE" --recipe stk_core --placement x48-branch \
    --assume-chip-id 0x23 --stamp release:3.12.93_ --explain-tier
```

The SHA-256 must be `8731b255…4760` as long as the source and ledger are unchanged. Tier
`ANALYSIS_ONLY`, reasons as in 12.3.

**D1 [DEVICE: scan only, no connection] Find the address.**

```sh
$PY -m probe.scan --all --timeout 15      # set ADDR to the identifier beside (COLMI) R02_D507
```

**D2 [DEVICE: one `03` write] Battery and identity on the installed 3.12.92.**

```sh
gates RT02CR_3.12.92_260428
$PY -m probe.fwadapter_acquire battery "${GATES[@]}" --out $ACQ/d507-battery-392-1
```

Exit 2 means the ring is charging: stop. Below 40%: stop.

**O2a [OFFLINE] Attestation plan for the ring as it is today (3.12.92), no DFU needed.**
Since 2026-12-17 `attest.plan_chip_id` accepts a ring whose DIS is a ledgered DERIVED build
of the planned base (`attest.installed_derived_build`): the `rt02cr/d507-accel-3.12.92`
ledger row declares `base_row: rt02cr/d507-stock-3.12.01`; its archived file is found and
re-hashed against the row (file and payload SHA-256); the bytes the chip-ID address
derivation reads (selector, walked-back instructions, literal word) are untouched by its
54 differing bytes; and the address recomputes to `0x20bd88` on both images (base SiteMap
and the derived image's own). The plan expects the 3.12.92 file's nested header prefix
`0c00010993270000fc120200f94c` and records `installed_build` (row, file and payload SHA-256)
in the plan hash, the `SensorAttestation`, the build facts `attested_on`, and a manifest
note. Any other DIS (unledgered, ambiguous, a derived row of another base), a hash
mismatch or an edit touching the derivation refuses `R-ATTEST-CHIP`.

```sh
gates RT02CR_3.12.92_260428
$PY -c "import json;print(json.dumps(json.load(open('$ACQ/d507-battery-392-1/report.json'))['ring']))" \
    > build/adapter/d507-ring-392.json                                # [OFFLINE], after D2
$PY -m probe.fwadapter_onboard attest-plan "$RESTORE" --ring build/adapter/d507-ring-392.json \
    --out build/adapter/d507-attest-plan-392.json
APLAN=<plan_sha256 printed above>        # 5 requests: 14 B at 0x826000, 1 B at 0x20bd88, x2, + sentinel
$PY -m probe.fwadapter_acquire read-plan "${GATES[@]}" \
    --plan build/adapter/d507-attest-plan-392.json --confirm-plan-sha256 "$APLAN" --out $ACQ/d507-attest-392-1
$PY -m probe.fwadapter_onboard attest-check build/adapter/d507-attest-plan-392.json \
    $ACQ/d507-attest-392-1/result.json --container "$RESTORE"            # prints attested_on
```

The read-plan step is `[DEVICE]` (5 CD01 reads, one a 1-byte RAM read) and needs the
user's confirmation. An offline rehearsal of exactly this plan against the SIMULATED ring
(`tests/fwadapter_fake_ring.py` serving the 3.12.92 partition, chip ID `0x23`) is in
`build/adapter-work/out/d507-attest-plan/` (`d507-attest-plan.json`, `sim-result.json`;
script `build/adapter-work/scripts/d507_attest_sim.py`): parsed attestation `0x23` at
`0x20bd88`, and the `d507_gesture_lean` plan drops "chip ID assumed, not attested". A
simulated result never counts as device evidence (`emit` refuses it). When this path is
used, D3/D4/O3-O4 below are not needed for the attestation; 12.3 blocker 1 is resolved
offline, not physically.

**D3 [DEVICE: DFU write; user decision] Restore 3.12.01. This is also the rollback drill.**
Not required for the attestation any more (O2a); still the rollback drill.

```sh
$PY -m probe.flash "$RESTORE" --dry-run                               # [OFFLINE] must pass
$PY -m probe.flash "$RESTORE" --address "$ADDR" --init-type 4         # typed FLASH confirmation
```

- `probe.flash` checks the deny-lists, the SHA256SUMS pin, the hardware match, the D507
  lineage lock (it admits the restore image) and the battery floor. It does not refuse a
  charging ring.
- Init type 4: see 12.3 blocker 4; it is not measured on D507.
- CHECK confirms receipt. The ring does not acknowledge END; it reboots.
- No repository record shows that this restore container was ever transferred to D507.

**D4 [DEVICE: one `03` write] Confirm 3.12.01 and record the ring identity.**

```sh
gates RT02CR_3.12.01_260428
$PY -m probe.fwadapter_acquire battery "${GATES[@]}" --out $ACQ/d507-battery-301-1
$PY -c "import json;print(json.dumps(json.load(open('$ACQ/d507-battery-301-1/report.json'))['ring']))" \
    > build/adapter/d507-ring-301.json                                # [OFFLINE]
```

A gate refusal means DIS is not `RT02CR_3.12.01_260428`. Stop and go to Rollback.

**O3 [OFFLINE] Attestation plan.**

```sh
$PY -m probe.fwadapter_onboard attest-plan "$RESTORE" --ring build/adapter/d507-ring-301.json \
    --out build/adapter/d507-attest-plan.json
APLAN=<plan_sha256 printed above>        # 5 requests: header prefix at 0x826000, 1 byte at 0x20bd88, x2, + sentinel
```

**D5 [DEVICE: 5 CD01 reads, one a 1-byte RAM read] Chip-ID attestation.**

```sh
$PY -m probe.fwadapter_acquire read-plan "${GATES[@]}" --plan build/adapter/d507-attest-plan.json \
    --confirm-plan-sha256 "$APLAN" --out $ACQ/d507-attest-1
```

**O4 [OFFLINE] Check the attestation.**

```sh
$PY -m probe.fwadapter_onboard attest-check build/adapter/d507-attest-plan.json $ACQ/d507-attest-1/result.json \
    --container "$RESTORE"
$PY -m probe.fwadapter plan "$RESTORE" --recipe auto --placement x48-branch \
    --attestation build/adapter/d507-attest-plan.json $ACQ/d507-attest-1/result.json \
    --stamp release:3.12.93_ --explain-tier
```

`chip_id` 35 (0x23) selects `stk_core`; "chip ID assumed" leaves the reasons. Any other
value: stop.

**H1-H7 [HUMAN; reviewed edits, never automated].** After each edit re-run O1. A
failing pinned expectation stops the runbook.

1. Review the `rt02cr/d507-stock-3.12.01` row in `whip/fwadapter/ledger.json`: set
   `reviewed_by` (keeping `base_eligible: true` and the recorded `sitemap_digest`).
2. Approve `x48-branch` for that row: `approved_placements: ["x48-branch"]` (decision 12.1).
3. Review and admit helper template `stk_gesture_b` (decision 12.5).
4. Decide the six unmeasured `rate25` roles (12.3 blocker 3). Either record a device
   measurement of them on this lineage in `rate25.RAN_ON`, or add a reviewed profile that
   omits them. Until then nothing reaches `OFFLINE_PROVEN`.
5. Decide the stamp identity (decision 12.2). `release:3.12.93_` gives
   `RT02CR_3.12.93_260428`. It must differ from every ledger or reserved identity; the
   adapter refuses those.
6. After O5 emits an image, add its exact SHA-256 to `whip/flashing._D507_IMAGES` (12.3
   blocker 2), with a test.
7. Save any Health history the user wants kept. The flash and every later step are the
   user's explicit decision against `flash_blockers` and `open_physical_gates`.
   `flash_blockers` always contains "never booted on hardware" offline.

**O5 [OFFLINE] Build, emit, prove, bind, dry-run.**

```sh
ATT=(--attestation build/adapter/d507-attest-plan.json $ACQ/d507-attest-1/result.json)
$PY -m probe.fwadapter plan "$RESTORE" --recipe auto --placement x48-branch "${ATT[@]}" \
    --stamp release:3.12.93_ --explain-tier          # tier_ceiling OFFLINE_PROVEN, tier_reasons []
$PY -m probe.fwadapter build "$RESTORE" --recipe auto --placement x48-branch "${ATT[@]}" \
    --stamp release:3.12.93_ --ring build/adapter/d507-ring-301.json --installed "$RESTORE" \
    --out build/adapter/builds/d507-1
IMG=<path printed after "wrote">          # build/adapter/builds/d507-1/<image>.bin
M=build/adapter/builds/d507-1/manifest.json
$PY -m probe.fwadapter prove "$IMG" --base "$RESTORE" --manifest $M           # exit 0
$PY -m probe.fwadapter capabilities --verify build/adapter/builds/d507-1/capabilities.json --manifest $M
shasum -a 256 "$IMG"                                                          # equals output.sha256
$PY -m probe.flash "$IMG" --dry-run --allow-unpinned
$PY -m probe.flash "$RESTORE" --dry-run
PRE_FP=<bound_fingerprints.pre.sha256 printed by build>; POST_FP=<bound_fingerprints.post.sha256>
```

- `emit` writes only an `OFFLINE_PROVEN` result. Otherwise it prints
  `REFUSED R-IMAGE-UNREGISTERED at P14` and writes nothing.
- `--ring … --installed "$RESTORE"` writes `fingerprint-bound-pre.json` (expects the
  installed 3.12.01 bytes) and `fingerprint-bound-post.json` next to the image. They are
  46 CD01 requests each on today's candidate shape. If the ring is not on 3.12.01 at
  flash time, re-bind with
  `$PY -m probe.fwadapter fingerprint --manifest $M --base "$RESTORE" --image "$IMG" --bind build/adapter/d507-ring-<dis>.json --installed <that image> --out <new dir>`.

**R [HUMAN + DEVICE] Pre-flash gates. All must hold; otherwise stop.**

```sh
$PY -c "import json;from whip.fwadapter import manifest as m;d=json.load(open('$M'));print(m.verify(d), d['tier'], d['tier_reasons'], d['expected_post_flash_dis'], d['flash_blockers'], d['runtime_contract'])"
gates RT02CR_3.12.01_260428
$PY -m probe.fwadapter_acquire battery "${GATES[@]}" --out $ACQ/d507-battery-301-2        # >= 40 %, not charging
$PY -m probe.fwadapter_acquire read-plan "${GATES[@]}" --plan build/adapter/builds/d507-1/fingerprint-bound-pre.json \
    --confirm-plan-sha256 "$PRE_FP" --out $ACQ/d507-fp-pre-1
classify build/adapter/builds/d507-1/fingerprint-bound-pre.json $ACQ/d507-fp-pre-1        # must print: base
```

- `verify` is `[]`; tier `OFFLINE_PROVEN`; `tier_reasons` `[]`; expected post-flash DIS
  `RT02CR_3.12.93_260428`; `runtime_contract.motion_hold` true.
- The `shasum` of `IMG` equals `output.sha256`, and that SHA is in `_D507_IMAGES` (H6).
- D5/O4 attested this ring on this payload.
- The pre-flash fingerprint printed `base` in this session.
- D3 and D4 succeeded, so the restore path has been exercised on this ring.
- Both O5 dry runs passed.

**D6 [DEVICE: DFU write] Flash the candidate.**

```sh
$PY -m probe.flash "$IMG" --address "$ADDR" --allow-unpinned --init-type 4   # typed FLASH confirmation
```

**D7 [DEVICE: 46 CD01 reads] Post-flash fingerprint. Run it before any other command: no
`A1`/`3B`, no app.**

```sh
POST=RT02CR_3.12.93_260428
gates "$POST"
$PY -m probe.fwadapter_acquire read-plan "${GATES[@]}" --accept-unread-cd-handler "$POST" \
    --plan build/adapter/builds/d507-1/fingerprint-bound-post.json \
    --confirm-plan-sha256 "$POST_FP" --out $ACQ/d507-fp-post-1
classify build/adapter/builds/d507-1/fingerprint-bound-post.json $ACQ/d507-fp-post-1      # must print: target
```

- A gate refusal means DIS did not change: stop.
- `base`: the image is not installed. `unknown`: stop, then Rollback.
- Only after `target` may the physical gates (12.3 `open_physical_gates`) start, each as a
  separate decision. The host `3B` hold stays required: `motion_hold` is true and
  `HOLD_FREE_MEASURED` is empty.
- If the ring cannot be found after the reboot, re-run D1 and check for a stale macOS
  bond.

**Rollback [DEVICE: DFU write].** Run it when D7 is not `target`, or on any later failure,
while the ring still advertises DFU. Both images are SHA256SUMS-pinned and admitted by
the D507 lineage lock for any `RT02CR_*_260428` DIS.

```sh
# to the factory restore image (3.12.01)
$PY -m probe.flash "$RESTORE" --address "$ADDR" --init-type 4      # typed FLASH confirmation
gates RT02CR_3.12.01_260428; $PY -m probe.fwadapter_acquire battery "${GATES[@]}" --out $ACQ/d507-battery-rb-1
# or back to the image the ring ran before this runbook (3.12.92, the iOS app's verified D507 build)
$PY -m probe.flash "$G92" --address "$ADDR" --init-type 4          # typed FLASH confirmation
gates RT02CR_3.12.92_260428; $PY -m probe.fwadapter_acquire battery "${GATES[@]}" --out $ACQ/d507-battery-rb-2
```

A rollback restores the application only. If the ring stops advertising, no BLE
recovery route exists.

---

## 14. How to add a feature

A feature is written once over named sites. It must contain no file offsets (lint L1).

1. **Pick the module.** Use `whip/fwadapter/recipes/<name>.py`; any module except
   `oracle.py` is discovered. Discovery imports modules in sorted file-name order. A
   duplicate name raises `ValueError`, and an import error fails discovery loudly.
2. **Write the stage.** `def my_stage(ctx) -> StageOut` reads only `ctx.sitemap` (family
   port symbols), `ctx.driver_sites` (sensor-driver symbols), `ctx.data` and
   `ctx.identity`. It appends `Edit`s, each with a `role`. On any unexpected form it
   raises a `Refusal` (`FORM_UNKNOWN` at P6), never guesses. Reusing a reviewed stage
   through a role filter, as `rt02cr_d507._view` does over `rate25.stage`, writes no edit
   logic twice.
3. **Declare it.** Add `FEATURES = (Feature(name=..., summary=..., stage=...,
   requires_symbols=..., requires_parts=..., layouts=..., needs_template=..., emu_proofs=...,
   runtime=..., conflicts=..., uses_driver_hooks=..., ran_on=...),)`.
   - `requires_parts` is empty for part-neutral features. A part-specific feature that
     calls `ctx.driver.hooks` sets `uses_driver_hooks=True`.
   - `emu_proofs` may only name ids in `features.EMU_ORDER`.
   - `ran_on` maps an edit role to the ledger rows on whose code it physically ran. A
     plan that emits a role on another base is capped at ANALYSIS_ONLY with a named reason.
   - A feature that exists only as a statement is `status="not-ported"` with
     `not_ported_reason`, as HID is.
4. **Profile.** Add it to a `Recipe` in `PROFILES`. `features=(...)` is ordered. `emu_key`
   must be a key of `contracts.REQUIRED_EMU_PROOFS`; an unknown key refuses at P5. A
   reproduction-only profile also gets `stamp=VersionStamp(...)`.
5. **Reproduction, if an archived image is the oracle.** Add a `FeatureReproduction` with
   the base file and SHA-256, the pin (from `firmware/SHA256SUMS`) and an
   `oracle_builder`. `reproduce --features` must print OK.
6. **Matrix.** `probe.fwadapter matrix` evaluates the new feature against every family
   row. Update `tests/data/fwadapter_matrix_expected.json` by review: one new cell per
   family row, each with status, tier ceiling and reason. `test_fwadapter_matrix.py`
   checks one test per cell and the exact cross product.
7. **Tests and gates.** Add a golden test of the edits on every base it plans on, and a
   refusal test on every base it must not plan on. Add an emulated proof with a negative
   control and a mutant if behaviour changes. Then re-run the adapter suite,
   `reproduce --all` (12/12 byte-identical) and `reproduce --features`.

What a feature cannot do: patch DFU, boot, advertising or service registration (P-PROTECT,
P-DFU, P-SVC-STATIC), or raise any tier above ANALYSIS_ONLY without the human decisions of
UNIFIED_ADAPTER.md section 12.

## 15. How to add a family (or a sensor part)

A family row exists for every documented hardware string. A port exists only when an
image is in the repository.

1. **Document first (no port).** Add a `FamilyRow` to `whip/fwadapter/families.py`. Set
   `status` to `NO_IMAGE`, `NO_PORT`, `FOREIGN_CONTAINER` or `OUT_OF_SCOPE`, give a
   `reason`, and give evidence tagged `[S]/[O]/[I]/[J]/[R]` from
   `build/adapter-work/notes/public-families.md`. Unknown values are `None` or `()`, never
   guessed. Add the row's cells to the matrix snapshot.
2. **Acquire an image.** The image comes from a vendor download pinned in
   `firmware/SHA256SUMS` by review, or from a read-only CD01 acquisition
   (`probe.fwadapter_acquire`, UNIFIED_ADAPTER.md section 7). The stored SHA must verify
   under a known scheme (`container.sha_scheme`: `payload` or `vendor-3region`); otherwise
   the dual-read path applies.
3. **Port.**
   - Add a `FamilyInfo` to `registry.FAMILIES` (family name, hardware string, DIS prefix,
     recovery notes).
   - Run `probe.fwadapter identify` and `locate --explain` on the image. Every named site
     must be found by the existing signatures with a unique hit.
   - A miss is answered by a reviewed signature change in `signatures.py` that is
     re-tested on every known map (`probe.fwadapter selftest`, the locate golden tests),
     never by a looser mask or a hard-coded offset.
   - A different load base (for example RY02's reported `0x824000`) or a foreign container
     (BlueX) is a new codec and port, not a signature tweak.
4. **Ledger row.** Use `probe.fwadapter_onboard onboard` to get `proposed-ledger-row.json`.
   A human reviews it and adds it to `ledger.json` with `reviewed_by`, `base_eligible`,
   `sitemap_digest` and, for driver symbols, `driver_sites_digest`.
5. **Switch the row to `ported`.** Set `port=PORT_REALTEK` (or the new port),
   `images_in_repo` from the ledger, and `sha_scheme_written`. The matrix then evaluates
   every feature on the family's archived bases.
6. **Sensor part.** A part is added once in `whip/fwadapter/drivers/<part>.py` as a
   `SensorDriver`, not once per ring. Give its `part`, attested `chip_id`, `bus`,
   `locate` (driver-only symbols), `hooks`, `templates` per layout, `default_profile`,
   `emu_proofs` and `runtime`. A part with no image stays in `drivers.DOCUMENTED`
   (LIS3DH, LIS2DOC) with `status="documented"`. A family's `accel_parts` must name the
   part, or every profile that uses the driver refuses at P5 (family-part gate).
7. **Gates.** Every earlier pin must stay byte-identical (`reproduce --all`,
   `reproduce --features`, ledger `sitemap_digest`s). The new family's cells must match
   the reviewed snapshot, and the adapter suite must stay green. Tiers stay ANALYSIS_ONLY
   until the human decisions and a device chip-ID attestation exist. No family is
   physically validated by any of this.

## 16. D507 device session and the connection-parameter candidate — 2026-12-17

**Device steps run (user present and confirming; no DFU, flash, settings or memory write):**

| Step | Evidence | Result |
|---|---|---|
| D1 scan | passive | `COLMI R02_D507`, CoreBluetooth `F6EAEAED-5E4E-170D-26CC-3FB5EB0EFA09`, -63 dBm |
| D2 battery/identity | `build/adapter/acquisitions/d507-battery-392-1/` | `RT02CR_V3.1`, `RT02CR_3.12.92_260428`, 100 %, not charging |
| O2a chip ID | plan `build/adapter/d507-attest-plan-392.json` (sha `2d26546a…f2ea`, 5 CD01 requests); result `build/adapter/acquisitions/d507-attest-392-1/` | chip ID `0x23` (STK8321) at `0x20bd88`, both reads equal; header prefix equals the 3.12.92 file; disconnect confirmed |
| Stream, worn, host 3B hold, 90 s | `data/raw/d507-392-worn-hold_20261217_185954.jsonl` | 99.7 % distinct XYZ, no frozen run; 23.6 Hz for 10 s, ~15 Hz from ~20 s (16.76 Hz overall, 44 % implied loss); after the drop packets arrive in pairs ~120 ms apart |
| Stream, still, no hold, 60 s | `data/raw/d507-392-still-nohold_20261217_190348.jsonl` | one frozen run for the whole 60 s (0.1 % distinct); same rate drop |

**Connection-parameter call, read offline on 3.12.01.** `conn_param_call` at `0x93f4`
calls `0x159fc`, which calls the stack gateway `0x4926` with a connection id, two
interval bytes and a latency byte from a settings block, and a supervision timeout of
500 (5 s). The enclosing function (`0x93cc`, reached from the event switch at `0x6ece`)
then restarts a 5000 ms timer, so the request repeats every 5 s. This matches the
mid-stream slowdown; the upstream 25 Hz lineage NOPs the call and held 25.00 Hz. The
interval values themselves (a RAM settings block) were not read.

**Candidates from 3.12.01 (all ANALYSIS_ONLY, 22/22 proofs including E-ADV, image not
written):**

| Profile | Release | Edits | SHA-256 | Never-ran edits |
|---|---|---|---|---|
| `stk_core` | 3.12.93 | 20 | `8731b255…4760` | six (queue retries, conn-param, maintenance) |
| `d507_gesture_lean` | 3.12.94 | 14 | `3d5624dd…2990` | none |
| `d507_gesture_conn` | 3.12.95 | 15 | `d6ffac6f…6e1d` | `conn_param_call` only |

`d507_gesture_conn` is lean plus the single `nop` of the connection-parameter call (new
feature `no_conn_param_request` in `recipes/rt02cr_d507.py`). Whether it holds 25 Hz on
D507 is unmeasured. The chip-ID blocker is cleared by the device attestation above once
it is passed to `build`; the remaining blockers are human decisions (reviewed base,
template admission, x48 placement), the flash path's lineage lock, and the user's go.

## 17. D507 flashed with adapter builds — 2026-12-17

User decisions recorded in the repository: `rt02cr/d507-stock-3.12.01` reviewed with
`approved_placements: ["x48-branch"]`; template `stk_gesture_b` admitted;
`accepted_unmeasured_roles: {conn_param_call}` (device trial); both hashes below added to
`whip.flashing._D507_IMAGES`. Chip ID attested on the ring (0x23). No rollback drill was run
(the user chose to flash directly; D507 had taken 3.12.91 and 3.12.92 by DFU before).

| Step | Evidence | Result |
|---|---|---|
| Flash 3.12.94 (`d507_gesture_lean`, `3d5624dd…2990`, init type 4) | `build/adapter/builds/d507-lean-1/` | CHECK ok; ring re-advertised; post-flash fingerprint (39 reads) `target` |
| Still, no hold, 60 s | `data/raw/d507-394-still-nohold_20261217_205916.jsonl` | 96.3 % distinct, no frozen run; ~24 Hz then ~15 Hz from ~20 s (17.90 Hz, 40.1 %) |
| Flash 3.12.95 (`d507_gesture_conn`, `d6ffac6f…6e1d`, init type 4) | `build/adapter/builds/d507-conn-1/`, `build/adapter/acquisitions/flash-395.log` | pre-flash fingerprint `base` (3.12.94); CHECK ok; re-advertised; post-flash fingerprint `target` |
| Still, no hold, 90 s | `data/raw/d507-395-still-nohold_20261217_211516.jsonl` | **25.01 Hz, 0.49 % implied loss, 96.7 % distinct, no frozen run; 25.0 Hz in every 10 s window after the first** |

So on D507 the adapter's idle guard removes the still-ring freeze without the host `3B`
hold, and removing the connection-parameter request removes the ~20 s drop to ~15 Hz.
Not yet measured on 3.12.95: worn gesture accuracy, optical Health (HR/SpO2/steps/sleep)
after returning from Gesture, Health-mode default after reboot, battery drain, and a
rollback flash. `HOLD_FREE_MEASURED` and `rate25.RAN_ON` are not updated yet: recording
these measurements there is a separate reviewed edit.

Evidence archive (committed): `firmware/research/2026-12-17/d507-adapter-flash/` holds both
flashed images (with their own `SHA256SUMS`), each build's manifest, capability file and
bound fingerprint plans, every device acquisition (battery, chip-ID, pre/post fingerprints,
flash log) and the four stream captures. The images are kept out of `firmware/*.bin`
because every top-level image must carry split-golden and signal-table entries; they are
pinned by hash in `whip.flashing._D507_IMAGES` and rebuild byte-identically with the
`probe.fwadapter build` commands in [START_HERE.md](START_HERE.md).
