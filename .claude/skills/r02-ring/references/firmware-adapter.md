# Firmware adapter (`whip/fwadapter/`)

Offline only: no module imports `bleak`. Design: `docs/UNIFIED_ADAPTER.md`;
features × families × drivers and how to extend: `docs/UNIFIED_ADAPTER_PHASE2.md` §14–15.

## Pipeline

```
identify (family, version, ledger status) → locate (≈32 named sites by signature, each
unique with margin, two routes where possible) → plan (features' edits + driver hooks +
helper template; tier ceiling + reasons) → build (P8–P13: materialise, 14 static proofs,
8 emulated proofs, 540-mutant self-test, determinism) → emit (writes ONLY at OFFLINE_PROVEN)
```

CLI (`PYTHONPATH=. .venv/bin/python -m probe.fwadapter …`):
`identify IMG`, `locate IMG`, `plan IMG --recipe R --placement x48-branch --stamp
release:N.NN.NN_ [--attestation P R] [--assume-chip-id 0x23] --explain-tier`,
`build … --out DIR [--ring RING.json --installed IMG]`, `prove IMG --base BASE --manifest M`,
`reproduce --all | --features`, `matrix [--json]`, `signal IMG --base B --part STK8321`,
`capabilities --verify C --manifest M`, `fingerprint --manifest M --bind RING --installed IMG --out D`,
`selftest`. Python API: `import whip.fwadapter as fa; fa.identify, fa.locate, fa.plan,
fa.build, fa.emit, fa.VersionStamp`.

## Modules

| Module | Role |
|---|---|
| `container.py`, `partition.py` | OTA container parse/refresh (both SHA schemes); partition → container |
| `identify.py`, `registry.py`, `ledger.json`, `families.py` | what an image is; reviewed bases; family rows |
| `signatures.py`, `sigdsl.py`, `locate.py`, `codemap.py`, `thumb.py` | structural signatures, code map, Thumb helpers |
| `recipes/*.py` | features + profiles (auto-discovered; no offsets allowed — lint L1) |
| `drivers/stk8321.py`, `drivers/lis2dw12.py` | sensor-specific hooks/sites, chosen by chip ID |
| `templates/*.json`, `helpers_src/*.S`, `tools/gen_*template.py` | helper code blobs with relocation slots; `admitted` flag |
| `plan.py`, `pipeline.py`, `protect.py`, `liveness.py` | edits, tier logic, protected ranges (boot, DFU, GAP/advertising, services), BL-removal liveness |
| `proofs_static.py`, `emu/*.py`, `mutation.py` | static proofs; Unicorn proofs E-STARTUP, E-ADV, E-A1, E-HOOK-EQUIV, E-GESTURE, E-IDLE-HOLD, E-DISCONNECT, E-CD, E-LIS; mutants |
| `manifest.py`, `fingerprint.py`, `capabilities.py`, `signal_contract.py`, `matrix.py` | outputs: manifest, bound pre/post fingerprint plans, app capability file, signal contract, feature × family table |
| `acquire.py`, `attest.py`, `onboard.py` | CD01 read plans, chip-ID attestation (incl. on a derived build), unknown-version onboarding |

## Features and profiles (today)

`rate25` (full upstream rate set: period #4, accel-only notifies, queue retries 2, no
conn-param request, 600 s maintenance) · `raw_rate_25hz` · `accel_only_notify` ·
`no_conn_param_request` · `gesture_core` / `stk_core` (Health-default / temporary-Gesture:
optical gate, chip-control, idle guard, raw-start wake, disconnect cleanup; helper in the
dead 0x48-sensor branch, `x48-branch`) · `lis_gesture_session` (RT12COL V6 sleep fix) ·
`rt12col_v1_extras` · `optical_record` · `hid` (not ported). Profiles:
`stk_core`, `d507_gesture_lean`, `d507_gesture_conn`, `d507_rate`, `d507_accel`,
`lis2dw12_core`, reproduction profiles for V1/V6/V7.

## Tiers and human decisions

`REPRODUCTION_ONLY` < `ANALYSIS_ONLY` < `OFFLINE_PROVEN`. `plan --explain-tier` names who
clears each reason. Typical reasons and how they clear:

| Reason | Cleared by |
|---|---|
| chip ID assumed, not attested | device attestation (§4 of the runbook) |
| base is not a human-reviewed, base-eligible ledger row | `reviewed_by` on the ledger row |
| x48-branch placement … not approved | `approved_placements: ["x48-branch"]` on the row |
| template X not admitted | `admitted: true` + `admission` text in `templates/X.json` |
| edits never physically ran on this base's code: R | a measurement recorded in the feature's `ran_on`, or the user's recorded device trial in the row's `accepted_unmeasured_roles: {R: "<who, date, why>"}` |
| version identity equals the base | a release stamp that changes the DIS |

After the image exists, add its exact hash to `whip/flashing._D507_IMAGES` (or the
family's lineage lock) with a test, then run the device runbook.

## Building D507's current firmware (byte-identical)

```sh
PYTHONPATH=. .venv/bin/python -m probe.fwadapter build firmware/rt02cr-d507-stock-3.12.01-restore.bin \
  --recipe d507_gesture_conn --placement x48-branch --stamp release:3.12.95_ \
  --attestation firmware/research/2026-12-17/d507-adapter-flash/acquisitions/d507-attest-plan-392.json \
                firmware/research/2026-12-17/d507-adapter-flash/acquisitions/d507-attest-392-1/result.json \
  --ring build/adapter/<ring>.json --installed <image the ring runs now> --out build/adapter/builds/<new>
# → d6ffac6fbcf6ca398cecda99f0720f26d14a7f030075ad3b4a7f70cbadf56e1d
```

## Adding a feature

1. In `recipes/<module>.py`, write `def my_stage(ctx) -> StageOut` reading only
   `ctx.sitemap`, `ctx.driver_sites`, `ctx.data`, `ctx.identity`; append `Edit`s with a
   `role`; raise `Refusal(FORM_UNKNOWN, "P6", …)` on any unexpected form. No literal offsets.
   A view of an existing stage (filter `rate25.stage` by role, like `rt02cr_d507._view`)
   reuses reviewed logic.
2. Declare `Feature(name, summary, stage, requires_symbols, conflicts, ran_on=…)` and add a
   `Recipe(...)` profile. Removing a BL is checked by the liveness analysis (r0–r3/flags
   must be dead).
3. Tests: plan edits exact, build passes all proofs, a mutant is caught, the hash is pinned.
   Update `tests/data/fwadapter_matrix_expected.json` (new feature adds a row of cells;
   assert no existing cell changed) and the matrix count in `tests/test_fwadapter_matrix.py`.
4. If it needs new emulated behaviour, add an `emu/<x>.py` runner and a mutation row.

## Adding a family

Follow `docs/FAMILY_ROADMAP.md` §1 (image → family row → locate → emulate stock → driver →
ledger → plan → build/prove → human decisions → device → app). Signatures must stay unique
on every existing image; `tests/test_fwadapter_locate.py` and the split golden
(`tests/data/fwadapter_split_golden.json`) guard regressions. A new top-level
`firmware/*.bin` needs golden cases and a signal-contract table entry.

## Test commands

```sh
.venv/bin/python -m pytest tests/test_fwadapter_*.py tests/test_flash.py tests/test_fwrt02cr_d507.py \
  tests/test_gesture_accuracy.py tests/test_ring_profile.py -q -n 10 --dist loadfile   # ~1,530, ~7 min
PYTHONPATH=. .venv/bin/python -m probe.fwadapter reproduce --all       # 12/12
PYTHONPATH=. .venv/bin/python -m probe.fwadapter reproduce --features  # 5/5
```

Simulated-ring tests have reply deadlines; under heavy CPU (two suites at once) one may
time out. Rerun alone before calling it a failure. `tests/test_fwram_read.py` and
`tests/test_fwrom_hook_archive.py` fail at HEAD too (archive transaction budgets).

## Running large work

For a new family or an audit, split into parallel agents with disjoint file ownership
(core / acquisition / onboarding), then an adversarial review per dimension
(Thumb correctness, boot and services, signature soundness, acquisition safety, test
quality, safety gates), verify each finding by reproduction, fix with regression tests,
repeat until a round finds nothing major. Every round in this project found real defects
the tests had passed (e.g. a build that registered no services, unprotected advertising).
Run tests with `-n 10 --dist loadfile`; avoid re-running suites an earlier agent ran.
