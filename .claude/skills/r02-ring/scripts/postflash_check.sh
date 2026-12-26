#!/bin/sh
# After a flash: wait for reboot, confirm it advertises, run the bound post-flash fingerprint
# (must be "target"). Read-only on the radio. Usage: postflash_check.sh <build-dir> [wait-seconds]
set -eu
cd "$(git rev-parse --show-toplevel)"
B=$1; WAIT=${2:-20}; P=$B/fingerprint-bound-post.json
S=.claude/skills/r02-ring/scripts
f() { PYTHONPATH=. .venv/bin/python $S/_plan_field.py "$P" "$1"; }
ADDR=$(f address); SFX=$(f suffix); HW=$(f hardware); FW=$(f firmware); SHA=$(f sha)
STAMP=$(date +%Y%m%d-%H%M%S)
sleep "$WAIT"
PYTHONPATH=. .venv/bin/python $S/scan_rings.py --seconds 20
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_acquire read-plan --address "$ADDR" --expected-name-suffix "$SFX" \
  --expected-hardware "$HW" --expected-firmware "$FW" --confirmed-idle-clients --accept-unread-cd-handler "$FW" \
  --plan "$P" --confirm-plan-sha256 "$SHA" --out "build/adapter/acquisitions/fp-post-$STAMP" | tail -1
printf 'classify: '; PYTHONPATH=. .venv/bin/python $S/classify_fp.py "$P" "build/adapter/acquisitions/fp-post-$STAMP"
