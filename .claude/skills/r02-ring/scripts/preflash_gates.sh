#!/bin/sh
# Read-only pre-flash gates for an adapter build directory made with --ring/--installed:
# battery >= 40 % and not charging, then the bound pre-flash fingerprint (must be "base").
# Touches the radio (one 03 query, then the plan's CD01 reads). Usage: preflash_gates.sh <build-dir>
set -eu
cd "$(git rev-parse --show-toplevel)"
B=$1; P=$B/fingerprint-bound-pre.json
S=.claude/skills/r02-ring/scripts
f() { PYTHONPATH=. .venv/bin/python $S/_plan_field.py "$P" "$1"; }
ADDR=$(f address); SFX=$(f suffix); HW=$(f hardware); FW=$(f firmware); SHA=$(f sha)
STAMP=$(date +%Y%m%d-%H%M%S)
ACCEPT=""
PYTHONPATH=. .venv/bin/python -c "import sys; from probe import fwadapter_acquire as a; sys.exit(0 if '$FW' in a.known_cd_builds('$HW') else 1)" \
  || ACCEPT="--accept-unread-cd-handler $FW"
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_acquire battery --address "$ADDR" --expected-name-suffix "$SFX" \
  --expected-hardware "$HW" --expected-firmware "$FW" --confirmed-idle-clients $ACCEPT \
  --out "build/adapter/acquisitions/battery-$STAMP" | tail -1
PYTHONPATH=. .venv/bin/python -c "import json; b=json.load(open('build/adapter/acquisitions/battery-$STAMP/report.json'))['battery']; print('battery', b); assert b['percent'] >= 40 and not b['charging'], 'battery gate failed'"
PYTHONPATH=. .venv/bin/python -m probe.fwadapter_acquire read-plan --address "$ADDR" --expected-name-suffix "$SFX" \
  --expected-hardware "$HW" --expected-firmware "$FW" --confirmed-idle-clients $ACCEPT \
  --plan "$P" --confirm-plan-sha256 "$SHA" --out "build/adapter/acquisitions/fp-pre-$STAMP" | tail -1
printf 'classify: '; PYTHONPATH=. .venv/bin/python $S/classify_fp.py "$P" "build/adapter/acquisitions/fp-pre-$STAMP"
