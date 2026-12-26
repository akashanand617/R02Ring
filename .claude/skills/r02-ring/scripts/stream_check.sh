#!/bin/sh
# Stream with the ring STILL and no host hold, then summarise per 10 s window.
# Touches the radio (A1 04 ... A1 05, A1 02). Usage: stream_check.sh <ADDR> <label> [seconds]
set -eu
cd "$(git rev-parse --show-toplevel)"
ADDR=$1; LABEL=$2; SECS=${3:-60}
S=.claude/skills/r02-ring/scripts
PYTHONPATH=. .venv/bin/python -m probe.stream --duration "$SECS" --label "$LABEL" --address "$ADDR" \
  | grep -E "firmware|rate |implied loss|distinct XYZ|frozen runs|OVERALL|capture saved"
CAP=$(ls -t data/raw/"$LABEL"_*.jsonl | head -1)
PYTHONPATH=. .venv/bin/python $S/rate_windows.py "$CAP"
