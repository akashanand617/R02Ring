"""Classify a fingerprint read: base / target / unknown. Offline.

    PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/classify_fp.py <plan.json> <acquisition-dir>

Pre-flash must print `base`; post-flash must print `target`. Anything else: stop.
"""
import json
import sys
from pathlib import Path

from whip.fwadapter import acquire, fingerprint

plan = acquire.read_plan_from_json(json.loads(Path(sys.argv[1]).read_text()))
print(fingerprint.classify(plan, acquire.load_read_result(Path(sys.argv[2]), plan)))
