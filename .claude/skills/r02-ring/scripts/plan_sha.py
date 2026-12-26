"""Print the SHA-256 a read plan must be confirmed with (--confirm-plan-sha256). Offline.

    PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/plan_sha.py <plan.json>
"""
import json
import sys
from pathlib import Path

from whip.fwadapter import acquire

plan = acquire.read_plan_from_json(json.loads(Path(sys.argv[1]).read_text()))
print(plan.sha256())
print(f"purpose {plan.purpose}  ring {plan.ring.name} {plan.ring.dis_firmware}  "
      f"reads {len(plan.reads)} x{plan.repeats}  requests incl. sentinel {plan.max_requests() + 1}")
