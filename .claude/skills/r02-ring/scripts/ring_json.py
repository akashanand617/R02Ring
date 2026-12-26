"""Write the ring identity JSON (for attest-plan / build --ring) from an acquisition report. Offline.

    PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/ring_json.py <acquisition-dir> <out.json>
"""
import json
import sys
from pathlib import Path

ring = json.loads((Path(sys.argv[1]) / "report.json").read_text())["ring"]
Path(sys.argv[2]).write_text(json.dumps(ring) + "\n")
print(json.dumps(ring))
