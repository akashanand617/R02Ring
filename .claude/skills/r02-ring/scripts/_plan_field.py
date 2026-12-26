"""Print one field of a read plan for the shell scripts: sha | address | suffix | hardware | firmware."""
import json
import sys
from pathlib import Path

from whip.fwadapter import acquire

plan = acquire.read_plan_from_json(json.loads(Path(sys.argv[1]).read_text()))
print({"sha": plan.sha256(), "address": plan.ring.address, "suffix": plan.ring.name.split()[-1],
       "hardware": plan.ring.dis_hardware, "firmware": plan.ring.dis_firmware}[sys.argv[2]])
