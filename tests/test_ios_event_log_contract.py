"""
The iOS gesture event log shares the Python engine's JSONL format.

The fixture is byte-for-byte what `GestureEventLog` writes (pinned by the
Swift test `GestureEventLogTests.testSharedFixtureMatchesTheSwiftLineShape`);
these tests pin the other side: the same keys as `whip.realtime.EventLog`,
and values already in `GestureEvent.as_dict()` form.
"""

import json
from pathlib import Path

from whip.realtime import GestureEvent

FIXTURE = (Path(__file__).resolve().parents[1]
           / "ios" / "R02RingTests" / "Fixtures" / "ios-event-log-sample.jsonl")


def _lines():
    return [json.loads(line) for line in FIXTURE.read_text().splitlines() if line.strip()]


def test_keys_match_the_python_event_log():
    python_keys = set(GestureEvent(name="flick", direction="up", t_s=0.0, confidence=1.0,
                                   run_length=1).as_dict()) | {"action", "wall"}
    lines = _lines()
    assert len(lines) == 3
    for line in lines:
        assert set(line) == python_keys


def test_types_and_number_text_match_python_json():
    # Same JSON types EventLog writes (31.0 stays a float), and re-dumping
    # with sorted keys and compact separators reproduces each line byte for
    # byte, so the app's number text is Python's own.
    for raw, line in zip(FIXTURE.read_text().splitlines(), _lines()):
        assert json.dumps(line, sort_keys=True, separators=(",", ":")) == raw
        assert isinstance(line["name"], str) and isinstance(line["direction"], str)
        assert isinstance(line["run_length"], int) and not isinstance(line["run_length"], bool)
        assert isinstance(line["wall"], float)
        for key in ("t_s", "confidence", "latency_s", "end_s"):
            assert line[key] is None or isinstance(line[key], float), key
        assert line["action"] is None or isinstance(line["action"], str)
    assert _lines()[2]["t_s"] == 31.0 and isinstance(_lines()[2]["t_s"], float)


def test_values_are_already_in_as_dict_form():
    for line in _lines():
        event = GestureEvent(name=line["name"], direction=line["direction"], t_s=line["t_s"],
                             confidence=line["confidence"], run_length=line["run_length"],
                             latency_s=line["latency_s"], end_s=line["end_s"])
        assert {**event.as_dict(), "action": line["action"], "wall": line["wall"]} == line
    null_line = _lines()[2]
    assert null_line["action"] is None and null_line["latency_s"] is None and null_line["end_s"] is None
