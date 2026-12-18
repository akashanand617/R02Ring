"""
Gesture accuracy gate: the deployed checkpoint, scored the way deployment runs.

These are regression floors, not new measurements. They pin the numbers the
current `data/model.pt` reaches offline (2026-12-16: held-out test part 101/102
exact, 0 ambient events in 26 min; both 20-cue live sessions replay 20/20) a
little below what was measured, so a change to the decoder, the preprocessing,
the signal adapter or the checkpoint that costs accuracy fails here instead of
on the ring.

The corpus is local (`data/` is not in git), so the data-backed tests skip with
a reason on a checkout without it. Nothing here touches a ring: whether a NEW
ring's sensor delivers the signal the model was trained on is a physical
question, answered by `python -m probe.livetest` after a flash.
"""
import argparse
import re
from pathlib import Path

import pytest

from probe import livetest, split
from whip import accel, ring_profile

ROOT = Path(__file__).resolve().parents[1]
CHECKPOINT = ROOT / "data/model.pt"
WINDOWS = ROOT / "data/windows.npz"   # every session whole; the scorer counts only the test part
THRESHOLD = 0.5   # the live operating point (CLAUDE.md, "Vocabulary settled")

needs_corpus = pytest.mark.skipif(
    not (CHECKPOINT.exists() and WINDOWS.exists() and (ROOT / "data/sessions").is_dir()),
    reason="local gesture corpus (data/model.pt, data/windows.npz, data/split.json, data/sessions) is not in this checkout")

CLASSES = [f"{g}_{d}" for g in ("flick", "double_flick") for d in ("up", "down", "left", "right")] + ["snap", "double_clap"]


@pytest.fixture
def repo_cwd(monkeypatch):
    monkeypatch.chdir(ROOT)   # the scorers resolve data/ relative to the repo root


@needs_corpus
def test_held_out_test_part_keeps_its_accuracy_and_stays_silent_on_ambient(repo_cwd, capsys):
    args = argparse.Namespace(windows=WINDOWS, checkpoint=CHECKPOINT, part="test",
                              threshold=THRESHOLD, decoder="bursts", min_run=None)
    assert split.score(args) == 0
    out = capsys.readouterr().out

    exact, total = map(int, re.search(r"exact (\d+)/(\d+)", out).groups())
    assert total >= 100, "the held-out part shrank; the floor below would no longer mean what it says"
    assert exact / total >= 0.97, out

    per_class = {m[1]: (int(m[2]), int(m[3])) for m in re.finditer(r"^\s+(\w+)\s+n=\s*(\d+)\s+exact\s+(\d+)", out, re.M)}
    assert set(per_class) == set(CLASSES), "a class vanished from the held-out part"
    for name, (n, hit) in per_class.items():
        assert n - hit <= 1, f"{name}: {hit}/{n}\n{out}"

    minutes, events = re.search(r"ambient \(([\d.]+) min in this part\): (\d+) events", out).groups()
    assert float(minutes) >= 20 and int(events) == 0, out


@needs_corpus
@pytest.mark.parametrize("session_id", ["livetest_20260921_212847", "livetest_20260921_213749"])
def test_recorded_live_sessions_still_replay_as_cued(repo_cwd, capsys, session_id):
    assert livetest.replay(session_id, CHECKPOINT, THRESHOLD) == 0
    out = capsys.readouterr().out
    cues, hits, wrong, miss = map(int, re.search(r"cues (\d+)\s+hits (\d+)\s+wrong (\d+)\s+miss (\d+)", out).groups())
    assert cues == 20
    assert wrong == 0, out          # a wrong direction or type is worse than a no-fire
    assert hits >= 19 and miss <= 1, out


def test_d507_lineage_gets_the_training_signal_contract_and_only_its_25hz_builds_stream():
    # COLMI R02_D507: same hardware family as the ring the corpus came from,
    # on its own firmware lineage (factory 3.12.01, our 25 Hz builds .91/.92).
    hardware = "RT02CR_V3.1"
    for firmware in ("RT02CR_3.12.01_260428", "RT02CR_3.12.91_260428", "RT02CR_3.12.92_260428"):
        profile = ring_profile.for_identity(hardware, firmware)
        assert profile is ring_profile.RT02CR
        assert profile.canonical_xyz((11, 22, 33)) == (11, 22, 33), "RT02CR samples reach the model unrotated"
    assert accel.COUNTS_PER_G == 8005
    # Factory firmware streams at 1 Hz: it must not be offered a gesture session.
    assert not ring_profile.supports_gesture_stream("RT02CR_3.12.01_260428")
    for firmware in ("RT02CR_3.12.91_260428", "RT02CR_3.12.92_260428"):
        assert ring_profile.supports_gesture_stream(firmware)
        # These builds keep the factory accelerometer idle; without the host
        # hold a still ring repeats one cached sample at a healthy 25 Hz.
        assert ring_profile.needs_host_motion_hold(firmware)
