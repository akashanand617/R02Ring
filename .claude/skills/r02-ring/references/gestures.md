# Gestures: signal, model and tests

## What the model needs from a ring (docs/GESTURE_SIGNAL_CONTRACT.md)

- 25 Hz, fresh samples (no cached repeats), 8005 counts/g, ±4 g, in the RT02CR board frame.
- Per family rotation (`whip/ring_profile.py`, mirrored in `ios/R02Ring/Gesture/GestureSession.swift`):
  RT02CR `[x, y, z]`; RT12COL `[x, z, -y]`. Never fit gains from classifier accuracy.
- `ring_profile.supports_gesture_stream(fw)` lists firmware allowed to start sessions;
  `needs_host_motion_hold(fw)` lists firmware that needs the `3B` hold (D507 `.91`/`.92`).
- Wear rule: sensor below the finger, same way round every time; the live engine
  calibrates from a 3 s fingers-down pose.

## Model

InceptionTime-style 1D CNN on 2.0 s windows (50 samples), channels
`shape, scale, saturation, room`; 11 classes: flick and double flick × up/down/left/right,
snap, double clap, wave. Burst decoder (`whip/events.BurstTracker`): one event per movement,
decided ~1.0–2.0 s after onset. Threshold 0.5. Checkpoint `data/model.pt` (local, not in git).
Directions are room-frame; flick down from a hanging hand reads differently.

## Tests

| Test | Command | Expect |
|---|---|---|
| Held-out accuracy + recorded live replays | `.venv/bin/python -m pytest tests/test_gesture_accuracy.py -q` | test part ≥ 97 % exact (101/102 today), ≤ 1 miss per class, 0 ambient events over ≥ 20 min; both 20-cue live sessions ≥ 19/20, 0 wrong. Skips without the local corpus |
| Score a checkpoint | `PYTHONPATH=. .venv/bin/python -m probe.split score --part test --threshold 0.5 --windows data/windows.npz` | per-class table, confusions, ambient FP |
| Replay a live session | `PYTHONPATH=. .venv/bin/python -m probe.livetest --replay <session_id>` | same verdicts as live = engine is faithful |
| Live prompted test (ring worn) | `PYTHONPATH=. .venv/bin/python -m probe.livetest --address <ADDR> --rounds 2` | cue-by-cue hits; latency; spurious/h |
| Free run | `PYTHONPATH=. .venv/bin/python -m probe.livetest --address <ADDR> --free --minutes 5` | events only |
| Console | `PYTHONPATH=. .venv/bin/python -m probe.serve` → http://127.0.0.1:8642 | live waveform, events, calibration |

`probe.livetest` applies the host hold only for RT12COL; on D507 `.92` pass through the
console or use firmware with the idle guard (`3.12.94`+). Calibrate first (fingers down,
still, 3 s), gesture with the forearm level.

## Rules from measurement

- Calibrate on data you do not report on; report curves, not points; seed and sampling
  spread both; ambient rate per hour of wear, and zero events in T minutes bounds the rate
  at 3/T. Freshness-check any capture used for ambient false positives.
- The model was trained on RT02CR; it transferred worse to RT12COL V7. Re-measure accuracy
  on each new family/firmware before trusting it.
