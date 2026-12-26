"""Per-10 s accelerometer rate and freshness of a probe.stream capture. Offline.

    PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/rate_windows.py data/raw/<capture>.jsonl [--window 10]

Healthy gesture firmware: >= 25 Hz in every window after the first, > 90 % distinct
samples even with the ring still. A drop to ~15 Hz with packets in pairs ~120 ms apart is
the ring's connection-update request; ~0 % distinct is the accelerometer idling.
"""
import argparse
import collections
import json


def main(path: str, window: float) -> int:
    rows = [json.loads(line) for line in open(path)]
    header, packets = rows[0], rows[1:]
    accel = [(r["t"], r["p"]) for r in packets if r["p"].startswith("a103")]
    other = collections.Counter(r["p"][:4] for r in packets if not r["p"].startswith("a103"))
    device = header.get("device") or {}
    print(f"{path}\n  firmware {device.get('firmware')}  hardware {device.get('hardware')}  "
          f"{len(accel)} accel packets  other {dict(other) or '-'}")
    if not accel:
        return 1
    end = accel[-1][0]
    t = 0.0
    while t < end:
        win = [p for ts, p in accel if t <= ts < t + window]
        distinct = len({p[4:16] for p in win}) / len(win) * 100 if win else 0
        print(f"  {t:6.0f}-{t + window:<6.0f}s  {len(win) / window:5.1f} Hz   distinct {distinct:5.1f} %")
        t += window
    gaps = [b - a for (a, _), (b, _) in zip(accel, accel[1:])]
    hist = collections.Counter(round(g * 1000 / 8) * 8 for g in gaps).most_common(6)
    print("  interval histogram (ms: count):", ", ".join(f"{k}: {v}" for k, v in hist))
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("capture")
    ap.add_argument("--window", type=float, default=10)
    a = ap.parse_args()
    raise SystemExit(main(a.capture, a.window))
