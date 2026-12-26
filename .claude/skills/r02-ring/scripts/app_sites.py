"""Swift byte-check windows covering every payload byte a build changes. Offline.

    PYTHONPATH=. .venv/bin/python .claude/skills/r02-ring/scripts/app_sites.py <base.bin> <new.bin> [--width 14]

Paste the Site lines into FirmwareIdentity (ios/R02Ring/Health/FirmwareSwitching.swift)
and the offset list into the app test that checks coverage.
"""
import argparse

PAYLOAD = 0x450


def main(base: str, new: str, width: int) -> int:
    a, b = open(base, "rb").read(), open(new, "rb").read()
    if len(a) != len(b):
        raise SystemExit("images differ in size: windows would not be meaningful")
    changed = [i for i in range(PAYLOAD, len(b)) if a[i] != b[i]]
    starts, i = [], 0
    while i < len(changed):
        start = changed[i]
        starts.append(start)
        while i < len(changed) and changed[i] < start + width:
            i += 1
    for s in starts:
        print(f'        (Site(offset: 0x{s:X}, length: {width}), hex("{b[s:s + width].hex()}")),')
    print(f"// {len(changed)} changed payload bytes, {len(starts)} windows")
    print("// changed offsets: [" + ", ".join(f"0x{x:X}" for x in changed) + "]")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base"); ap.add_argument("new"); ap.add_argument("--width", type=int, default=14)
    a = ap.parse_args()
    raise SystemExit(main(a.base, a.new, a.width))
