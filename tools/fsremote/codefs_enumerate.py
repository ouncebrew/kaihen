#!/usr/bin/env python3
"""codefs_enumerate.py — ask the probe which system titles have an openable CodeFS beyond the 90-title
catalog, and pull the files of every new one (read-only: fsp-ldr opens and reads through the probe).

The 90-title catalog was a fixed candidate list; the boot modules and most applets were never asked
for. Order: the low system range first (0x0400000000000000-FF, where the boot modules would be), then
the applet range 0x0400000000001000-10FF, then 0x0400000000000800-08FF and 0x040000000000B200-B2FF.
One request per id. Stops at a refusal from the probe's own allow-list (builds before p13), at a
transport error, or after --through N ids. Every answer is appended to <out>/results.jsonl.

    python3 -I codefs_enumerate.py --host 192.168.1.242 --out DIR --list-only
    python3 -I codefs_enumerate.py --host 192.168.1.242 --out DIR
    python3 -I codefs_enumerate.py --host 192.168.1.242 --out DIR --range system-low --through 16
"""
import argparse
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("research_pull", HERE / "research_pull.py")
rp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rp)

RANGES = [
    ("system-low", 0x0400000000000000, 0x100),
    ("applet", 0x0400000000001000, 0x100),
    ("mid", 0x0400000000000800, 0x100),
    ("b2", 0x040000000000b200, 0x100),
]


def catalog():
    text = (HERE / "source" / "title_ids.h").read_text(encoding="ascii")
    return {int(value, 16) for value in re.findall(r"0x([0-9A-Fa-f]{16})ULL", text)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=28901)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--list-only", action="store_true", help="open and list, pull nothing")
    parser.add_argument("--range", choices=[name for name, _, _ in RANGES], action="append")
    parser.add_argument("--through", type=int, default=0, help="stop after this many ids (0 = no limit)")
    args = parser.parse_args()
    os.umask(0o077)
    args.out.mkdir(parents=True, mode=0o700, exist_ok=True)
    log = (args.out / "results.jsonl").open("a", encoding="ascii")

    def record(value):
        log.write(json.dumps(value, sort_keys=True) + "\n")
        log.flush()

    known = catalog()
    asked = opened = refused = 0
    for name, base, count in RANGES:
        if args.range and name not in args.range:
            continue
        for offset in range(count):
            title = base + offset
            if title in known:
                continue
            if args.through and asked >= args.through:
                break
            asked += 1
            tid = "%016x" % title
            try:
                rows = rp.exchange(args.host, args.port, f"CFILES {tid} 3")
            except rp.PullError as error:
                text = str(error)
                code = text.split("ERR ", 1)[1].split()[0] if "ERR " in text else "none"
                if text.rstrip().endswith(" target"):
                    print(f"STOP {tid}: refused by the probe's allow-list (a build before p13) — nothing sent.")
                    record({"title": tid, "range": name, "gate": code})
                    return 2
                refused += 1
                record({"title": tid, "range": name, "result": code})
                print(f"{tid} {name} ERR {code}", flush=True)
                continue
            files = rp.listed_files(rows, False)
            opened += 1
            record({"title": tid, "range": name, "files": files})
            print(f"{tid} {name} OPEN {len(files)} files "
                  f"{sum(files.values())} bytes: {' '.join(sorted(files))}", flush=True)
            if args.list_only:
                continue
            pull = argparse.Namespace(host=args.host, port=args.port, out=args.out / "codefs-extra", resume=True)
            try:
                rp.complete_title(pull, tid, 3)
            except rp.PullError as error:
                record({"title": tid, "range": name, "pull_error": str(error)})
                print(f"    PULL FAILED: {error}", flush=True)
            else:
                print(f"    pulled to codefs-extra/{tid}-s3", flush=True)
    print(f"# asked {asked}, opened {opened}, refused {refused}; log {args.out / 'results.jsonl'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
