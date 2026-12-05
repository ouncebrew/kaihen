#!/usr/bin/env python3
"""Independently rehash a bounded RO-admitted FS heap capture."""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
from pathlib import Path

MAX_REGIONS = 4096
MAX_TOTAL = 64 << 20
NAME = re.compile(r"heap-(\d{2})-([0-9a-f]{16})\.bin")


def rows(path: Path, fields: list[str]) -> list[dict[str, str]]:
    with path.open(newline="", encoding="ascii") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != fields:
            raise ValueError(f"unexpected columns: {path.name}")
        result = list(reader)
    if any(None in row or any(value is None for value in row.values())
           for row in result):
        raise ValueError(f"malformed row: {path.name}")
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verify(root: Path) -> tuple[int, int, int]:
    if (root / "complete.txt").read_text(encoding="ascii") != \
            "RO-admitted FS heap capture complete; see heap-excluded.tsv\n":
        raise ValueError("missing or invalid completion marker")
    if list(root.glob("*.partial")):
        raise ValueError("partial heap file remains")
    mapped = rows(root / "map.tsv",
                  ["address", "size", "type", "permission", "attribute"])
    manifest = rows(root / "heap-manifest.tsv",
                    ["address", "size", "type", "permission", "file", "sha256"])
    exclusions = rows(root / "heap-excluded.tsv",
                      ["address", "size", "type", "permission", "attribute", "reason"])
    if not 1 <= len(mapped) <= MAX_REGIONS:
        raise ValueError("map region count outside cap")
    eligible = []
    excluded = []
    for row in mapped:
        address = int(row["address"], 16)
        size = int(row["size"], 16)
        kind = int(row["type"])
        perm = int(row["permission"])
        attr = int(row["attribute"])
        if kind != 5:
            continue
        reason = "attribute" if attr else "permission" if perm != 3 else \
                 "region-cap" if size > 64 << 20 else ""
        item = address, size, kind, perm, attr
        if reason:
            excluded.append((*item, reason))
        else:
            eligible.append(item)
    parsed_excluded = [
        (int(row["address"], 16), int(row["size"], 16), int(row["type"]),
         int(row["permission"]), int(row["attribute"]), row["reason"])
        for row in exclusions
    ]
    if parsed_excluded != excluded or len(manifest) != len(eligible):
        raise ValueError("heap map, exclusions and manifest disagree")
    total = 0
    seen = set()
    for index, (row, item) in enumerate(zip(manifest, eligible)):
        address, size, kind, perm, _attr = item
        name = row["file"]
        match = NAME.fullmatch(name)
        if (not match or int(match.group(1)) != index or
            int(match.group(2), 16) != address or name in seen or
            int(row["address"], 16) != address or
            int(row["size"], 16) != size or int(row["type"]) != kind or
            int(row["permission"]) != perm):
            raise ValueError("heap manifest entry differs from map")
        seen.add(name)
        path = root / name
        if (not path.is_file() or path.stat().st_size != size or
            sha256(path) != row["sha256"]):
            raise ValueError(f"heap file size or hash failed: {name}")
        total += size
    if total > MAX_TOTAL or {p.name for p in root.glob("heap-*.bin")} != seen:
        raise ValueError("heap capture cap or file set failed")
    return len(eligible), len(excluded), total


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    args = parser.parse_args()
    count, excluded, size = verify(args.run)
    print(f"verified RO-admitted FS heap: {count} regions, {size} bytes, "
          f"{excluded} excluded")


if __name__ == "__main__":
    main()
