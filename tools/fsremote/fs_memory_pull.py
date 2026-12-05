#!/usr/bin/env python3
"""Map FS and privately capture only RO-admitted code regions over research TCP."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import socket
from pathlib import Path

MAX_VA = 0x8000000000
MAX_REGIONS = 4096
MAX_REGION_BYTES = 64 << 20
MAX_TOTAL_BYTES = 128 << 20
CHUNK = 64 << 10
CODE_TYPES = {3, 4}


def send(stream, sock, command: str) -> str:
    sock.sendall(command.encode("ascii") + b"\n")
    answer = stream.readline()
    if not answer:
        raise RuntimeError(f"connection ended during {command.split()[0]}")
    line = answer.decode("ascii").rstrip("\n")
    if line.startswith("ERR "):
        raise RuntimeError(f"{command.split()[0]} refused: {line}")
    return line


def exact(stream, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise RuntimeError(f"short FS read: {len(data)}/{size}")
    return data


def map_regions(stream, sock) -> list[tuple[int, int, int, int, int]]:
    regions = []
    at = 0
    while at < MAX_VA:
        if len(regions) >= MAX_REGIONS:
            raise RuntimeError("FS map exceeds 4096-region host cap")
        line = send(stream, sock, f"FMAP {at}")
        parts = line.split()
        if len(parts) != 6 or parts[0] != "MAP":
            raise RuntimeError(f"invalid FMAP reply: {line}")
        address, size, kind, perm, attr = map(int, parts[1:])
        next_at = address + size
        if not size or address > at or at >= next_at or next_at <= at:
            raise RuntimeError(f"FS map failed monotonicity at query {at}")
        regions.append((address, size, kind, perm, attr))
        at = next_at
    return regions


def write_map(path: Path, regions: list[tuple[int, int, int, int, int]]) -> None:
    with path.open("w", encoding="ascii") as out:
        out.write("address\tsize\ttype\tpermission\tattribute\n")
        for address, size, kind, perm, attr in regions:
            out.write(f"{address:016x}\t{size:016x}\t{kind}\t{perm}\t{attr}\n")


def capture(stream, sock, folder: Path,
            regions: list[tuple[int, int, int, int, int]], skip_locked: bool = False) -> tuple[int, int, int]:
    eligible = []
    excluded = []
    for item in regions:
        address, size, kind, perm, attr = item
        if kind not in CODE_TYPES:
            continue
        # attribute 16 = permission-locked read-only module data (vtables). Build p12 lets the NRO ask for it,
        # but kaiHEN's RO answers such a read with a reply that is not a CMIF header (0x1759, 2026-12-03 boot 5,
        # both locked regions, RO healthy before and after): the pages cannot be mapped into another process.
        readable = not attr or (attr == 16 and perm & 1)
        reason = "" if readable else "attribute" if attr else "region-cap" if size > MAX_REGION_BYTES else ""
        if skip_locked and attr == 16 and not reason:
            reason = "locked"
        if reason:
            excluded.append((*item, reason))
        else:
            eligible.append(item)
    if len(eligible) > 64 or sum(item[1] for item in eligible) > MAX_TOTAL_BYTES:
        raise RuntimeError("eligible FS regions exceed bounded capture caps")
    if not eligible:
        raise RuntimeError("no RO-eligible FS code regions in map")

    with (folder / "excluded.tsv").open("w", encoding="ascii") as out:
        out.write("address\tsize\ttype\tpermission\tattribute\treason\n")
        for address, size, kind, perm, attr, reason in excluded:
            out.write(f"{address:016x}\t{size:016x}\t{kind}\t{perm}\t{attr}\t{reason}\n")

    total = 0
    with (folder / "code-manifest.tsv").open("w", encoding="ascii") as manifest:
        manifest.write("address\tsize\ttype\tpermission\tfile\tsha256\n")
        for index, (address, size, kind, perm, _attr) in enumerate(eligible):
            name = f"region-{index:02d}-{address:016x}.bin"
            partial = folder / (name + ".partial")
            sha = hashlib.sha256()
            with partial.open("wb") as out:
                for offset in range(0, size, CHUNK):
                    want = min(CHUNK, size - offset)
                    current = address + offset
                    line = send(stream, sock, f"FREAD {current} {want}")
                    if line != f"OK {current} {want}":
                        raise RuntimeError(f"unexpected FREAD header: {line}")
                    data = exact(stream, want)
                    trailer = stream.readline().decode("ascii").strip()
                    expected = hashlib.sha256(data).hexdigest()
                    if trailer != f"SHA256 {expected}":
                        raise RuntimeError(f"FS stream hash mismatch at {current}")
                    out.write(data)
                    sha.update(data)
            partial.rename(folder / name)
            manifest.write(f"{address:016x}\t{size:016x}\t{kind}\t{perm}\t{name}\t{sha.hexdigest()}\n")
            manifest.flush()
            total += size
            print(f"captured eligible region {index}: {size} bytes sha256 {sha.hexdigest()}")

    (folder / "complete.txt").write_text(
        "RO-eligible FS code capture complete (permission-locked regions included); see excluded.tsv\n",
        encoding="ascii")
    return len(eligible), len(excluded), total


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=28901)
    parser.add_argument("--token-file", type=Path,
                        default=Path(__file__).parent / "private/fs_probe_token.txt")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--map-only", action="store_true")
    parser.add_argument("--skip-locked", action="store_true",
                        help="leave the permission-locked regions out (RO cannot read them); take every other region")
    parser.add_argument("--only-locked", action="store_true",
                        help="capture only the attribute-16 (permission-locked) regions")
    args = parser.parse_args()
    token = args.token_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        parser.error("invalid private token file")
    os.umask(0o077)
    if args.out.exists():
        parser.error("output directory already exists")
    args.out.mkdir(parents=True, mode=0o700)
    with socket.create_connection((args.host, args.port), timeout=15) as sock:
        sock.settimeout(15)
        with sock.makefile("rb") as stream:
            if send(stream, sock, f"AUTH {token}") != "AUTH OK":
                raise RuntimeError("FS auth rejected")
            regions = map_regions(stream, sock)
            write_map(args.out / "map.tsv", regions)
            print(f"mapped {len(regions)} FS regions")
            if args.only_locked:
                regions = [item for item in regions if item[4] == 16]
                print(f"{len(regions)} permission-locked regions selected")
            if not args.map_only:
                captured, excluded, total = capture(stream, sock, args.out, regions, args.skip_locked)
                print(f"RO-eligible capture complete: {captured} regions, "
                      f"{total} bytes; {excluded} code regions excluded")


if __name__ == "__main__":
    main()
