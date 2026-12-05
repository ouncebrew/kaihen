#!/usr/bin/env python3
"""Privately capture only FS heap regions admitted by kaiHEN RO."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import socket
from pathlib import Path

from fs_memory_pull import CHUNK, exact, map_regions, send, write_map

MAX_REGION_BYTES = 64 << 20
MAX_TOTAL_BYTES = 64 << 20


def capture(stream, sock, folder: Path, regions):
    eligible, excluded = [], []
    for address, size, kind, perm, attr in regions:
        if kind != 5:
            continue
        reason = ("attribute" if attr else "permission" if perm != 3 else
                  "region-cap" if size > MAX_REGION_BYTES else "")
        if reason:
            excluded.append((address, size, kind, perm, attr, reason))
        else:
            eligible.append((address, size, kind, perm, attr))
    if not eligible or sum(row[1] for row in eligible) > MAX_TOTAL_BYTES:
        raise RuntimeError("RO-admitted FS heap exceeds bounded 64 MiB capture")
    with (folder / "heap-excluded.tsv").open("w", encoding="ascii") as out:
        out.write("address\tsize\ttype\tpermission\tattribute\treason\n")
        for address, size, kind, perm, attr, reason in excluded:
            out.write(f"{address:016x}\t{size:016x}\t{kind}\t{perm}\t{attr}\t{reason}\n")
    total = 0
    with (folder / "heap-manifest.tsv").open("w", encoding="ascii") as manifest:
        manifest.write("address\tsize\ttype\tpermission\tfile\tsha256\n")
        for index, (address, size, kind, perm, _attr) in enumerate(eligible):
            name = f"heap-{index:02d}-{address:016x}.bin"
            partial = folder / (name + ".partial")
            sha = hashlib.sha256()
            with partial.open("wb") as out:
                for offset in range(0, size, CHUNK):
                    want = min(CHUNK, size - offset)
                    current = address + offset
                    line = send(stream, sock, f"HREAD {current} {want}")
                    if line != f"OK {current} {want}":
                        raise RuntimeError(f"unexpected HREAD header: {line}")
                    data = exact(stream, want)
                    expected = hashlib.sha256(data).hexdigest()
                    trailer = stream.readline().decode("ascii").strip()
                    if trailer != f"SHA256 {expected}":
                        raise RuntimeError(f"FS heap stream hash mismatch at {current}")
                    out.write(data)
                    sha.update(data)
            partial.rename(folder / name)
            manifest.write(f"{address:016x}\t{size:016x}\t{kind}\t{perm}\t{name}\t{sha.hexdigest()}\n")
            manifest.flush()
            total += size
            print(f"captured RO-admitted heap region {index}: {size} bytes")
    (folder / "complete.txt").write_text(
        "RO-admitted FS heap capture complete; see heap-excluded.tsv\n",
        encoding="ascii")
    return len(eligible), len(excluded), total


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=28901)
    parser.add_argument("--token-file", type=Path,
                        default=Path(__file__).parent / "private/fs_probe_token.txt")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    token = args.token_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        parser.error("invalid private token file")
    if args.out.exists():
        parser.error("output directory already exists")
    os.umask(0o077)
    args.out.mkdir(parents=True, mode=0o700)
    with socket.create_connection((args.host, args.port), timeout=15) as sock:
        sock.settimeout(15)
        with sock.makefile("rb") as stream:
            if send(stream, sock, f"AUTH {token}") != "AUTH OK":
                raise RuntimeError("FS auth rejected")
            regions = map_regions(stream, sock)
            write_map(args.out / "map.tsv", regions)
            got, excluded, size = capture(stream, sock, args.out, regions)
            print(f"RO-admitted heap capture complete: {got} regions, "
                  f"{size} bytes; {excluded} heap regions excluded")


if __name__ == "__main__":
    main()
