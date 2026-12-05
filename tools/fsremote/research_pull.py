#!/usr/bin/env python3
"""Pull bounded read-only CodeFS/BCAT ranges from the integrated NRO.

The destination is chosen by the receiver. All network connections are outbound.
No console or NAS contact occurs unless this script is explicitly run with a host.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sys

RANGE = 16 * 1024 * 1024
HEX = re.compile(r"[0-9a-fA-F]{16}\Z")
NAME = re.compile(r"[A-Za-z0-9_.@-]{1,100}\Z")


class PullError(Exception):
    pass


def exchange(host, port, request, expect_bytes=False):
    with socket.create_connection((host, port), timeout=15) as sock:
        sock.settimeout(120)
        sock.sendall(request.encode("ascii") + b"\n")
        stream = sock.makefile("rb")
        first = stream.readline().decode("ascii", "strict").strip()
        if first.startswith("ERR "):
            raise PullError(f"{request}: {first}")
        if first.startswith("OK "):
            fields = first.split()
            if len(fields) != 4:
                raise PullError(f"bad range header: {first}")
            start, length, size = map(int, fields[1:])
            if length < 1 or length > RANGE or size < length:
                raise PullError(f"bad range bounds: {first}")
            data = stream.read(length) if expect_bytes else b""
            if expect_bytes and len(data) != length:
                raise PullError(f"short range: {request}")
            tail = stream.readline().decode("ascii", "strict").strip()
            if not re.fullmatch(r"SHA256 [0-9a-f]{64}", tail):
                raise PullError(f"missing range hash: {request}: {tail}")
            digest = tail.split()[1]
            if expect_bytes and hashlib.sha256(data).hexdigest() != digest:
                raise PullError(f"transfer hash mismatch: {request}")
            return start, length, size, digest, data
        rows = [first]
        while first != "END":
            first = stream.readline().decode("ascii", "strict").strip()
            if not first:
                raise PullError(f"incomplete reply to {request}")
            if first.startswith("ERR "):
                raise PullError(f"{request}: {first}")
            rows.append(first)
        return rows[:-1]


def safe_path(name, nested):
    if nested and (not name.startswith("/") or name.startswith("//")):
        raise PullError(f"unsafe path in listing: {name!r}")
    parts = name[1:].split("/") if nested else [name]
    if not parts or any(not NAME.fullmatch(part) or part in (".", "..") for part in parts):
        raise PullError(f"unsafe name in listing: {name!r}")
    return Path(*parts)


def listed_files(rows, nested):
    files = {}
    for row in rows:
        fields = row.split(" ")
        if len(fields) != 3 or fields[0] != "FILE" or not fields[2].isdigit():
            raise PullError(f"invalid listing row: {row}")
        safe_path(fields[1], nested)
        size = int(fields[2])
        limit = 16 * 1024 * 1024 if nested else 64 * 1024 * 1024
        if size < 0 or size > limit or fields[1] in files:
            raise PullError(f"invalid listing size/duplicate: {row}")
        files[fields[1]] = size
    if len(files) > (1001 if nested else 101):
        raise PullError("listing exceeds file cap")
    return files


def range_cmd(action, kind, title, storage, name, offset, length):
    if kind == "C":
        return f"{action} C {title} {storage} {name} {offset} {length}"
    return f"{action} B {name} {offset} {length}"


def remote_hash(host, port, kind, title, storage, name, offset, wanted, total):
    request = range_cmd("HASH", kind, title, storage, name, offset, wanted)
    start, n, size, digest, _ = exchange(host, port, request)
    if (start, n, size) != (offset, wanted, total):
        raise PullError(f"range changed: {request}")
    return digest


def local_hash(path, offset, length):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        source.seek(offset)
        remaining = length
        while remaining:
            data = source.read(min(1024 * 1024, remaining))
            if not data:
                raise PullError(f"local file ended early: {path}")
            digest.update(data)
            remaining -= len(data)
    return digest.hexdigest()


def pull_file(args, kind, title, storage, name, size, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".partial")
    if dest.exists() and partial.exists():
        raise PullError(f"both final and partial file exist: {dest}")
    if dest.exists():
        if not args.resume:
            raise PullError(f"already exists; pass --resume to verify it: {dest}")
        source = dest
    else:
        source = partial
        if source.exists() and not args.resume:
            raise PullError(f"partial file exists; pass --resume: {source}")
    have = source.stat().st_size if source.exists() else 0
    if have > size:
        raise PullError(f"local file exceeds listed size: {source}")
    # Verify every saved prefix before extending it; a changed remote file stops the pull.
    for offset in range(0, have, RANGE):
        n = min(RANGE, have - offset)
        want = remote_hash(args.host, args.port, kind, title, storage, name, offset, n, size)
        if local_hash(source, offset, n) != want:
            raise PullError(f"saved prefix differs from source: {source} at {offset}")
    if source == partial and have < size:
        with partial.open("ab") as output:
            while have < size:
                wanted = min(RANGE, size - have)
                request = range_cmd("READ", kind, title, storage, name, have, wanted)
                start, n, total, digest, data = exchange(args.host, args.port, request, True)
                if (start, total) != (have, size) or n > wanted:
                    raise PullError(f"range changed: {request}")
                output.write(data)
                output.flush()
                if local_hash(partial, have, n) != digest:
                    raise PullError(f"saved bytes differ after write: {partial} at {have}")
                have += n
            output.flush()
            os.fsync(output.fileno())
    if size == 0 and not source.exists():
        partial.touch()
    if source == partial:
        if partial.stat().st_size != size:
            raise PullError(f"incomplete file: {partial}")
        os.replace(partial, dest)
    digest = hashlib.sha256()
    with dest.open("rb") as source_file:
        for data in iter(lambda: source_file.read(1024 * 1024), b""):
            digest.update(data)
    if dest.stat().st_size != size:
        raise PullError(f"final size changed: {dest}")
    return {"size": size, "sha256": digest.hexdigest()}


def complete_title(args, title, storage):
    if not HEX.fullmatch(title):
        raise PullError(f"invalid title: {title}")
    folder = args.out / f"{title.lower()}-s{storage}"
    marker = folder / "_complete.json"
    marker.unlink(missing_ok=True)
    rows = exchange(args.host, args.port, f"CFILES {title} {storage}")
    files = listed_files(rows, False)
    if "code-info.bin" not in files or files["code-info.bin"] != 420:
        raise PullError(f"CodeFS verification record missing: {title} storage {storage}")
    if "_complete.json" in files:
        raise PullError("reserved marker name in CodeFS listing")
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name, size in files.items():
        manifest[name] = pull_file(args, "C", title, storage, name, size, folder / name)
    content = {"title": title.lower(), "storage": storage, "files": manifest}
    temp = folder / "_complete.json.partial"
    temp.write_text(json.dumps(content, indent=2, sort_keys=True) + "\n")
    os.replace(temp, marker)
    print(f"complete {title} storage {storage}: {len(manifest)} files", flush=True)


def complete_bcat(args):
    folder = args.out / "bcat"
    marker = folder / "_complete.json"
    marker.unlink(missing_ok=True)
    files = listed_files(exchange(args.host, args.port, "BFILES"), True)
    if "/@save-info" not in files:
        raise PullError("BCAT save-info record missing")
    if "/_complete.json" in files:
        raise PullError("reserved marker name in BCAT listing")
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name, size in files.items():
        path = safe_path(name, True)
        manifest[name] = pull_file(args, "B", "", 0, name, size, folder / path)
    temp = folder / "_complete.json.partial"
    temp.write_text(json.dumps({"files": manifest}, indent=2, sort_keys=True) + "\n")
    os.replace(temp, marker)
    print(f"complete BCAT: {len(manifest)} files", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=28901)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("targets")
    sub.add_parser("state")
    sub.add_parser("bfiles")
    codefs = sub.add_parser("cfiles")
    codefs.add_argument("title")
    codefs.add_argument("storage", type=int)
    pull = sub.add_parser("pull-codefs")
    pull.add_argument("--out", type=Path, required=True)
    pull.add_argument("--resume", action="store_true")
    pull.add_argument("--all", action="store_true")
    pull.add_argument("--include-balatro", action="store_true")
    pull.add_argument("--title")
    pull.add_argument("--storage", type=int, default=3)
    bcat = sub.add_parser("pull-bcat")
    bcat.add_argument("--out", type=Path, required=True)
    bcat.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    try:
        if args.command in ("targets", "state", "bfiles", "cfiles"):
            request = {"targets": "TARGETS", "state": "STATE", "bfiles": "BFILES"}.get(args.command)
            if args.command == "cfiles":
                if not HEX.fullmatch(args.title): raise PullError("title must be 16 hex digits")
                request = f"CFILES {args.title} {args.storage}"
            for row in exchange(args.host, args.port, request): print(row)
        elif args.command == "pull-bcat":
            complete_bcat(args)
        else:
            if args.all == bool(args.title):
                raise PullError("choose exactly one of --all or --title")
            if args.all:
                targets = []
                system = set()
                for row in exchange(args.host, args.port, "TARGETS"):
                    fields = row.split()
                    if len(fields) != 3 or fields[0] != "TARGET" or not HEX.fullmatch(fields[1]):
                        raise PullError(f"invalid target: {row}")
                    if fields[2] == "3" or args.include_balatro:
                        targets.append((fields[1], int(fields[2])))
                    if fields[2] == "3":
                        system.add(fields[1].lower())
                if len(system) != 90 or len(targets) != (93 if args.include_balatro else 90):
                    raise PullError("target inventory does not match the expected 90-title set")
            else:
                targets = [(args.title, args.storage)]
            errors = []
            for title, storage in targets:
                try:
                    complete_title(args, title, storage)
                except (PullError, OSError) as exc:
                    errors.append(f"{title} storage {storage}: {exc}")
                    print(f"incomplete {errors[-1]}", file=sys.stderr, flush=True)
            if errors:
                raise PullError(f"{len(errors)} target(s) incomplete")
    except (PullError, OSError, UnicodeError, ValueError) as exc:
        parser.exit(1, f"error: {exc}\n")


if __name__ == "__main__":
    main()
