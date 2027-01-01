#!/usr/bin/env python3
"""Client for the private resident SD staging plugin (not yet device-tested)."""
from __future__ import annotations

import argparse
import hashlib
import hmac
from pathlib import Path
import re
import socket

CHUNK = 1024 * 1024
INBOX = "/switch/ns2-remote-inbox/"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class RemoteError(RuntimeError):
    pass


def line(stream) -> str:
    raw = stream.readline(512)
    if not raw or len(raw) >= 512 or not raw.endswith(b"\n"):
        raise RemoteError("incomplete reply")
    return raw[:-1].decode("ascii", "strict")


def connect(host: str, port: int, key: bytes):
    sock = socket.create_connection((host, port), timeout=15)
    sock.settimeout(30)
    stream = sock.makefile("rb")
    try:
        challenge = line(stream)
        if not challenge.startswith("CHALLENGE ") or not HEX64.fullmatch(challenge[10:]):
            raise RemoteError("invalid challenge")
        nonce = bytes.fromhex(challenge[10:])
        digest = hmac.new(key, nonce, hashlib.sha256).hexdigest()
        sock.sendall(f"AUTH {digest}\n".encode("ascii"))
        if line(stream) != "OK AUTH":
            raise RemoteError("authentication failed")
        return sock, stream
    except Exception:
        stream.close()
        sock.close()
        raise


def request(sock, stream, command: str) -> str:
    sock.sendall((command + "\n").encode("ascii"))
    reply = line(stream)
    if reply.startswith("ERR "):
        raise RemoteError(f"{command.split()[0]}: {reply}")
    return reply


def remote_hash(sock, stream, path: str) -> tuple[int, str]:
    reply = request(sock, stream, f"HASH {path}")
    parts = reply.split()
    if len(parts) != 3 or parts[0] != "HASH" or not parts[1].isdigit() or not HEX64.fullmatch(parts[2]):
        raise RemoteError("invalid hash reply")
    return int(parts[1]), parts[2]


def upload(sock, stream, source: Path, target: str) -> str:
    if not target.startswith(INBOX) or "/" in target[len(INBOX):]:
        raise RemoteError("uploads must target one new inbox file")
    size = source.stat().st_size
    if not 0 < size <= 16 * 1024 * 1024:
        raise RemoteError("upload size outside plugin cap")
    sha = hashlib.sha256()
    with source.open("rb") as file:
        while block := file.read(CHUNK):
            sha.update(block)
    digest = sha.hexdigest()
    if request(sock, stream, f"PUT {target} {size} {digest}") != "READY":
        raise RemoteError("upload not admitted")
    with source.open("rb") as file:
        while block := file.read(CHUNK):
            sock.sendall(block)
    reply = line(stream)
    if reply != f"STORED {digest}":
        raise RemoteError(f"upload verification failed: {reply}")
    observed_size, observed_hash = remote_hash(sock, stream, target)
    if (observed_size, observed_hash) != (size, digest):
        raise RemoteError("stored file differs from source")
    return digest


def download(sock, stream, remote: str, destination: Path) -> str:
    size, expected = remote_hash(sock, stream, remote)
    if destination.exists():
        raise RemoteError("destination already exists")
    partial = destination.with_name(destination.name + ".partial")
    if partial.exists():
        raise RemoteError("partial destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256()
    with partial.open("xb") as out:
        for offset in range(0, size, CHUNK):
            want = min(CHUNK, size - offset)
            header = request(sock, stream, f"GET {remote} {offset} {want}")
            parts = header.split()
            if (len(parts) != 5 or parts[0] != "DATA" or
                parts[1:4] != [str(offset), str(want), str(size)] or
                not HEX64.fullmatch(parts[4])):
                raise RemoteError("invalid data header")
            data = stream.read(want)
            if len(data) != want or hashlib.sha256(data).hexdigest() != parts[4]:
                raise RemoteError("range hash or length mismatch")
            out.write(data)
            sha.update(data)
    if sha.hexdigest() != expected:
        raise RemoteError("whole-file hash changed during download")
    if remote_hash(sock, stream, remote) != (size, expected):
        raise RemoteError("remote file changed during download")
    partial.rename(destination)
    return expected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=28902)
    parser.add_argument("--key-file", type=Path,
                        default=Path(__file__).parent / "private/remote_ops_key.hex")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("info")
    h = sub.add_parser("hash"); h.add_argument("remote")
    st = sub.add_parser("stat"); st.add_argument("remote")
    p = sub.add_parser("put"); p.add_argument("source", type=Path); p.add_argument("remote")
    inst = sub.add_parser("install"); inst.add_argument("staged"); inst.add_argument("target")
    dele = sub.add_parser("delete-inbox"); dele.add_argument("remote")
    dele.add_argument("--expect-sha", required=True)
    g = sub.add_parser("get"); g.add_argument("remote"); g.add_argument("destination", type=Path)
    sub.add_parser("whoami")
    proc = sub.add_parser("process"); proc.add_argument("title")
    svc = sub.add_parser("service"); svc.add_argument("name")
    sub.add_parser("ns49")
    sub.add_parser("ensure-stage0",
                   help="one mount: clear the update/stage field at /entry+0x10 if non-zero")
    did = sub.add_parser("dataid"); did.add_argument("id", choices=["0819", "081b"])
    sub.add_parser("dump-ns49")
    ddid = sub.add_parser("dump-dataid"); ddid.add_argument("id", choices=["0819", "081b"])
    r = sub.add_parser("replace"); r.add_argument("staged"); r.add_argument("target")
    r.add_argument("--expect-old", required=True)
    b = sub.add_parser("rollback"); b.add_argument("target")
    b.add_argument("--expect-current", required=True)
    b.add_argument("--expect-backup", required=True)
    args = parser.parse_args()
    key_text = args.key_file.read_text(encoding="ascii").strip()
    if not HEX64.fullmatch(key_text):
        parser.error("private key file must contain 32 bytes of lowercase hex")
    sock, stream = connect(args.host, args.port, bytes.fromhex(key_text))
    try:
        if args.action == "info": print(request(sock, stream, "INFO"))
        elif args.action == "hash": print(*remote_hash(sock, stream, args.remote))
        elif args.action == "stat": print(request(sock, stream, f"STAT {args.remote}"))
        elif args.action == "put": print("stored SHA-256", upload(sock, stream, args.source, args.remote))
        elif args.action == "install":
            _, staged_hash = remote_hash(sock, stream, args.staged)
            reply = request(sock, stream, f"INSTALL {args.staged} {args.target} {staged_hash}")
            if reply != "INSTALLED" or remote_hash(sock, stream, args.target)[1] != staged_hash:
                raise RemoteError("install not verified")
            print("installed SHA-256", staged_hash)
        elif args.action == "delete-inbox":
            if not HEX64.fullmatch(args.expect_sha):
                raise RemoteError("--expect-sha must be a lowercase SHA-256")
            if remote_hash(sock, stream, args.remote)[1] != args.expect_sha:
                raise RemoteError("remote hash differs from expected")
            reply = request(sock, stream, f"DELETE_INBOX {args.remote} {args.expect_sha}")
            if reply != "DELETED": raise RemoteError("delete not verified")
            print("deleted inbox file with SHA-256", args.expect_sha)
        elif args.action == "get": print("downloaded SHA-256", download(sock, stream, args.remote, args.destination))
        elif args.action == "whoami": print(request(sock, stream, "WHOAMI"))
        elif args.action == "process":
            if not re.fullmatch(r"[0-9a-f]{16}", args.title):
                raise RemoteError("title must be 16 lowercase hex digits")
            print(request(sock, stream, f"PROCESS {args.title}"))
        elif args.action == "service": print(request(sock, stream, f"SERVICE {args.name}"))
        elif args.action == "ns49": print(request(sock, stream, "NS49"))
        elif args.action == "ensure-stage0": print(request(sock, stream, "ENSURE_STAGE0"))
        elif args.action == "dataid": print(request(sock, stream, f"DATAID {args.id}"))
        elif args.action == "dump-ns49":
            sock.settimeout(300)
            print(request(sock, stream, "DUMP_NS49"))
        elif args.action == "dump-dataid":
            sock.settimeout(300)
            print(request(sock, stream, f"DUMP_DATAID {args.id}"))
        elif args.action == "replace":
            if not HEX64.fullmatch(args.expect_old):
                raise RemoteError("--expect-old must be a lowercase SHA-256")
            _, staged_hash = remote_hash(sock, stream, args.staged)
            reply = request(sock, stream, f"REPLACE {args.staged} {args.target} {args.expect_old} {staged_hash}")
            if reply != "REPLACED" or remote_hash(sock, stream, args.target)[1] != staged_hash:
                raise RemoteError("replacement not verified")
            print("replaced; backup SHA-256", args.expect_old)
        elif args.action == "rollback":
            if not HEX64.fullmatch(args.expect_current) or not HEX64.fullmatch(args.expect_backup):
                raise RemoteError("rollback hashes must be lowercase SHA-256")
            reply = request(sock, stream, f"ROLLBACK {args.target} {args.expect_current} {args.expect_backup}")
            if reply != "ROLLED_BACK" or remote_hash(sock, stream, args.target)[1] != args.expect_backup:
                raise RemoteError("rollback not verified")
            print("restored SHA-256", args.expect_backup)
    finally:
        stream.close()
        sock.close()


if __name__ == "__main__":
    main()
