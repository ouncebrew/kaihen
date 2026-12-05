#!/usr/bin/env python3
"""Hash-gated FS Remote handoff; requires the resident recovery plugin."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import socket
import sys
import time

PLUGIN_ROOT = Path(__file__).resolve().parent.parent / "remote-ops-plugin"
sys.path.insert(0, str(PLUGIN_ROOT))
import remote_ops  # noqa: E402

STAGED = "/switch/ns2-remote-inbox/FSRemote-next.nro"
INSTANCE = re.compile(r"FSREMOTE 0\.4(?:\.1)? [0-9a-f]{16}\Z")


def research(host: str, port: int, command: str) -> str:
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall((command + "\n").encode("ascii"))
        with sock.makefile("rb") as stream:
            return stream.readline(256).decode("ascii", "strict").strip()


def instance(host: str, port: int) -> str:
    reply = research(host, port, "INSTANCE")
    found = INSTANCE.fullmatch(reply)
    if not found:
        raise RuntimeError(f"FS Remote 0.4 instance unavailable: {reply}")
    return found.group(0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--research-port", type=int, default=38901)
    parser.add_argument("--plugin-port", type=int, default=38902)
    parser.add_argument("--plugin-key-file", type=Path,
                        default=PLUGIN_ROOT / "private/remote_ops_key.hex")
    parser.add_argument("--fs-token-file", type=Path,
                        default=Path(__file__).parent / "private/fs_probe_token.txt")
    parser.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()

    data = args.candidate.read_bytes()
    if len(data) < 0x100 or len(data) > 8 * 1024 * 1024 or data[16:20] != b"NRO0":
        parser.error("candidate is not a bounded NRO0 image")
    digest = hashlib.sha256(data).hexdigest()
    plugin_key = args.plugin_key_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", plugin_key):
        parser.error("invalid private plugin key")
    sock, stream = remote_ops.connect(args.host, args.plugin_port,
                                      bytes.fromhex(plugin_key))
    try:
        advertised = remote_ops.request(sock, stream, "INFO")
        if "HASH" not in advertised or "PUT_INBOX" not in advertised:
            raise RuntimeError("resident recovery plugin lacks required capabilities")
        staged_size, staged_hash = remote_ops.remote_hash(sock, stream, STAGED)
        if (staged_size, staged_hash) != (len(data), digest):
            raise RuntimeError("staged NRO differs from local candidate")
    finally:
        stream.close(); sock.close()

    before = instance(args.host, args.research_port)
    token = args.fs_token_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        parser.error("invalid private FS token")
    with socket.create_connection((args.host, args.research_port), timeout=10) as sock:
        sock.settimeout(10)
        with sock.makefile("rb") as stream:
            sock.sendall(f"AUTH {token}\n".encode("ascii"))
            if stream.readline() != b"AUTH OK\n":
                raise RuntimeError("FS Remote authentication failed")
            sock.sendall(f"NEXTLOAD {digest}\n".encode("ascii"))
            if stream.readline() != b"NEXTLOAD READY\n":
                raise RuntimeError("next-load request refused")

    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            after = instance(args.host, args.research_port)
            if after != before and research(args.host, args.research_port, "PING") == "PONG":
                print("FS Remote handoff observed; instance changed and PING passed")
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(2)
    raise RuntimeError("next NRO did not become reachable; resident plugin may still allow SD recovery")


if __name__ == "__main__":
    main()
