#!/usr/bin/env python3
"""Exercise the NRO FTP implementation through the cheeky NetConn on loopback."""
import ftplib
from pathlib import Path
import re
import subprocess
import tempfile

BASE = Path(__file__).resolve().parent


def main():
    with tempfile.TemporaryDirectory(prefix="ftp-target-test-") as temp:
        root = Path(temp)
        data = bytes(range(256)) * 4096
        (root / "sample.bin").write_bytes(data)
        process = subprocess.Popen([str(BASE / "build/ftp-target-host"), str(root)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = process.stdout.readline().strip()
            match = re.fullmatch(r"FTP_TARGET_PORT=(\d+)", ready)
            assert match, (ready, process.stderr.read())
            ftp = ftplib.FTP()
            welcome = ftp.connect("127.0.0.1", int(match.group(1)), timeout=10)
            assert welcome.startswith("220 Read-only SD FTP"), welcome
            ftp.login("anonymous", "local")
            assert ftp.nlst() == ["sample.bin"]
            assert ftp.size("sample.bin") == len(data)
            output = bytearray()
            ftp.retrbinary("RETR sample.bin", output.extend)
            assert output == data
            resumed = bytearray(data[:12345])
            ftp.retrbinary("RETR sample.bin", resumed.extend, rest=12345)
            assert resumed == data
            try:
                ftp.sendcmd("STOR forbidden.bin")
            except ftplib.error_perm as exc:
                assert str(exc).startswith("502"), exc
            else:
                raise AssertionError("FTP write command accepted")
            ftp.quit()
            assert (root / "sample.bin").read_bytes() == data
            assert not (root / "forbidden.bin").exists()
            print("PASS: NRO FTP adapter greeting, LIST/SIZE/RETR/REST and write rejection on NetConn")
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


if __name__ == "__main__":
    main()
