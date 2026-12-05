#!/usr/bin/env python3
"""Loopback integration check. Creates only temporary fixture and output files."""
import ftplib
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile

BASE = Path(__file__).resolve().parent


def run():
    with tempfile.TemporaryDirectory(prefix="integrated-host-") as temp:
        work = Path(temp)
        sd = work / "sd"
        (sd / "captures").mkdir(parents=True)
        sd_bytes = bytes(range(256)) * 4096
        (sd / "captures" / "probe.bin").write_bytes(sd_bytes)
        codefs_bytes = bytes(range(256)) * (20 * 1024 * 1024 // 256)
        (sd / "captures" / "large.bin").write_bytes(codefs_bytes)
        nand_bytes = bytes((i * 37 + 11) & 255 for i in range(8 * 1024 * 1024))
        nand = work / "nand-fixture.bin"
        nand.write_bytes(nand_bytes)
        (sd / "escape").symlink_to(nand)
        server = subprocess.Popen(
            [str(BASE / "build/integrated-host"), str(sd), str(nand)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            ready = server.stdout.readline().strip()
            match = re.fullmatch(r"NAND_PORT=(\d+) FTP_PORT=(\d+) RESEARCH_PORT=(\d+)", ready)
            assert match, (ready, server.stderr.read())
            nand_port, ftp_port, research_port = map(int, match.groups())
            ftp = ftplib.FTP()
            ftp.connect("127.0.0.1", ftp_port, timeout=10)
            ftp.login("anonymous", "local")
            assert "captures" in ftp.nlst()
            ftp.cwd("captures")
            assert ftp.pwd() == "/captures"
            assert ftp.size("probe.bin") == len(sd_bytes)
            output = bytearray()
            ftp.retrbinary("RETR probe.bin", output.extend)
            assert output == sd_bytes
            resumed = bytearray(sd_bytes[:12345])
            ftp.retrbinary("RETR probe.bin", resumed.extend, rest=12345)
            assert resumed == sd_bytes
            for command in ("STOR forbidden.bin", "DELE probe.bin", "MKD forbidden", "RNFR probe.bin"):
                try:
                    ftp.sendcmd(command)
                except ftplib.error_perm as exc:
                    assert str(exc).startswith("502"), exc
                else:
                    raise AssertionError(f"mutation command accepted: {command}")
            ftp.sendcmd("CDUP")
            assert ftp.pwd() == "/"
            for path in ("escape", "../nand-fixture.bin"):
                try:
                    ftp.size(path)
                except ftplib.error_perm as exc:
                    assert str(exc).startswith("550"), exc
                else:
                    raise AssertionError(f"escaped root: {path}")

            # Hold an active NAND stream open while the FTP worker serves another file.
            sock = socket.create_connection(("127.0.0.1", nand_port), timeout=15)
            with sock:
                stream = sock.makefile("rb")
                sock.sendall(b"READ 20 0 0\n")
                assert stream.readline() == b"OK 0 8388608 8388608\n"
                first = stream.read(65536)
                assert first == nand_bytes[:65536]
                during = bytearray()
                ftp.cwd("captures")
                ftp.retrbinary("RETR probe.bin", during.extend)
                assert during == sd_bytes
                with socket.create_connection(("127.0.0.1", research_port), timeout=15) as research_sock:
                    research_wire = research_sock.makefile("rb")
                    research_sock.sendall(b"READ C 0400000000000006 3 main 0 65536\n")
                    assert research_wire.readline() == b"OK 0 65536 20971520\n"
                    research_piece = research_wire.read(65536)
                    assert research_piece == codefs_bytes[:65536]
                    assert research_wire.readline() == (
                        f"SHA256 {hashlib.sha256(research_piece).hexdigest()}\n".encode()
                    )
                    research_wire.close()
                remainder = stream.read(len(nand_bytes) - len(first))
                assert first + remainder == nand_bytes
                digest = hashlib.sha256(nand_bytes).hexdigest()
                assert stream.readline() == f"SHA256 {digest}\n".encode()
                stream.close()
            ftp.quit()

            # Reuse the unmodified cheeky-nands receiver against the fixture service.
            output = work / "resumed.bin"
            output.write_bytes(nand_bytes[:1234567])
            command = ["python3", str(BASE / "net_pull.py"), "--host", "127.0.0.1",
                       "--port", str(nand_port), "read", "20", "0", "end", str(output),
                       "--resume", "--verify", "yes"]
            result = subprocess.run(command, capture_output=True, text=True, timeout=40)
            assert result.returncode == 0, result.stderr
            assert output.read_bytes() == nand_bytes
            assert output.with_suffix(".bin.sha256").exists()
            assert nand.read_bytes() == nand_bytes
            assert (sd / "captures" / "probe.bin").read_bytes() == sd_bytes
            assert not (sd / "captures" / "forbidden.bin").exists()
            assert not (sd / "captures" / "forbidden").exists()
            with socket.create_connection(("127.0.0.1", research_port), timeout=20) as sock:
                wire = sock.makefile("rb")
                sock.sendall(b"TARGETS\n")
                targets = []
                while True:
                    row = wire.readline().decode().strip()
                    if row == "END": break
                    targets.append(row)
                assert len(targets) == 93
                assert "TARGET 0100cd801ce5e000 2" in targets
                first_id = targets[0].split()[1]
                sock.sendall(f"CFILES {first_id} 3\n".encode())
                rows = [wire.readline().decode().strip() for _ in range(3)]
                assert rows == ["FILE code-info.bin 420", "FILE main 20971520", "END"]
                sock.sendall(f"READ C {first_id} 3 main 0 0\n".encode())
                assert wire.readline() == b"OK 0 16777216 20971520\n"
                first = wire.read(16 * 1024 * 1024)
                assert first == codefs_bytes[:len(first)]
                assert wire.readline() == f"SHA256 {hashlib.sha256(first).hexdigest()}\n".encode()
                sock.sendall(f"READ C {first_id} 3 main 16777216 0\n".encode())
                assert wire.readline() == b"OK 16777216 4194304 20971520\n"
                second = wire.read(4 * 1024 * 1024)
                assert first + second == codefs_bytes
                assert wire.readline() == f"SHA256 {hashlib.sha256(second).hexdigest()}\n".encode()
                sock.sendall(f"HASH C {first_id} 3 code-info.bin 0 0\n".encode())
                assert wire.readline() == b"OK 0 420 420\n"
                assert wire.readline() == f"SHA256 {hashlib.sha256(bytes(i & 255 for i in range(420))).hexdigest()}\n".encode()
                sock.sendall(b"BFILES\n")
                assert wire.readline() == b"FILE /@save-info 96\n"
                assert wire.readline() == b"FILE /policy.bin 1048576\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"STATE\n")
                assert wire.readline().startswith(b"FW 00000000 23.0.0")
                assert wire.readline().startswith(b"NSVM 00000000 01")
                assert wire.readline() == b"NSSAVE 00000e02\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"INSTANCE\n")
                assert wire.readline() == b"FSREMOTE 0.4.1 0000000000000001\n"
                sock.sendall(b"READ N entry 0 0\n")
                assert wire.readline().startswith(b"ERR 00000e02 open")
                sock.sendall(b"CFILES 0100cd801ce5e000 2\n")
                assert wire.readline().startswith(b"ERR ")
                # p13: any id in the four system ranges (storage 3) passes the gate; nothing else does
                sock.sendall(b"CFILES 0400000000000001 3\n")
                assert wire.readline() == b"FILE code-info.bin 420\n"
                assert wire.readline().startswith(b"FILE main ")
                assert wire.readline() == b"END\n"
                for refused in (b"CFILES 0500000000000001 3\n", b"CFILES 0400000000000101 3\n",
                                b"CFILES 0400000000000001 2\n", b"READ C 0400000000000001 2 main 0 0\n"):
                    sock.sendall(refused)
                    assert wire.readline().startswith(b"ERR "), refused
                sock.sendall(b"FMAP 4096\n")
                assert wire.readline().startswith(b"ERR ")
                # p16: the F and D listings need the token; the gate stays closed then. The HEN-root commands
                # of p14/p15 are gone for good: unknown commands, token or not.
                sock.sendall(b"FFILES F bis 31 /\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"DFILES D 0400000000000001 /\n")
                assert wire.readline().startswith(b"ERR ")
                for gone in (b"HROOT\n", b"HFILES H bis 31 /\n", b"READ H bis 31 hen-root.txt 0 32\n",
                             b"OSVC spl:fs\n"):
                    sock.sendall(gone)
                    assert wire.readline().startswith(b"ERR "), gone
                sock.sendall(("NEXTLOAD " + hashlib.sha256(codefs_bytes).hexdigest() + "\n").encode())
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"CAPS\n")
                capabilities = []
                while True:
                    line = wire.readline().decode().strip()
                    if line == "END": break
                    capabilities.append(line)
                assert "CAP FS_HEAP_READ" in capabilities
                assert "CAP INSTANCE" in capabilities
                assert "CAP DATA_FS_READ" in capabilities
                assert "CAP APP_MEM_READ" in capabilities
                assert "CAP PROCESS_QUERY" in capabilities
                assert "CAP LDR_PM" in capabilities
                assert "CAP NAND_READ" in capabilities
                sock.sendall(b"AUTH wrong\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"AUTH 00000000000000000000000000000000\n")
                assert wire.readline() == b"AUTH OK\n"
                # p5 wire: PROBES lists SVC + CALX; argument classes are rejected; framing is header, raw
                # hex (0x40), then '\n' + buffer hex when a buffer was requested.
                sock.sendall(b"PROBES\n")
                assert wire.readline() == (b"PROBES DID DIDW DIDPOKE DIDPROG DIDREAD DIDPROGREAD DIDPULL "
                                           b"ROPATCH RUNPATCH ROP4 ROP16 RUN16 FSQ FSDATA ARMRETAIN DISARM "
                                           b"STUBS STUBSTATE ARMINTERPOSE INTERPOSESTATE DISARMINTERPOSE "
                                           b"NCMMETA NCMDATA NCMSTOR NCMREAD SAVES SFILES SFILES2 SFILES3 "
                                           b"MOUNTM2 WRITE-S CREATE-S DELETE-S STAGE0 PORTAL USB USBCHAIN "
                                           b"POISON POISONF IPC IPCB RAWIPC READ-S HASH-S FFILES READ-F HASH-F "
                                           b"DFILES READ-D HASH-D SVC SETS PLV CAL CALX SPLX OVR HEN HSVC "
                                           b"PMD PMI PMA RMI APROC AMAP AREAD ACLOSE LPI LPIN LPUNPIN LPC LPCLOSE\n")
                assert wire.readline() == b"END\n"
                sock.sendall(b"SVCS\n")
                assert wire.readline().startswith(b"ERR ")
                for bad in (b"SVC spl;rm\n", b"SVC spl: extra\n", b"SVC\n",
                           b"SVC 012345678901234567890123456789012\n"):
                    sock.sendall(bad)
                    assert wire.readline().startswith(b"ERR "), bad
                sock.sendall(b"SVC spl:\n")
                assert wire.readline() == b"SVC spl: 00000000\n"
                assert wire.readline() == b"END\n"
                for bad in (b"CALX 120 0 0\n", b"CALX 48 0 4\n", b"CALX 48 16385 0\n", b"CALX 48 0\n",
                            b"CALX 48 16 4\n", b"CALX 48 16 0 extra\n"):
                    sock.sendall(bad)
                    assert wire.readline().startswith(b"ERR "), bad
                sock.sendall(b"CALX 48 0 0\n")
                assert wire.readline() == b"CALX 48 0 0 00000000 5784487263\n"
                assert wire.readline() == (b"0102030405060708" + b"00" * 0x38 + b"\n")
                assert wire.readline() == b"END\n"
                sock.sendall(b"CALX 49 16 3\n")
                assert wire.readline() == b"CALX 49 16 3 00000000 5784487263\n"
                assert wire.readline() == (b"0102030405060708" + b"00" * 0x38 + b"\n")
                assert wire.readline() == bytes(range(16)).hex().encode() + b"\n"
                assert wire.readline() == b"END\n"
                # p7 wire: SPLX <which> <cmd> <raw-hex|-> <raw-out-len> [<inbuf-hex|-> [<outbuf-len>]].
                # Missing, non-numeric, out-of-range, odd-length and trailing-token requests are rejected
                # before any backend call. (The longest legal line, a full-size SPLX, is 763 chars.)
                for bad in (b"SPLX\n", b"SPLX 0\n", b"SPLX 0 3000\n", b"SPLX 0 3000 -\n", b"SPLX 56 3000 - 0\n",
                            b"SPLX 0 3000 - 513\n", b"SPLX 0 3000 abc - 0\n", b"SPLX 0 3000 - 0 ff\n",
                            b"SPLX 0 3000 - 0 - 8193\n", b"SPLX 0 3000 - 0 - 16 extra\n", b"SPLX 0 65536 - 0\n",
                            b"SPLX 0 3000 - 0 - " + b"aa" * 305 + b" 16\n", b"SPLX 0 3000 " + b"aa" * 65 + b" 0\n"):
                    sock.sendall(bad)
                    assert wire.readline().startswith(b"ERR "), bad
                sock.sendall(b"SPLX 0 3000 aabbcc 16 aabbcc 0\n")
                assert wire.readline() == b"SPLX 0 3000 00000000 16 0\n"
                assert wire.readline() == (b"aabbcc" * 6)[:32] + b"\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"SPLX 1 5000 " + b"0102" * 16 + b" 64\n")
                assert wire.readline() == b"SPLX 1 5000 00000000 64 0\n"
                assert wire.readline() == (b"0102" * 16) * 2 + b"\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"SPLX 2 5 - 0 - 8\n")
                assert wire.readline() == b"SPLX 2 5 00000000 0 8\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == bytes(range(8)).hex().encode() + b"\n"
                assert wire.readline() == b"END\n"
                # p8 wire: optional <in-mode> <out-mode> after the two buffer tokens; out of range or a lone
                # mode token is rejected.
                for bad in (b"SPLX 8 7 - 0 - 16 0 5\n", b"SPLX 4 7 - 0 - 16 4 0\n", b"SPLX 4 7 - 0 - 16 1\n",
                            b"SPLX 56 7 - 0\n", b"SPLX 4 7 - 0 - 16 1 3 x\n", b"SPLX 4 7 - 0 - 8 0 0 32\n",
                            b"SPLX 4 7 - 0 - 8 0 0 48\n"):
                    sock.sendall(bad)
                    assert wire.readline().startswith(b"ERR "), bad
                sock.sendall(b"SPLX 8 65535 - 0 - 16 1 3\n")
                assert wire.readline() == b"SPLX 8 65535 00000000 1 19\n"
                assert wire.readline() == b"00\n"
                assert wire.readline() == bytes(range(19)).hex().encode() + b"\n"
                assert wire.readline() == b"END\n"
                # p9 wire: an optional <flags> token after the two modes; out of range or non-numeric is
                # rejected before any backend call; the double reports a nonzero value on a third line.
                for bad in (b"SPLX 4 7 - 0 - 16 1 3 32\n", b"SPLX 4 7 - 0 - 16 1 3 -1\n",
                            b"SPLX 4 7 - 0 - 16 1 3 x\n"):
                    sock.sendall(bad)
                    assert wire.readline().startswith(b"ERR "), bad
                sock.sendall(b"SPLX 55 7 - 0\n")
                assert wire.readline() == b"SPLX 55 7 00000000 0 0\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"SPLX 4 7 - 0 - 8 0 0 9\n")
                assert wire.readline() == b"SPLX 4 7 00000000 0 8\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == bytes(range(8)).hex().encode() + b"\n"
                assert wire.readline() == b"FLAGS 9\n"
                assert wire.readline() == b"END\n"
                # p11: flag 16 = open the session with the TIPC request form; reported like the others.
                sock.sendall(b"SPLX 50 7 - 0 - 8 0 0 24\n")
                assert wire.readline() == b"SPLX 50 7 00000000 0 8\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == bytes(range(8)).hex().encode() + b"\n"
                assert wire.readline() == b"FLAGS 24\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"SPLX 50 7 - 0 - 8 0 0 16\n")
                assert wire.readline() == b"SPLX 50 7 00000000 0 8\n"
                assert wire.readline() == b"\n"
                assert wire.readline() == bytes(range(8)).hex().encode() + b"\n"
                assert wire.readline() == b"FLAGS 16\n"
                assert wire.readline() == b"END\n"
                # p9: the local override table (no IPC), HEN's status blocks, and ONE gated name through
                # HEN's SM proxy. Names longer than 8 characters are rejected: the runtime would send a
                # truncated name.
                sock.sendall(b"OVR\n")
                assert wire.readline() == b"OVR 5 fsp-ldr 000000b1\n"
                assert wire.readline() == b"OVR COUNT 1 OF 329\n"
                assert wire.readline() == b"END\n"
                sock.sendall(b"HEN\n")
                assert wire.readline() == b"HEN STATUS 00000000 210 14 00000000\n"
                assert wire.readline() == b"HEN LAYEREDFS 00000000 9 00000000 0000000000000000\n"
                assert wire.readline() == b"HEN LAUNCH 00000000 00000000 00000000 211 01004d300c5ae001 3 3 0 00000000 0 0 205\n"
                assert wire.readline() == b"HEN PLUGINS 00000000 1\n"
                assert wire.readline() == b"HEN PLUGIN 0 00000000 remote-ops\n"
                assert wire.readline() == b"END\n"
                # p10: the answer line names the request form (default cmif, or tipc)
                for req, want in ((b"HSVC spl:fs\n", b"HSVC spl:fs cmif 00000000\n"),
                                  (b"HSVC spl:fs cmif\n", b"HSVC spl:fs cmif 00000000\n"),
                                  (b"HSVC spl:fs tipc\n", b"HSVC spl:fs tipc 00000000\n"),
                                  (b"HSVC pm:shell tipc\n", b"HSVC pm:shell tipc 00000000\n")):
                    sock.sendall(req)
                    assert wire.readline() == want, req
                    assert wire.readline() == b"END\n", req
                for bad in (b"HSVC\n", b"HSVC friends:u\n", b"HSVC spl:fs extra\n", b"HSVC spl:fs spl:fs\n",
                            b"HSVC spl:fs bogus\n", b"HSVC spl:fs tipc tipc\n",
                            b"OSVC spl:fs\n",
                            b"SVC friends:u\n", b"SVC spl:fs tipc\n", b"OVR x\n", b"HEN x\n", b"HROOT x\n"):
                    sock.sendall(bad)
                    assert wire.readline().startswith(b"ERR "), bad
                # p17: names the p16 rule refused now list percent-encoded and read back through the same form.
                sock.sendall(b"FFILES F bis 31 /\n")
                assert wire.readline() == b"FILE /own-bis.txt 32\n"
                assert wire.readline() == b"FILE /big.bin 104869945\n"
                assert wire.readline() == b"FILE /with%20space.bin 40\n"
                assert wire.readline() == b"FILE /na%c3%afve%20dir/%c3%bcn%c3%afcode.bin 64\n"
                assert wire.readline() == b"FILE /100%25.bin 17\n"
                assert wire.readline() == b"END\n"
                space_bytes = bytes((i * 11 + 7) & 0xff for i in range(40))
                utf8_bytes = bytes((i * 13 + 5) & 0xff for i in range(64))
                percent_bytes = bytes((i * 17 + 3) & 0xff for i in range(17))
                sock.sendall(b"READ F bis 31 /with%20space.bin 0 40\n")
                assert wire.readline() == b"OK 0 40 40\n"
                assert wire.read(40) == space_bytes
                assert wire.readline() == f"SHA256 {hashlib.sha256(space_bytes).hexdigest()}\n".encode()
                sock.sendall(b"HASH F bis 31 /na%C3%AFve%20dir/%C3%BCn%C3%AFcode.bin 8 16\n")
                assert wire.readline() == b"OK 8 16 64\n"
                assert wire.readline() == f"SHA256 {hashlib.sha256(utf8_bytes[8:24]).hexdigest()}\n".encode()
                # either hex case names the same bytes; a name holding '%' travels as %25
                sock.sendall(b"HASH F bis 31 /na%c3%afve%20dir/%c3%bcn%c3%afcode.bin 8 16\n")
                assert wire.readline() == b"OK 8 16 64\n"
                assert wire.readline() == f"SHA256 {hashlib.sha256(utf8_bytes[8:24]).hexdigest()}\n".encode()
                sock.sendall(b"READ F bis 31 /100%25.bin 16 1\n")
                assert wire.readline() == b"OK 16 1 17\n"
                assert wire.read(1) == percent_bytes[16:]
                assert wire.readline() == f"SHA256 {hashlib.sha256(percent_bytes[16:]).hexdigest()}\n".encode()
                # the S selector shares the form
                sock.sendall(b"READ S 8000000000000003 0 0 /with%20space.bin 0 40\n")
                assert wire.readline() == b"OK 0 40 40\n"
                assert wire.read(40) == space_bytes
                assert wire.readline() == f"SHA256 {hashlib.sha256(space_bytes).hexdigest()}\n".encode()
                # what the decoded path may not be: the parent directory, a NUL, a broken escape, a raw space
                for bad in (b"READ F bis 31 /with space.bin 0 1\n", b"READ F bis 31 /..%2f..%2fx 0 1\n",
                            b"READ F bis 31 /%2e%2e/x 0 1\n", b"READ F bis 31 /%2E%2E 0 1\n",
                            b"READ F bis 31 /%00 0 1\n", b"READ F bis 31 /%zz 0 1\n", b"READ F bis 31 /%2 0 1\n",
                            b"READ F bis 31 /%c3 0 1\n", b"READ F bis 31 /a/ 0 1\n", b"READ F bis 31 /a//b 0 1\n"):
                    sock.sendall(bad)
                    reply = wire.readline()
                    assert reply.startswith(b"ERR "), (bad, reply)
                # p17 double: the info reader's row for the save puller
                sock.sendall(b"SAVES 0\n")
                assert wire.readline() == b"SAVE 8000000000000003 0 0 " + b"00" * 16 + b" 8000000000000003 0400000000000001 442368 0 0\n"
                assert wire.readline() == b"END\n"
                # p17: the process queries, RO's application memory and ldr:pm, on the double's fixed shapes
                def line_is(expected):
                    got = wire.readline()
                    assert got == expected, (expected, got)

                sock.sendall(b"PMD 04004d300c5ae001\n")
                line_is(b"PMD 04004d300c5ae001 00000000 00000000000000d3\n")
                line_is(b"END\n")
                sock.sendall(b"PMI 211\n")
                line_is(b"PMI 00000000000000d3 00000000 04004d300c5ae001\n")
                line_is(b"END\n")
                sock.sendall(b"PMA\n")
                line_is(b"PMA 0000000000000000 00000000 00000000000000d3\n")
                line_is(b"END\n")
                sock.sendall(b"RMI 211\n")
                line_is(b"RMI 211 00000000 2\n")
                line_is(b"MODULE 0 00112233445566778899aabbccddeeff00112233 4096 8192\n")
                line_is(b"MODULE 1 ffeeddccbbaa99887766554433221100ffeeddccbbaa 24576 4096\n")
                line_is(b"END\n")
                for bad in (b"PMD\n", b"PMD 04004d300c5ae00\n", b"PMD 211\n", b"PMD 04004d300c5ae001 x\n",
                            b"PMI xyz\n", b"PMI 0\n", b"PMA 1\n", b"RMI 0\n", b"RMI 4294967296\n", b"APROC\n",
                            b"APROC 4294967296\n", b"AMAP\n", b"AREAD 28672\n", b"AREAD 28672 0\n",
                            b"AREAD 28672 65537\n", b"AREAD 28672 16 x\n", b"ACLOSE x\n", b"LPI\n",
                            b"LPI 0400000000001000\n", b"LPI 0400000000001000 7\n", b"LPI 0400000000001000 3 both\n",
                            b"LPI 0400000000001000 3 hen x\n", b"LPIN\n", b"LPIN 0400000000001000 8\n", b"LPC\n",
                            b"LPC xyz\n", b"LPC 65536\n", b"LPUNPIN x\n", b"LPCLOSE x\n", b"SPLX 60 4 - 8\n"):
                    sock.sendall(bad)
                    reply = wire.readline()
                    assert reply.startswith(b"ERR "), (bad, reply)
                sock.sendall(b"APROC 211\n")
                line_is(b"APROC 211 00000000 000001f0 211 04004d300c5ae001 00000000 00000000\n")
                line_is(b"END\n")
                sock.sendall(b"AMAP 28672\n")
                line_is(b"AMAP 28672 4096 3 5 0\n")
                app_bytes = bytes((0x7000 + i + 0x33) & 0xff for i in range(16))
                sock.sendall(b"AREAD 28672 16\n")
                assert wire.readline() == b"OK 28672 16\n"
                assert wire.read(16) == app_bytes
                assert wire.readline() == f"SHA256 {hashlib.sha256(app_bytes).hexdigest()}\n".encode()
                sock.sendall(b"AREAD 32760 16\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"AREAD 32768 16\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"ACLOSE\n")
                line_is(b"ACLOSE 00000000\n")
                line_is(b"END\n")
                sock.sendall(b"AMAP 28672\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"ACLOSE\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"APROC 210\n")
                line_is(b"APROC 210 0000abcd 00000000 0 04004d300c5ae001 00000000 00000000\n")
                line_is(b"END\n")
                sock.sendall(b"AMAP 28672\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"LPI 0400000000001000 3\n")
                line_is(b"LPI 0400000000001000 3 00000000 44 0 1 983040 0400000000001000 3 3 0 0\n")
                for k in range(8):
                    got = wire.readline().decode()
                    assert got.startswith("LPIAC %d " % k), got
                    body = got.split()[2]
                    assert len(body) == 2 * min(128, 0x3E0 - 128 * k), got
                    assert body == "".join("%02x" % (((128 * k + i) * 7 + 1) & 0xff) for i in range(min(128, 0x3E0 - 128 * k))), got
                line_is(b"END\n")
                sock.sendall(b"LPI 0400000000001000 3 hen\n")
                line_is(b"LPI 0400000000001000 3 00000000 44 0 1 983040 0400000000001000 3 3 0 0\n")
                for k in range(8):
                    wire.readline()
                line_is(b"END\n")
                sock.sendall(b"LPIN 0400000000001000 3\n")
                line_is(b"LPIN 0400000000001000 3 00000000 000000000000002a\n")
                line_is(b"END\n")
                sock.sendall(b"LPC 0 hen\n")            # not armed: refused before any Loader request
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"LPC 0 own\n")
                line_is(b"LPC 000000000000002a 0 00000000 000002b0 260 0400000000010000 00000000 00000000\n")
                line_is(b"END\n")
                sock.sendall(b"LPUNPIN\n")
                line_is(b"LPUNPIN 000000000000002a 00000000\n")
                line_is(b"END\n")
                sock.sendall(b"LPCLOSE\n")
                line_is(b"LPCLOSE 0\n")
                line_is(b"END\n")
                sock.sendall(b"FMAP 32768\n")
                line_is(b"MAP 32768 4096 8 5 0\n")
                sock.sendall(b"FREAD 32768 16\n")
                assert wire.readline() == b"OK 32768 16\n"
                module_bytes = wire.read(16)
                assert module_bytes == bytes((0x8000 + i + 0x11) & 0xff for i in range(16))
                assert wire.readline() == f"SHA256 {hashlib.sha256(module_bytes).hexdigest()}\n".encode()
                # ldr:pm is the one name past the own-identity boundary that SPLX takes without the HEN flag
                sock.sendall(b"SPLX 59 4 - 8\n")
                line_is(b"SPLX 59 4 00000000 8 0\n")
                line_is(b"00" * 8 + b"\n")
                line_is(b"\n")
                line_is(b"END\n")
                sock.sendall(b"SPLX 56 4 - 8\n")
                assert wire.readline().startswith(b"ERR ")
                # p16: the own session only. "F bis 31" lists two pseudo files of a partition filesystem and
                # "D <program id>" those of a title's data filesystem; READ/HASH need no token, like the other
                # kinds. The second pseudo file is larger than p15's 64 MiB cap: p16 serves it whole.
                sock.sendall(b"FFILES F bis 31 /\n")
                assert wire.readline() == b"FILE /own-bis.txt 32\n"
                assert wire.readline() == b"FILE /big.bin 104869945\n"
                for extra in (b"FILE /with%20space.bin 40\n", b"FILE /na%c3%afve%20dir/%c3%bcn%c3%afcode.bin 64\n",
                              b"FILE /100%25.bin 17\n"):   # p17's three names follow
                    assert wire.readline() == extra
                assert wire.readline() == b"END\n"
                own_bytes = bytes((i * 7 + 3) & 0xff for i in range(32))

                def big_hash(start, count):
                    # byte at offset o is (o + 0x5a) & 0xff: a rotated repetition of 00..ff
                    at = (start + 0x5a) % 256
                    block = bytes(range(256)) * (count // 256 + 2)
                    return hashlib.sha256(block[at:at + count]).hexdigest()

                sock.sendall(b"READ F bis 31 /own-bis.txt 0 32\n")
                assert wire.readline() == b"OK 0 32 32\n"
                assert wire.read(32) == own_bytes
                assert wire.readline() == f"SHA256 {hashlib.sha256(own_bytes).hexdigest()}\n".encode()
                # past the old cap: a 1 MiB hash at offset 70 MiB, the tail, and the 16 MiB range ceiling
                sock.sendall(b"HASH F bis 31 /big.bin 73400320 1048576\n")
                assert wire.readline() == b"OK 73400320 1048576 104869945\n"
                assert wire.readline() == f"SHA256 {big_hash(73400320, 1048576)}\n".encode()
                sock.sendall(b"READ F bis 31 /big.bin 104857600 65536\n")
                assert wire.readline() == b"OK 104857600 12345 104869945\n"
                assert wire.read(12345) == (bytes(range(256)) * 64)[(104857600 + 0x5a) % 256:][:12345]
                assert wire.readline() == f"SHA256 {big_hash(104857600, 12345)}\n".encode()
                sock.sendall(b"HASH F bis 31 /big.bin 0 33554432\n")
                assert wire.readline() == b"OK 0 16777216 104869945\n"
                assert wire.readline() == f"SHA256 {big_hash(0, 16777216)}\n".encode()
                sock.sendall(b"HASH F bis 31 /big.bin 104869945 1\n")
                assert wire.readline().startswith(b"ERR ")
                # the data filesystem of an allow-listed title; another title or a bad form is refused
                sock.sendall(b"DFILES D 0400000000000001 /\n")
                assert wire.readline() == b"FILE /own-bis.txt 32\n"
                assert wire.readline() == b"FILE /big.bin 104869945\n"
                for extra in (b"FILE /with%20space.bin 40\n", b"FILE /na%c3%afve%20dir/%c3%bcn%c3%afcode.bin 64\n",
                              b"FILE /100%25.bin 17\n"):   # p17's three names follow
                    assert wire.readline() == extra
                assert wire.readline() == b"END\n"
                sock.sendall(b"READ D 0400000000000001 own-bis.txt 0 32\n")
                assert wire.readline() == b"OK 0 32 32\n"
                assert wire.read(32) == own_bytes
                assert wire.readline() == f"SHA256 {hashlib.sha256(own_bytes).hexdigest()}\n".encode()
                for bad in (b"DFILES\n", b"DFILES D\n", b"DFILES D 0400000000000001\n",
                            b"DFILES D 0400000000000001 /x\n", b"DFILES D 0500000000000001 /\n",
                            b"DFILES D 040000000000000 /\n", b"DFILES D 0400000000000001 / extra\n",
                            b"DFILES F bis 31 /\n", b"READ D 0500000000000001 own-bis.txt 0 32\n",
                            b"READ D 0400000000000001 other.bin 0 32\n", b"READ D 0400000000000001 own-bis.txt 33 1\n",
                            b"READ D 040000000000000Z own-bis.txt 0 32\n"):
                    sock.sendall(bad)
                    reply = wire.readline()
                    assert reply.startswith(b"ERR "), (bad, reply)
                # a refused open leaves nothing open: the next valid request is served normally
                sock.sendall(b"HASH D 0400000000000001 /own-bis.txt 0 32\n")
                assert wire.readline() == b"OK 0 32 32\n"
                assert wire.readline() == f"SHA256 {hashlib.sha256(own_bytes).hexdigest()}\n".encode()
                # the partition selector: kind, id class, path class, trailing text
                for bad in (b"FFILES\n", b"FFILES F\n", b"FFILES F bis 64 /\n", b"FFILES F sys 8000000000000040 /\n",
                            b"FFILES F bis 31 /x\n", b"FFILES H bis 31 /\n", b"FFILES F bis 31 / extra\n",
                            b"READ F sys 8000000000000040 own-bis.txt 0 32\n", b"READ F bis 31 other.txt 0 32\n",
                            b"READ F bis 64 /own-bis.txt 0 32\n", b"READ H bis 31 /own-bis.txt 0 32\n",
                            b"READ F bis 1f /own-bis.txt 0 32\n"):
                    sock.sendall(bad)
                    reply = wire.readline()
                    assert reply.startswith(b"ERR "), (bad, reply)
                sock.sendall(b"HASH F bis 31 /own-bis.txt 0 32\n")
                assert wire.readline() == b"OK 0 32 32\n"
                assert wire.readline() == f"SHA256 {hashlib.sha256(own_bytes).hexdigest()}\n".encode()
                sock.sendall(b"FMAP 4096\n")
                assert wire.readline() == b"MAP 4096 4096 3 5 0\n"
                sock.sendall(b"FMAP 8192\n")
                assert wire.readline() == b"MAP 8192 4096 4 1 16\n"
                sock.sendall(b"FREAD 4096 16\n")
                assert wire.readline() == b"OK 4096 16\n"
                fs_bytes = wire.read(16)
                assert fs_bytes == bytes(range(16))
                assert wire.readline() == (
                    f"SHA256 {hashlib.sha256(fs_bytes).hexdigest()}\n".encode())
                sock.sendall(b"FREAD 8192 16\n")
                # p12: the permission-locked region (attribute 16, readable) is served; attribute 1 is not
                assert wire.readline() == b"OK 8192 16\n"
                locked_bytes = wire.read(16)
                assert locked_bytes == bytes(range(16))
                assert wire.readline() == (
                    f"SHA256 {hashlib.sha256(locked_bytes).hexdigest()}\n".encode())
                sock.sendall(b"FREAD 20480 16\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"FREAD 4096 65537\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"HREAD 12288 16\n")
                assert wire.readline() == b"OK 12288 16\n"
                heap_bytes = wire.read(16)
                assert heap_bytes == bytes(range(0x5a, 0x6a))
                assert wire.readline() == (
                    f"SHA256 {hashlib.sha256(heap_bytes).hexdigest()}\n".encode())
                sock.sendall(b"HREAD 8192 16\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(b"NEXTLOAD 0000000000000000000000000000000000000000000000000000000000000000\n")
                assert wire.readline().startswith(b"ERR ")
                sock.sendall(("NEXTLOAD " + hashlib.sha256(codefs_bytes).hexdigest() + "\n").encode())
                assert wire.readline() == b"NEXTLOAD READY\n"
                wire.close()
            fs_token = work / "fs-token"
            fs_token.write_text("00000000000000000000000000000000\n")
            fs_capture = work / "fs-capture"
            fs_command = ["python3", str(BASE / "fs_memory_pull.py"),
                          "--host", "127.0.0.1", "--port", str(research_port),
                          "--token-file", str(fs_token), "--out", str(fs_capture)]
            fs_result = subprocess.run(fs_command, capture_output=True,
                                       text=True, timeout=30)
            assert fs_result.returncode == 0, fs_result.stderr
            assert (fs_capture / "region-00-0000000000001000.bin").read_bytes() == \
                   bytes(range(256)) * 16
            assert (fs_capture / "region-01-0000000000002000.bin").read_bytes() == \
                bytes(range(256)) * 16
            assert "5000" in (fs_capture / "excluded.tsv").read_text()
            assert "2000" not in (fs_capture / "excluded.tsv").read_text()
            verified = subprocess.run(["python3", str(BASE.parent /
                "future-fs-reader/verify_capture.py"), str(fs_capture)],
                capture_output=True, text=True, timeout=15)
            assert verified.returncode == 0, verified.stderr
            heap_capture = work / "heap-capture"
            heap_result = subprocess.run(["python3", str(BASE / "fs_heap_pull.py"),
                "--host", "127.0.0.1", "--port", str(research_port),
                "--token-file", str(fs_token), "--out", str(heap_capture)],
                capture_output=True, text=True, timeout=30)
            assert heap_result.returncode == 0, heap_result.stderr
            assert (heap_capture / "heap-00-0000000000003000.bin").read_bytes() == \
                   bytes((i + 0x5a) & 255 for i in range(4096))
            assert "4000" in (heap_capture / "heap-excluded.tsv").read_text()
            heap_verify = subprocess.run(["python3", str(BASE / "verify_heap_capture.py"),
                str(heap_capture)], capture_output=True, text=True, timeout=15)
            assert heap_verify.returncode == 0, heap_verify.stderr
            pull_root = work / "research-pull"
            title_dir = pull_root / f"{first_id}-s3"
            title_dir.mkdir(parents=True)
            (title_dir / "main.partial").write_bytes(codefs_bytes[:1234567])
            base = ["python3", str(BASE / "research_pull.py"), "--host", "127.0.0.1",
                    "--port", str(research_port)]
            pulled = subprocess.run(base + ["pull-codefs", "--out", str(pull_root),
                                            "--title", first_id, "--storage", "3", "--resume"],
                                    capture_output=True, text=True, timeout=90)
            assert pulled.returncode == 0, pulled.stderr
            assert (title_dir / "main").read_bytes() == codefs_bytes
            marker = json.loads((title_dir / "_complete.json").read_text())
            assert marker["files"]["code-info.bin"]["size"] == 420
            assert marker["files"]["main"]["size"] == len(codefs_bytes)
            again = subprocess.run(base + ["pull-codefs", "--out", str(pull_root),
                                           "--title", first_id, "--storage", "3", "--resume"],
                                   capture_output=True, text=True, timeout=90)
            assert again.returncode == 0, again.stderr
            bcat = subprocess.run(base + ["pull-bcat", "--out", str(pull_root)],
                                  capture_output=True, text=True, timeout=90)
            assert bcat.returncode == 0, bcat.stderr
            assert (pull_root / "bcat" / "policy.bin").read_bytes() == sd_bytes
            assert (pull_root / "bcat" / "@save-info").stat().st_size == 96
            assert (pull_root / "bcat" / "_complete.json").exists()
            unavailable = subprocess.run(base + ["pull-codefs", "--out", str(pull_root),
                                                  "--title", "0100cd801ce5e000", "--storage", "2"],
                                         capture_output=True, text=True, timeout=20)
            assert unavailable.returncode != 0
            assert not (pull_root / "0100cd801ce5e000-s2" / "_complete.json").exists()
            print("PASS: simultaneous NAND READ, FTP RETR and CodeFS READ; SHA256 and resume")
            print("PASS: 90-title CodeFS inventory, 20 MiB two-range stream, code-info hash, BCAT and NS state boundaries")
            print("PASS: direct CodeFS/BCAT pull, >16 MiB resume, on-disk hashes, per-title completeness markers")
            print("PASS: FTP write commands and traversal/symlink rejected; fixture bytes unchanged")
            print("PASS: p17 percent-encoded paths list and read back, decoded parent/NUL/broken escapes refused; PMD/PMI/PMA/RMI/APROC/AMAP/AREAD/ACLOSE/LPI/LPIN/LPC/LPUNPIN/LPCLOSE framing, LPC unarmed refused, SPLX ldr:pm")
            print(f"HOST_FIXTURE_BYTES: NAND={len(nand_bytes)} SD={len(sd_bytes)}")
        finally:
            server.terminate()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=3)


if __name__ == "__main__":
    run()
