# Integrated read-only research service: offline prototype

## FS Remote update — 2 December 2026

The new `FSRemote.nro` is a distinct hbmenu entry titled **NS2 FS Remote
0.3**. It retains the NAND read, SD read-only FTP, CodeFS, BCAT and NS state
services. On research port 28901 it adds an authenticated `CAPS`, `FMAP`,
`FREAD` and `HREAD` interface. FS commands require a private 128-bit token;
that token is compiled into the NRO and must not enter a public source archive
or log. This repository therefore ships no token: copy
`source/fs_probe_auth_private.h.example` to `source/fs_probe_auth_private.h`
and set your own before building. Generic file and NAND services remain
unauthenticated on the trusted LAN.

`FMAP <decimal address>` queries one FS memory region after kaiHEN protocol
14 returns a copied FS process handle and the program ID is checked.
`FREAD` is capped at 64 KiB per request and rechecks the region as CodeStatic
or CodeMutable with zero attributes before calling RO's checked code reader.
`HREAD` is also capped at 64 KiB and requires Heap, RW permission and zero
attributes before calling RO's checked heap reader. Each authenticated TCP
session is capped at 128 MiB of returned FS bytes. Both replies include a
SHA-256. No FS process-memory write, arbitrary service dispatch, patch, or
NAND write command is exposed.

`fs_memory_pull.py` maps and privately captures RO-admitted code regions;
`fs_heap_pull.py` separately captures only RO-admitted heap regions, with a
64 MiB host cap. Each host client validates every range hash and leaves a
partial file without a completion marker on failure. The host verifiers
rehash saved files and reconcile manifests against the full memory map.
`make test` passed the authenticated protocol, positive and denied code/heap
reads, synthetic capture, hash and exclusion paths, alongside the original
NAND/FTP/CodeFS tests. The 0.3 NRO is 424,133 bytes, SHA-256
`2abde2004f16ee956bc1f28ae2920b17d64ee9e41a5e5c8b79b90ad90cb31bec`.
It ran on the owner's 23.0.0 console under kaiHEN 20261201.1. `CAPS`
reported all eight expected capabilities and private authentication passed.
The checked heap path returned kernel `0xD401` on one 4 KiB page in each
of four map-eligible Heap regions; no heap bytes were captured. FS code
capture through the earlier 0.2 build remains verified. The bridge stayed
responsive after the refused reads.

The prior 0.2 app produced a live FS map of 127 regions and privately
captured 11 RO-admitted code regions (18,382,848 bytes); 14 code-typed
regions were excluded by RO attributes. The static code/rodata mapping is
2,785,280 contiguous bytes. This is a partial live FS process image, not a
complete KIP or a key dump. Its artifacts and Ghidra project are recorded
under the private NAS `console-fs/20261202-fsremote-capture-001/` and local
`FS-Live-2300-20261202` project.

**Status, 1 December 2026:** The owner ran an earlier build on the current 23.0.0 boot: services started, NAND `PING` worked and research `STATE` returned firmware 23.0.0, NS state 1 and NS-save `TargetLocked`. FTP accepted TCP but closed before greeting. The exact fault was the FTP worker receiving `running=true` while its checks required `!*stop`. The repaired NRO below cross-compiles and passes direct host FTP tests. It also requires a successful auto-sleep-disabled readback before starting services and restores/verifies the prior setting on stop or failure. **This corrected build has not been staged or run on the console.** This offline repair did not contact the console, NAS backup share or HEN files. The preinstalled ounce-devkit image on the build server was used for the cross-build. No reboot or Balatro launch test is part of this work.

## What the local sources establish

| Source | Reusable part | Boundary |
| --- | --- | --- |
| cheeky-nands v0.1 `c5e23ba` and HEAD `0f4e4cc` | `bis.c`, `net.c`, `nbe_fmt.c`, `net_pull.py`; BIS `GetSize`/`Read`, `PING`/`LIST`/`READ`/`HASH`, per-range SHA-256, client resume and verify | Its current UI serves one network reader in the main loop. The source did not change between v0.1 and HEAD; only README and screenshot changed. The NRO compiles `source/bis_read.c`, a network-only extraction, rather than the original SD dump/write routines. MIT, copyright ave. |
| OunceShell `b2655ca` | A pthread driven FTP event loop, passive data sockets, `REST`/`RETR` and SD listings | Its current ftpd accepts `STOR`, `DELE`, `MKD`, rename, etc., and calls its own `socketInitialize`/`socketExit`. It cannot be imported unchanged into a read-only service with one shared socket lifecycle. OunceShell is GPLv3; its separately attributed mtheall ftpd base is Unlicense. This prototype copies neither. |
| libounce `00c8347` | Switch 2 FS and BSD socket APIs; fsp-srv override handling | `fs.c` defaults to three cloned root sessions (`__nx_fs_num_sessions = 3`) and serializes acquisition. BIS `IStorage` and SD `IFile` reads dispatch through their own opened FS objects, so the root-session count alone does not set a throughput ceiling. This is an implementation detail, **not** measured simultaneous BIS and SD throughput or proof of an available fourth root session. libounce's license is ISC-style. |
| Local `readprobe`, `codefs-dump`, `bcat-save-capture` | Checked read-only save, CodeFS, directory, size and file-read paths; bounded names and files | The new `research_switch.c` adapts their CodeFS, BCAT and limited NS state/save reads into direct network responses, with no SD copy. The owner previously ran the broad CodeFS dumper: run-001 reports 90/90 titles complete, 193 files and 330,210,509 bytes. NS save open was live-blocked as `TargetLocked` (0x00000e02). PID/AVM/debug-flag portions of readprobe are not integrated. These local copies carry MIT notices. |

The current boot's prior readback measured firmware 23.0.0 and `ns:vm` state 1. The later installed CodeFS run-001 completed all 90 candidate titles. Against the prior catalog, 280 of 283 CodeFS files match exactly; the three differences are `sdb`'s `main`, `main.npdm` and `code-info.bin`. The FS server remains outside that installed CodeFS set. The transfer checked FTP sizes and host-side hashes, without an independent console-side hash per file. Earlier wired cheeky-nands pulls sustained about 22–26 MiB/s **with its own reader**. These observations do not measure this prototype or joint FTP/NAND load. Raw `UserDataRoot` is encrypted and changes while the console is running; a full-range hash at a later time is not an atomic snapshot guarantee. See `../CODEFS-RUN1-20261201.md` for the capture record.

## One-NRO architecture

```text
                         one NRO, one socket initialization
 UI / lifecycle ─────────┬── NAND worker: one client, BIS READ/HASH on port 28900
                         ├── SD FTP worker: read-only LIST/SIZE/REST/RETR on port 1337
                         │       (passive data sockets)
                         └── research worker: one client, CodeFS/BCAT/state on port 28901

 NAS or Mac initiates pulls; all output is written by the receiving side.
```

The NRO starts three workers after the user presses A. It first reads the applet's prior auto-sleep state, checks `appletSetAutoSleepDisabled(true)`, and reads it back with `appletIsAutoSleepDisabled`; services stay off unless the readback is true. B stops services; + exits. Stop/failure cleanup closes listeners, joins workers, releases FS and socket references, restores the prior auto-sleep state, and checks that restoration by readback. A failed restore remains visible and is retried on another stop/exit. `net_init()` initializes the socket driver once. The app takes a checked `fsInitialize()` reference before BIS scanning and BCAT/NS reads and releases it after workers join; libounce's runtime retains its own FS/SD reference. Each service admits one active client; another may wait in a small listener backlog. The FTP passive data connection must come from the same IPv4 peer as the control connection. All three services use cheeky-nands' nonblocking, polled `NetConn` transport with a 10-second idle limit; stopping during a stuck client may take that long. Workers do not call UI routines.

The NRO uses `fsOpenBisStorage`/`fsStorageGetSize`/`fsStorageRead` for NAND; `fsdevGetDeviceFileSystem("sdmc")`, `fsFsGetEntryType`, `fsFsOpenDirectory`/`fsDirRead`, `fsFsOpenFile(..., FsOpenMode_Read)`, `fsFileGetSize` and `fsFileRead` for SD. The FTP parser builds absolute FS paths in zeroed `FS_MAX_PATH` buffers, restricts them to 511 characters, and rejects `.`/`..` components, device prefixes, backslashes, control characters and unknown entry types. Its only accepted data commands are LIST/NLST/SIZE/REST/RETR; unknown commands, including writes and active-mode PORT, receive 502. This is a source-level read-only property: libounce's linked library still contains general write functions, but no application request handler calls them. Switch SD filesystems do not expose POSIX symlinks; a different filesystem backend would need its own no-follow check. The app does not mount NAND as an FTP filesystem. Existing `fsp-srv` and `fsp-ldr` overrides must keep their process identity; libounce explicitly avoids `SetCurrentProcess` on these clones. Treat FS/session failures as refusals and do not raise `__nx_fs_num_sessions` without a console check.

The NAS does **not** receive a push from the NRO. A receiver on the NAS, or the Mac writing to its mounted share, initiates TCP pulls and chooses final paths. `net_pull.py` still handles NAND. FTP `REST` resumes SD files; its ordinary `226` does not independently hash them. The new `research_pull.py` handles CodeFS/BCAT with 16 MiB maximum ranges, per-range console SHA-256, saved-prefix `HASH` checks, local readback checks and a per-title `_complete.json` marker only after every listed file completes. It writes directly to the chosen destination; no additional 330 MB SD copy is made. Pause is client disconnect plus a `.partial` file and offset, with no server-side transfer state. A changing remote file can fail resumed verification and must not be represented as an atomic snapshot.

### Research protocol and exact scope

On port 28901, `TARGETS` lists the fixed 90 installed-system title IDs from the prior catalog at storage 3, plus Balatro `0100CD801CE5E000` as **separate candidates** at GameCard 2, BuiltInUser 4 and SdCard 5. `CFILES <title> <storage>` opens that CodeFS through the existing `fsp-ldr` override with content attribute 1, enumerates root files and includes virtual `code-info.bin` (the exact 0x1a4-byte `FsCodeInfo` verification record). `READ C ...` and `HASH C ...` stream/hash named files or that record. A Balatro open may fail, and success at one storage does not prove that the installed update rather than the cartridge base was selected; compare its streamed bytes and verification record with the known base before making that claim. The NRO does not launch Balatro.

`BFILES` rechecks system-save ID `0x8000000000010005`, type/space and the expected 2,113,536-byte save size, then lists its files and virtual `/@save-info` record. `READ B ...`/`HASH B ...` open that save **read-only** and transfer a named file by range. `STATE` reads the firmware version, `ns:vm` getter 3100, and the NS system-save read-only open result. `READ N entry ...` attempts the NS save file if admitted; the prior live result was `TargetLocked`, which remains a valid explicit refusal. The service has no generic title, arbitrary filesystem, process-handle or process-memory endpoint.

All streamed files are capped at 64 MiB, all responses at 16 MiB per request. CodeFS listing is capped at 100 root files per title; BCAT listing is capped at 1,000 files, 512 entries per directory and depth 8, with 16 MiB per BCAT file. Paths must be bounded ASCII components without traversal. `ERR` replies show failure codes; an interrupted `OK` stream closes without a hash, so the receiver keeps it incomplete. These are source limits, not measured service capacity on 23.0.0.

Examples for a future authorized local receiver run, using an explicit console address and destination:

```text
python3 research_pull.py --host CONSOLE_IP targets
python3 research_pull.py --host CONSOLE_IP --port 28901 pull-codefs --all --out DESTINATION --resume
python3 research_pull.py --host CONSOLE_IP --port 28901 pull-bcat --out DESTINATION --resume
python3 research_pull.py --host CONSOLE_IP --port 28901 cfiles 0100CD801CE5E000 5
```

`--all` selects only the 90 system titles. `--include-balatro` separately tries its three storage candidates and leaves an unavailable one incomplete. The receiver's complete marker records each file's size and local SHA-256; it proves each transferred range matched the server's hash at transfer time, not that the whole system was frozen at one instant. The 90-title set excludes the boot-bundled FS server and any other firmware component outside installed CodeFS. Thus this app accelerates capture of the known installed CodeFS set and raw NAND but is not a complete decrypted firmware or live-memory dump.

Do not expose the unauthenticated BIS/FTP/research listeners beyond a trusted isolated network. The host harness binds only `127.0.0.1`; the NRO listeners bind all interfaces after A. The NRO's local on/off control, single-client workers, peer-matched FTP data sockets and timeouts are present, but it has no network authentication or source-IP allowlist. Add access control or a session secret and review device behavior before considering it ready for private NAND, CodeFS and save data. All three protocols are plaintext.

## Process memory boundary

The current kaiHEN 20261201 `ro:dmnt` route is limited to application/game process handles retained through RO. Its `application_memory.cpp` checks for application program IDs and permits mapping code/module regions; heap (`Normal`) does not have `CanMapProcess`. The current HEN homebrew interface does not expose its retained FS process handle. `pm:dmnt` PID lookup, CodeFS reads, and this integrated transport are therefore **not** live memory access to `ns`, Album, GSV, `fs`, or game heaps. No process-memory or debug-attach feature belongs in this NRO claim. A later HEN release's FS-handle route is a separate boot/change and separate verification gate.

## Phases and decision gates

1. **Host loop (implemented).** Compile loopback-only NAND/FTP/research services. Transfer NAND, FTP and CodeFS bytes concurrently; check a 20 MiB CodeFS file across the 16 MiB range cap; resume a saved prefix and verify each chunk and final file. Exercise CodeFS verification data, BCAT metadata and an explicit NS-save refusal.
2. **NRO adapter (offline build complete, hardware gate pending).** Cross-compile one libounce NRO with three workers and one socket lifecycle. The host uses fixture backends; the CodeFS/BCAT protocol parser and receiver are shared, while the actual Switch FS backend and FTP adapter have only been cross-compiled. No console staging or execution occurred.
3. **Future device gate only with separate authorization.** On the existing boot and network, start with `STATE`, one small known CodeFS file plus `code-info.bin`, one SD file and a bounded, non-sensitive BIS range. Capture FS result codes, UI responsiveness, session behavior, memory and sequential versus concurrent rates. Stop if a service starves, leaks sessions, or destabilizes FS/UI. Then try a complete title; only after that consider the 90-title receiver. No reboot or Balatro launch is needed for this read-only gate. Prior wired NAND 22–26 MiB/s and later separate OunceShell FTP Wi-Fi 6.5–7.0 MiB/s are **not** joint rates for this NRO.
4. **Additional research providers, if justified.** PID/AVM/debug-flag observations from readprobe, installed update selection and boot-bundled FS extraction remain separate. Any addition needs a bounded read-only service path and its own evidence gate. Do not infer arbitrary sysmodule memory access from CodeFS or PID results.

## Build and observed host checks

From this directory, `make test` builds `build/integrated-host` and runs `test_host.py`. The test creates temporary fake SD, NAND, CodeFS and BCAT data, starts three ephemeral loopback listeners, and removes the fixture afterward. No IP other than `127.0.0.1` is used.

Observed on this Mac: `cc -std=c11 -Wall -Wextra -Werror -O2` compiled; simultaneous NAND `READ` (8,388,608 bytes), FTP `RETR` (1,048,576 bytes) and bounded CodeFS `READ` succeeded. The 20 MiB CodeFS fixture streamed as 16 MiB plus 4 MiB, with per-range SHA-256. `research_pull.py` resumed a 1,234,567-byte prefix, verified its saved bytes against server HASH, checked new ranges and on-disk bytes, and wrote a per-title marker only after `main` and `code-info.bin` completed. A simulated unavailable Balatro GameCard open left no marker. BCAT direct pull and explicit NS `TargetLocked` behavior passed. NAND `net_pull.py` resume/full HASH, FTP `REST`, FTP write rejection and path escape checks also passed. A **separate host harness now compiles and runs the NRO's actual `ftp_sd.c`**, confirming its `220` greeting, listing, size, retrieve, REST and write rejection over `NetConn`. Before fixing the running-flag polarity, this same harness reproduced immediate EOF on connect. No corrected-build device rate or full 90-title transfer was measured.

`make -f Makefile.switch2` in ounce-devkit cross-builds `ns2-integrated-readonly.nro`. The **sleep-readback FTP repair build** is **415,941 bytes**, has an `NRO0` header and SHA-256 `8bc8bf2102273adaff19cb31878b3f2f5fd117801e279ce8a7f5b5e9841e9b3c`. The NRO uses a 4 MiB static NAND buffer, a 64 KiB SD FTP buffer and a 64 KiB research buffer. FTP paths are under 512 bytes, commands under 1024 bytes, listing cap 4096 entries and passive-connect wait 3 seconds. Its UI shows auto-sleep set/readback/restore results and bounded FTP diagnostics: accepted count, nonblocking flag, greeting send result/errno, first receive result/errno and stage. After a successful FTP login/quit, expected diagnostic values include accepted >=1, nonblocking=1, greeting rc=0 and first receive rc=1. The corrected artifact has not been run on 23.0.0, so FTP behavior, simultaneous throughput, auto-sleep behavior and long-transfer stability remain device gates.

The NRO includes bounded direct CodeFS and BCAT reads, plus firmware/NS-state and NS-save-open observations. It does not reproduce the separate probes' complete log files, PID list, AVM list or SD capture workflow. The completed 90/90 CodeFS run-001 remains the observed baseline. The **corrected build** is offline-only and has never been staged or run on the console. Process-memory inspection is absent and unsupported by this HEN route.

Vendor files under `vendor/cheeky/` and `net_pull.py` are copied from cheeky-nands HEAD and retain its MIT license in `vendor/cheeky/LICENSE`. `source/bis_read.c` is a read-only extraction of the same MIT source; `source/net.c` and `source/nbe_fmt.c` are exact copies. The fixed 90-title list comes from the local MIT CodeFS probe; its notice is `source/PROBE-LICENSE`. `research_switch.c` adapts the local probe logic. `server.c`, `host_research.c`, `research_protocol.c`, `research_pull.py` and tests are new workspace code. No OunceShell, ftpd, libounce or HEN source is included.

## p62 — RetainOnClose code patch and interposing stub

Build `FSRemote-v0.5.0-p62.nro` (`FSREMOTE 0.5.0-p62 <instance>`). Four new, independent commands on the
research port (token-gated like the other FS operations). They change FS code pages and FS writable memory
only; no save or data store is opened for write.

```
STUBS <name-hex>            install the p62 interposing stub + its state block
ARMRETAIN <pid> <site-hex>  arm one 16-byte RetainOnClose canary prologue at a code site
STUBSTATE                   report the state block, the stub readback and the arm
DISARM <site-hex>           restore the stored pre-image and confirm by readback
```

`ARMRETAIN` writes `bti c; movz w0,#0xC0DE; movk w0,#0xC0DE,lsl#16; ret` and reports `PRE`, `POST` and
`READBACK`. The store goes through RO `0x524F0018` with `OuncehenCodePatchFlag_RetainOnClose` (libounce
`ouncehenInstallFsStagingPatch`), and the RO session is closed before the reply, so the patch outlives this
NRO. `pid` must equal FS's pid (the only process this NRO holds a code handle for). The retained record
zeroes its owner, so `DISARM` tries RO `0x524F0019` first and, if that refuses, restores the pre-image with
an inverse retained compare-then-store; both paths end in a readback comparison and an explicit `path=`.
`FROM=ram|block` says where the pre-image came from (this NRO or the FS-resident state block).

`STUBS` derives FS's base from the `CodeStatic` region of size `0x24d000`, writes 24 words at
`text+0x24d000+0x900` (the p36 RX tail page; per-word retained compare-then-store, readback after each),
and writes the `0x80`-byte `RF62` state block at `data+0xa7b000+0x200` (the fixed p36 scratch page). The
stub reads that block, returns `0xC0DEC0DE` when armed, and `0` otherwise; `STUBSTATE` shows `armed`,
`hits`, the last `x0..x3` and the last returned value. The site → stub branch is deliberately not armed in
p62, so `hits` stays 0 until that separate change lands.

## p65 — the CodeFS interposer, site as a parameter, pass-through only

Build `FSRemote-v0.5.0-p65.nro` (`FSREMOTE 0.5.0-p65 <instance>`). Three commands:

```
ARMINTERPOSE <title-program-id-hex16> <site-module-offset-hex> [marker]
INTERPOSESTATE
DISARMINTERPOSE
```

`ARMINTERPOSE` writes one retained relative `B` at **base + site-offset**, where the offset is supplied in
the command (`0xf19dc` or `f19dc`; an optional `0x` prefix is accepted). p64 hardcoded
`text+0xf19dc` (`ldr x0,[x21]`, the instruction the code FS mount's `OpenFile` runs after its inner
`OpenFile` succeeds and before it compares the client path with `/main.npdm`); a genuine title launch
produced `hits=0`, so that site is not on the path that serves a title's code. p65 makes the site a
parameter so candidates can be tested without rebuilding.

Validation, in order (nothing is written on a refusal):

* the offset must be 4-byte aligned (`ARMINTERPOSE BADOFF ... reason=unalign`);
* `offset+4` must fit the `CodeStatic` region `rp_base` already resolves for FS, size `0x24d000`
  (`ARMINTERPOSE BADOFF ... reason=range`);
* the resolved VA must query as that same `CodeStatic` region (`ARMINTERPOSE NOTCODE ...`);
* the pre-image word must be readable and is printed (`SITEREAD` on failure, `PRE <word>` on success);
* a site holding a branch that is not ours is never overwritten (`SITEBUSY`);
* a fresh site must not be PC-relative (`SITEPCREL ... how=b/bl|b.cond|cbz/cbnz|tbz/tbnz|adr/adrp|ldr-literal`)
  and must not be a BTI pad (`SITEBTI`): the stub re-executes the instruction at a different address, so a
  relocated PC-relative form would compute a different address, and a patched BTI entry would no longer
  land on BTI. Everything else is position-independent with the full register file restored;
* a second site cannot be armed while another is armed (`SITEARMED`): disarm first. A block left
  disarmed by a different site is reusable.

The stub is 48 words (`0xC0`), placed in the first `0x1000` page of HEN's LayeredFS RX tail region at the
first 16-byte-aligned run of `0x100` zero bytes; both branch words are assembled from that address,
disassembled, stored with compare-then-store, and read back. The page is scanned from `+0x100` and never
past `+0x1000`, because the stub's `adrp x10,.` builds `page(PC)+0x82e400` and that is the state block
only while `page(PC) == module+0x24d000`. If no window exists the command refuses with
`ARMINTERPOSE NOWINDOW site=... siteoff=... region=... scanned=... floorreq=1000 floor=... lo=... hi=...
step=10 why=nofree100` and writes nothing.

The stub saves `x0-x11,x16,x17` and NZCV, increments the hit counter, restores every saved register and
flag, re-executes the overwritten instruction, and branches to `site+4`. No register, flag, stack pointer,
return value or served byte differs from the unpatched function; the only new effect is the counter. It
copies the client path into the `RF63` v5 state block at **`data+0xa7b400`** only when the site is the known
OpenFile site (`+0xf19dc` with pre-image `ldr x0,[x21]`): x21 is a path object there, and at any other site
the `[x21]` load and copy loop are NOPed so the stub never dereferences an unknown register. `PRE` is the
exact word read at arm time, used as the expected value of the compare-then-store and verified by readback.
`ARMINTERPOSE` prints `site`, `siteoff`, `pre`, `stub`, `stuboff`, `branch`, `disp`, `imm26`, `backbranch`,
`backdisp`, and an `INTERPOSESCAN` line with the region, floor and range examined.

`marker` is refused at every site (`ARMINTERPOSE NOMARKER site=... siteoff=... reason=noservedbytes`): a
code offset is not a byte-returning read, so there is no served byte whose address and effect can be
stated. The 0xA0 segment-hash experiment still needs a real `Read` hook; naming one requires evidence that
the chosen site returns bytes, not an assumption.

`INTERPOSESTATE` reports the remembered site offset (`siteoff=` plus `siteoffsrc=block|ram|default`) before
anything else, so after a relaunch it says which site is armed. It prints the base/site/stub VAs, stub and
site readbacks, the branch word with its displacement and imm26 and the address it decodes to, then
`armed`, `mode`, `hits`, the title program id, `x19/x20/x21`, and the last client path (printable and hex).

`DISARMINTERPOSE` acts on the remembered site offset (the v5 state block first, then this NRO's RAM copy,
then the historical `0xf19dc`) and refuses to guess: only the pre-image recorded for that site is restored,
and only over the exact branch the armed stub implies. It tries RO `0x524F0019` (`reserved=RetainOnClose`,
then `reserved=0`), then the inverse retained compare-then-store, and reports `path=unpatch|inverse|none`
with every result code and a readback. A block armed by p64 is still disarmable: its own record names the
window and branch, so the body's version does not block the restore. If no path works it says `live=0`
plainly. The stub is left in the tail page (unreachable once the branch is gone) so a later arm can reuse
it.

## p66 — capture the actual argument registers, two-sample ring

Build `FSRemote-v0.5.0-p66.nro` (`FSREMOTE 0.5.0-p66 <instance>`). Same three commands and the same
validation/refusal rules as p65. Two things change:

* **The stub records the argument registers, not the caller's saved ones.** At a function entry
  `x19/x20/x21` hold whatever the caller left there, so the p63–p65 `INTERPOSEARGS` line was never
  evidence. p66 captures `x0, x1, x2, x3, x4, x30 (LR)` out of the stub's own stack frame (never by
  dereferencing a register) and stores them, unchanged in the pass-through path.
* **A two-slot ring** (`slot = (hits-1) & 1`) keeps the last two invocations, so one boot that reaches
  the site twice yields two independent samples. Each slot also stores its 1-based hit ordinal, which is
  how `INTERPOSESTATE` tells a live sample from a stale one.

The v6 state block is still `data+0xa7b400`, `0x100` bytes (`RF63` magic, version 6). The slots are a
separate `0x80`-byte region at `data+0xa7b500` (block-relative `+0x100`), because one retained
compare-then-store is capped at 256 bytes. Per slot (`0x40` bytes):

```
+0x00 x0   +0x08 x1   +0x10 x2   +0x18 x3   +0x20 x4   +0x28 x30 (LR)
+0x30 hit ordinal (1-based, little-endian u32)   +0x34..+0x3F zero
slot 0 at data+0xa7b500, slot 1 at data+0xa7b540
```

`INTERPOSESTATE` now prints, after the legacy `INTERPOSEARGS` line:

```
ARGS2 x0=... x1=... x2=... x3=... x4=... lr=... hit=<n> slot=<0|1> valid=<0|1>
ARGS2PREV x0=... x1=... x2=... x3=... x4=... lr=... hit=<n> slot=<0|1> valid=<0|1>
```

`ARGS2` is the newest sample; `ARGS2PREV` is the one before it. `valid=0` means the slot's ordinal does
not match the hit count (stale, or fewer than two hits). A pre-v6 block prints
`ARGS2 absent version=<v> read=...`. Offline, the same six 64-bit words can be read from the two slot
addresses above without interpreting the header.

Pass-through is byte-exact and unchanged: the stub still saves/restores `x0-x11,x16,x17`, SP and NZCV,
re-executes the overwritten instruction and branches to `site+4`; the `[x21]` path load and copy loop are
still NOPed at every site except `+0xf19dc` with pre-image `ldr x0,[x21]`. The stub is now 60 words
(`0xF0`), still inside the `0x100` window, and its only writes are the header fields it already wrote
plus the two slot areas.

## p67 — one argument substituted in the hooked function

Build `FSRemote-v0.5.0-p67.nro` (`FSREMOTE 0.5.0-p67 <instance>`). Same three commands; the optional
third argument of `ARMINTERPOSE` selects the stub body:

```
ARMINTERPOSE <title-program-id-hex16> <site-module-offset-hex> [passthrough|substitute:<reg>:<value>]
INTERPOSESTATE
DISARMINTERPOSE
```

* **`passthrough`** (or the argument omitted) is p66 exactly: 60 words, and the assembled stub is
  byte-identical to p66 for every site offset, window offset and pre-image (proved offline over a grid
  of all three inputs, 210 cases, zero byte differences).
* **`substitute:w<reg>:<value>`** inserts one `movz w<reg>,#<value>` into the stub. `<reg>` is exactly
  `w0`..`w4`; `<value>` is **hexadecimal** (an optional `0x`/`0X` prefix is accepted), 1..4 digits,
  range `0`..`0xFFFF`. `substitute:w2:2` therefore encodes `movz w2,#2` = **`0x52800042`**.

The word is placed **after** the stub's save/restore block (word 57, `add sp,sp,#0x80`) and **before** the
re-executed pre-image, so every other register and NZCV are already restored and the hooked function
enters its first instruction with only that one argument register changed. `movz` writes no flags and
zeroes bits 63:32 of the register, which is harmless for a `w<reg>` read. The pre-image moves from word
58 to word 59 and the back-branch from 59 to 60, so the stub is **61 words (`0xF4`) = 244 bytes**, inside
the same `0x100` window; no ring padding had to be dropped. Words 0..57 are the same as pass-through.

Any other third token is refused before anything is read or written, with one distinct code:

```
ARMINTERPOSE REFUSED code=BADMODE  arg=<token> allowed=passthrough|substitute:w0..w4:0..ffff
ARMINTERPOSE REFUSED code=BADREG   arg=<token> ...
ARMINTERPOSE REFUSED code=BADVALUE arg=<token> ...
```

`code=BADMODE` is a token that is neither `passthrough`, `substitute:...` nor `marker`; `code=BADREG` is
a register other than exactly `w0`..`w4` (`w5`, `w10`, `w00`); `code=BADVALUE` is a value that is not
1..4 hex digits (`10000`, `0x1ffff`, `zz`). `marker` keeps its p65/p66 refusal (`NOMARKER`).

The v7 state block (`data+0xa7b400`, `0x100` bytes, `RF63` magic, version **7**) records the body in four
places: `IP_B_MODE` at `+0x30` (0 passthrough, 1 substitute), `IP_B_SUBREG` at `+0xD8` (`w<N>` index),
`IP_B_SUBVALUE` at `+0xDC` (the 16-bit immediate); the injected word is derived from the two and is not
stored separately. Everything from v6 is unchanged. `INTERPOSESTATE` adds one line after
`INTERPOSEBACK`:

```
INTERPOSESUB mode=passthrough|substitute reg=-|w<N> value=<%04x> word=<%08x> words=<60|61>
```

`INTERPOSEBLOCK ... mode=` also reports `substitute`, and the `ARMINTERPOSE` success line now carries
`mode=`, `subreg=`, `subvalue=`, `subword=` and `words=`. `INTERPOSEWORD`/`INTERPOSEBACK` and
`DISARMINTERPOSE` use the word count the block records, so a substitute arm is disarmed exactly like a
pass-through arm (only the site word is restored; the body is left in place).

Changing the mode of an already-armed site is refused as `ORPHAN` (the branch word is identical, but the
body is not): `DISARMINTERPOSE` first, then arm the other mode.

