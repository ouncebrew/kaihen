# Private remote SD staging plugin — experimental

This is an opt-in kaiHEN native plugin, built for the owner's Switch 2.
Its NSO is now **staged in `/kaihen/plugins`, but has not run or been
device-tested**. When kaiHEN next starts, the `.nso` should run as a
separate resident process. The
plugin waits for its own SD FS root and retries socket startup; it listens
on TCP 28902 while HEN and the network are active.

It sends a fresh 32-byte challenge on each connection and requires
HMAC-SHA-256 with the private 32-byte key. After authentication it accepts:

- `INFO`: report protocol version and capabilities.
- `HASH <absolute SD path>`: size and SHA-256, capped at 512 MiB.
- `GET <absolute SD path> <offset> <length>`: at most 1 MiB with a range hash.
- `PUT /switch/ns2-remote-inbox/<new-name> <length> <sha256>`: stage one new
  file, at most 16 MiB, with an on-SD `.partial` file, hash verification,
  flush, rename, and an append-only `audit.log`.
- `REPLACE <staged-inbox-path> <target> <expected-old-sha> <expected-new-sha>`:
  hash-check both files, preserve the old `/switch/` or `/kaihen/` target
  as `.remote-bak`, then move the staged file into place and verify it.
- `ROLLBACK <target> <expected-current-sha> <expected-backup-sha>`:
  preserve the current target as `.remote-failed` and restore the backup
  after hash checks. Failed recovery leaves the named files for local repair.
- `WHOAMI` and fixed-name `SERVICE`: report the plugin's own process identity
  and whether its SM proxy admits `spl:mig`, `spl:`, `pm:dmnt`, `pl:s`, `nim`,
  `ns:am2` or `fsp-srv`. These open and close sessions; they issue no
  unknown service commands.
- `NS49` and `DATAID 0819|081b`: read-only open/size checks for the NS
  safe-version save and the two BootImagePackage Data titles. `DATAID`
  hashes at most the first 4 KiB if storage is admitted.
- `DUMP_NS49` and `DUMP_DATAID 0819|081b`: explicit, bounded copies to a
  unique SD inbox file, at most 1 MiB for `/entry` or 128 MiB for a Data
  storage, with a `.partial` marker on failure. Returned bytes require
  offline format/known-plaintext checks before any decryption claim.

The parser rejects dot segments, nested inbox uploads, unguarded replacement,
existing recovery files and bad hashes. No NAND, system-save, deletion,
program launch or NRO execution command exists. The native plugin cannot
make HEN start on its own after a reboot. It does not guarantee that a
sleeping console remains network-reachable.

## Build and checks

The private key is in `private/remote_ops_key.hex`; the build-only C header
is `source/remote_ops_key_private.h`. Both are mode 0600 and must remain
private. The `remote_ops.py` client reads the key file. Do not publish the
key, source header or the resulting NSO.

The pinned `ounce-devkit:ns2research` container on Unraid cross-built the
102,304-byte `remote-ops.nso`, SHA-256
`f57984d5eaf697ecc9ead76b28b94b9400829fae4aba0ae6392d8ba31a8e1b3f`.
The artifact has an `NSO0` header. A host test compiled the **actual plugin
source** with Switch API shims and checked path refusal, an independent
OpenSSL HMAC result, good and bad authentication, staging with hash,
no-overwrite, digest rejection, range read, whole-file hash, guarded
replacement, rollback and the new command parser paths. The Switch FS/SM
probe adapters were cross-built but have no host behavioral substitute or
console result.

This is a prototype, not an away-from-home recovery channel yet. The
console-side plugin startup, SD mount, network behavior, sleep/wake,
upload/download and replacement all require a local hardware gate.
HMAC authenticates the
connection but does not encrypt or authenticate each later packet: the LAN
leg must remain a trusted isolated network, and the listener must not be
forwarded to the public Internet. Re-execution and recovery after a failed
NRO handoff remain separate work.

## Instance ports and build targets

The research tree hardcoded the listen port and rebuilt the plugin per variant.
That is why two extra instances existed: replacing a running plugin was not
possible, so a sibling was built on a different port instead. The port is a build
parameter here, so one source produces every instance:

| target | port | deployed as |
|---|---|---|
| `make` | `28902` | the original instance |
| `make stage0` | `28903` | the stage0 sibling |
| `make bis` | `28904` | the BIS/staging instance |

Each instance binds its own port and they may run at the same time. The listen
socket sets `SO_REUSEADDR` and accepts a single client at a time.

## Build key

The plugin authenticates every connection with a fresh 32-byte challenge and
HMAC-SHA-256 using a per-deployment key. That key is not tracked:

    cp source/remote_ops_key_private.h.example source/remote_ops_key_private.h

then set your own 32 bytes. The Makefile fails with a clear message if the header
is missing, so a fresh clone cannot accidentally build with a public key.

## Client

`remote_ops.py` is the command-line client. It authenticates with the same HMAC
key as the plugin, so create the key file once (it is git-ignored):

    mkdir -p private
    openssl rand -hex 32 > private/remote_ops_key.hex
    python3 remote_ops.py --host <console-ip> --key-file private/remote_ops_key.hex info

Actions: `info`, `hash`, `stat`, `put`, `install`, `delete-inbox`, `get`,
`whoami`, `process`, `service`, `ns49`, `ensure-stage0`, `dataid`, `dump-ns49`,
`dump-dataid`, `replace`, `rollback`.

`ensure-stage0` is the one-mount update-nag and ns-stage fix described in
`23.0.0-NOTES.md`. It prints the **pre-state**, so "already zero" is
distinguishable from "we changed it" — a run that changes nothing is the expected
result on an already-clean console, not a failure:

    python3 remote_ops.py --host <console-ip> ensure-stage0
