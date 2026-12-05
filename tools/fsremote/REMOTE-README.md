# FS Remote 0.4 remote handoff candidate

This isolated source copy extends the 0.3 app. Its NRO is now **staged on SD,
but has not run on the console**. The 0.3 process remains read-only and cannot
accept any new command from this source tree.

The candidate keeps the three read services and starts them on NRO launch.
The research port adds `INSTANCE`, a random per-process identifier, and a
token-gated `NEXTLOAD <sha256>` command. The command checks the fixed file
`sdmc:/switch/ns2-remote-inbox/FSRemote-next.nro`: 256 bytes to 8 MiB,
`NRO0` at offset 16, and complete SHA-256 equality. It also requires
`envHasNextLoad()` before calling `envSetNextLoad()` and requesting a clean
exit through hbloader. It does not execute arbitrary network bytes or write
SD/NAND data. The separate resident plugin stages files and preserves an
SD recovery path while this NRO changes.

The host harness passed the original NAND/FTP/CodeFS/BCAT/FS tests plus
unauthorized, bad-hash and accepted `NEXTLOAD` protocol controls, and an
`INSTANCE` response. The pinned ounce-devkit cross-built
`FSRemote-v0.4-remote-handoff.nro`, 424,133 bytes, SHA-256
`729c33299de0fb3cf77f53ef16150d15dba73b26153ae475788bc77e4e450c4c`.
Its header has `NRO0` at offset 16. `request_nextload.py` checks the staged
NRO against the local candidate through the plugin, requests handoff, and
waits for a new `INSTANCE` plus `PING`.

The decisive hardware gates are: plugin process/listener established first;
FS Remote 0.4 auto-start and all read services checked; a disposable
same-version `NEXTLOAD` returning through hbloader; plugin reachability
through the handoff; and recovery if the target NRO fails. `envSetNextLoad`
support, plugin startup order, automatic network availability and recovery
have not been demonstrated on this console. A user must still re-enter HEN
after a reboot; this build does not make cold-boot privilege persistent.
