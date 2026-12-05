#pragma once
#include "bis.h"

#define RESEARCH_PORT 28901
#define RESEARCH_RANGE_MAX (16ULL * 1024 * 1024)
#define RESEARCH_FILE_MAX (64ULL * 1024 * 1024)
// p16: the cap for what a save image, a partition filesystem or a title's data filesystem holds. A range is
// streamed in RESEARCH_CHUNK pieces, so a file's size costs no memory; the 64 MiB above stays for the
// allow-listed code files.
#define RESEARCH_SAVE_FILE_MAX (4ULL * 1024 * 1024 * 1024)
#define RESEARCH_FS_READ_MAX (64ULL * 1024)
// p17: the longest path a request line can carry once every byte may travel as %XX (the longest command
// prefix and range tail take 67 characters). The decoded UTF-8 fits in twice that.
#define RESEARCH_WIRE_PATH_MAX 680
#define RESEARCH_FS_SESSION_MAX (128ULL * 1024 * 1024)
// p59: DIDPOKE takes 1..4096 bytes as one hex token and DIDREAD dumps at most 256 bytes of a range.
// p61: DIDPROG takes the same 1..4096 bytes and DIDPROGREAD the same 256-byte cap, both opened by program id.
#define RESEARCH_DID_POKE_MAX 4096
#define RESEARCH_DID_READ_MAX 256

typedef struct {
    u64 address;
    u64 size;
    u32 type;
    u32 permission;
    u32 attribute;
} ResearchFsRegion;

// ResearchOwnBis: a BIS partition opened as a filesystem on this process's own FS session (p15's control).
// ResearchDataFs (p16): the decrypted data filesystem FS opens for a title by its program id. The
// HEN-root kind of p14/p15 is gone: the first FS request on a HEN command-16 clone closed the process's
// whole FS session family (2026-12-03 09:16), and the own session opens everything the clone did.
typedef enum { ResearchCodefs, ResearchBcat, ResearchNsSave, ResearchSysSave, ResearchOwnBis, ResearchDataFs } ResearchKind;

#define RESEARCH_BIS_MAX 63

typedef struct {
    ResearchKind kind;
    u64 title;
    u32 storage;
    u64 save_id;    // ResearchSysSave: SaveDataId as printed by SAVES; ResearchOwnBis: the BIS partition id
    u8 save_space;  // ResearchSysSave: FsSaveDataSpaceId
    u8 save_type;   // ResearchSysSave: FsSaveDataType
    // p57: an explicit save-mount descriptor request (SFILES/SFILES2/SFILES3's optional 4th token).
    // FS builds the descriptor {u8 flags @+0, u32 mode @+4} itself; a client cannot put it on the wire, so
    // this selects which client entry point the mount uses. The command ids are measured in libounce; the
    // descriptor each FS handler builds is the audit's identification (fs-text 0x1631e0 call sites):
    //   0 = cmd 51 fsOpenSaveDataFileSystem                    {flags 0, mode 0}
    //   1 = cmd 53 fsOpenReadOnlySaveDataFileSystem            {flags 1, mode 1}
    //   2 = cmd 52 fsOpenSaveDataFileSystemBySystemSaveDataId  {flags 1, mode 2}
    // Unset means "this command's own default", which keeps every 3-token call on its historical entry point.
    bool save_desc_set;
    u8 save_desc;
    char path[2 * RESEARCH_WIRE_PATH_MAX];   // decoded UTF-8; the wire form is research_protocol.c's
} ResearchRequest;

// SPLX: one raw command to a gated service. `which` indexes the service-name table held by the NRO
// (0-8: spl:ssl, spl:da, spl:es, spl:, spl:mig, spl:nv, spl:lrp, spl:gc, spl:ldn; 9-55: the other names
// that answered a service open on this console, in the order of gated_names[] in research_switch.c —
// the client's NAMES tuple must match it byte for byte). The NRO refuses unless SVC opened that name
// successfully in this process). Indices 56-58 (pm:shell, fsp-pr, sm:m) exist for the HEN-proxy path
// only: they are boot-critical services (the kaiHEN chain itself opened pm:shell through FS's session),
// so a request cannot wait for a registration; the NRO's own session has never answered them.
// Raw in = in[0..in_len), raw out = out_len bytes; at most one in buffer and one out buffer, each with
// an explicit encoding.
// p17: index 59 is ldr:pm, the Loader's process port (SDK ldr.h: ldrPmInitialize asks for that name). It has
// never been opened on this console. pm opens it at every boot, so it is registered long before homebrew runs;
// like 56-58 it is a boot-critical service. Unlike them it is reachable from either identity: SPLX takes it
// with or without SPL_FLAG_HEN_SM.
#define SPL_SERVICES 60
#define SPL_LDR_PM 59
// 0-55: names that answered an open on this console's own service path; 56-58 (pm:shell, fsp-pr, sm:m) exist
// for the HEN-proxy identity only and are reachable from SPLX solely with SPL_FLAG_HEN_SM (parser-enforced).
#define SPL_OWN_NAMES 56
// Request flags (p9): PID = the request carries the caller's pid (PID descriptor); COPY_SELF = the request
// carries a copy of this process's own handle (0xFFFF8001, what ldr:ro Initialize wants); OUT_HANDLES =
// up to SPL_HANDLES_MAX handles may come back; they are reported on a third line and closed.
#define SPL_FLAG_PID        0x01
#define SPL_FLAG_COPY_SELF  0x02
#define SPL_FLAG_OUT_HANDLES 0x04
// HEN_SM: the session is obtained through HEN's SM-proxy session (FS identity; HEN homebrew command 19)
// instead of this process's own service-manager session. Needs a successful HSVC of the same name.
#define SPL_FLAG_HEN_SM     0x08
// TIPC (p11): the service session itself is opened with the TIPC request form instead of CMIF (see
// SVC_TRANSPORT_*); the command is still sent as CMIF. Usable with or without HEN_SM.
#define SPL_FLAG_TIPC       0x10
#define SPL_FLAG_MAX        0x1F
#define SPL_HANDLES_MAX     8
#define SPL_RAW_MAX 64
#define SPL_RAW_OUT_MAX 0x200
#define SPL_INBUF_MAX 0x130   // sized so the longest legal SPLX line fits the transport's line cap
#define SPL_BUF_MAX 0x2000
typedef struct {
    size_t which;
    u32 cmd;
    const u8 *in;
    size_t in_len;
    size_t out_len;
    const u8 *in_buf;    // NULL = no in buffer
    size_t in_buf_len;
    u8 in_mode;
    size_t out_buf_len;  // 0 = no out buffer
    u8 out_mode;
    u8 flags;            // SPL_FLAG_*
} SplRequest;

// Buffer encodings, exactly as the firmware's own client wrappers pass them (the attribute words its
// marshal routine receives): In|Pointer 0x9, Out|Pointer 0xA, In|MapAlias 0x5, Out|MapAlias 0x6,
// AutoSelect 0x21/0x22, Out|Pointer|FixedSize 0x1A, and the "pointer slot + map alias" shape that the
// set:cal file accessor accepts (libnx's "auto, too large" form).
#define SPL_IN_MODES 4
enum { SplInPointer, SplInMapAlias, SplInAuto, SplInPointerAndMapAlias };
#define SPL_OUT_MODES 5
enum { SplOutPointer, SplOutMapAlias, SplOutAuto, SplOutPointerAndMapAlias, SplOutPointerFixed };

typedef struct {
    Result (*list_codefs)(void *ctx, u64 title, u32 storage, NbeLink *link);
    Result (*list_bcat)(void *ctx, NbeLink *link);
    Result (*state)(void *ctx, NbeLink *link);
    Result (*instance)(void *ctx, NbeLink *link);
    Result (*open)(void *ctx, const ResearchRequest *request, u64 *size);
    Result (*read)(void *ctx, u64 offset, void *buffer, size_t size, size_t *got);
    void (*close)(void *ctx);
    Result (*fs_query)(void *ctx, u64 address, ResearchFsRegion *out);
    Result (*fs_read)(void *ctx, u64 address, void *buffer, size_t size);
    Result (*fs_heap_read)(void *ctx, u64 address, void *buffer, size_t size);
    Result (*nextload)(void *ctx, const char *expected_sha256);
    // p20: one data-id storage through this process's own FS session (read-only)
    Result (*dataid)(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 cap);
    // p21: the same storage streamed whole (binary reply: OK 0 <total>, bytes, SHA256)
    Result (*did_pull)(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 cap);
    // p58: writability probe -- read, write back the SAME bytes, read again and compare (no data change)
    Result (*did_write)(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 offset, u64 len);
    // p59: write CHOSEN bytes (bounded, read-before/read-after verified) and hex-dump a range
    Result (*did_poke)(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 offset,
                       const u8 *bytes, size_t len);
    Result (*did_read)(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 offset, u64 len);
    // p61: the same store reached through fsOpenDataStorageByProgramId instead of by data id, with a
    // close-and-reopen read-back so a write is proven visible to a SECOND handle, not just the writer's
    Result (*did_prog)(void *ctx, NbeLink *link, u64 program_id, u64 offset,
                       const u8 *bytes, size_t len);
    Result (*did_prog_read)(void *ctx, NbeLink *link, u64 program_id, u64 offset, u64 len);
    // p22: reversible FS code patches and static-data CAS through RO (0x18/0x19/0x1A/0x1F)
    Result (*ro_patch)(void *ctx, NbeLink *link, u64 va, u32 expected, u32 replacement);
    Result (*ro_unpatch)(void *ctx, NbeLink *link, u32 slot);
    // p28: 4-byte code patch owned by the long-lived ro:dmnt session (flags 0, removable with RUN16)
    Result (*ro_patch4)(void *ctx, NbeLink *link, u64 va, u32 expected, u32 replacement);
    // p27: 16-byte code patch owned by the long-lived ro:dmnt session (flags 0, removable with RUN16)
    Result (*ro_patch16)(void *ctx, NbeLink *link, u64 va, const u8 expected[16], const u8 replacement[16]);
    Result (*ro_remove16)(void *ctx, NbeLink *link, u32 slot);
    Result (*ro_query)(void *ctx, NbeLink *link, u64 va);
    Result (*ro_data)(void *ctx, NbeLink *link, u64 va, u64 expected, u64 replacement);
    // p62: one RetainOnClose (RO 0x524F0018 flags=1) 16-byte canary prologue at a chosen FS code site,
    // so the write survives this NRO's session close; DISARM restores the stored pre-image and confirms
    // by readback. STUBS installs the p62 interposing stub in the RX tail page and its state block in the
    // fixed p36 scratch page; STUBSTATE reports that block. Only FS code and FS writable memory change.
    Result (*retain_arm)(void *ctx, NbeLink *link, u64 pid, u64 site);
    Result (*retain_disarm)(void *ctx, NbeLink *link, u64 site);
    Result (*stub_install)(void *ctx, NbeLink *link, u64 name);
    Result (*stub_state)(void *ctx, NbeLink *link);
    // p63/p64/p65/p66: the actual CodeFS interposer. One retained 4-byte relative B at a module-relative
    // CodeStatic site (p65: supplied by the command, added to the live FS base) to a stub inside HEN's
    // RX tail page that saves/restores every register it touches, bumps a hit counter, records the
    // ARGUMENT registers x0..x4 and x30 (LR) in a two-slot ring, copies the client path when the site is
    // the known OpenFile site, re-executes the overwritten instruction and branches to site+4. The stub
    // offset is chosen at arm time: the first 16-byte-aligned run of 0x100 zero bytes in the mapped tail
    // page, never a fixed address. INTERPOSESTATE/DISARMINTERPOSE use the site offset the v7 state block
    // (or this NRO) remembers.
    //
    // p67: `mode` is the optional third argument, NULL for the default. NULL or "passthrough" is exactly
    // p66 (60-word stub, byte-identical). "substitute:w<0-4>:<hex>" inserts one `movz w<reg>,#<0..0xffff>`
    // after the stub's restore block and before the re-executed instruction (61-word stub), so the hooked
    // function runs with one argument replaced. "marker" is still refused (a code offset is not a
    // byte-returning read). Any other form is refused before anything is written.
    Result (*interpose_arm)(void *ctx, NbeLink *link, u64 title, u64 site_off, const char *mode);
    Result (*interpose_state)(void *ctx, NbeLink *link);
    Result (*interpose_disarm)(void *ctx, NbeLink *link);
    // p23: read-only NCM inventory. Both enumerate only; no create/commit/delete request exists in the NRO.
    Result (*ncm_meta)(void *ctx, NbeLink *link, u32 storage);
    Result (*ncm_stor)(void *ctx, NbeLink *link, u32 storage);
    // p26: one content file out of the built-in-system content storage, read-only (binary reply).
    Result (*ncm_read)(void *ctx, NbeLink *link, const u8 id[16], u64 cap);
    // v0.5 read-only probes (token-gated; NULL on the host harness)
    Result (*svc_open)(void *ctx, NbeLink *link, const char *name);  // ONE service name per request
    Result (*saves)(void *ctx, NbeLink *link, u32 space);
    Result (*list_save)(void *ctx, const ResearchRequest *request, NbeLink *link);
    // p31: same listing through fsOpenSaveDataFileSystemBySystemSaveDataId (FS's other mount slot)
    Result (*list_save2)(void *ctx, const ResearchRequest *request, NbeLink *link);
    // p32: the same listing through fsOpenSaveDataFileSystem (read-write entry, other slot)
    Result (*list_save3)(void *ctx, const ResearchRequest *request, NbeLink *link);
    // p57: the mode-2 discriminator. Mount save 0x8000000000000240 with a literal attribute through
    // fsOpenSaveDataFileSystemBySystemSaveDataId, report the raw result code, list the root, close.
    // READ-ONLY: nothing is opened for write and the mount is dropped at the end of the request.
    Result (*mount_m2)(void *ctx, NbeLink *link);
    // p33: write-side access to a system/device save, mounted through the same read-write entry as
    // list_save3. Each call mounts, acts and closes; a commit follows every successful change.
    Result (*save_write)(void *ctx, const ResearchRequest *request, u64 offset, const u8 *data, size_t size, u8 *stage);
    // p37: one-shot boot action — find FS's save registry, clear save 0x8000000000000049's in-use byte, then
    // write 8 zero bytes at /entry+0x10 through the system-save mount. Everything is derived per boot.
    Result (*stage0)(void *ctx, NbeLink *link);
    // p41: the same one-shot mount discipline as stage0, but for ANY save id / file / offset: derive FS's base,
    // walk the registry to that id, clear its in-use byte, mount, patch in place, read back, close, commit.
    // Delivery vehicle for the boot-parse lane (a service parses its own store before it can be reached any
    // other way). Refuses to write when the bytes already match.
    Result (*poison)(void *ctx, NbeLink *link, u64 id, const char *path, u64 offset,
                     const u8 *data, u32 length, u64 newsize);
    // p42: the same one-shot mount, but the payload is a whole file on the SD card, so any size can be
    // written in a single mount (the confirmed account avatar defect needs a >0x80000-byte file). The SD
    // file is read first, the save is then mounted, written in chunks, read back and hashed, and committed.
    Result (*poisonf)(void *ctx, NbeLink *link, u64 id, const char *dest, const char *src, u64 newsize);
    // p47: STAGE0's exact one-mount flow on save 0x49, but it also writes the SAVED ns state byte
    // (/entry+0x10) to a chosen value. That byte is what the portal browser acts on (0 nothing, 1 dialog,
    // 2 page, 3 nothing) and what the boot loader restores -> this is the only offline clear of a state-1
    // trip. Bytes 0x11.. are left untouched so the firmware-version triple at 0x20 still matches.
    Result (*portal)(void *ctx, NbeLink *link, u32 state);
    // p48: one usb:hs command with an output buffer, hex-returned. Needed because IPC/IPCB report only the
    // buffer's written extent, not its bytes — and the config-descriptor read is the only client API that
    // hands raw device bytes back.
    // p53: raw (non-domain) session + CMIF dispatch, Out buffer hex-dumped.
    Result (*rawipc)(void *ctx, NbeLink *link, const char *name, u32 cmd, u32 in_size, const u8 *in,
                     u32 out_size, u64 buf_size);
    Result (*usbcfg)(void *ctx, NbeLink *link, u32 cmd, u32 iface, u32 size, u32 mode, u32 insize, u32 outsize, u32 trans);
    Result (*usbchain)(void *ctx, NbeLink *link, u32 sel, u32 iface, u32 size);
    // p43: raw CMIF dispatch to one already-proven service name, so an IPC defect can be driven from this
    // process (no new build per command). in/out are raw inline data; buf_size adds ONE hipc OUT buffer
    // (auto-select) which is prefilled with 0xCC, so the written extent is measured, not assumed.
    Result (*ipc)(void *ctx, NbeLink *link, const char *name, u32 cmd, u32 in_size, const u8 *in,
                  u32 out_size, u64 buf_size);
    // p44: the same dispatch with ONE hipc buffer of explicit direction (i = In|MapAlias, o = Out|MapAlias)
    // and an explicit transport (0 = CMIF, 1 = TIPC). This is what a command that takes a path/struct in a
    // buffer needs (pgl cmd 2 = LaunchProgramFromHost takes the content path that way).
    Result (*ipcb)(void *ctx, NbeLink *link, const char *name, u32 cmd, u32 in_size, const u8 *in,
                   u32 out_size, u32 transport, u32 dir, const u8 *buf, u32 buf_len);
    Result (*save_create)(void *ctx, const ResearchRequest *request, u64 size);
    Result (*save_delete)(void *ctx, const ResearchRequest *request);
    Result (*sets)(void *ctx, NbeLink *link);
    Result (*plv)(void *ctx, NbeLink *link);
    Result (*cal)(void *ctx, NbeLink *link, u32 index);
    Result (*calx)(void *ctx, NbeLink *link, u32 cmd, u32 length, u32 mode);  // generic set:cal command
    Result (*splx)(void *ctx, NbeLink *link, const SplRequest *request);      // generic gated raw command
    // p9, the kaiHEN session (libkaihen): `ovr` reads this process's local service-override table (no IPC);
    // `hen_info` opens HEN's homebrew session and reports its read-only status blocks; `hen_svc` asks HEN's
    // SM-proxy session (FS identity) for ONE service name and closes the session it gets.
    Result (*ovr)(void *ctx, NbeLink *link);
    Result (*hen_info)(void *ctx, NbeLink *link);
    Result (*hen_svc)(void *ctx, NbeLink *link, const char *name, u8 transport);
    // p17, processes. All read-only unless LPC is armed (the backend refuses it unless a flag file is on the
    // card). pm_dmnt: op 0 = title -> pid, 1 = pid -> title, 2 = the application's pid. ro_dmnt: a pid's
    // modules. app_*: RO's application-memory commands on the handle APROC obtained (RO 0x524F0030 by pid).
    // ldr_pm: op 0 = GetProgramInfo(title, storage), 1 = PinProgram, 2 = UnpinProgram, 3 = CreateProcess,
    // 4 = close the created process; `own` picks this process's identity (1) or HEN's proxy (0).
    Result (*pm_dmnt)(void *ctx, NbeLink *link, u32 op, u64 id);
    Result (*ro_dmnt)(void *ctx, NbeLink *link, u64 pid);
    Result (*app_proc)(void *ctx, NbeLink *link, u64 pid);
    Result (*app_query)(void *ctx, u64 address, ResearchFsRegion *out);
    Result (*app_read)(void *ctx, u64 address, void *buffer, size_t size);
    Result (*app_close)(void *ctx, NbeLink *link);
    Result (*ldr_pm)(void *ctx, NbeLink *link, u32 op, u64 a, u64 b, u8 own);
} ResearchOps;

// p17, the wire form of a path. A name the old rule refused (a space, any non-ASCII character) stopped a
// whole listing; now every byte of the UTF-8 path that is not printable ASCII 33-126 without ':' or '\\'
// travels percent-encoded (%XX), and '%' itself travels as %25. Listing rows and requests share the form;
// a request's path field then holds the decoded bytes.
bool research_wire_name(const char *name, bool nested);
bool research_unescape(const char *wire, char *out, size_t cap);
size_t research_escape(const char *utf8, char *out, size_t cap);

// The largest file one kind serves (research_protocol.c; the host double asks the same function).
u64 research_file_limit(const ResearchRequest *request);

// p10: the two request forms of a service open on a service-manager session. CMIF = command 1 through a CMIF
// service object (the runtime's own smGetServiceOriginal form, and the HEN proxy's). TIPC = the same command
// as request type 0x11 (command id + 16) with the 8-byte name as two data words: the form the FS server uses
// for spl:fs (live capture, fs-spl-lazyinit) and the kaiHEN driver uses for pm:shell / pm:dmnt.
#define SVC_TRANSPORT_CMIF 0
#define SVC_TRANSPORT_TIPC 1

// The target allowlist and wire parser are shared by host tests and the NRO.
void research_serve(NbeLink *link, const ResearchOps *ops, void *ctx);
bool research_allowed(u64 title, u32 storage);
bool research_name(const char *name, bool nested);

#ifndef NBE_HOST_TEST
#include <stdatomic.h>
typedef struct {
    FsFileSystem fs;
    FsFile file;
    bool loader_ready;
    bool fs_ready;
    bool fs_open;
    bool file_open;
    bool info_open;
    bool save_info_open;
    FsCodeInfo info;
    FsSaveDataInfo save_info;
    Service hen;
    Service fs_dmnt;
    Handle fs_process;
    bool hen_open;
    bool hen_info_failed;   // the last hen_info did not complete: no HEN request until relaunch
    bool fs_dmnt_open;
    bool fs_process_open;
    bool fs_mem_ready;
    atomic_bool nextload_requested;
    atomic_bool svc_leaked;   // a service-open request never returned: this process must be relaunched by hand
    u64 instance_id;
    // p17: at most one of each, so nothing accumulates behind a request line
    Handle ldr_pm;          // the ldr:pm session a successful open left (ldr_pm_own says whose identity)
    bool ldr_pm_open;
    u8 ldr_pm_own;
    u64 pin_id;             // the pin LPIN made
    bool pinned;
    Handle created;         // the suspended process LPC created; LPCLOSE drops it
    bool created_open;
    Handle app_process;     // the application handle APROC obtained; ACLOSE drops it
    bool app_process_open;
} ResearchBackend;
extern const ResearchOps research_switch_ops;
void research_switch_fs_disconnect(ResearchBackend *backend);
#endif
