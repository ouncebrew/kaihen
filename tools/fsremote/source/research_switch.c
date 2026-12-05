// Read-only libounce adapters for the fixed CodeFS, BCAT and NS-save probes.
// The original local CodeFS/BCAT/readprobe code carries MIT notices (PROBE-LICENSE).
#include "research.h"
#include <kaihen.h>
#include <kaihen/patch.h>
#include "ovr_names.h"
#include "nbe_fmt.h"
#include <stdio.h>
#include <stdlib.h>
#include <malloc.h>
#include <string.h>
#include <pthread.h>

#define BCAT_SAVE_ID 0x8000000000010005ULL
#define BCAT_SAVE_SIZE 2113536ULL
#define NS_SAVE_ID 0x8000000000000049ULL
#define BCAT_FILES_MAX 1000
#define BCAT_DEPTH_MAX 8
#define BCAT_DIR_MAX 512
#define CODEFS_FILES_MAX 100
#define RC_UNAVAILABLE MAKERESULT(436, 50)
#define RC_MISMATCH MAKERESULT(436, 51)
#define RC_LIMIT MAKERESULT(436, 52)
#define RC_IO MAKERESULT(436, 53)
#define RC_LEAK MAKERESULT(436, 54)
#define FS_PROGRAM_ID 0x0400000000000000ULL
#define NEXTLOAD_PATH "sdmc:/switch/ns2-remote-inbox/FSRemote-next.nro"
#define NEXTLOAD_MAX (8ULL * 1024 * 1024)
_Static_assert(sizeof(FsCodeInfo) == 0x1a4, "CodeFS verification record size");

static Result line_send(NbeLink *link, const char *line) {
    return link->send_all(link->user, line, strlen(line));
}

static void backend_close(void *ctx) {
    ResearchBackend *b = ctx;
    if (b->file_open) { fsFileClose(&b->file); b->file_open = false; }
    if (b->fs_open) { fsFsClose(&b->fs); b->fs_open = false; }
    b->info_open = b->save_info_open = false;
}

static Result codefs_open(ResearchBackend *b, u64 title, u32 storage) {
    if (!b->loader_ready || !research_allowed(title, storage)) return RC_UNAVAILABLE;
    Result rc = fsldrOpenCodeFileSystem(&b->info, title, (NcmStorageId)storage,
                                       "", (FsContentAttributes)1, &b->fs);
    if (R_SUCCEEDED(rc)) b->fs_open = true;
    return rc;
}

static Result codefs_list(void *ctx, u64 title, u32 storage, NbeLink *link) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = codefs_open(b, title, storage);
    if (R_FAILED(rc)) return rc;
    char line[FS_MAX_PATH + 64];
    snprintf(line, sizeof line, "FILE code-info.bin %zu\n", sizeof b->info);
    rc = line_send(link, line);
    if (R_FAILED(rc)) { backend_close(b); return rc; }
    FsDir dir;
    char root[FS_MAX_PATH] = "/";
    rc = fsFsOpenDirectory(&b->fs, root, FsDirOpenMode_ReadFiles, &dir);
    if (R_FAILED(rc)) { backend_close(b); return rc; }
    bool eof = false;
    for (unsigned count = 0; count <= CODEFS_FILES_MAX; count++) {
        FsDirectoryEntry e = {0}; s64 got = 0;
        rc = fsDirRead(&dir, &got, 1, &e);
        if (R_FAILED(rc) || got < 0 || got > 1) { rc = RC_IO; break; }
        if (!got) { eof = true; break; }
        if (count == CODEFS_FILES_MAX || e.type != FsDirEntryType_File ||
            !research_name(e.name, false) || !strcmp(e.name, "code-info.bin") ||
            e.file_size < 0 || (u64)e.file_size > RESEARCH_FILE_MAX) {
            rc = RC_LIMIT; break;
        }
        snprintf(line, sizeof line, "FILE %s %lld\n", e.name, (long long)e.file_size);
        rc = line_send(link, line);
        if (R_FAILED(rc)) break;
    }
    fsDirClose(&dir);
    backend_close(b);
    return eof ? 0 : (R_FAILED(rc) ? rc : RC_LIMIT);
}

// Re-check the exact BCAT save before every separate read or listing.
static Result bcat_open(ResearchBackend *b) {
    if (!b->fs_ready) return RC_UNAVAILABLE;
    FsSaveDataInfoReader reader;
    Result rc = fsOpenSaveDataInfoReader(&reader, FsSaveDataSpaceId_System);
    if (R_FAILED(rc)) return rc;
    bool found = false;
    FsSaveDataInfo info = {0};
    for (unsigned i = 0; i < 4096; i++) {
        s64 count = 0;
        rc = fsSaveDataInfoReaderRead(&reader, &info, 1, &count);
        if (R_FAILED(rc) || count == 0) break;
        if (count != 1) { rc = RC_IO; break; }
        if (info.save_data_id == BCAT_SAVE_ID &&
            info.save_data_space_id == FsSaveDataSpaceId_System &&
            info.save_data_type == FsSaveDataType_System) { found = true; break; }
    }
    fsSaveDataInfoReaderClose(&reader);
    if (R_FAILED(rc)) return rc;
    if (!found || info.size != BCAT_SAVE_SIZE) return RC_MISMATCH;
    FsSaveDataAttribute attr = {0};
    attr.application_id = info.application_id;
    attr.system_save_data_id = info.system_save_data_id;
    attr.save_data_type = info.save_data_type;
    attr.save_data_rank = info.save_data_rank;
    attr.save_data_index = info.save_data_index;
    attr.uid = info.uid;
    rc = fsOpenReadOnlySaveDataFileSystem(&b->fs, info.save_data_space_id, &attr);
    if (R_SUCCEEDED(rc)) { b->fs_open = true; b->save_info = info; }
    return rc;
}

// A recursive listing's limits. A listing that is not an inventory is refused as a whole when one is
// reached (the BCAT and system-save listings, as before); an inventory ends at the limit and says so.
typedef struct { unsigned files, entries, depth; u64 size; bool inventory; } WalkLimits;
static const WalkLimits BCAT_LIMITS = { BCAT_FILES_MAX, BCAT_DIR_MAX, BCAT_DEPTH_MAX, 16ULL * 1024 * 1024, false };
// p16: a save's listing is an inventory too (the 16 MiB BCAT limits refused 0x1063 and 0x1d as a whole).
static const WalkLimits SAVE_LIMITS = { 4000, 4096, 16, UINT64_MAX, true };
// p14: a whole-partition inventory through HEN's FS root: more entries, a file's size is reported and
// never a reason to stop, and a limit that is reached ends the listing with its marker.
static const WalkLimits ROOT_LIMITS = { 4000, 2048, 12, UINT64_MAX, true };

static Result walk_limit(const WalkLimits *lim, bool *cut) {
    *cut = true;
    return lim->inventory ? 0 : RC_LIMIT;
}

static Result bcat_walk(ResearchBackend *b, NbeLink *link, const char *at, unsigned depth,
                        unsigned *total, const WalkLimits *lim, bool *cut) {
    if (depth > lim->depth) return walk_limit(lim, cut);
    FsDir dir;
    char path[FS_MAX_PATH] = {0};
    snprintf(path, sizeof path, "%s", at);
    Result rc = fsFsOpenDirectory(&b->fs, path,
                                  FsDirOpenMode_ReadDirs | FsDirOpenMode_ReadFiles, &dir);
    if (R_FAILED(rc)) return rc;
    bool eof = false, stopped = false;   // stopped: an inventory ended here at a limit
    for (unsigned count = 0; count <= lim->entries; count++) {
        FsDirectoryEntry e = {0}; s64 got = 0;
        rc = fsDirRead(&dir, &got, 1, &e);
        if (R_FAILED(rc) || got < 0 || got > 1) { rc = RC_IO; break; }
        if (!got) { eof = true; break; }
        // p17: an entry's name travels percent-encoded (research_escape), so a space or a non-ASCII name no
        // longer ends the listing; what still ends it is an empty or over-long name.
        if (count == lim->entries || !e.name[0] ||
            (e.type != FsDirEntryType_Dir && e.type != FsDirEntryType_File)) {
            rc = walk_limit(lim, cut); stopped = R_SUCCEEDED(rc); break;
        }
        char encoded[RESEARCH_WIRE_PATH_MAX], child[RESEARCH_WIRE_PATH_MAX];
        if (research_escape(e.name, encoded, sizeof encoded) == (size_t)-1) {
            rc = walk_limit(lim, cut); stopped = R_SUCCEEDED(rc); break;
        }
        int n = snprintf(child, sizeof child, "%s%s%s", at,
                         !strcmp(at, "/") ? "" : "/", encoded);
        if (n <= 0 || n >= (int)sizeof child || !research_wire_name(child, true)) {
            rc = walk_limit(lim, cut); stopped = R_SUCCEEDED(rc); break;
        }
        if (e.type == FsDirEntryType_Dir) {
            rc = bcat_walk(b, link, child, depth + 1, total, lim, cut);
        } else {
            if (++*total > lim->files || e.file_size < 0 || (u64)e.file_size > lim->size) {
                rc = walk_limit(lim, cut); stopped = R_SUCCEEDED(rc); break;
            }
            char line[RESEARCH_WIRE_PATH_MAX + 64];   // p17: a wire path may be three times its bytes
            snprintf(line, sizeof line, "FILE %s %lld\n", child, (long long)e.file_size);
            rc = line_send(link, line);
        }
        if (R_FAILED(rc)) break;
    }
    fsDirClose(&dir);
    return (eof || stopped) ? 0 : (R_FAILED(rc) ? rc : RC_LIMIT);
}

static Result bcat_list(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = bcat_open(b);
    if (R_FAILED(rc)) return rc;
    char line[80];
    snprintf(line, sizeof line, "FILE /@save-info %zu\n", sizeof b->save_info);
    rc = line_send(link, line);
    unsigned total = 0;
    bool cut = false;
    if (R_SUCCEEDED(rc)) rc = bcat_walk(b, link, "/", 0, &total, &BCAT_LIMITS, &cut);
    backend_close(b);
    return rc;
}

// The raw commands (splx, below) may only be sent after SVC proved in THIS process that the same service
// name answers; svc_open sets the matching entry. Indices 0-8 are the spl family; 9-55 are every other name
// that answered an open on this console so far (evidence/console-direct-20261202/spl/registered.txt, plus
// spl:fs = 0x615 in /switch/ns2-service-probe/latest.txt). The client's NAMES tuple mirrors this table.
static const char *const gated_names[SPL_SERVICES] = {
    "spl:ssl", "spl:da", "spl:es", "spl:", "spl:mig", "spl:nv", "spl:lrp", "spl:gc", "spl:ldn",
    "acc:e:su", "acc:su", "acc:u0", "aoc:u", "apm", "appletOE", "bgtc:t", "bsd:s", "bsd:u",
    "es", "fatal:u", "friend:u", "fsp-ldr", "fsp-srv", "hid", "hid:sys", "ldr:ro", "lm",
    "nifm:a", "nifm:s", "nifm:u", "nim", "npns:s", "ns:am2", "ns:dev", "ns:ec", "ns:rid",
    "ns:rt", "ns:vm", "nsd:u", "pctl", "pdm:ntfy", "pl:s", "pl:u", "pm:dmnt", "pm:info",
    "prepo:u", "ro:dmnt", "set", "set:cal", "set:sys", "spl:fs", "srepo:u", "ssl", "ssl:s",
    "time:s", "time:u",
    // 56-58: for HSVC (HEN's SM proxy) only — boot-critical, see research.h.
    "pm:shell", "fsp-pr", "sm:m",
    // 59: p17. ldr:pm on either identity (the first open is the probe: an unregistered name would leak).
    "ldr:pm",
};
static atomic_bool gated_ok[SPL_SERVICES];

// ---- v0.5.0-p26 probes: ONE service request per watchdogged thread --------------------------------------
// On 23.0.0 a request for an UNREGISTERED service name never returns (the service manager waits; seen
// live with the name "friends:u"), and the blocked thread cannot be cancelled: it stays in this
// process. The p3 -> p4 handoff was lost with exactly one such thread alive, so one leak closes the
// door: every later command that opens a service is refused (the process shares one service-manager
// session, so such a command would never return and would stall the single research worker), and
// NEXTLOAD is refused until the process is relaunched by hand. Second lesson (p7, 2026-12-02: "ro:1"):
// a name that a first-party module holds in its NPDM is NOT evidence that it is registered now.
// (The name's character set is checked by the shared wire parser.)
typedef struct { Result rc; atomic_bool done; char name[]; } SvcProbe;

static void *svc_probe_fn(void *arg) {
    SvcProbe *p = arg;
    Service session = {0};
    p->rc = smGetService(&session, p->name);   // open + close only; no service command
    if (R_SUCCEEDED(p->rc)) serviceClose(&session);
    atomic_store(&p->done, true);
    return NULL;
}

// Spawns fn(arg) detached, on a private stack, and waits up to ticks x 50 ms for (*done). false = the
// thread was not started. With true returned and *done still false the thread is still inside fn and may
// never return: arg must be heap-allocated and the process counts as leaked.
static bool probe_wait(void *(*fn)(void *), void *arg, atomic_bool *done, unsigned ticks) {
    pthread_attr_t attr;
    pthread_t thread;
    bool spawned = false;
    if (pthread_attr_init(&attr) == 0) {
        (void)pthread_attr_setstacksize(&attr, 0x20000);
        spawned = pthread_create(&thread, &attr, fn, arg) == 0;
        pthread_attr_destroy(&attr);
    }
    if (!spawned) return false;
    pthread_detach(thread);
    for (unsigned t = 0; t < ticks && !atomic_load(done); t++) svcSleepThread(50LL * 1000 * 1000);
    return true;
}

static Result svc_open(void *ctx, NbeLink *link, const char *name) {
    ResearchBackend *b = ctx;
    char line[112];
    if (atomic_load(&b->svc_leaked)) {
        snprintf(line, sizeof line, "SVC %s REFUSED-LEAK\n", name);
        return line_send(link, line);
    }
    // Heap-allocated on purpose: a detached thread that never returns must never touch this
    // worker's stack frame (the name lives in the request buffer).
    SvcProbe *p = calloc(1, sizeof *p + strlen(name) + 1);
    if (!p) return RC_IO;
    strcpy(p->name, name);
    if (!probe_wait(svc_probe_fn, p, &p->done, 60)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    int n = snprintf(line, sizeof line, "SVC %s %s%08x\n", name, done ? "" : "TIMEOUT-",
                     done ? (unsigned)R_VALUE(p->rc) : 0u);
    if (done) {
        for (size_t i = 0; i < SPL_SERVICES; i++)
            if (R_SUCCEEDED(p->rc) && !strcmp(name, gated_names[i])) atomic_store(&gated_ok[i], true);
        free(p);
    } else atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    if (n <= 0 || n >= (int)sizeof line) return RC_LIMIT;
    return line_send(link, line);
}

// ---- v0.5.0-p26: raw commands to the spl-family services, on a watchdogged thread ---------------------------
// Every request shape issued here was read from the firmware's own client, never assumed. Verified so
// far (client senders in the CodeFS listings): spl:ssl cmd 3000 (ssl 0x481f0/0x481e0) = one In|Pointer
// buffer holding the digest and NO raw input (in the SDK's cmif a type-X pointer adds a send-static
// descriptor only; the "{ptr,size} in raw data" reading of the first pass was wrong), raw out 0x88
// bytes; spl:da cmd 5000 (account 0x4bab0) = 32 raw bytes in, 64 raw bytes out (two 32-byte results).
// The service index gates the call on a successful SVC of the same name in THIS process, so no request
// can reach the service manager for a name that was not proven to answer here. Like SVC, the whole call
// runs on a watchdogged thread: a command that never returns is a leak like any other. READ-ONLY by
// discipline: only commands the firmware's clients are seen issuing as non-mutating queries are sent.

// ---- v0.5.0-p26: the kaiHEN session (libkaihen) ----------------------------------------------------------
// HEN's homebrew session is opened on the ldr:ro session that the loader passed to this NRO (a local
// override handle: no service-manager request). Read-only additions: OVR (the local override table, no IPC),
// HEN (the status blocks) and HSVC (ONE service name opened through HEN's SM-proxy session, which carries
// FS's identity; the session it gets is closed at once). Like SVC and SPLX, every request runs on a
// watchdogged thread, and a request that does not return marks the process leaked.

static Result hen_ensure(ResearchBackend *b) {
    if (b->hen_open) return 0;
    if (atomic_load(&b->svc_leaked)) return RC_LEAK;
    Service ro = {0};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc)) return rc;
    rc = kaihenOpenHomebrewSession(&ro, &b->hen);
    if (R_FAILED(rc)) return rc;
    b->hen_open = true;
    return 0;
}

// ONE name on ONE service-manager session handle, in either request form (research.h: SVC_TRANSPORT_*). The
// CMIF form is the runtime's own smGetServiceOriginal request (command 1, the 8-byte name, no PID descriptor);
// the TIPC form is what the SDK's tipcDispatchIn emits for command 1 (request type 0x11, two data words,
// one copy handle back). Both open and nothing else.
static Result sm_open_on(Handle session_handle, const char *name, u8 transport, Handle *session) {
    u64 encoded = smServiceNameToU64(smEncodeName(name));
    *session = INVALID_HANDLE;
    if (transport == SVC_TRANSPORT_TIPC) {
        TipcService sm = {0};
        tipcCreate(&sm, session_handle);
        return tipcDispatchIn(&sm, 1, encoded,
                              .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
                              .out_handles = session);
    }
    Service sm = {0};
    serviceCreate(&sm, session_handle);
    sm.own_handle = 0;
    return serviceDispatchIn(&sm, 1, encoded,
                             .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
                             .out_handles = session);
}

// ONE name through HEN's SM-proxy session (HEN homebrew command 19: "a borrowed FS-identity SM session by
// COPY; the caller owns its kernel handle but must not send SM Initialize or Close on this session").
// GetService is the one request sent; the proxy's kernel handle is closed here, the session is the caller's.
static Result hen_get_service(ResearchBackend *b, const char *name, u8 transport, Handle *session) {
    Handle proxy = INVALID_HANDLE;
    Result rc = henGetServiceManager(&b->hen, &proxy);
    if (R_FAILED(rc)) return rc;
    rc = sm_open_on(proxy, name, transport, session);
    svcCloseHandle(proxy);
    return rc;
}

typedef struct {
    Result rc;
    atomic_bool done;
    ResearchBackend *b;
    size_t which;
    u32 cmd;
    size_t in_len, out_len, in_buf_len, out_buf_len;
    u8 in_mode, out_mode;
    u8 in[SPL_RAW_MAX];
    u8 in_buf[SPL_INBUF_MAX];
    u8 out[SPL_RAW_OUT_MAX];
    u8 out_buf[SPL_BUF_MAX];
    u8 flags;
    Handle out_handles[SPL_HANDLES_MAX];
} SplProbe;

static void *spl_probe_fn(void *arg) {
    SplProbe *p = arg;
    Service s = {0};
    if (p->flags & SPL_FLAG_HEN_SM) {
        // Through HEN's SM proxy; the gate is a successful HSVC of this name in THIS process.
        Handle session = INVALID_HANDLE;
        p->rc = RC_UNAVAILABLE;
        if (R_SUCCEEDED(hen_ensure(p->b))) {
            p->rc = hen_get_service(p->b, gated_names[p->which],
                                    p->flags & SPL_FLAG_TIPC ? SVC_TRANSPORT_TIPC : SVC_TRANSPORT_CMIF, &session);
            if (R_SUCCEEDED(p->rc) && session != INVALID_HANDLE) serviceCreate(&s, session);
            else if (R_SUCCEEDED(p->rc)) p->rc = RC_IO;
        }
    } else if (p->flags & SPL_FLAG_TIPC) {
        // This process's own service-manager session, TIPC form (sm_open_on closes nothing).
        Handle session = INVALID_HANDLE;
        p->rc = sm_open_on(smGetServiceSession()->session, gated_names[p->which], SVC_TRANSPORT_TIPC, &session);
        if (R_SUCCEEDED(p->rc) && session != INVALID_HANDLE) serviceCreate(&s, session);
        else if (R_SUCCEEDED(p->rc)) p->rc = RC_IO;
    } else p->rc = smGetService(&s, gated_names[p->which]);
    if (R_SUCCEEDED(p->rc)) {
        // Slots 0/1 carry the in buffer (two when the shape is "empty pointer slot + map alias"), 2/3 the
        // out buffer. Encodings are the firmware client wrappers' own attribute words (see research.h).
        const u32 in_base = SfBufferAttr_In, out_base = SfBufferAttr_Out;
        const SfBuffer none = { NULL, 0 };
        SfDispatchParams disp = {0};
        if (p->in_buf_len) {
            const SfBuffer buf = { p->in_buf, p->in_buf_len };
            switch (p->in_mode) {
                case SplInPointer:  disp.buffer_attrs.attr0 = in_base | SfBufferAttr_HipcPointer; disp.buffers[0] = buf; break;
                case SplInMapAlias: disp.buffer_attrs.attr0 = in_base | SfBufferAttr_HipcMapAlias; disp.buffers[0] = buf; break;
                case SplInAuto:     disp.buffer_attrs.attr0 = in_base | SfBufferAttr_HipcAutoSelect; disp.buffers[0] = buf; break;
                default:            disp.buffer_attrs.attr0 = in_base | SfBufferAttr_HipcPointer; disp.buffers[0] = none;
                                    disp.buffer_attrs.attr1 = in_base | SfBufferAttr_HipcMapAlias; disp.buffers[1] = buf; break;
            }
        }
        if (p->out_buf_len) {
            const SfBuffer buf = { p->out_buf, p->out_buf_len };
            switch (p->out_mode) {
                case SplOutPointer:       disp.buffer_attrs.attr2 = out_base | SfBufferAttr_HipcPointer; disp.buffers[2] = buf; break;
                case SplOutMapAlias:      disp.buffer_attrs.attr2 = out_base | SfBufferAttr_HipcMapAlias; disp.buffers[2] = buf; break;
                case SplOutAuto:          disp.buffer_attrs.attr2 = out_base | SfBufferAttr_HipcAutoSelect; disp.buffers[2] = buf; break;
                case SplOutPointerFixed:  disp.buffer_attrs.attr2 = out_base | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize; disp.buffers[2] = buf; break;
                default:                  disp.buffer_attrs.attr2 = out_base | SfBufferAttr_HipcPointer; disp.buffers[2] = none;
                                          disp.buffer_attrs.attr3 = out_base | SfBufferAttr_HipcMapAlias; disp.buffers[3] = buf; break;
            }
        }
        // p9 request options: PID descriptor, a copy of this process's handle, and the handle outputs
        // (reported by splx, then closed by this thread).
        if (p->flags & SPL_FLAG_PID) disp.in_send_pid = true;
        if (p->flags & SPL_FLAG_COPY_SELF) disp.in_handles[disp.in_num_handles++] = CUR_PROCESS_HANDLE;
        if (p->flags & SPL_FLAG_OUT_HANDLES) {
            disp.out_handles = p->out_handles;
            for (size_t i = 0; i < SPL_HANDLES_MAX; i++) p->out_handles[i] = INVALID_HANDLE;
        }
        p->rc = serviceDispatchImpl(&s, p->cmd, p->in, (u32)p->in_len, p->out, (u32)p->out_len, disp);
        if (p->flags & SPL_FLAG_OUT_HANDLES) {
            // The library reports what it stored; anything it left as INVALID_HANDLE was not returned.
            for (size_t i = 0; i < SPL_HANDLES_MAX; i++)
                if (p->out_handles[i] != INVALID_HANDLE) svcCloseHandle(p->out_handles[i]);
        }
        serviceClose(&s);
    }
    atomic_store(&p->done, true);
    return NULL;
}

// "<hex>\n" for len bytes (len 0 -> an empty line). `hex` needs 2*len + 2 bytes.
static Result send_hex(NbeLink *link, const u8 *data, size_t len, char *hex) {
    for (size_t i = 0; i < len; i++) snprintf(hex + i * 2, 3, "%02x", data[i]);
    hex[2 * len] = '\n'; hex[2 * len + 1] = 0;
    return link->send_all(link->user, hex, 2 * len + 1);
}

static Result splx(void *ctx, NbeLink *link, const SplRequest *r) {
    ResearchBackend *b = ctx;
    static const u8 zeros[SPL_BUF_MAX] = {0};
    static char hex[2 * SPL_BUF_MAX + 2];
    char line[96];
    if (r->which >= SPL_SERVICES || r->in_len > SPL_RAW_MAX || r->out_len > SPL_RAW_OUT_MAX ||
        r->in_buf_len > SPL_INBUF_MAX || r->out_buf_len > SPL_BUF_MAX || (!r->in_buf && r->in_buf_len) ||
        r->in_mode >= SPL_IN_MODES || r->out_mode >= SPL_OUT_MODES)
        return RC_LIMIT;
    int n;
    if (atomic_load(&b->svc_leaked)) {
        n = snprintf(line, sizeof line, "SPLX %zu REFUSED-LEAK\n", r->which);
        return n > 0 ? line_send(link, line) : RC_LIMIT;
    }
    if (!atomic_load(&gated_ok[r->which])) {
        n = snprintf(line, sizeof line, "SPLX %zu NOT-OPENED\n", r->which);
        return n > 0 ? line_send(link, line) : RC_LIMIT;
    }
    SplProbe *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->which = r->which; p->cmd = r->cmd; p->in_len = r->in_len; p->out_len = r->out_len;
    p->in_buf_len = r->in_buf_len; p->out_buf_len = r->out_buf_len; p->in_mode = r->in_mode; p->out_mode = r->out_mode;
    p->flags = r->flags;
    p->b = b;
    memcpy(p->in, r->in, r->in_len);
    memcpy(p->in_buf, r->in_buf, r->in_buf_len);
    if (!probe_wait(spl_probe_fn, p, &p->done, 200)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    n = snprintf(line, sizeof line, "SPLX %zu %u %s%08x %zu %zu\n", r->which, (unsigned)r->cmd, done ? "" : "TIMEOUT-",
                 done ? (unsigned)R_VALUE(p->rc) : 0u, r->out_len, r->out_buf_len);
    Result rc = n <= 0 || n >= (int)sizeof line ? RC_LIMIT : line_send(link, line);
    if (R_SUCCEEDED(rc)) rc = send_hex(link, done ? p->out : zeros, r->out_len, hex);       // a running thread
    if (R_SUCCEEDED(rc)) rc = send_hex(link, done ? p->out_buf : zeros, r->out_buf_len, hex);   // may still write
    // into it. With SPL_FLAG_OUT_HANDLES the handles the reply carried follow on a third line; the probe
    // thread has closed them already.
    if (R_SUCCEEDED(rc) && done && (r->flags & SPL_FLAG_OUT_HANDLES)) {
        int h = snprintf(line, sizeof line, "HANDLES");
        for (size_t i = 0; h > 0 && h < (int)sizeof line && i < SPL_HANDLES_MAX && p->out_handles[i] != INVALID_HANDLE; i++)
            h += snprintf(line + h, sizeof line - h, " %x", (unsigned)p->out_handles[i]);
        if (h <= 0 || h + 1 >= (int)sizeof line) rc = RC_LIMIT;
        else { line[h] = '\n'; rc = link->send_all(link->user, line, (size_t)h + 1); }
    }
    if (done) free(p);
    return rc;
}

// LOCAL only: the runtime keeps a table of service overrides (name -> session handle) that the loader fills
// before an NRO starts; smGetServiceWrapper uses such a handle instead of asking the service manager. This
// lists what the loader provisioned for this process. No IPC, no syscall.
static Result ovr(void *ctx, NbeLink *link) {
    (void)ctx;
    char line[80];
    unsigned found = 0;
    for (size_t i = 0; i < OVR_NAMES; i++) {
        const Handle h = smGetServiceOverride(smEncodeName(ovr_names[i]));
        if (h == INVALID_HANDLE) continue;
        found++;
        const int n = snprintf(line, sizeof line, "OVR %zu %s %08x\n", i, ovr_names[i], (unsigned)h);
        if (n <= 0 || n >= (int)sizeof line) return RC_LIMIT;
        const Result rc = line_send(link, line);
        if (R_FAILED(rc)) return rc;
    }
    const int n = snprintf(line, sizeof line, "OVR COUNT %u OF %zu\n", found, (size_t)OVR_NAMES);
    return n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
}

typedef struct {
    ResearchBackend *b;
    atomic_bool done;
    Result status_rc, lfs_rc, launch_rc, count_rc;
    HenStatus status;
    HenLayeredFsStatus lfs;
    HenApplicationLaunchStatus launch;
    u32 plugin_count;
    HenPluginName names[HEN_MAX_PLUGINS];
    Result name_rcs[HEN_MAX_PLUGINS];
} HenInfo;

static void *hen_info_fn(void *arg) {
    HenInfo *p = arg;
    p->status_rc = hen_ensure(p->b);
    if (R_FAILED(p->status_rc)) goto done;
    p->status_rc = henGetStatus(&p->b->hen, &p->status);
    p->lfs_rc = henGetLayeredFsStatus(&p->b->hen, &p->lfs);
    p->launch_rc = henGetApplicationLaunchStatus(&p->b->hen, &p->launch);
    p->count_rc = henGetPluginCount(&p->b->hen, &p->plugin_count);
    if (R_SUCCEEDED(p->count_rc) && p->plugin_count > HEN_MAX_PLUGINS) p->count_rc = RC_LIMIT;
    for (u32 i = 0; R_SUCCEEDED(p->count_rc) && i < p->plugin_count; i++)
        p->name_rcs[i] = henGetPluginName(&p->b->hen, i, &p->names[i]);
done:
    atomic_store(&p->done, true);
    return NULL;
}

// HEN's read-only status blocks, one line each (all zero when a request did not complete).
static Result hen_info(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    HenInfo *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->b = b;
    if (!probe_wait(hen_info_fn, p, &p->done, 100)) { p->status_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    char line[400];
    int n = snprintf(line, sizeof line,
        "HEN STATUS %s%08x %llu %u %08x\n"
        "HEN LAYEREDFS %s%08x %u %08x %016llx\n"
        "HEN LAUNCH %s%08x %08x %08x %llu %016llx %u %u %u %08x %u %u %u\n"
        "HEN PLUGINS %s%08x %u\n",
        done ? "" : "TIMEOUT-", done ? (unsigned)R_VALUE(p->status_rc) : 0u,
        (unsigned long long)p->status.process_id, (unsigned)p->status.protocol_version,
        (unsigned)R_VALUE(p->status.initialization_result),
        done ? "" : "TIMEOUT-", done ? (unsigned)R_VALUE(p->lfs_rc) : 0u, (unsigned)p->lfs.phase,
        (unsigned)R_VALUE(p->lfs.result), (unsigned long long)p->lfs.codefs_binding_table,
        done ? "" : "TIMEOUT-", done ? (unsigned)R_VALUE(p->launch_rc) : 0u,
        (unsigned)R_VALUE(p->launch.hook_result), (unsigned)R_VALUE(p->launch.resume_result),
        (unsigned long long)p->launch.process_id, (unsigned long long)p->launch.program_id,
        (unsigned)p->launch.observed_count, (unsigned)p->launch.resumed_count,
        (unsigned)p->launch.overlay_stage, (unsigned)R_VALUE(p->launch.overlay_result),
        (unsigned)p->launch.overlay_files, (unsigned)p->launch.overlay_published,
        (unsigned)p->launch.overlay_route,
        done ? "" : "TIMEOUT-", done ? (unsigned)R_VALUE(p->count_rc) : 0u, (unsigned)p->plugin_count);
    Result rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    for (u32 i = 0; R_SUCCEEDED(rc) && done && R_SUCCEEDED(p->count_rc) && i < p->plugin_count && i < HEN_MAX_PLUGINS; i++) {
        char name[HEN_PLUGIN_NAME_SIZE + 1];
        for (size_t k = 0; k < HEN_PLUGIN_NAME_SIZE; k++) {
            const char c = (char)p->names[i].name[k];
            name[k] = c >= 0x20 && c < 0x7f ? c : (c ? '?' : '\0');
        }
        name[HEN_PLUGIN_NAME_SIZE] = 0;
        n = snprintf(line, sizeof line, "HEN PLUGIN %u %08x %s\n", i, (unsigned)R_VALUE(p->name_rcs[i]), name);
        rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (done) free(p);
    return rc;
}

typedef struct { ResearchBackend *b; atomic_bool done; Result rc; size_t which; u8 transport; } HenSvcProbe;

static void *hen_svc_fn(void *arg) {
    HenSvcProbe *p = arg;
    p->rc = RC_UNAVAILABLE;
    if (R_SUCCEEDED(hen_ensure(p->b))) {
        Handle session = INVALID_HANDLE;
        p->rc = hen_get_service(p->b, gated_names[p->which], p->transport, &session);
        if (R_SUCCEEDED(p->rc) && session != INVALID_HANDLE) svcCloseHandle(session);
    }
    atomic_store(&p->done, true);
    return NULL;
}

// ONE name per request; only names of the gated table (the proxy carries FS's identity). The answer line
// names the request form, so one name can be compared across forms: "HSVC spl:fs cmif 00000615" beside
// "HSVC spl:fs tipc 00000000" would mean the identity holds the service and only the form was refused.
static Result hen_svc(void *ctx, NbeLink *link, const char *name, u8 transport) {
    ResearchBackend *b = ctx;
    size_t which = SPL_SERVICES;
    for (size_t i = 0; i < SPL_SERVICES && which == SPL_SERVICES; i++)
        if (!strcmp(name, gated_names[i])) which = i;
    if (which == SPL_SERVICES || strlen(name) > 8) return RC_LIMIT;
    char line[80];
    if (atomic_load(&b->svc_leaked)) {
        const int n = snprintf(line, sizeof line, "HSVC %s REFUSED-LEAK\n", name);
        return n > 0 ? line_send(link, line) : RC_LIMIT;
    }
    HenSvcProbe *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->b = b;
    p->which = which;
    p->transport = transport;
    if (!probe_wait(hen_svc_fn, p, &p->done, 100)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    else if (R_SUCCEEDED(p->rc)) atomic_store(&gated_ok[which], true);
    const int n = snprintf(line, sizeof line, "HSVC %s %s %s%08x\n", name,
                           transport == SVC_TRANSPORT_TIPC ? "tipc" : "cmif", done ? "" : "TIMEOUT-",
                           done ? (unsigned)R_VALUE(p->rc) : 0u);
    if (done) free(p);
    return n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
}

// ---- v0.5.0-p26: the own session only ---------------------------------------------------------------
// A BIS partition as a filesystem (p15's control, which opened everything the HEN clone did) and a
// title's decrypted data filesystem by program id, both through the SDK's own wrappers on this
// process's own FS session. Read-only: listing and file reads; closed after each request.

static Result own_bis_open(ResearchBackend *b, const ResearchRequest *req) {
    if (!b->fs_ready) return RC_UNAVAILABLE;
    Result rc = fsOpenBisFileSystem(&b->fs, (FsBisPartitionId)(u32)req->save_id, "");
    if (R_SUCCEEDED(rc)) b->fs_open = true;
    return rc;
}

static Result data_open(ResearchBackend *b, const ResearchRequest *req) {
    if (!b->fs_ready) return RC_UNAVAILABLE;
    Result rc = fsOpenDataFileSystemByProgramId(&b->fs, req->title);
    if (R_SUCCEEDED(rc)) b->fs_open = true;
    return rc;
}

// Fixed READ-ONLY set:sys getters (TKS-1 Tier-2 flags): 47 QuestFlag, 73 WirelessLanEnableFlag,
// 95 AutoUpdateEnableFlag, 124 ErrorReportSharePermission, 141 InRepairProcessEnableFlag,
// 183 PlatformRegion. Out is passed as a 16-byte buffer (the libnx serviceDispatchOut shape).
static const u32 sets_get_cmds[] = {47, 73, 95, 124, 141, 183};

static Result sets(void *ctx, NbeLink *link) {
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;   // the SM session is occupied: see svc_open
    Service s = {0};
    Result rc = smGetService(&s, "set:sys");
    char line[96];
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "SET open %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    Result out_rc = 0;
    for (size_t i = 0; i < sizeof sets_get_cmds / sizeof sets_get_cmds[0]; i++) {
        u8 value[16] = {0};
        Result grc = serviceDispatchOut(&s, sets_get_cmds[i], value);
        u32 v = (u32)value[0] | (u32)value[1] << 8 | (u32)value[2] << 16 | (u32)value[3] << 24;
        snprintf(line, sizeof line, "SET %u %08x %u\n", (unsigned)sets_get_cmds[i],
                 (unsigned)R_VALUE(grc), (unsigned)v);
        if (R_FAILED(line_send(link, line))) { out_rc = RC_IO; break; }
    }
    serviceClose(&s);
    return out_rc;
}

// pl:s command 106 = the loaded policy version: the same query the owner's blacklist tool issues.
static Result plv(void *ctx, NbeLink *link) {
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;   // the SM session is occupied: see svc_open
    Service s = {0};
    Result rc = smGetService(&s, "pl:s");
    char line[96];
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "PLV open %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u8 value[16] = {0};
    Result grc = serviceDispatchOut(&s, 106, value);
    serviceClose(&s);
    u32 v = (u32)value[0] | (u32)value[1] << 8 | (u32)value[2] << 16 | (u32)value[3] << 24;
    snprintf(line, sizeof line, "PLV %08x %u\n", (unsigned)R_VALUE(grc), (unsigned)v);
    return line_send(link, line);
}
// ---- v0.5.0-p26: set:cal getters (read-only; library-defined command shapes) -----------------
// The calibration service answers the device-identity getters. Each is one fixed command; the
// caller selects ONE per request. Whatever comes back is returned verbatim as hex.
#define CAL_G(name, fn, T) static Result name(void *o) { return fn((T *)o); }
CAL_G(cal_bd_address, setcalGetBdAddress, SetCalBdAddress)
CAL_G(cal_config_id1, setcalGetConfigurationId1, SetCalConfigurationId1)
CAL_G(cal_serial, setcalGetSerialNumber, SetCalSerialNumber)
CAL_G(cal_battery_lot, setcalGetBatteryLot, SetBatteryLot)
CAL_G(cal_wlan_mac, setcalGetWirelessLanMacAddress, SetCalMacAddress)
CAL_G(cal_eci_cert, setcalGetEciDeviceCertificate, SetCalEccB233DeviceCertificate)
CAL_G(cal_eticket_cert, setcalGetEticketDeviceCertificate, SetCalRsa2048DeviceCertificate)
CAL_G(cal_ssl_cert, setcalGetSslCertificate, SetCalSslCertificate)
CAL_G(cal_ssl_key, setcalGetSslKey, SetCalSslKey)
CAL_G(cal_gamecard_cert, setcalGetGameCardCertificate, SetCalGameCardCertificate)
CAL_G(cal_gamecard_key, setcalGetGameCardKey, SetCalGameCardKey)
CAL_G(cal_eci_key, setcalGetEciDeviceKey, SetCalEccB233DeviceKey)
CAL_G(cal_eticket_key, setcalGetEticketDeviceKey, SetCalRsa2048DeviceKey)
CAL_G(cal_speaker, setcalGetSpeakerParameter, SetCalSpeakerParameter)
CAL_G(cal_eci_cert2, setcalGetEciDeviceCertificate2, SetCalRsa2048DeviceCertificate)
CAL_G(cal_eci_key2, setcalGetEciDeviceKey2, SetCalRsa2048DeviceKey)
CAL_G(cal_lcd_vendor, setcalGetLcdVendorId, u32)
CAL_G(cal_amiibo_key, setcalGetAmiiboKey, SetCalAmiiboKey)
CAL_G(cal_amiibo_ecqv, setcalGetAmiiboEcqvCertificate, SetCalAmiiboEcqvCertificate)
CAL_G(cal_amiibo_ecdsa, setcalGetAmiiboEcdsaCertificate, SetCalAmiiboEcdsaCertificate)
CAL_G(cal_amiibo_bls_key, setcalGetAmiiboEcqvBlsKey, SetCalAmiiboEcqvBlsKey)
CAL_G(cal_amiibo_bls_cert, setcalGetAmiiboEcqvBlsCertificate, SetCalAmiiboEcqvBlsCertificate)
CAL_G(cal_amiibo_root, setcalGetAmiiboEcqvBlsRootCertificate, SetCalAmiiboEcqvBlsRootCertificate)

static const struct { const char *name; Result (*fn)(void *out); size_t size; } cal_getters[] = {
    {"GetBdAddress", cal_bd_address, sizeof(SetCalBdAddress)},
    {"GetConfigurationId1", cal_config_id1, sizeof(SetCalConfigurationId1)},
    {"GetSerialNumber", cal_serial, sizeof(SetCalSerialNumber)},
    {"GetBatteryLot", cal_battery_lot, sizeof(SetBatteryLot)},
    {"GetWirelessLanMacAddress", cal_wlan_mac, sizeof(SetCalMacAddress)},
    {"GetEciDeviceCertificate", cal_eci_cert, sizeof(SetCalEccB233DeviceCertificate)},
    {"GetEticketDeviceCertificate", cal_eticket_cert, sizeof(SetCalRsa2048DeviceCertificate)},
    {"GetSslCertificate", cal_ssl_cert, sizeof(SetCalSslCertificate)},
    {"GetSslKey", cal_ssl_key, sizeof(SetCalSslKey)},
    {"GetGameCardCertificate", cal_gamecard_cert, sizeof(SetCalGameCardCertificate)},
    {"GetGameCardKey", cal_gamecard_key, sizeof(SetCalGameCardKey)},
    {"GetEciDeviceKey", cal_eci_key, sizeof(SetCalEccB233DeviceKey)},
    {"GetEticketDeviceKey", cal_eticket_key, sizeof(SetCalRsa2048DeviceKey)},
    {"GetSpeakerParameter", cal_speaker, sizeof(SetCalSpeakerParameter)},
    {"GetEciDeviceCertificate2", cal_eci_cert2, sizeof(SetCalRsa2048DeviceCertificate)},
    {"GetEciDeviceKey2", cal_eci_key2, sizeof(SetCalRsa2048DeviceKey)},
    {"GetLcdVendorId", cal_lcd_vendor, sizeof(u32)},
    {"GetAmiiboKey", cal_amiibo_key, sizeof(SetCalAmiiboKey)},
    {"GetAmiiboEcqvCertificate", cal_amiibo_ecqv, sizeof(SetCalAmiiboEcqvCertificate)},
    {"GetAmiiboEcdsaCertificate", cal_amiibo_ecdsa, sizeof(SetCalAmiiboEcdsaCertificate)},
    {"GetAmiiboEcqvBlsKey", cal_amiibo_bls_key, sizeof(SetCalAmiiboEcqvBlsKey)},
    {"GetAmiiboEcqvBlsCertificate", cal_amiibo_bls_cert, sizeof(SetCalAmiiboEcqvBlsCertificate)},
    {"GetAmiiboEcqvBlsRootCertificate", cal_amiibo_root, sizeof(SetCalAmiiboEcqvBlsRootCertificate)},
};
_Static_assert(sizeof(SetCalSslCertificate) <= 0x1000, "cal buffer");
_Static_assert(sizeof(SetCalRsa2048DeviceKey) <= 0x1000, "cal buffer");

static Result cal(void *ctx, NbeLink *link, u32 index) {
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;   // the SM session is occupied: see svc_open
    if (index >= sizeof cal_getters / sizeof cal_getters[0]) return RC_LIMIT;
    static u8 buffer[0x1000];
    static char hex[2 * 0x1000 + 2];
    memset(buffer, 0, sizeof buffer);
    Result rc = setcalInitialize();
    if (R_FAILED(rc)) return rc;
    rc = cal_getters[index].fn(buffer);
    setcalExit();
    const size_t size = cal_getters[index].size;
    for (size_t i = 0; i < size; i++) snprintf(hex + i * 2, 3, "%02x", buffer[i]);
    hex[2 * size] = '\n'; hex[2 * size + 1] = 0;
    char line[160];
    snprintf(line, sizeof line, "CAL %u %s %08x %zu\n", (unsigned)index, cal_getters[index].name,
             (unsigned)R_VALUE(rc), size);
    if (R_FAILED(line_send(link, line))) return RC_IO;
    return R_SUCCEEDED(link->send_all(link->user, hex, 2 * size + 1)) ? 0 : RC_IO;
}

// ---- v0.5.0-p26: generic set:cal command (read-only) ------------------------------------------------------
// Commands 44..119 of set:cal are file pairs on the calibration partition (even = size, odd = bytes;
// PKI-1 mapped the named ones: Ra/Certificate.der = 48/49, Cp/DeviceKey.bin = 44/45, ...). None takes
// input: each wants a raw out of at least 8 bytes and, for a read command, one non-fixed output
// buffer (settings 0009 handler shape, 23.0.1 listing). The server honors exactly the layout the SDK's
// "auto" mode emits — one pointer slot plus one B-type buffer, one of them empty (cmifRequestOutAutoBuffer)
// — and for a buffer that fits the session's pointer size the SDK fills the POINTER slot, which this
// server hands to the handler as NULL (seen live: every read <= 320 bytes answered "null buffer",
// every read >= 1024 bytes worked). So the caller selects:
//   mode 0 = auto, 1 = pointer, 2 = map-alias non-secure (both rejected 0xF601 by the type check),
//   mode 3 = the large form forced: empty pointer slot + B-type buffer, Normal mode (works for any size).
#define CALX_CMD_MAX 0x77
#define CALX_BUF_MAX 0x4000
#define CALX_MODE_MAX 3
#define CALX_RAW 0x40

static Result calx(void *ctx, NbeLink *link, u32 cmd, u32 length, u32 mode) {
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;   // the SM session is occupied: see svc_open
    if (cmd > CALX_CMD_MAX || length > CALX_BUF_MAX || mode > CALX_MODE_MAX) return RC_LIMIT;
    Service s = {0};
    Result rc = smGetService(&s, "set:cal");   // name proven registered (p3 census; every CAL call)
    char line[160];
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "CALX %u open %08x\n", (unsigned)cmd, (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    static u8 raw[CALX_RAW];
    static char hex[2 * CALX_RAW + 2 * CALX_BUF_MAX + 4];   // raw hex, '\n', buffer hex, '\n', NUL
    u8 *buf = length ? calloc(1, length) : NULL;
    if (length && !buf) { serviceClose(&s); return RC_IO; }
    memset(raw, 0, sizeof raw);
    static const u32 attrs[3] = {
        SfBufferAttr_Out | SfBufferAttr_HipcAutoSelect,
        SfBufferAttr_Out | SfBufferAttr_HipcPointer,
        SfBufferAttr_Out | SfBufferAttr_HipcMapAlias | SfBufferAttr_HipcMapTransferAllowsNonSecure |
            SfBufferAttr_HipcMapTransferAllowsNonDevice,
    };
    SfDispatchParams disp = {0};
    if (length) {
        if (mode == 3) {
            disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcPointer;
            disp.buffer_attrs.attr1 = SfBufferAttr_Out | SfBufferAttr_HipcMapAlias;
            disp.buffers[0] = (SfBuffer){ NULL, 0 };
            disp.buffers[1] = (SfBuffer){ buf, length };
        } else {
            disp.buffer_attrs.attr0 = attrs[mode];
            disp.buffers[0] = (SfBuffer){ buf, length };
        }
    }
    rc = serviceDispatchImpl(&s, cmd, NULL, 0, raw, sizeof raw, disp);
    serviceClose(&s);
    const u64 first = raw[0] | (u64)raw[1] << 8 | (u64)raw[2] << 16 | (u64)raw[3] << 24 |
                      (u64)raw[4] << 32 | (u64)raw[5] << 40 | (u64)raw[6] << 48 | (u64)raw[7] << 56;
    int n = snprintf(line, sizeof line, "CALX %u %u %u %08x %llu\n", (unsigned)cmd, (unsigned)length,
                     (unsigned)mode, (unsigned)R_VALUE(rc), (unsigned long long)first);
    if (n <= 0 || n >= (int)sizeof line) { free(buf); return RC_LIMIT; }
    Result out_rc = line_send(link, line);
    if (R_SUCCEEDED(out_rc)) {
        for (size_t i = 0; i < sizeof raw; i++) snprintf(hex + i * 2, 3, "%02x", raw[i]);
        size_t at = 2 * sizeof raw;
        if (length) {
            hex[at++] = '\n';
            for (size_t i = 0; i < length; i++) snprintf(hex + at + i * 2, 3, "%02x", buf[i]);
            at += 2 * length;
        }
        hex[at++] = '\n'; hex[at] = 0;
        out_rc = link->send_all(link->user, hex, at);
    }
    free(buf);
    return out_rc;
}
// ------------------------------------------------------------------------------------------
// Enumerate one save-data space through FS's own read-only info reader.
static Result saves(void *ctx, NbeLink *link, u32 space) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    FsSaveDataInfoReader reader;
    Result rc = fsOpenSaveDataInfoReader(&reader, (FsSaveDataSpaceId)space);
    if (R_FAILED(rc)) return rc;
    char line[256], uidhex[2 * sizeof(AccountUid) + 1];
    unsigned total = 0;
    for (unsigned i = 0; i < 1024; i++) {
        FsSaveDataInfo info = {0}; s64 count = 0;
        rc = fsSaveDataInfoReaderRead(&reader, &info, 1, &count);
        if (R_FAILED(rc) || count == 0) break;
        if (count != 1) { rc = RC_IO; break; }
        if (++total > 1000) { rc = RC_LIMIT; break; }
        const u8 *uid = (const u8 *)&info.uid;
        for (size_t k = 0; k < sizeof info.uid; k++) snprintf(uidhex + k * 2, 3, "%02x", uid[k]);
        snprintf(line, sizeof line,
                 "SAVE %016llx %u %u %s %016llx %016llx %llu %u %u\n",
                 (unsigned long long)info.save_data_id, info.save_data_space_id, info.save_data_type, uidhex,
                 (unsigned long long)info.system_save_data_id, (unsigned long long)info.application_id,
                 (unsigned long long)info.size, info.save_data_index, info.save_data_rank);
        rc = line_send(link, line);
        if (R_FAILED(rc)) break;
    }
    fsSaveDataInfoReaderClose(&reader);
    return R_FAILED(rc) ? rc : 0;
}

// Re-resolve the exact save from the info reader, then mount it. p57: the three client mount entries are
// the same request with a different FS-built descriptor, so the body is shared and `desc` picks the entry.
// Client command ids are measured in libounce's fs.o; the descriptor each FS handler builds is the audit's
// identification from the 0x1631e0 call sites in fs-text-thisboot.bin:
//   0 = cmd 51 fsOpenSaveDataFileSystem                    -> {flags 0, mode 0}  (rw-attr shape)
//   1 = cmd 53 fsOpenReadOnlySaveDataFileSystem            -> {flags 1, mode 1}  (read-only shape)
//   2 = cmd 52 fsOpenSaveDataFileSystemBySystemSaveDataId  -> {flags 1, mode 2}  (system shape)
// The descriptor is built inside FS and is not on the wire, so these are every shape a client can request.
// Nothing here writes save content.
static Result sys_save_mount(ResearchBackend *b, const ResearchRequest *req, u8 desc) {
    if (!b->fs_ready) return RC_UNAVAILABLE;
    FsSaveDataInfoReader reader;
    Result rc = fsOpenSaveDataInfoReader(&reader, (FsSaveDataSpaceId)req->save_space);
    if (R_FAILED(rc)) return rc;
    bool found = false;
    FsSaveDataInfo info = {0};
    for (unsigned i = 0; i < 4096; i++) {
        s64 count = 0;
        rc = fsSaveDataInfoReaderRead(&reader, &info, 1, &count);
        if (R_FAILED(rc) || count == 0) break;
        if (count != 1) { rc = RC_IO; break; }
        if (info.save_data_id == req->save_id && info.save_data_space_id == req->save_space &&
            info.save_data_type == req->save_type) { found = true; break; }
    }
    fsSaveDataInfoReaderClose(&reader);
    if (R_FAILED(rc)) return rc;
    if (!found) return RC_MISMATCH;
    FsSaveDataAttribute attr = {0};
    attr.application_id = info.application_id;
    attr.system_save_data_id = info.system_save_data_id;
    attr.save_data_type = info.save_data_type;
    attr.save_data_rank = info.save_data_rank;
    attr.save_data_index = info.save_data_index;
    attr.uid = info.uid;
    if (desc == 0) rc = fsOpenSaveDataFileSystem(&b->fs, info.save_data_space_id, &attr);
    else if (desc == 1) rc = fsOpenReadOnlySaveDataFileSystem(&b->fs, info.save_data_space_id, &attr);
    else rc = fsOpenSaveDataFileSystemBySystemSaveDataId(&b->fs, info.save_data_space_id, &attr);
    if (R_SUCCEEDED(rc)) { b->fs_open = true; b->save_info = info; }
    return rc;
}

// The optional 4th token overrides the entry point; with no token the default is exactly what the command
// sent before p57 (SFILES = read-only, SFILES2 = BySystem, SFILES3 = rw-attr).
static Result sys_save_open(ResearchBackend *b, const ResearchRequest *req) {
    return sys_save_mount(b, req, req->save_desc_set ? req->save_desc : 1);
}

static Result sys_save_open2(ResearchBackend *b, const ResearchRequest *req) {
    return sys_save_mount(b, req, req->save_desc_set ? req->save_desc : 2);
}

static Result sys_save_open3(ResearchBackend *b, const ResearchRequest *req) {
    return sys_save_mount(b, req, req->save_desc_set ? req->save_desc : 0);
}

static Result list_save2(void *ctx, const ResearchRequest *req, NbeLink *link) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = sys_save_open2(b, req);
    if (R_FAILED(rc)) return rc;
    unsigned total = 0;
    bool cut = false;
    rc = bcat_walk(b, link, "/", 0, &total, &SAVE_LIMITS, &cut);
    if (R_SUCCEEDED(rc) && cut) rc = line_send(link, "TRUNCATED\n");
    backend_close(b);
    return rc;
}

static Result list_save3(void *ctx, const ResearchRequest *req, NbeLink *link) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = sys_save_open3(b, req);
    if (R_FAILED(rc)) return rc;
    unsigned total = 0;
    bool cut = false;
    rc = bcat_walk(b, link, "/", 0, &total, &SAVE_LIMITS, &cut);
    if (R_SUCCEEDED(rc) && cut) rc = line_send(link, "TRUNCATED\n");
    backend_close(b);
    return rc;
}

static Result list_save(void *ctx, const ResearchRequest *req, NbeLink *link) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = req->kind == ResearchOwnBis  ? own_bis_open(b, req)
              : req->kind == ResearchDataFs ? data_open(b, req)
              : sys_save_open(b, req);
    if (R_FAILED(rc)) return rc;
    unsigned total = 0;
    bool cut = false;
    rc = bcat_walk(b, link, "/", 0, &total,
                   req->kind == ResearchSysSave ? &SAVE_LIMITS : &ROOT_LIMITS, &cut);
    if (R_SUCCEEDED(rc) && cut) rc = line_send(link, "TRUNCATED\n");   // an inventory that ended at a limit
    backend_close(b);
    return rc;
}

// p57: THE discriminator. FS's mount core builds {flags 1, mode 2} for exactly one client entry,
// fsOpenSaveDataFileSystemBySystemSaveDataId, and mode 2 is the byte the live registry shows free on the
// held system saves (hid 0x240/0x241, settings 0x52, ns 0x49 hold mode 1 at record+0x40). This request is
// that entry on a literal attribute — no info-reader round trip, no other call — so its result code is the
// discrimination: 0 means the mode-2 mount of a held save works; 0xE02 means the entry this SDK names is
// not the {1,2} shape (or another gate refuses it). The mount is listed and dropped; READ-ONLY.
#define MOUNTM2_ID 0x8000000000000240ULL
static Result mount_m2(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    backend_close(b);
    FsSaveDataAttribute attr = {0};
    attr.system_save_data_id = MOUNTM2_ID;
    attr.save_data_type = FsSaveDataType_System;
    Result rc = fsOpenSaveDataFileSystemBySystemSaveDataId(&b->fs, FsSaveDataSpaceId_System, &attr);
    char line[128];
    snprintf(line, sizeof line, "MOUNTM2 %016llx space 0 type 0 desc 00000201 rc %08x\n",
             (unsigned long long)MOUNTM2_ID, (unsigned)R_VALUE(rc));
    Result out = line_send(link, line);
    if (R_FAILED(out)) return out;
    if (R_FAILED(rc)) { backend_close(b); return 0; }   // the result code is the answer; report, do not fail the request
    b->fs_open = true;
    unsigned total = 0;
    bool cut = false;
    rc = bcat_walk(b, link, "/", 0, &total, &SAVE_LIMITS, &cut);
    if (R_SUCCEEDED(rc) && cut) rc = line_send(link, "TRUNCATED\n");
    snprintf(line, sizeof line, "MOUNTM2 FILES %u\n", total);
    if (R_SUCCEEDED(rc)) rc = line_send(link, line);
    backend_close(b);
    return rc;
}

// p33: write-side save access. The mount is sys_save_open3 (fsOpenSaveDataFileSystem, the read-write
// entry); every request mounts, acts, commits and closes, so nothing is left open behind a request.
static Result save_path_of(const ResearchRequest *req, char *path, size_t cap) {
    if (req->kind != ResearchSysSave || !req->path[0]) return RC_MISMATCH;
    if (req->path[0] == '/') snprintf(path, cap, "%s", req->path);
    else snprintf(path, cap, "/%s", req->path);
    return 0;
}

static Result save_write(void *ctx, const ResearchRequest *req, u64 offset, const u8 *data, size_t size,
                        u8 *stage) {
    ResearchBackend *b = ctx;
    *stage = 0;
    backend_close(b);
    Result rc = sys_save_open2(b, req);
    if (R_FAILED(rc)) return rc;
    char path[FS_MAX_PATH] = {0};
    rc = save_path_of(req, path, sizeof path);
    if (R_SUCCEEDED(rc)) { *stage = 1; rc = fsFsOpenFile(&b->fs, path, FsOpenMode_Read | FsOpenMode_Write, &b->file); }
    if (R_SUCCEEDED(rc)) b->file_open = true;
    if (R_SUCCEEDED(rc)) { *stage = 2; rc = fsFileWrite(&b->file, (s64)offset, data, size, FsWriteOption_Flush); }
    if (b->file_open) { fsFileClose(&b->file); b->file_open = false; }   // commit with no file handle open
    if (R_SUCCEEDED(rc)) { *stage = 3; rc = fsFsCommit(&b->fs); }
    backend_close(b);
    *stage += 0x10;   // reached the end
    return rc;
}

// p37: one-shot boot action. The save mount window exists only right after boot, so this does the whole
// sequence in one request: derive FS's base from the memory map, walk the save registry to the 0x49 record,
// clear its mode-1 in-use byte, then mount the save and write 8 zero bytes at /entry+0x10.
#define NS49_ID 0x8000000000000049ULL
static Result fs_query(void *ctx, u64 address, ResearchFsRegion *out);
static Result fs_read(void *ctx, u64 address, void *buffer, size_t size);
static Result ro_data(void *ctx, NbeLink *link, u64 va, u64 expected, u64 replacement);

static u64 g_stage0_before;
static u64 g_stage0_ver;
static u64 g_stage0_ver_after, g_stage0_stage_after;
static bool g_stage0_verified;
static u32 g_stage0_rcs[4];      // open, read, write, commit
static bool g_stage0_wrote;

// p38: one mount, read -> decide -> write -> commit. Reading first means we report what the value was
// (that is the reboot-persistence answer) and we never write when it is already zero.
static Result stage0_impl(void *ctx, NbeLink *link, char *msg, size_t cap) {
    ResearchBackend *b = ctx;
    u64 base = 0;
    for (u64 a = 0x10000000ULL; a != 0;) {
        ResearchFsRegion r = {0};
        Result q = fs_query(ctx, a, &r);
        if (R_FAILED(q)) break;
        if (r.type == 3 && r.size == 0x24d000) { base = r.address; break; }
        u64 n = r.address + r.size;
        if (n <= a) n = a + 0x1000;
        a = n;
    }
    if (!base) { snprintf(msg, cap, "STAGE0 no-base"); return RC_MISMATCH; }

    const u64 sent = base + 0x2b9000 + 0x258;
    u64 pair[2] = {0, 0};
    Result rc = fs_read(ctx, sent, pair, sizeof pair);
    if (R_FAILED(rc)) { snprintf(msg, cap, "STAGE0 sentinel rc %08x", (unsigned)rc); return rc; }
    u64 node = pair[1] ? pair[1] : pair[0];
    u64 rec = 0;
    for (int i = 0; i < 200 && node && node != sent; i++) {
        u8 n0[0x30];
        rc = fs_read(ctx, node, n0, sizeof n0);
        if (R_FAILED(rc)) break;
        u64 next, rp, id;
        memcpy(&next, n0 + 0x08, 8);
        memcpy(&rp,   n0 + 0x10, 8);
        memcpy(&id,   n0 + 0x28, 8);
        if (id == NS49_ID) { rec = rp; break; }
        node = next;
    }
    if (!rec) { snprintf(msg, cap, "STAGE0 no-record"); return RC_MISMATCH; }

    u8 rd[0x50];
    rc = fs_read(ctx, rec, rd, sizeof rd);
    if (R_FAILED(rc)) return rc;
    u64 vptr, rid, lock;
    memcpy(&vptr, rd, 8); memcpy(&rid, rd + 0x48, 8); memcpy(&lock, rd + 0x40, 8);
    if (rid != NS49_ID || (vptr != base + 0x2b57b0 && vptr != base + 0x2b5810)) {
        snprintf(msg, cap, "STAGE0 record-shape-mismatch rec %016llx vptr %016llx",
                 (unsigned long long)rec, (unsigned long long)vptr);
        return RC_MISMATCH;
    }
    if (lock & 0xff) {
        Result cr = ro_data(ctx, link, rec + 0x40, lock, lock & ~0xffULL);
        if (R_FAILED(cr)) { snprintf(msg, cap, "STAGE0 unlock rc %08x", (unsigned)cr); return cr; }
    }

    backend_close(b);
    g_stage0_before = 0; g_stage0_wrote = false;
    for (int i = 0; i < 4; i++) g_stage0_rcs[i] = 0;
    ResearchRequest req;
    memset(&req, 0, sizeof req);
    req.kind = ResearchSysSave;
    req.save_id = NS49_ID;
    req.save_space = 0;
    req.save_type = 0;
    snprintf(req.path, sizeof req.path, "/entry");
    Result open_rc = sys_save_open2(b, &req);
    g_stage0_rcs[0] = open_rc;
    if (R_FAILED(open_rc)) {
        snprintf(msg, cap, "STAGE0 rec %016llx open %08x", (unsigned long long)rec, (unsigned)open_rc);
        backend_close(b);
        return open_rc;
    }
    char path[FS_MAX_PATH] = "/entry";
    Result file_rc = fsFsOpenFile(&b->fs, path, FsOpenMode_Read | FsOpenMode_Write, &b->file);
    g_stage0_rcs[1] = file_rc;
    if (R_SUCCEEDED(file_rc)) {
        b->file_open = true;
        u8 head[0x20] = {0};
        u64 got = 0;
        Result rd_rc = fsFileRead(&b->file, 0, head, sizeof head, FsReadOption_None, &got);
        g_stage0_rcs[1] = rd_rc;
        if (R_SUCCEEDED(rd_rc)) {
            memcpy(&g_stage0_ver, head + 0x08, 8);     // record A: version|0x3_00000000  -> the update gate
            memcpy(&g_stage0_before, head + 0x10, 8);  // record B[0]: the "stage" field
        }
        if (R_SUCCEEDED(rd_rc)) {
            // ns:vm cmd1200 returns "needs update" iff latest_cnmt_version(entry.appId) < (u32)entry.version.
            // version_u32 = 0 with the tag 3 preserved makes that comparison false; zeroing record B keeps the
            // stage at 0. Both writes happen inside this single mount, before one commit.
            static const u8 ver0[8] = {0, 0, 0, 0, 3, 0, 0, 0};   // u64 0x0000000300000000
            static const u8 zeros[8] = {0};
            bool did = false;
            if (g_stage0_ver != 0x0000000300000000ULL) {
                Result wr = fsFileWrite(&b->file, 0x08, ver0, sizeof ver0, FsWriteOption_Flush);
                g_stage0_rcs[2] = wr;
                did = did || R_SUCCEEDED(wr);
            }
            if (g_stage0_before != 0) {
                Result wr = fsFileWrite(&b->file, 0x10, zeros, sizeof zeros, FsWriteOption_Flush);
                g_stage0_rcs[2] = wr;
                did = did || R_SUCCEEDED(wr);
            }
            g_stage0_wrote = did;
        }
        // read back inside the SAME mount: this is the proof that the write landed, without a second mount
        u8 after[0x20] = {0};
        u64 got2 = 0;
        if (R_SUCCEEDED(fsFileRead(&b->file, 0, after, sizeof after, FsReadOption_None, &got2))) {
            memcpy(&g_stage0_ver_after, after + 0x08, 8);
            memcpy(&g_stage0_stage_after, after + 0x10, 8);
            g_stage0_verified = true;
        }
        fsFileClose(&b->file);
        b->file_open = false;
        if (g_stage0_wrote) {
            Result cm_rc = fsFsCommit(&b->fs);
            g_stage0_rcs[3] = cm_rc;
            snprintf(msg, cap, "STAGE0 ver %016llx->%016llx stage %016llx->%016llx%s action %s open %08x read %08x write %08x commit %08x",
                     (unsigned long long)g_stage0_ver, (unsigned long long)g_stage0_ver_after,
                     (unsigned long long)g_stage0_before, (unsigned long long)g_stage0_stage_after,
                     g_stage0_verified ? "" : " (READBACK-FAILED)",
                     R_SUCCEEDED(cm_rc) ? "written" : "write-failed",
                     (unsigned)g_stage0_rcs[0], (unsigned)g_stage0_rcs[1], (unsigned)g_stage0_rcs[2], (unsigned)cm_rc);
            backend_close(b);
            return cm_rc;
        }
        snprintf(msg, cap, "STAGE0 ver %016llx->%016llx stage %016llx->%016llx%s action none open %08x read %08x",
                 (unsigned long long)g_stage0_ver, (unsigned long long)g_stage0_ver_after,
                 (unsigned long long)g_stage0_before, (unsigned long long)g_stage0_stage_after,
                 g_stage0_verified ? "" : " (READBACK-FAILED)",
                 (unsigned)g_stage0_rcs[0], (unsigned)g_stage0_rcs[1]);
        backend_close(b);
        return 0;
    }
    snprintf(msg, cap, "STAGE0 rec %016llx file %08x", (unsigned long long)rec, (unsigned)file_rc);
    backend_close(b);
    return file_rc;
}

static Result stage0(void *ctx, NbeLink *link) {
    char msg[200];
    Result rc = stage0_impl(ctx, link, msg, sizeof msg);
    char line[216];
    snprintf(line, sizeof line, "%s\n", msg);
    line_send(link, line);
    return rc;
}

// p47: the portal-browser gate. The applet branch at libweb 0x753a24 reads a state byte and does:
//   0 -> returns, posts nothing   1 -> posts "update required = 1" (the dialog we see)
//   2 -> posts "required = 0" (loads the page)   3 -> returns
// The byte lives at ns ctx+0x79ab8+0xc, is set ONLY by the safe-version request's result (0 -> 3,
// 0x3fc89 -> 2, 0x8c89 -> unchanged, anything else -> 1) or by the debug-gated cmd 3102 which writes a
// constant 0, and it is restored from the save at boot (/entry+0x10) when the firmware triple at +0x20
// matches. So writing that one saved byte is the only offline way to clear a state-1 trip. This reuses
// STAGE0's exact sequence: one mount, read -> decide -> write -> read back -> close -> commit.
static Result portal_impl(void *ctx, NbeLink *link, char *msg, size_t cap, u32 state) {
    ResearchBackend *b = ctx;
    u64 base = 0;
    for (u64 a = 0x10000000ULL; a != 0;) {
        ResearchFsRegion r = {0};
        Result q = fs_query(ctx, a, &r);
        if (R_FAILED(q)) break;
        if (r.type == 3 && r.size == 0x24d000) { base = r.address; break; }
        u64 n = r.address + r.size;
        if (n <= a) n = a + 0x1000;
        a = n;
    }
    if (!base) { snprintf(msg, cap, "PORTAL no-base"); return RC_MISMATCH; }

    const u64 sent = base + 0x2b9000 + 0x258;
    u64 pair[2] = {0, 0};
    Result rc = fs_read(ctx, sent, pair, sizeof pair);
    if (R_FAILED(rc)) { snprintf(msg, cap, "PORTAL sentinel %08x", (unsigned)rc); return rc; }
    u64 node = pair[1] ? pair[1] : pair[0], rec = 0;
    for (int i = 0; i < 200 && node && node != sent; i++) {
        u8 n0[0x30];
        rc = fs_read(ctx, node, n0, sizeof n0);
        if (R_FAILED(rc)) break;
        u64 next, rp, rid;
        memcpy(&next, n0 + 0x08, 8);
        memcpy(&rp,   n0 + 0x10, 8);
        memcpy(&rid,  n0 + 0x28, 8);
        if (rid == NS49_ID) { rec = rp; break; }
        node = next;
    }
    if (!rec) { snprintf(msg, cap, "PORTAL no-record"); return RC_MISMATCH; }
    u8 rd[0x50];
    rc = fs_read(ctx, rec, rd, sizeof rd);
    if (R_FAILED(rc)) return rc;
    u64 vptr, rid, lock;
    memcpy(&vptr, rd, 8); memcpy(&rid, rd + 0x48, 8); memcpy(&lock, rd + 0x40, 8);
    if (rid != NS49_ID || (vptr != base + 0x2b57b0 && vptr != base + 0x2b5810)) {
        snprintf(msg, cap, "PORTAL record-shape rec %016llx vptr %016llx",
                 (unsigned long long)rec, (unsigned long long)vptr);
        return RC_MISMATCH;
    }
    if (lock & 0xff) {
        Result cr = ro_data(ctx, link, rec + 0x40, lock, lock & ~0xffULL);
        if (R_FAILED(cr)) { snprintf(msg, cap, "PORTAL unlock %08x", (unsigned)cr); return cr; }
    }

    backend_close(b);
    ResearchRequest req;
    memset(&req, 0, sizeof req);
    req.kind = ResearchSysSave;
    req.save_id = NS49_ID;
    req.save_space = 0;
    req.save_type = 0;
    snprintf(req.path, sizeof req.path, "/entry");
    Result open_rc = sys_save_open2(b, &req);
    if (R_FAILED(open_rc)) {
        snprintf(msg, cap, "PORTAL rec %016llx mount %08x", (unsigned long long)rec, (unsigned)open_rc);
        backend_close(b);
        return open_rc;
    }
    Result file_rc = fsFsOpenFile(&b->fs, "/entry", FsOpenMode_Read | FsOpenMode_Write, &b->file);
    if (R_FAILED(file_rc)) {
        snprintf(msg, cap, "PORTAL mount ok file %08x", (unsigned)file_rc);
        backend_close(b);
        return file_rc;
    }
    b->file_open = true;                      // must be closed before the commit

    u8 head[0x30] = {0};
    u64 got = 0;
    Result rd_rc = fsFileRead(&b->file, 0, head, sizeof head, FsReadOption_None, &got);
    if (R_FAILED(rd_rc) || got < 0x30) {
        fsFileClose(&b->file); b->file_open = false;
        snprintf(msg, cap, "PORTAL read %08x got %llu", (unsigned)rd_rc, (unsigned long long)got);
        backend_close(b);
        return R_FAILED(rd_rc) ? rd_rc : RC_MISMATCH;
    }
    u64 ver = 0;
    memcpy(&ver, head + 0x08, 8);
    u8 state_before = head[0x10];

    static const u8 ver0[8] = {0, 0, 0, 0, 3, 0, 0, 0};   // keep the tag, zero the comparable u32
    u8 state_byte = (u8)(state & 0xff);
    bool wrote = false;
    Result wr_rc = 0;
    if (ver != 0x0000000300000000ULL) {
        wr_rc = fsFileWrite(&b->file, 0x08, ver0, sizeof ver0, FsWriteOption_Flush);
        if (R_SUCCEEDED(wr_rc)) wrote = true;
    }
    if (R_SUCCEEDED(wr_rc) && state_before != state_byte) {
        // ONE byte only: 0x11.. are left alone so the firmware triple at 0x20 still matches at boot
        wr_rc = fsFileWrite(&b->file, 0x10, &state_byte, 1, FsWriteOption_Flush);
        if (R_SUCCEEDED(wr_rc)) wrote = true;
    }

    u8 after[0x30] = {0};
    u64 got2 = 0;
    bool exact = false;
    if (R_SUCCEEDED(fsFileRead(&b->file, 0, after, sizeof after, FsReadOption_None, &got2)) && got2 >= 0x30) {
        u64 ver2 = 0;
        memcpy(&ver2, after + 0x08, 8);
        exact = (ver2 == 0x0000000300000000ULL) && (after[0x10] == state_byte) &&
                (memcmp(after + 0x20, head + 0x20, 4) == 0);   // the version triple must be intact
    }
    fsFileClose(&b->file);
    b->file_open = false;
    Result cm_rc = 0;
    if (wrote) cm_rc = fsFsCommit(&b->fs);
    u64 ver_after = 0;
    memcpy(&ver_after, after + 0x08, 8);
    snprintf(msg, cap, "PORTAL ver %016llx->%016llx state %02x->%02x%s action %s write %08x commit %08x",
             (unsigned long long)ver, (unsigned long long)ver_after, state_before, after[0x10],
             exact ? " exact" : " READBACK-MISMATCH", wrote ? "written" : "none",
             (unsigned)wr_rc, (unsigned)cm_rc);
    backend_close(b);
    if (R_FAILED(wr_rc)) return wr_rc;
    if (!exact) return RC_MISMATCH;
    return cm_rc;
}

static Result portal(void *ctx, NbeLink *link, u32 state) {
    char msg[240];
    Result rc = portal_impl(ctx, link, msg, sizeof msg, state);
    char line[256];
    snprintf(line, sizeof line, "%s\n", msg);
    line_send(link, line);
    return rc;
}

// p41: one-shot in-place patch inside ANY save, in ONE mount. Same discipline as STAGE0 (derive FS's base,
// walk the registry to the id, clear the mode-1 in-use byte, mount, act, read back, close, commit) but the
// target id / path / offset / bytes come from the client. This is the delivery vehicle for the boot-parse
// lane: a service parses its own store at startup, so a crafted field must be on disk before that service
// starts, and a held save gives exactly one mount after the record byte is cleared. The patch is a no-op
// when the bytes on disk already match, so re-running it is free.
static Result poison_impl(void *ctx, NbeLink *link, char *msg, size_t cap, u64 id, const char *path,
                          u64 off, const u8 *data, u32 len, u64 newsize) {
    ResearchBackend *b = ctx;
    u64 base = 0;
    for (u64 a = 0x10000000ULL; a != 0;) {
        ResearchFsRegion r = {0};
        Result q = fs_query(ctx, a, &r);
        if (R_FAILED(q)) break;
        if (r.type == 3 && r.size == 0x24d000) { base = r.address; break; }
        u64 n = r.address + r.size;
        if (n <= a) n = a + 0x1000;
        a = n;
    }
    if (!base) { snprintf(msg, cap, "POISON no-base"); return RC_MISMATCH; }

    const u64 sent = base + 0x2b9000 + 0x258;
    u64 pair[2] = {0, 0};
    Result rc = fs_read(ctx, sent, pair, sizeof pair);
    if (R_FAILED(rc)) { snprintf(msg, cap, "POISON sentinel %08x", (unsigned)rc); return rc; }
    u64 node = pair[1] ? pair[1] : pair[0], rec = 0;
    for (int i = 0; i < 200 && node && node != sent; i++) {
        u8 n0[0x30];
        rc = fs_read(ctx, node, n0, sizeof n0);
        if (R_FAILED(rc)) break;
        u64 next, rp, rid;
        memcpy(&next, n0 + 0x08, 8);
        memcpy(&rp,   n0 + 0x10, 8);
        memcpy(&rid,  n0 + 0x28, 8);
        if (rid == id) { rec = rp; break; }
        node = next;
    }
    if (!rec) { snprintf(msg, cap, "POISON id %016llx no-record", (unsigned long long)id); return RC_MISMATCH; }

    u8 rd[0x50];
    rc = fs_read(ctx, rec, rd, sizeof rd);
    if (R_FAILED(rc)) return rc;
    u64 vptr, rid, lock;
    memcpy(&vptr, rd, 8); memcpy(&rid, rd + 0x48, 8); memcpy(&lock, rd + 0x40, 8);
    if (rid != id || (vptr != base + 0x2b57b0 && vptr != base + 0x2b5810)) {
        snprintf(msg, cap, "POISON id %016llx record-shape rec %016llx vptr %016llx",
                 (unsigned long long)id, (unsigned long long)rec, (unsigned long long)vptr);
        return RC_MISMATCH;
    }
    if (lock & 0xff) {
        Result cr = ro_data(ctx, link, rec + 0x40, lock, lock & ~0xffULL);
        if (R_FAILED(cr)) { snprintf(msg, cap, "POISON unlock %08x", (unsigned)cr); return cr; }
    }

    backend_close(b);
    ResearchRequest req;
    memset(&req, 0, sizeof req);
    req.kind = ResearchSysSave;
    req.save_id = id;
    req.save_space = 0;
    req.save_type = 0;
    snprintf(req.path, sizeof req.path, "%s", path);
    Result open_rc = sys_save_open2(b, &req);
    if (R_FAILED(open_rc)) {
        snprintf(msg, cap, "POISON rec %016llx mount %08x", (unsigned long long)rec, (unsigned)open_rc);
        backend_close(b);
        return open_rc;
    }
    Result file_rc = fsFsOpenFile(&b->fs, path, FsOpenMode_Read | FsOpenMode_Write, &b->file);
    if (R_FAILED(file_rc)) {
        snprintf(msg, cap, "POISON mount ok file %08x", (unsigned)file_rc);
        backend_close(b);
        return file_rc;
    }
    b->file_open = true;

    u8 before[8] = {0}, after[8] = {0};
    u8 cur[512];
    u64 got = 0;
    Result rd_rc = fsFileRead(&b->file, (s64)off, cur, len, FsReadOption_None, &got);
    if (R_SUCCEEDED(rd_rc) && got == len) memcpy(before, cur, len < 8 ? len : 8);
    bool same = R_SUCCEEDED(rd_rc) && got == len && memcmp(cur, data, len) == 0;

    Result size_rc = 0, wr_rc = 0, back_rc = 0, cm_rc = 0;
    bool wrote = false;
    if (!same && R_SUCCEEDED(rd_rc)) {
        if (newsize) {
            size_rc = fsFileSetSize(&b->file, (s64)newsize);
            if (R_FAILED(size_rc)) goto finish;
        }
        wr_rc = fsFileWrite(&b->file, (s64)off, data, len, FsWriteOption_Flush);
        wrote = R_SUCCEEDED(wr_rc);
        if (wrote) {
            u8 cur2[512];
            u64 got2 = 0;
            back_rc = fsFileRead(&b->file, (s64)off, cur2, len, FsReadOption_None, &got2);
            if (R_SUCCEEDED(back_rc) && got2 == len) memcpy(after, cur2, len < 8 ? len : 8);
            if (R_FAILED(back_rc) || got2 != len || memcmp(cur2, data, len) != 0) {
                snprintf(msg, cap, "POISON id %016llx off %llx len %x READBACK-MISMATCH write %08x back %08x",
                         (unsigned long long)id, (unsigned long long)off, (unsigned)len,
                         (unsigned)wr_rc, (unsigned)back_rc);
                fsFileClose(&b->file);
                b->file_open = false;
                backend_close(b);
                return RC_MISMATCH;
            }
        }
    }
finish:
    fsFileClose(&b->file);
    b->file_open = false;
    if (wrote) cm_rc = fsFsCommit(&b->fs);
    snprintf(msg, cap, "POISON id %016llx off %llx len %x before %016llx after %016llx action %s read %08x size %08x write %08x back %08x commit %08x",
             (unsigned long long)id, (unsigned long long)off, (unsigned)len,
             (unsigned long long)*(const u64 *)(const void *)before,
             (unsigned long long)*(const u64 *)(const void *)after,
             wrote ? (R_SUCCEEDED(cm_rc) ? "written" : "commit-failed") : (same ? "same" : "read-failed"),
             (unsigned)rd_rc, (unsigned)size_rc, (unsigned)wr_rc, (unsigned)back_rc, (unsigned)cm_rc);
    backend_close(b);
    return wrote ? cm_rc : (same ? 0 : rd_rc);
}

static Result poison(void *ctx, NbeLink *link, u64 id, const char *path, u64 off,
                     const u8 *data, u32 len, u64 newsize) {
    char msg[288];
    Result rc = poison_impl(ctx, link, msg, sizeof msg, id, path, off, data, len, newsize);
    char line[304];
    snprintf(line, sizeof line, "%s\n", msg);
    line_send(link, line);
    return rc;
}

// p42: the same one-shot mount as poison, but the payload is a whole SD file. The confirmed account avatar
// defect needs a file larger than the 0x80000 destination window, i.e. far more than one wire request, so
// the bytes come from the card: read it all first (heap, capped), then mount once, write in chunks, read
// back, hash both sides, close and commit. Nothing is mounted until the payload is fully in memory.
#define POISONF_MAX 0x400000ULL
static Result poisonf_impl(void *ctx, NbeLink *link, char *msg, size_t cap, u64 id, const char *dest,
                           const char *src, u64 newsize) {
    ResearchBackend *b = ctx;
    u8 *payload = NULL;
    size_t size = 0;
    Result rc = 0;

    FILE *f = fopen(src, "rb");
    if (!f) { snprintf(msg, cap, "POISONF src-open"); return RC_IO; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); snprintf(msg, cap, "POISONF src-seek"); return RC_IO; }
    long end = ftell(f);
    if (end <= 0 || (unsigned long)end > POISONF_MAX) {
        fclose(f);
        snprintf(msg, cap, "POISONF src-size %ld (cap %llu)", end, (unsigned long long)POISONF_MAX);
        return RC_LIMIT;
    }
    size = (size_t)end;
    rewind(f);
    payload = malloc(size);
    if (!payload) { fclose(f); snprintf(msg, cap, "POISONF no-memory %zu", size); return RC_LIMIT; }
    if (fread(payload, 1, size, f) != size) {
        fclose(f); free(payload);
        snprintf(msg, cap, "POISONF src-read");
        return RC_IO;
    }
    fclose(f);

    u64 base = 0;
    for (u64 a = 0x10000000ULL; a != 0;) {
        ResearchFsRegion r = {0};
        Result q = fs_query(ctx, a, &r);
        if (R_FAILED(q)) break;
        if (r.type == 3 && r.size == 0x24d000) { base = r.address; break; }
        u64 n = r.address + r.size;
        if (n <= a) n = a + 0x1000;
        a = n;
    }
    if (!base) { free(payload); snprintf(msg, cap, "POISONF no-base"); return RC_MISMATCH; }

    const u64 sent = base + 0x2b9000 + 0x258;
    u64 pair[2] = {0, 0};
    rc = fs_read(ctx, sent, pair, sizeof pair);
    if (R_FAILED(rc)) { free(payload); snprintf(msg, cap, "POISONF sentinel %08x", (unsigned)rc); return rc; }
    u64 node = pair[1] ? pair[1] : pair[0], rec = 0;
    for (int i = 0; i < 200 && node && node != sent; i++) {
        u8 n0[0x30];
        rc = fs_read(ctx, node, n0, sizeof n0);
        if (R_FAILED(rc)) break;
        u64 next, rp, rid;
        memcpy(&next, n0 + 0x08, 8);
        memcpy(&rp,   n0 + 0x10, 8);
        memcpy(&rid,  n0 + 0x28, 8);
        if (rid == id) { rec = rp; break; }
        node = next;
    }
    if (!rec) { free(payload); snprintf(msg, cap, "POISONF id %016llx no-record", (unsigned long long)id); return RC_MISMATCH; }

    u8 rd[0x50];
    rc = fs_read(ctx, rec, rd, sizeof rd);
    if (R_FAILED(rc)) { free(payload); return rc; }
    u64 vptr, rid, lock;
    memcpy(&vptr, rd, 8); memcpy(&rid, rd + 0x48, 8); memcpy(&lock, rd + 0x40, 8);
    if (rid != id || (vptr != base + 0x2b57b0 && vptr != base + 0x2b5810)) {
        free(payload);
        snprintf(msg, cap, "POISONF id %016llx record-shape rec %016llx vptr %016llx",
                 (unsigned long long)id, (unsigned long long)rec, (unsigned long long)vptr);
        return RC_MISMATCH;
    }
    if (lock & 0xff) {
        Result cr = ro_data(ctx, link, rec + 0x40, lock, lock & ~0xffULL);
        if (R_FAILED(cr)) { free(payload); snprintf(msg, cap, "POISONF unlock %08x", (unsigned)cr); return cr; }
    }

    backend_close(b);
    ResearchRequest req;
    memset(&req, 0, sizeof req);
    req.kind = ResearchSysSave;
    req.save_id = id;
    req.save_space = 0;
    req.save_type = 0;
    snprintf(req.path, sizeof req.path, "%s", dest);
    Result open_rc = sys_save_open2(b, &req);
    if (R_FAILED(open_rc)) {
        free(payload);
        snprintf(msg, cap, "POISONF rec %016llx mount %08x", (unsigned long long)rec, (unsigned)open_rc);
        backend_close(b);
        return open_rc;
    }
    Result file_rc = fsFsOpenFile(&b->fs, dest, FsOpenMode_Read | FsOpenMode_Write, &b->file);
    bool created = false;
    if (R_FAILED(file_rc)) {                       // absent: create it at exactly the payload size
        Result crc = fsFsCreateFile(&b->fs, dest, (s64)size, 0);
        if (R_SUCCEEDED(crc)) {
            created = true;
            file_rc = fsFsOpenFile(&b->fs, dest, FsOpenMode_Read | FsOpenMode_Write, &b->file);
        }
    }
    if (R_FAILED(file_rc)) {
        free(payload);
        snprintf(msg, cap, "POISONF mount ok file %08x", (unsigned)file_rc);
        backend_close(b);
        return file_rc;
    }
    b->file_open = true;
    if (newsize) {
        Result s_rc = fsFileSetSize(&b->file, (s64)newsize);
        if (R_FAILED(s_rc)) {
            fsFileClose(&b->file); b->file_open = false; free(payload);
            snprintf(msg, cap, "POISONF size %08x", (unsigned)s_rc);
            backend_close(b);
            return s_rc;
        }
    }

    u64 done = 0;
    Result wr_rc = 0;
    while (done < size) {
        size_t chunk = size - done > 0x8000 ? 0x8000 : size - done;
        wr_rc = fsFileWrite(&b->file, (s64)done, payload + done, chunk,
                            done + chunk >= size ? FsWriteOption_Flush : FsWriteOption_None);
        if (R_FAILED(wr_rc)) break;
        done += chunk;
    }

    // read it back inside the same mount and hash both sides: a byte-exact answer, not a hope
    Sha256Context h_before, h_after;
    u8 d_before[32], d_after[32];
    sha256ContextCreate(&h_before); sha256ContextUpdate(&h_before, payload, size); sha256ContextGetHash(&h_before, d_before);
    sha256ContextCreate(&h_after);
    bool back_ok = R_SUCCEEDED(wr_rc);
    u64 pos = 0;
    u8 *back = back_ok ? malloc(size) : NULL;
    if (back_ok && !back) back_ok = false;
    while (back_ok && pos < size) {
        size_t chunk = size - pos > 0x8000 ? 0x8000 : size - pos;
        u64 got = 0;
        Result r_rc = fsFileRead(&b->file, (s64)pos, back + pos, chunk, FsReadOption_None, &got);
        if (R_FAILED(r_rc) || got != chunk) { back_ok = false; break; }
        pos += chunk;
    }
    if (back_ok) { sha256ContextUpdate(&h_after, back, size); sha256ContextGetHash(&h_after, d_after); }
    bool exact = back_ok && memcmp(d_before, d_after, 32) == 0;
    free(back);

    fsFileClose(&b->file);
    b->file_open = false;
    Result cm_rc = 0;
    if (R_SUCCEEDED(wr_rc)) cm_rc = fsFsCommit(&b->fs);
    char hex[65];
    nbe_fmt_hex32(d_before, hex);
    snprintf(msg, cap, "POISONF id %016llx %s size %zu written %llu %s sha %s%s action %s write %08x commit %08x",
             (unsigned long long)id, created ? "created" : "existing", size,
             (unsigned long long)done, exact ? "exact" : (back_ok ? "MISMATCH" : "READBACK-FAILED"),
             hex, newsize ? " resized" : "",
             R_SUCCEEDED(cm_rc) ? "written" : "commit-failed", (unsigned)wr_rc, (unsigned)cm_rc);
    free(payload);
    backend_close(b);
    if (R_FAILED(wr_rc)) return wr_rc;
    if (!exact) return RC_MISMATCH;
    return cm_rc;
}

static Result poisonf(void *ctx, NbeLink *link, u64 id, const char *dest, const char *src, u64 newsize) {
    char msg[320];
    Result rc = poisonf_impl(ctx, link, msg, sizeof msg, id, dest, src, newsize);
    char line[336];
    snprintf(line, sizeof line, "%s\n", msg);
    line_send(link, line);
    return rc;
}

// p43: raw CMIF dispatch. Opens ONE service name (never one that has not answered before) and sends the
// caller's command id with raw inline in-data and raw out-data. `buf_size` adds one hipc OUT buffer
// (auto-select) prefilled with 0xCC, so the reply can be measured: `extent` is the last byte the server
// touched. extent == buf_size-1 on a buffer we sized is the signature of a write past the end.
#define IPC_MAX_IN 0xC0ULL
#define IPC_MAX_OUT 0x1000ULL
#define IPC_MAX_BUF 0x200000ULL
// p53: RAW session + CMIF dispatch, with the Out buffer hex-dumped.
// smGetService converts a session to a domain object, so the domain token lands in the CMIF command word and a
// CMIF-only server answers its own "bad command" code instead of dispatching (measured: ro:dmnt answers 0x1BA0A
// for cmd 0 AND cmd 1 through smGetService - that is the server's cmd != 0 default). smGetServiceOriginal gives
// the raw session this needs. Buffer is Out|MapAlias, prefilled 0xCC so the written extent is measured.
#define RAWIPC_MAX_IN  0xC0ULL
#define RAWIPC_MAX_OUT 0x40ULL
#define RAWIPC_MAX_BUF 0x2000ULL
static Result rawipc(void *ctx, NbeLink *link, const char *name, u32 cmd, u32 in_size, const u8 *in,
                     u32 out_size, u64 buf_size) {
    char line[192];
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;
    if (in_size > RAWIPC_MAX_IN || out_size > RAWIPC_MAX_OUT || buf_size > RAWIPC_MAX_BUF) {
        snprintf(line, sizeof line, "RAWIPC limit in<=%llu out<=%llu buf<=%llu\n",
                 (unsigned long long)RAWIPC_MAX_IN, (unsigned long long)RAWIPC_MAX_OUT,
                 (unsigned long long)RAWIPC_MAX_BUF);
        return line_send(link, line);
    }
    Handle h = INVALID_HANDLE;
    Result rc = smGetServiceOriginal(&h, smEncodeName(name));
    if (R_FAILED(rc)) { snprintf(line, sizeof line, "RAWIPC %s open %08x\n", name, (unsigned)R_VALUE(rc)); return line_send(link, line); }
    Service s = {0};
    s.session = h;
    u8 out[RAWIPC_MAX_OUT];
    memset(out, 0xCC, sizeof out);
    u8 *buf = buf_size ? memalign(0x1000, (size_t)buf_size) : NULL;
    if (buf_size && !buf) { svcCloseHandle(h); return RC_IO; }
    if (buf) memset(buf, 0xCC, (size_t)buf_size);
    SfDispatchParams d = {0};
    if (buf) {
        d.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcMapAlias;
        d.buffers[0] = (SfBuffer){ buf, (size_t)buf_size };
    }
    Result drc = serviceDispatchImpl(&s, cmd, in, in_size, out, out_size, d);
    svcCloseHandle(h);
    u64 extent = buf_size;
    if (buf) { extent = 0; for (u64 i = buf_size; i > 0; i--) if (buf[i-1] != 0xCC) { extent = i; break; } }
    char hex[2 * 24 + 2]; size_t hn = 0;
    for (size_t i = 0; i < out_size && i < 24; i++) hn += (size_t)snprintf(hex + hn, sizeof hex - hn, "%02x", out[i]);
    hex[hn] = 0;
    snprintf(line, sizeof line, "RAWIPC %s cmd %u rc %08x out %08x head %s buf %llu extent %llu\n",
             name, cmd, (unsigned)R_VALUE(rc), (unsigned)R_VALUE(drc), hex,
             (unsigned long long)buf_size, (unsigned long long)extent);
    if (R_FAILED(line_send(link, line))) { free(buf); return RC_IO; }
    static char dump[2 * 64 + 2];
    for (u32 off = 0; buf && off < extent; off += 64) {
        u32 n = (u32)(extent - off > 64 ? 64 : extent - off);
        for (u32 i = 0; i < n; i++) snprintf(dump + 2 * i, 3, "%02x", buf[off + i]);
        dump[2 * n] = '\n'; dump[2 * n + 1] = 0;
        if (R_FAILED(line_send(link, dump))) break;
    }
    free(buf);
    return 0;
}

static Result ipc(void *ctx, NbeLink *link, const char *name, u32 cmd, u32 in_size, const u8 *in,
                  u32 out_size, u64 buf_size) {
    char line[256];
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;
    if (in_size > IPC_MAX_IN || out_size > IPC_MAX_OUT || buf_size > IPC_MAX_BUF) {
        snprintf(line, sizeof line, "IPC limit in<=%llu out<=%llu buf<=%llu\n",
                 (unsigned long long)IPC_MAX_IN, (unsigned long long)IPC_MAX_OUT,
                 (unsigned long long)IPC_MAX_BUF);
        return line_send(link, line);
    }
    Service s = {0};
    Result rc = smGetService(&s, name);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "IPC %s open %08x\n", name, (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u8 *out = out_size ? malloc(out_size) : NULL;
    u8 *buf = buf_size ? memalign(0x1000, (size_t)buf_size) : NULL;
    if ((out_size && !out) || (buf_size && !buf)) {
        free(out); free(buf); serviceClose(&s);
        snprintf(line, sizeof line, "IPC %s no-memory\n", name);
        return line_send(link, line);
    }
    if (out) memset(out, 0xCC, out_size);
    if (buf) memset(buf, 0xCC, (size_t)buf_size);
    SfDispatchParams disp = {0};
    if (buf) {
        disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcAutoSelect;
        disp.buffers[0].ptr = buf;
        disp.buffers[0].size = (size_t)buf_size;
    }
    Result drc = serviceDispatchImpl(&s, cmd, in, in_size, out, out_size, disp);

    char hex[80];
    size_t hn = 0;
    for (size_t i = 0; out && i < out_size && i < 24 && hn + 3 < sizeof hex; i++)
        hn += (size_t)snprintf(hex + hn, sizeof hex - hn, "%02x", out[i]);
    hex[hn] = 0;
    u64 extent = buf_size;
    if (buf) {
        extent = 0;
        for (u64 i = buf_size; i > 0; i--) if (buf[i - 1] != 0xCC) { extent = i; break; }
    }
    char at[40] = "-";
    if (buf && buf_size > 0x224E8 + 16) {
        size_t k = 0;
        for (int i = 0; i < 16 && k + 3 < sizeof at; i++)
            k += (size_t)snprintf(at + k, sizeof at - k, "%02x", buf[0x224E8 + i]);
    }
    if (buf && buf_size)
        snprintf(line, sizeof line, "IPC %s cmd %u rc %08x out %08x head %s buf %llu extent %llu at224E8 %s\n",
                 name, cmd, (unsigned)R_VALUE(rc), (unsigned)R_VALUE(drc), hex,
                 (unsigned long long)buf_size, (unsigned long long)extent, at);
    else
        snprintf(line, sizeof line, "IPC %s cmd %u rc %08x out %08x head %s\n",
                 name, cmd, (unsigned)R_VALUE(rc), (unsigned)R_VALUE(drc), hex);
    free(out);
    free(buf);
    serviceClose(&s);
    return line_send(link, line);
}

// p44: dispatch with one hipc buffer of explicit direction and an explicit transport. CMIF (transport 0) and
// TIPC (transport 1) take the same command id in libnx, so the same wire form drives either. `dir` is 'i' for
// In|MapAlias (we supply the bytes, e.g. a content path) or 'o' for Out|MapAlias (prefilled 0xCC, extent
// measured). The name must already have answered once; a wrong name still leaks the SM session.
#define IPCB_MAX_IN  0xC0ULL
#define IPCB_MAX_OUT 0x1000ULL
#define IPCB_MAX_BUF 0x1000ULL
static Result ipcb(void *ctx, NbeLink *link, const char *name, u32 cmd, u32 in_size, const u8 *in,
                   u32 out_size, u32 transport, u32 dir, const u8 *buf, u32 buf_len) {
    char line[256];
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;
    if (in_size > IPCB_MAX_IN || out_size > IPCB_MAX_OUT || buf_len > IPCB_MAX_BUF || (dir != 'i' && dir != 'o')) {
        snprintf(line, sizeof line, "IPCB limit in<=%llu out<=%llu buf<=%llu dir=i|o\n",
                 (unsigned long long)IPCB_MAX_IN, (unsigned long long)IPCB_MAX_OUT,
                 (unsigned long long)IPCB_MAX_BUF);
        return line_send(link, line);
    }
    // TIPC needs the RAW session: smGetService converts it to a domain object, and a TIPC request against
    // that answers 0xF601 (measured 2026-12-04). libnx's own TIPC clients use smGetServiceOriginal.
    Service s = {0};
    Result rc;
    if (transport) {
        Handle h = INVALID_HANDLE;
        rc = smGetServiceOriginal(&h, smEncodeName(name));
        if (R_SUCCEEDED(rc)) s.session = h;
    } else {
        rc = smGetService(&s, name);
    }
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "IPCB %s open %08x\n", name, (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u8 *out = out_size ? malloc(out_size) : NULL;
    u8 *hbuf = buf_len ? memalign(0x1000, buf_len) : NULL;
    if ((out_size && !out) || (buf_len && !hbuf)) {
        free(out); free(hbuf); serviceClose(&s);
        snprintf(line, sizeof line, "IPCB %s no-memory\n", name);
        return line_send(link, line);
    }
    if (out) memset(out, 0xCC, out_size);
    if (hbuf) { if (dir == 'i') memcpy(hbuf, buf, buf_len); else memset(hbuf, 0xCC, buf_len); }
    u32 attr = (dir == 'i' ? SfBufferAttr_In : SfBufferAttr_Out) | SfBufferAttr_HipcMapAlias;

    Result drc = 0;
    if (transport) {
        TipcService t = {0};
        tipcCreate(&t, s.session);
        TipcDispatchParams disp = {0};
        if (hbuf) { disp.buffer_attrs.attr0 = attr; disp.buffers[0].ptr = hbuf; disp.buffers[0].size = buf_len; }
        drc = tipcDispatchImpl(&t, cmd, in, in_size, out, out_size, disp);
    } else {
        SfDispatchParams disp = {0};
        if (hbuf) { disp.buffer_attrs.attr0 = attr; disp.buffers[0].ptr = hbuf; disp.buffers[0].size = buf_len; }
        drc = serviceDispatchImpl(&s, cmd, in, in_size, out, out_size, disp);
    }

    char hex[80];
    size_t hn = 0;
    for (size_t i = 0; out && i < out_size && i < 24 && hn + 3 < sizeof hex; i++)
        hn += (size_t)snprintf(hex + hn, sizeof hex - hn, "%02x", out[i]);
    hex[hn] = 0;
    u64 extent = buf_len;
    if (hbuf && dir == 'o') {
        extent = 0;
        for (u64 i = buf_len; i > 0; i--) if (hbuf[i - 1] != 0xCC) { extent = i; break; }
    }
    char msg[320];
    snprintf(msg, sizeof msg, "IPCB %s cmd %u %s rc %08x out %08x head %s buf %u dir %c",
             name, cmd, transport ? "tipc" : "cmif", (unsigned)R_VALUE(rc), (unsigned)R_VALUE(drc), hex,
             buf_len, (char)dir);
    if (dir == 'o' && hbuf) {
        size_t at = strlen(msg);
        snprintf(msg + at, sizeof msg - at, " extent %llu", (unsigned long long)extent);
    }
    free(out);
    free(hbuf);
    if (transport) svcCloseHandle(s.session); else serviceClose(&s);
    {
        char one[336];
        snprintf(one, sizeof one, "%s\n", msg);
        return line_send(link, one);
    }
}

// p48: "usb:hs" with an OUT buffer, hex-returned. Shape measured from `usb.gen2`'s InterfaceSession:
//   (u8 interface, OutBuffer{ptr,size}, Out<u32>)  -> service "usb:hs", GetConfigDescriptor = command 9.
// IMPORTANT: this is a READ. It never writes to the console's data or saves.
#define USBCFG_MAX 0x8000ULL
static Result usbcfg(void *ctx, NbeLink *link, u32 cmd, u32 iface, u32 size, u32 mode, u32 insize, u32 outsize, u32 trans) {
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;
    char line[128];
    if (size > USBCFG_MAX || mode > 4 || insize > 8 || outsize > 0x40) {
        snprintf(line, sizeof line, "USB limit size<=%llu mode<=4 insize<=8 outsize<=64\n", (unsigned long long)USBCFG_MAX);
        return line_send(link, line);
    }
    // Three session/framing combinations exist and each has burned a service this session:
    //   0 = smGetService (may domain-convert) + CMIF, 1 = smGetServiceOriginal (raw) + CMIF,
    //   2 = raw + TIPC. usb:hs answers 0xF601 for 0 and 2, so 1 is the untested one.
    Service s = {0};
    Handle raw_h = INVALID_HANDLE;
    Result rc;
    if (trans == 0) {
        rc = smGetService(&s, "usb:hs");
    } else {
        rc = smGetServiceOriginal(&raw_h, smEncodeName("usb:hs"));
        if (R_SUCCEEDED(rc)) s.session = raw_h;
    }
    if (R_FAILED(rc)) { snprintf(line, sizeof line, "USB open %08x\n", (unsigned)R_VALUE(rc)); return line_send(link, line); }
    u8 *buf = size ? memalign(0x1000, size) : NULL;
    if (size && !buf) { serviceClose(&s); return RC_IO; }
    if (buf) memset(buf, 0xCC, size);
    u8 raw[0x40] = {0};
    u8 in[8] = { (u8)(iface & 0xff), 0, 0, 0, 0, 0, 0, 0 };
    SfDispatchParams disp = {0};
    if (buf) {
        switch (mode) {
            case 0: disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcAutoSelect; break;
            case 1: disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcPointer; break;
            case 2: disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcMapAlias; break;
            case 3: disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcMapAlias |
                                             SfBufferAttr_HipcMapTransferAllowsNonSecure |
                                             SfBufferAttr_HipcMapTransferAllowsNonDevice; break;
            default:  // large form: one empty pointer slot, then the real buffer
                disp.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcPointer;
                disp.buffer_attrs.attr1 = SfBufferAttr_Out | SfBufferAttr_HipcMapAlias;
                disp.buffers[0] = (SfBuffer){ NULL, 0 };
                disp.buffers[1] = (SfBuffer){ buf, size };
                break;
        }
        if (mode != 4) disp.buffers[0] = (SfBuffer){ buf, size };
    }
    Result drc;
    if (trans == 2) {
        TipcService t = {0};
        tipcCreate(&t, s.session);
        TipcDispatchParams td = {0};
        td.buffer_attrs = disp.buffer_attrs;
        for (int i = 0; i < 2; i++) td.buffers[i] = disp.buffers[i];
        drc = tipcDispatchImpl(&t, cmd, in, insize, raw, outsize, td);
    } else {
        drc = serviceDispatchImpl(&s, cmd, in, insize, raw, outsize, disp);
    }
    if (trans == 0) serviceClose(&s); else svcCloseHandle(s.session);
    snprintf(line, sizeof line, "USB %u %u m%u i%u o%u t%u %08x %08x %08x %08x\n", (unsigned)cmd, (unsigned)iface,
             (unsigned)mode, (unsigned)insize, (unsigned)outsize, (unsigned)trans, (unsigned)R_VALUE(drc),
             (unsigned)(raw[0] | raw[1] << 8 | raw[2] << 16 | raw[3] << 24),
             (unsigned)(raw[4] | raw[5] << 8 | raw[6] << 16 | raw[7] << 24),
             (unsigned)(raw[8] | raw[9] << 8 | raw[10] << 16 | raw[11] << 24));
    if (R_FAILED(line_send(link, line))) { free(buf); return RC_IO; }
    if (buf) {
        static char hex[2 * 128 + 2];
        for (u32 off = 0; off < size; off += 128) {
            u32 n = size - off > 128 ? 128 : size - off;
            for (u32 i = 0; i < n; i++) snprintf(hex + 2 * i, 3, "%02x", buf[off + i]);
            hex[2 * n] = '\n'; hex[2 * n + 1] = 0;
            if (R_FAILED(line_send(link, hex))) { free(buf); return RC_IO; }
        }
    }
    free(buf);
    return 0;
}

// p52: the usb:hs call chain, as a build spec taken from the dispatchers.
//   IRootSession cmd 0  : in 0x28 (all-zero filter is valid), out 0x10, returns ONE object (IClientSession)
//   IClientSession cmd 2: in u32 selector,                 out 0x10, returns ONE object (IInterfaceSession)
//   IInterfaceSession cmd 11 (GetConfigDescriptor): in u8 interface, one OUT buffer, out 0x14 (u32 len)
// Every other command/message this session sent answered 0xF601, which usb.elf never produces — the request
// was rejected before dispatch, i.e. the root handshake had not happened. This op does the handshake.
static Result usbchain(void *ctx, NbeLink *link, u32 sel, u32 iface, u32 size) {
    if (atomic_load(&((ResearchBackend *)ctx)->svc_leaked)) return RC_LEAK;
    char line[160];
    if (size == 0 || size > USBCFG_MAX) { snprintf(line, sizeof line, "USBCHAIN size 1..%llu\n", (unsigned long long)USBCFG_MAX); return line_send(link, line); }
    Handle raw = INVALID_HANDLE;
    Result rc = smGetServiceOriginal(&raw, smEncodeName("usb:hs"));
    if (R_FAILED(rc)) { snprintf(line, sizeof line, "USBCHAIN open %08x\n", (unsigned)R_VALUE(rc)); return line_send(link, line); }
    Service root = {0}, client = {0}, ifaces = {0};
    root.session = raw;

    u8 in1[0x28] = {0}, out1[0x10] = {0};
    SfDispatchParams d1 = {0};
    d1.out_num_objects = 1;
    d1.out_objects = &client;
    Result r1 = serviceDispatchImpl(&root, 0, in1, sizeof in1, out1, sizeof out1, d1);

    u8 in2[4] = { (u8)sel, 0, 0, 0 }, out2[0x10] = {0};
    SfDispatchParams d2 = {0};
    d2.out_num_objects = 1;
    d2.out_objects = &ifaces;
    Result r2 = 0;
    if (R_SUCCEEDED(r1) && client.session) r2 = serviceDispatchImpl(&client, 2, in2, sizeof in2, out2, sizeof out2, d2);

    u8 *buf = memalign(0x1000, size);
    if (!buf) { if (client.session) serviceClose(&client); svcCloseHandle(raw); return RC_IO; }
    memset(buf, 0xCC, size);
    u8 in3[1] = { (u8)(iface & 0xff) }, out3[0x14] = {0};
    SfDispatchParams d3 = {0};
    d3.buffer_attrs.attr0 = SfBufferAttr_Out | SfBufferAttr_HipcMapAlias;
    d3.buffers[0] = (SfBuffer){ buf, size };
    Result r3 = 0;
    if (R_SUCCEEDED(r2) && ifaces.session) r3 = serviceDispatchImpl(&ifaces, 11, in3, sizeof in3, out3, sizeof out3, d3);

    u32 len = (u32)(out3[0] | out3[1] << 8 | out3[2] << 16 | out3[3] << 24);
    snprintf(line, sizeof line, "USBCHAIN sel %u iface %u size %u r1 %08x r2 %08x r3 %08x len %u\n",
             (unsigned)sel, (unsigned)iface, (unsigned)size, (unsigned)R_VALUE(r1), (unsigned)R_VALUE(r2),
             (unsigned)R_VALUE(r3), (unsigned)len);
    if (R_FAILED(line_send(link, line))) { free(buf); return RC_IO; }
    if (R_SUCCEEDED(r3)) {
        static char hex[2 * 128 + 2];
        for (u32 off = 0; off < size; off += 128) {
            u32 n = size - off > 128 ? 128 : size - off;
            for (u32 i = 0; i < n; i++) snprintf(hex + 2 * i, 3, "%02x", buf[off + i]);
            hex[2 * n] = '\n'; hex[2 * n + 1] = 0;
            if (R_FAILED(line_send(link, hex))) break;
        }
    }
    free(buf);
    if (ifaces.session) serviceClose(&ifaces);
    if (client.session) serviceClose(&client);
    svcCloseHandle(raw);
    return 0;
}

static Result save_create(void *ctx, const ResearchRequest *req, u64 size) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = sys_save_open2(b, req);
    if (R_FAILED(rc)) return rc;
    char path[FS_MAX_PATH] = {0};
    rc = save_path_of(req, path, sizeof path);
    if (R_SUCCEEDED(rc)) rc = fsFsCreateFile(&b->fs, path, (s64)size, 0);
    if (R_SUCCEEDED(rc)) rc = fsFsCommit(&b->fs);
    backend_close(b);
    return rc;
}

static Result save_delete(void *ctx, const ResearchRequest *req) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = sys_save_open2(b, req);
    if (R_FAILED(rc)) return rc;
    char path[FS_MAX_PATH] = {0};
    rc = save_path_of(req, path, sizeof path);
    if (R_SUCCEEDED(rc)) rc = fsFsDeleteFile(&b->fs, path);
    if (R_SUCCEEDED(rc)) rc = fsFsCommit(&b->fs);
    backend_close(b);
    return rc;
}
// ---------------------------------------------------------------------------

static Result open_file(void *ctx, const ResearchRequest *req, u64 *size) {
    ResearchBackend *b = ctx;
    backend_close(b);
    Result rc = RC_UNAVAILABLE;
    if (req->kind == ResearchCodefs) rc = codefs_open(b, req->title, req->storage);   // fsp-ldr, not the global slot
    else if (req->kind == ResearchSysSave) rc = sys_save_open(b, req);
    else if (req->kind == ResearchOwnBis) rc = own_bis_open(b, req);
    else if (req->kind == ResearchDataFs) rc = data_open(b, req);
    else if (req->kind == ResearchBcat) rc = bcat_open(b);
    else if (req->kind == ResearchNsSave && b->fs_ready) {
        FsSaveDataAttribute attr = {0};
        attr.system_save_data_id = NS_SAVE_ID;
        attr.save_data_type = FsSaveDataType_System;
        rc = fsOpenReadOnlySaveDataFileSystem(&b->fs, FsSaveDataSpaceId_System, &attr);
        if (R_SUCCEEDED(rc)) b->fs_open = true;
    }
    if (R_FAILED(rc)) return rc;
    if (req->kind == ResearchCodefs && !strcmp(req->path, "code-info.bin")) {
        b->info_open = true; *size = sizeof b->info; return 0;
    }
    if (req->kind == ResearchBcat && !strcmp(req->path, "/@save-info")) {
        b->save_info_open = true; *size = sizeof b->save_info; return 0;
    }
    char path[FS_MAX_PATH] = {0};
    if (req->kind == ResearchCodefs) snprintf(path, sizeof path, "/%s", req->path);
    else if (req->path[0] == '/') snprintf(path, sizeof path, "%s", req->path);
    else snprintf(path, sizeof path, "/%s", req->path);
    FsDirEntryType type;
    rc = fsFsGetEntryType(&b->fs, path, &type);
    if (R_SUCCEEDED(rc) && type != FsDirEntryType_File) rc = RC_LIMIT;
    if (R_SUCCEEDED(rc)) rc = fsFsOpenFile(&b->fs, path, FsOpenMode_Read, &b->file);
    if (R_SUCCEEDED(rc)) b->file_open = true;
    s64 actual = -1;
    if (R_SUCCEEDED(rc)) rc = fsFileGetSize(&b->file, &actual);
    if (R_SUCCEEDED(rc) && (actual < 0 || (u64)actual > research_file_limit(req))) rc = RC_LIMIT;
    if (R_FAILED(rc)) { backend_close(b); return rc; }
    *size = (u64)actual;
    return 0;
}

static Result read_file(void *ctx, u64 offset, void *buffer, size_t size, size_t *got) {
    ResearchBackend *b = ctx;
    *got = 0;
    if (b->info_open || b->save_info_open) {
        const void *source = b->info_open ? (const void *)&b->info : (const void *)&b->save_info;
        const size_t total = b->info_open ? sizeof b->info : sizeof b->save_info;
        if (offset > total || size > total - (size_t)offset) return RC_LIMIT;
        memcpy(buffer, (const u8 *)source + offset, size);
        *got = size;
        return 0;
    }
    if (!b->file_open || offset > INT64_MAX) return RC_LIMIT;
    u64 read = 0;
    Result rc = fsFileRead(&b->file, (s64)offset, buffer, size, FsReadOption_None, &read);
    if (R_VALUE(rc) == 0xD401) {
        u8 bounce[0x4000];
        if (size > sizeof bounce) size = sizeof bounce;
        rc = fsFileRead(&b->file, (s64)offset, bounce, size, FsReadOption_None, &read);
        if (R_SUCCEEDED(rc) && read <= size) memcpy(buffer, bounce, (size_t)read);
    }
    if (R_SUCCEEDED(rc) && read <= size) *got = (size_t)read;
    return rc;
}

static Result state(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    if (atomic_load(&b->svc_leaked)) return RC_LEAK;
    char line[160];
    Result rc = setsysInitialize();
    if (R_SUCCEEDED(rc)) {
        SetSysFirmwareVersion version = {0};
        Result vr = setsysGetFirmwareVersion(&version);
        snprintf(line, sizeof line, "FW %08x %u.%u.%u\n", (unsigned)R_VALUE(vr),
                 version.major, version.minor, version.micro);
        setsysExit();
    } else snprintf(line, sizeof line, "FW %08x unavailable\n", (unsigned)R_VALUE(rc));
    rc = line_send(link, line);
    if (R_FAILED(rc)) return rc;
    Service session = {0};
    Result open_rc = smGetService(&session, "ns:vm");
    if (R_SUCCEEDED(open_rc)) {
        typedef struct { u8 bytes[0x20]; } NsVersion;
        NsVersion version = {{0}};
        Result get_rc = serviceDispatchOut(&session, 3100, version);
        char hex[65];
        for (size_t i = 0; i < sizeof version.bytes; i++)
            snprintf(hex + i * 2, 3, "%02x", version.bytes[i]);
        snprintf(line, sizeof line, "NSVM %08x %s\n", (unsigned)R_VALUE(get_rc), hex);
        serviceClose(&session);
    } else snprintf(line, sizeof line, "NSVM %08x unavailable\n", (unsigned)R_VALUE(open_rc));
    rc = line_send(link, line);
    if (R_FAILED(rc)) return rc;
    if (b->fs_ready) {
        FsSaveDataAttribute attr = {0};
        attr.system_save_data_id = NS_SAVE_ID;
        attr.save_data_type = FsSaveDataType_System;
        FsFileSystem fs;
        Result sr = fsOpenReadOnlySaveDataFileSystem(&fs, FsSaveDataSpaceId_System, &attr);
        if (R_SUCCEEDED(sr)) fsFsClose(&fs);
        snprintf(line, sizeof line, "NSSAVE %08x\n", (unsigned)R_VALUE(sr));
    } else snprintf(line, sizeof line, "NSSAVE %08x\n", (unsigned)R_VALUE(RC_UNAVAILABLE));
    return line_send(link, line);
}

// ---- v0.5.0-p26: one data-id storage, opened and read back (read-only) --------------------------------
// fsOpenDataStorageByDataId asks FS (through this process's own initialized session) for a content
// storage by its content id. The reply names the id, the open result, the storage size and the
// bounded read's result plus the first 64 bytes, so one request answers "can this id be opened".

#define DATAID_HEAD 64

typedef struct {
    atomic_bool done;
    Result open_rc, size_rc, read_rc;
    s64 size;
    u64 got, data_id, cap;
    u32 storage;
    u8 *buf;
} DataIdProbe;

static void *dataid_fn(void *arg) {
    DataIdProbe *p = arg;
    FsStorage st;
    p->open_rc = fsOpenDataStorageByDataId(&st, p->data_id, (NcmStorageId)p->storage);
    if (R_SUCCEEDED(p->open_rc)) {
        p->size_rc = fsStorageGetSize(&st, &p->size);
        if (R_SUCCEEDED(p->size_rc) && p->size > 0) {
            const u64 want = (u64)p->size < p->cap ? (u64)p->size : p->cap;
            p->read_rc = fsStorageRead(&st, 0, p->buf, want);
            if (R_SUCCEEDED(p->read_rc)) p->got = want;
        }
        fsStorageClose(&st);
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result dataid_probe(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 cap) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    if (cap == 0 || cap > RESEARCH_FS_READ_MAX) cap = RESEARCH_FS_READ_MAX;
    DataIdProbe *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->buf = malloc((size_t)cap);
    if (!p->buf) { free(p); return RC_IO; }
    p->data_id = data_id; p->storage = storage; p->cap = cap;
    if (!probe_wait(dataid_fn, p, &p->done, 200)) { p->open_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    char line[320], head[2 * DATAID_HEAD + 1];
    int n = snprintf(line, sizeof line, "DID ID %016llx %u\n", (unsigned long long)data_id, storage);
    Result rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    if (R_SUCCEEDED(rc)) {
        n = snprintf(line, sizeof line, "DID OPEN %s%08x\n", done ? "" : "TIMEOUT-",
                     done ? (unsigned)R_VALUE(p->open_rc) : 0u);
        rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (R_SUCCEEDED(rc)) {
        n = snprintf(line, sizeof line, "DID SIZE %s%08x %lld\n", done ? "" : "TIMEOUT-",
                     done ? (unsigned)R_VALUE(p->size_rc) : 0u, done ? (long long)p->size : 0LL);
        rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (R_SUCCEEDED(rc)) {
        n = snprintf(line, sizeof line, "DID READ %s%08x %llu\n", done ? "" : "TIMEOUT-",
                     done ? (unsigned)R_VALUE(p->read_rc) : 0u, (unsigned long long)(done ? p->got : 0));
        rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (R_SUCCEEDED(rc) && done && p->got) {
        const size_t k = p->got < DATAID_HEAD ? (size_t)p->got : DATAID_HEAD;
        for (size_t i = 0; i < k; i++) snprintf(head + 2 * i, 3, "%02x", p->buf[i]);
        head[2 * k] = 0;
        n = snprintf(line, sizeof line, "DID HEAD %s\n", head);
        rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (done) { free(p->buf); free(p); }
    return rc;
}

// ---- v0.5.0-p58: is a system-data storage writable from this process? --------------------------------
// DIDW <data id hex16> <storage> <offset> [len]: open the storage, read len bytes, write those EXACT bytes
// back to the SAME offset, read again and compare. The write is byte-identical by construction, so a
// successful call cannot alter console data -- this only answers whether fsStorageWrite is accepted.

#define DIDW_MAX 4096
#define DIDW_HEAD 16

typedef struct {
    atomic_bool done;
    Result open_rc, size_rc, read_rc, write_rc, flush_rc, reread_rc;
    s64 size;
    u64 data_id, offset, len, got, got2;
    u32 storage;
    bool rejected, identical;
    u8 *buf, *buf2;
} DataIdWrite;

static void *didwrite_fn(void *arg) {
    DataIdWrite *p = arg;
    FsStorage st;
    p->open_rc = fsOpenDataStorageByDataId(&st, p->data_id, (NcmStorageId)p->storage);
    if (R_SUCCEEDED(p->open_rc)) {
        p->size_rc = fsStorageGetSize(&st, &p->size);
        if (R_SUCCEEDED(p->size_rc)) {
            // Refuse anything that could run past the end; never clamp a write into a different range.
            if (p->size < 0 || p->offset > (u64)p->size || p->len > (u64)p->size - p->offset) {
                p->rejected = true;
            } else {
                p->read_rc = fsStorageRead(&st, (s64)p->offset, p->buf, p->len);
                if (R_SUCCEEDED(p->read_rc)) {
                    p->got = p->len;
                    p->write_rc = fsStorageWrite(&st, (s64)p->offset, p->buf, p->len);
                    if (R_SUCCEEDED(p->write_rc)) {
                        // p60: same commit as DIDPOKE, so the verify reads data a fresh handle would see.
                        p->flush_rc = fsStorageFlush(&st);
                        p->reread_rc = fsStorageRead(&st, (s64)p->offset, p->buf2, p->len);
                    }
                    if (R_SUCCEEDED(p->reread_rc)) {
                        p->got2 = p->len;
                        p->identical = memcmp(p->buf, p->buf2, (size_t)p->len) == 0;
                    }
                }
            }
        }
        fsStorageClose(&st);
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result did_write(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 offset, u64 len) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    if (len == 0) len = 64;
    if (len > DIDW_MAX) len = DIDW_MAX;
    DataIdWrite *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->buf = malloc((size_t)len);
    p->buf2 = malloc((size_t)len);
    if (!p->buf || !p->buf2) { free(p->buf); free(p->buf2); free(p); return RC_IO; }
    p->data_id = data_id; p->storage = storage; p->offset = offset; p->len = len;
    if (!probe_wait(didwrite_fn, p, &p->done, 200)) { p->open_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it

    char line[288], head[2 * DIDW_HEAD + 1];
    char open_s[16], size_s[24], read_s[16], write_s[16], verify_s[8];
    snprintf(open_s, sizeof open_s, "%08x", (unsigned)R_VALUE(p->open_rc));
    if (!done) snprintf(size_s, sizeof size_s, "na");
    else if (R_FAILED(p->open_rc)) snprintf(size_s, sizeof size_s, "na");
    else if (R_FAILED(p->size_rc) || p->size < 0) snprintf(size_s, sizeof size_s, "%08x", (unsigned)R_VALUE(p->size_rc));
    else snprintf(size_s, sizeof size_s, "%lld", (long long)p->size);
    if (!done) snprintf(read_s, sizeof read_s, "na");
    else if (p->rejected) snprintf(read_s, sizeof read_s, "RANGE");
    else if (R_FAILED(p->open_rc) || R_FAILED(p->size_rc)) snprintf(read_s, sizeof read_s, "na");
    else snprintf(read_s, sizeof read_s, "%08x", (unsigned)R_VALUE(p->read_rc));
    if (done && p->got) snprintf(write_s, sizeof write_s, "%08x", (unsigned)R_VALUE(p->write_rc));
    else snprintf(write_s, sizeof write_s, "na");
    if (p->identical) snprintf(verify_s, sizeof verify_s, "ok");
    else if (done && R_SUCCEEDED(p->reread_rc)) snprintf(verify_s, sizeof verify_s, "diff");
    else snprintf(verify_s, sizeof verify_s, "na");
    head[0] = 'n'; head[1] = 'a'; head[2] = 0;
    if (done && p->got) {
        const size_t k = p->got < DIDW_HEAD ? (size_t)p->got : DIDW_HEAD;
        for (size_t i = 0; i < k; i++) snprintf(head + 2 * i, 3, "%02x", p->buf[i]);
        head[2 * k] = 0;
    }
    int n = snprintf(line, sizeof line, "DIDW open %s size %s read %s write %s verify %s head %s\n",
                     open_s, size_s, read_s, write_s, verify_s, head);
    Result rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    if (done) { free(p->buf); free(p->buf2); free(p); }
    return rc;
}

// ---- v0.5.0-p59: write CHOSEN bytes into a data storage, verified by read-back ------------------------------
// DIDPOKE <data id hex16> <storage> <offset> <hex bytes>: open exactly as DIDW does, hard-reject a range that
// is not fully inside the storage (no clamping), read the target range, write the supplied bytes, FLUSH the
// storage so the write is committed (p60: fsStorageWrite alone leaves it invisible to a fresh handle), read
// the range back and compare it with what was sent. Nothing is written unless offset+len is inside the storage.
// DIDREAD <data id hex16> <storage> <offset> <len>: read-only, hex-dumps at most 256 bytes in 64-byte lines.

typedef struct {
    atomic_bool done;
    Result open_rc, size_rc, read_rc, write_rc, flush_rc, reread_rc;
    s64 size;
    u64 data_id, offset, len;
    u32 storage;
    bool rejected, read_ok, wrote, identical;
    u8 *src, *before, *after;
} DataIdPoke;

static void *didpoke_fn(void *arg) {
    DataIdPoke *p = arg;
    FsStorage st;
    p->open_rc = fsOpenDataStorageByDataId(&st, p->data_id, (NcmStorageId)p->storage);
    if (R_SUCCEEDED(p->open_rc)) {
        p->size_rc = fsStorageGetSize(&st, &p->size);
        if (R_SUCCEEDED(p->size_rc)) {
            // Refuse anything that could run past the end; never clamp a write into a different range.
            if (p->size < 0 || p->offset > (u64)p->size || p->len > (u64)p->size - p->offset) {
                p->rejected = true;
            } else {
                p->read_rc = fsStorageRead(&st, (s64)p->offset, p->before, p->len);
                if (R_SUCCEEDED(p->read_rc)) {
                    p->read_ok = true;
                    p->write_rc = fsStorageWrite(&st, (s64)p->offset, p->src, p->len);
                    if (R_SUCCEEDED(p->write_rc)) {
                        p->wrote = true;
                        // p60: commit before verifying, else the read-back sees unflushed data.
                        p->flush_rc = fsStorageFlush(&st);
                        p->reread_rc = fsStorageRead(&st, (s64)p->offset, p->after, p->len);
                        if (R_SUCCEEDED(p->reread_rc))
                            p->identical = memcmp(p->src, p->after, (size_t)p->len) == 0;
                    }
                }
            }
        }
        fsStorageClose(&st);
    }
    atomic_store(&p->done, true);
    return NULL;
}

// Lower-case hex, NUL-terminated: `out` needs 2*len + 1 bytes.
static void hex_fill(char *out, const u8 *bytes, size_t len) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 15];
    }
    out[2 * len] = 0;
}

static Result did_poke(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 offset,
                       const u8 *bytes, size_t len) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    if (!len || len > RESEARCH_DID_POKE_MAX) return RC_LIMIT;
    DataIdPoke *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->src = malloc(len);                   // the caller's token buffer does not outlive this call
    p->before = malloc(len);
    p->after = malloc(len);
    const size_t hexcap = 2 * len + 1;      // before and after, full range, one line
    char *hex = malloc(2 * hexcap);
    char *line = malloc(2 * hexcap + 160);
    if (!p->src || !p->before || !p->after || !hex || !line) {
        free(p->src); free(p->before); free(p->after); free(hex); free(line); free(p);
        return RC_IO;
    }
    memcpy(p->src, bytes, len);
    p->data_id = data_id; p->storage = storage; p->offset = offset; p->len = len;
    if (!probe_wait(didpoke_fn, p, &p->done, 200)) { p->open_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it

    char open_s[16], size_s[24], write_s[16], flush_s[16], verify_s[8];
    snprintf(open_s, sizeof open_s, "%08x", (unsigned)R_VALUE(p->open_rc));
    if (!done || R_FAILED(p->open_rc)) snprintf(size_s, sizeof size_s, "na");
    else if (R_FAILED(p->size_rc) || p->size < 0) snprintf(size_s, sizeof size_s, "%08x", (unsigned)R_VALUE(p->size_rc));
    else snprintf(size_s, sizeof size_s, "%lld", (long long)p->size);
    if (!done || p->rejected || !p->read_ok) snprintf(write_s, sizeof write_s, "na");
    else snprintf(write_s, sizeof write_s, "%08x", (unsigned)R_VALUE(p->write_rc));
    if (!done || !p->wrote) snprintf(flush_s, sizeof flush_s, "na");
    else snprintf(flush_s, sizeof flush_s, "%08x", (unsigned)R_VALUE(p->flush_rc));
    if (p->identical) snprintf(verify_s, sizeof verify_s, "ok");
    else if (done && p->wrote && R_SUCCEEDED(p->reread_rc)) snprintf(verify_s, sizeof verify_s, "diff");
    else snprintf(verify_s, sizeof verify_s, "na");
    char *before = hex, *after = hex + hexcap;
    if (done && p->read_ok) hex_fill(before, p->before, (size_t)p->len);
    else snprintf(before, hexcap, "na");
    if (done && p->wrote && R_SUCCEEDED(p->reread_rc)) hex_fill(after, p->after, (size_t)p->len);
    else snprintf(after, hexcap, "na");
    const int n = snprintf(line, 2 * hexcap + 160,
                           "DIDPOKE open %s size %s write %s flush %s verify %s before %s after %s\n",
                           open_s, size_s, write_s, flush_s, verify_s, before, after);
    Result rc = n > 0 && n < (int)(2 * hexcap + 160) ? line_send(link, line) : RC_LIMIT;
    free(hex);
    free(line);
    if (done) { free(p->src); free(p->before); free(p->after); free(p); }
    return rc;
}

typedef struct {
    atomic_bool done;
    Result open_rc, size_rc, read_rc;
    s64 size;
    u64 data_id, offset, len, got;
    u32 storage;
    bool rejected;
    u8 *buf;
} DataIdRead;

static void *didread_fn(void *arg) {
    DataIdRead *p = arg;
    FsStorage st;
    p->open_rc = fsOpenDataStorageByDataId(&st, p->data_id, (NcmStorageId)p->storage);
    if (R_SUCCEEDED(p->open_rc)) {
        p->size_rc = fsStorageGetSize(&st, &p->size);
        if (R_SUCCEEDED(p->size_rc)) {
            if (p->size < 0 || p->offset > (u64)p->size) {
                p->rejected = true;
            } else {
                const u64 avail = (u64)p->size - p->offset;
                if (p->len > avail) p->len = avail;   // reading only: a shorter read is safe
                if (p->len) {
                    p->read_rc = fsStorageRead(&st, (s64)p->offset, p->buf, p->len);
                    if (R_SUCCEEDED(p->read_rc)) p->got = p->len;
                }
            }
        }
        fsStorageClose(&st);
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result did_read(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 offset, u64 len) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    if (len > RESEARCH_DID_READ_MAX) len = RESEARCH_DID_READ_MAX;
    DataIdRead *p = calloc(1, sizeof *p);
    if (!p) return RC_IO;
    p->buf = malloc(RESEARCH_DID_READ_MAX);
    if (!p->buf) { free(p); return RC_IO; }
    p->data_id = data_id; p->storage = storage; p->offset = offset; p->len = len;
    if (!probe_wait(didread_fn, p, &p->done, 200)) { p->open_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);

    char open_s[16], size_s[24], read_s[16];
    snprintf(open_s, sizeof open_s, "%08x", (unsigned)R_VALUE(p->open_rc));
    if (!done || R_FAILED(p->open_rc)) snprintf(size_s, sizeof size_s, "na");
    else if (R_FAILED(p->size_rc) || p->size < 0) snprintf(size_s, sizeof size_s, "%08x", (unsigned)R_VALUE(p->size_rc));
    else snprintf(size_s, sizeof size_s, "%lld", (long long)p->size);
    if (!done || p->rejected || !p->len) snprintf(read_s, sizeof read_s, done && p->rejected ? "RANGE" : "na");
    else snprintf(read_s, sizeof read_s, "%08x", (unsigned)R_VALUE(p->read_rc));
    char line[288];
    int n = snprintf(line, sizeof line, "DIDREAD open %s size %s read %s got %llu\n",
                     open_s, size_s, read_s, (unsigned long long)(done ? p->got : 0));
    Result rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    if (R_SUCCEEDED(rc) && done && p->got) {
        for (u64 at = 0; at < p->got; at += 64) {
            const u64 piece = p->got - at < 64 ? p->got - at : 64;
            char hex[2 * 64 + 1];
            hex_fill(hex, p->buf + at, (size_t)piece);
            n = snprintf(line, sizeof line, "DIDREAD %08llx %s\n",
                         (unsigned long long)(p->offset + at), hex);
            rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
            if (R_FAILED(rc)) break;
        }
    }
    if (done) { free(p->buf); free(p); }
    return rc;
}

// ---- v0.5.0-p61: the same store opened by PROGRAM id, proven across two handles ---------------------------
// p60's DIDPOKE used fsOpenDataStorageByDataId; fsStorageWrite returned 0, fsStorageFlush returned 0, and the
// read-back on the SAME handle saw the new bytes -- yet a fresh connection read the old ones. The write was
// discarded. This is the other open path on the same store. Discipline is DIDPOKE's exactly: size first, a
// hard reject when offset+len does not fit (never clamp), read the range, write, FLUSH, read back. Then, the
// check that p60 lacked: close and re-open BY PROGRAM ID and read the range on a SECOND handle.
// DIDPROG <program id hex16> <offset> <hex bytes>: writes 1..4096 bytes, nothing outside the storage.
// DIDPROGREAD <program id hex16> <offset> <len>: read-only, hex-dumps at most 256 bytes in 64-byte lines.

typedef struct {
    atomic_bool done;
    Result open_rc, size_rc, read_rc, write_rc, flush_rc, reread_rc, reopen_rc, now_rc;
    s64 size;
    u64 program_id, offset, len;
    bool rejected, read_ok, wrote, identical, now_ok, persisted;
    u8 *src, *before, *after, *now;
} ProgramPoke;

static void *didprog_fn(void *arg) {
    ProgramPoke *p = arg;
    FsStorage st;
    p->open_rc = fsOpenDataStorageByProgramId(&st, p->program_id);
    if (R_SUCCEEDED(p->open_rc)) {
        p->size_rc = fsStorageGetSize(&st, &p->size);
        if (R_SUCCEEDED(p->size_rc)) {
            // Refuse anything that could run past the end; never clamp a write into a different range.
            if (p->size < 0 || p->offset > (u64)p->size || p->len > (u64)p->size - p->offset) {
                p->rejected = true;
            } else {
                p->read_rc = fsStorageRead(&st, (s64)p->offset, p->before, p->len);
                if (R_SUCCEEDED(p->read_rc)) {
                    p->read_ok = true;
                    p->write_rc = fsStorageWrite(&st, (s64)p->offset, p->src, p->len);
                    if (R_SUCCEEDED(p->write_rc)) {
                        p->wrote = true;
                        // Commit before verifying, else the read-back sees unflushed data.
                        p->flush_rc = fsStorageFlush(&st);
                        p->reread_rc = fsStorageRead(&st, (s64)p->offset, p->after, p->len);
                        if (R_SUCCEEDED(p->reread_rc))
                            p->identical = memcmp(p->src, p->after, (size_t)p->len) == 0;
                    }
                }
            }
        }
        fsStorageClose(&st);
    }
    // A second handle on the same program id: report what an INdependent open sees after the first one closed.
    if (R_SUCCEEDED(p->open_rc) && !p->rejected) {
        p->reopen_rc = fsOpenDataStorageByProgramId(&st, p->program_id);
        if (R_SUCCEEDED(p->reopen_rc)) {
            p->now_rc = fsStorageRead(&st, (s64)p->offset, p->now, p->len);
            if (R_SUCCEEDED(p->now_rc)) {
                p->now_ok = true;
                p->persisted = memcmp(p->src, p->now, (size_t)p->len) == 0;
            }
            fsStorageClose(&st);
        }
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result did_prog(void *ctx, NbeLink *link, u64 program_id, u64 offset,
                       const u8 *bytes, size_t len) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    if (!len || len > RESEARCH_DID_POKE_MAX) return RC_LIMIT;
    ProgramPoke *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->src = malloc(len);                    // the caller's token buffer does not outlive this call
    p->before = malloc(len);
    p->after = malloc(len);
    p->now = malloc(len);
    const size_t hexcap = 2 * len + 1;       // before and after, full range, one line
    char *hex = malloc(3 * hexcap);          // before, after, now
    char *line = malloc(2 * hexcap + 192);
    if (!p->src || !p->before || !p->after || !p->now || !hex || !line) {
        free(p->src); free(p->before); free(p->after); free(p->now); free(hex); free(line); free(p);
        return RC_IO;
    }
    memcpy(p->src, bytes, len);
    p->program_id = program_id; p->offset = offset; p->len = len;
    // Two opens instead of one: give the worker twice the DIDPOKE watchdog.
    if (!probe_wait(didprog_fn, p, &p->done, 400)) { p->open_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it

    char open_s[16], size_s[24], write_s[16], flush_s[16], verify_s[8];
    char reopen_s[16], persisted_s[8];
    snprintf(open_s, sizeof open_s, "%08x", (unsigned)R_VALUE(p->open_rc));
    if (!done || R_FAILED(p->open_rc)) snprintf(size_s, sizeof size_s, "na");
    else if (R_FAILED(p->size_rc) || p->size < 0) snprintf(size_s, sizeof size_s, "%08x", (unsigned)R_VALUE(p->size_rc));
    else snprintf(size_s, sizeof size_s, "%lld", (long long)p->size);
    if (!done || p->rejected || !p->read_ok) snprintf(write_s, sizeof write_s, "na");
    else snprintf(write_s, sizeof write_s, "%08x", (unsigned)R_VALUE(p->write_rc));
    if (!done || !p->wrote) snprintf(flush_s, sizeof flush_s, "na");
    else snprintf(flush_s, sizeof flush_s, "%08x", (unsigned)R_VALUE(p->flush_rc));
    if (p->identical) snprintf(verify_s, sizeof verify_s, "ok");
    else if (done && p->wrote && R_SUCCEEDED(p->reread_rc)) snprintf(verify_s, sizeof verify_s, "diff");
    else snprintf(verify_s, sizeof verify_s, "na");
    if (!done || (R_FAILED(p->open_rc)) || p->rejected) snprintf(reopen_s, sizeof reopen_s, "na");
    else snprintf(reopen_s, sizeof reopen_s, "%08x", (unsigned)R_VALUE(p->reopen_rc));
    if (p->persisted) snprintf(persisted_s, sizeof persisted_s, "yes");
    else if (done && p->now_ok) snprintf(persisted_s, sizeof persisted_s, "no");
    else snprintf(persisted_s, sizeof persisted_s, "na");
    char *before = hex, *after = hex + hexcap, *now = hex + 2 * hexcap;
    if (done && p->read_ok) hex_fill(before, p->before, (size_t)p->len);
    else snprintf(before, hexcap, "na");
    if (done && p->wrote && R_SUCCEEDED(p->reread_rc)) hex_fill(after, p->after, (size_t)p->len);
    else snprintf(after, hexcap, "na");
    if (done && p->now_ok) hex_fill(now, p->now, (size_t)p->len);
    else snprintf(now, hexcap, "na");
    int n = snprintf(line, 2 * hexcap + 192,
                     "DIDPROG open %s size %s write %s flush %s verify %s before %s after %s\n",
                     open_s, size_s, write_s, flush_s, verify_s, before, after);
    Result rc = n > 0 && n < (int)(2 * hexcap + 192) ? line_send(link, line) : RC_LIMIT;
    if (R_SUCCEEDED(rc)) {
        n = snprintf(line, 2 * hexcap + 192, "reopen %s persisted %s now %s\n",
                     reopen_s, persisted_s, now);
        rc = n > 0 && n < (int)(2 * hexcap + 192) ? line_send(link, line) : RC_LIMIT;
    }
    free(hex);
    free(line);
    if (done) { free(p->src); free(p->before); free(p->after); free(p->now); free(p); }
    return rc;
}

typedef struct {
    atomic_bool done;
    Result open_rc, size_rc, read_rc;
    s64 size;
    u64 program_id, offset, len, got;
    bool rejected;
    u8 *buf;
} ProgramRead;

static void *didprogread_fn(void *arg) {
    ProgramRead *p = arg;
    FsStorage st;
    p->open_rc = fsOpenDataStorageByProgramId(&st, p->program_id);
    if (R_SUCCEEDED(p->open_rc)) {
        p->size_rc = fsStorageGetSize(&st, &p->size);
        if (R_SUCCEEDED(p->size_rc)) {
            if (p->size < 0 || p->offset > (u64)p->size) {
                p->rejected = true;
            } else {
                const u64 avail = (u64)p->size - p->offset;
                if (p->len > avail) p->len = avail;   // reading only: a shorter read is safe
                if (p->len) {
                    p->read_rc = fsStorageRead(&st, (s64)p->offset, p->buf, p->len);
                    if (R_SUCCEEDED(p->read_rc)) p->got = p->len;
                }
            }
        }
        fsStorageClose(&st);
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result did_prog_read(void *ctx, NbeLink *link, u64 program_id, u64 offset, u64 len) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    if (len > RESEARCH_DID_READ_MAX) len = RESEARCH_DID_READ_MAX;
    ProgramRead *p = calloc(1, sizeof *p);
    if (!p) return RC_IO;
    p->buf = malloc(RESEARCH_DID_READ_MAX);
    if (!p->buf) { free(p); return RC_IO; }
    p->program_id = program_id; p->offset = offset; p->len = len;
    if (!probe_wait(didprogread_fn, p, &p->done, 200)) { p->open_rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);

    char open_s[16], size_s[24], read_s[16];
    snprintf(open_s, sizeof open_s, "%08x", (unsigned)R_VALUE(p->open_rc));
    if (!done || R_FAILED(p->open_rc)) snprintf(size_s, sizeof size_s, "na");
    else if (R_FAILED(p->size_rc) || p->size < 0) snprintf(size_s, sizeof size_s, "%08x", (unsigned)R_VALUE(p->size_rc));
    else snprintf(size_s, sizeof size_s, "%lld", (long long)p->size);
    if (!done || p->rejected || !p->len) snprintf(read_s, sizeof read_s, done && p->rejected ? "RANGE" : "na");
    else snprintf(read_s, sizeof read_s, "%08x", (unsigned)R_VALUE(p->read_rc));
    char line[288];
    int n = snprintf(line, sizeof line, "DIDPROGREAD open %s size %s read %s got %llu\n",
                     open_s, size_s, read_s, (unsigned long long)(done ? p->got : 0));
    Result rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    if (R_SUCCEEDED(rc) && done && p->got) {
        for (u64 at = 0; at < p->got; at += 64) {
            const u64 piece = p->got - at < 64 ? p->got - at : 64;
            char hex[2 * 64 + 1];
            hex_fill(hex, p->buf + at, (size_t)piece);
            n = snprintf(line, sizeof line, "DIDPROGREAD %08llx %s\n",
                         (unsigned long long)(p->offset + at), hex);
            rc = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
            if (R_FAILED(rc)) break;
        }
    }
    if (done) { free(p->buf); free(p); }
    return rc;
}

// ---- v0.5.0-p26: processes -------------------------------------------------------------------------------
// pm:dmnt has opened on this process's identity since the first sweep; ro:dmnt is the session fs_mem_ensure
// opens. The SDK's own wrappers build every request (no shape is written here). A query that opens or talks
// to a service runs on a watchdogged thread like SVC and HSVC: one that never returns marks the process
// leaked (svc_open). LPC alone changes console state, and the backend refuses it unless the card holds
// sdmc:/switch/FSRemote/allow-create-process: the operator arms it by putting that file there.

#define LPC_FLAG_PATH "sdmc:/switch/FSRemote/allow-create-process"
#define RO_MODULES_MAX 16

static Result fs_mem_ensure(ResearchBackend *b);   // defined with the FS memory readers, below

typedef struct { atomic_bool done; Result rc; u32 op; u64 id, out; } PmProbe;

static void *pm_dmnt_fn(void *arg) {
    PmProbe *p = arg;
    p->rc = RC_UNAVAILABLE;
    if (R_SUCCEEDED(p->rc = pmdmntInitialize())) {
        if (p->op == 0) p->rc = pmdmntGetProcessId(&p->out, p->id);
        else if (p->op == 1) p->rc = pmdmntGetProgramId(&p->out, p->id);
        else p->rc = pmdmntGetApplicationProcessId(&p->out);
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result pm_dmnt(void *ctx, NbeLink *link, u32 op, u64 id) {
    ResearchBackend *b = ctx;
    if (atomic_load(&b->svc_leaked)) return RC_LEAK;
    PmProbe *p = calloc(1, sizeof *p);   // heap: a thread that never returns must not touch this frame
    if (!p) return RC_IO;
    p->op = op; p->id = id;
    if (!probe_wait(pm_dmnt_fn, p, &p->done, 100)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    char line[96];
    const int n = snprintf(line, sizeof line, "%s %016llx %s%08x %llu\n", op == 0 ? "PMD" : op == 1 ? "PMI" : "PMA",
                           (unsigned long long)id, done ? "" : "TIMEOUT-", done ? (unsigned)R_VALUE(p->rc) : 0u,
                           (unsigned long long)(done ? p->out : 0));
    if (done) free(p);
    return n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
}

typedef struct { atomic_bool done; Result rc; u64 pid; LoaderModuleInfo infos[RO_MODULES_MAX]; s32 count; } RoProbe;

static void *ro_dmnt_fn(void *arg) {
    RoProbe *p = arg;
    p->count = 0;
    p->rc = roDmntGetProcessModuleInfo(p->pid, p->infos, RO_MODULES_MAX, &p->count);
    atomic_store(&p->done, true);
    return NULL;
}

static Result ro_dmnt(void *ctx, NbeLink *link, u64 pid) {
    ResearchBackend *b = ctx;
    Result rc = fs_mem_ensure(b);       // opens ro:dmnt, and the HEN session the memory path needs
    if (R_FAILED(rc)) return rc;
    // The SDK wrapper sends on its own session object: give it the handle this process already holds.
    Service *s = roDmntGetServiceSession();
    memset(s, 0, sizeof *s);
    serviceCreate(s, b->fs_dmnt.session);
    s->own_handle = 0;
    RoProbe *p = calloc(1, sizeof *p);
    if (!p) return RC_IO;
    p->pid = pid;
    if (!probe_wait(ro_dmnt_fn, p, &p->done, 200)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    const bool list = done && R_SUCCEEDED(p->rc);
    if (list && (p->count < 0 || p->count > RO_MODULES_MAX)) p->count = RO_MODULES_MAX;
    char line[160];
    int n = snprintf(line, sizeof line, "RMI %llu %s%08x %d\n", (unsigned long long)pid, done ? "" : "TIMEOUT-",
                     done ? (unsigned)R_VALUE(p->rc) : 0u, list ? p->count : 0);
    Result out = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    for (s32 i = 0; R_SUCCEEDED(out) && list && i < p->count; i++) {
        char build[2 * sizeof p->infos[i].build_id + 1];
        for (size_t k = 0; k < sizeof p->infos[i].build_id; k++)
            snprintf(build + 2 * k, 3, "%02x", p->infos[i].build_id[k]);
        n = snprintf(line, sizeof line, "MODULE %d %s %llu %llu\n", (int)i, build,
                     (unsigned long long)p->infos[i].base_address, (unsigned long long)p->infos[i].size);
        out = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (done) free(p);
    return out;
}

// RO's application family (kaihen.h): a COPY of the process handle RO holds for a pid that parked one with
// it through ldr:ro; then query and read on that handle. RO's own gate decides what it serves (a target whose
// program id is a title); this side adds a code-type filter and FREAD's length cap. Read-only.

typedef struct {
    ResearchBackend *b; atomic_bool done; Result rc, pid_rc, program_rc;
    u64 pid, got, program; Handle handle;
} AppProbe;

static void *app_proc_fn(void *arg) {
    AppProbe *p = arg;
    p->handle = INVALID_HANDLE;
    p->rc = kaihenGetApplicationProcess(&p->b->fs_dmnt, p->pid, &p->handle);
    if (R_SUCCEEDED(p->rc) && p->handle == INVALID_HANDLE) p->rc = RC_IO;
    if (R_SUCCEEDED(p->rc)) {
        p->pid_rc = svcGetProcessId(&p->got, p->handle);
        p->program_rc = svcGetInfo(&p->program, InfoType_ProgramId, p->handle, 0);
        if (R_FAILED(p->pid_rc) || p->got != p->pid) p->rc = RC_MISMATCH;
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result app_proc(void *ctx, NbeLink *link, u64 pid) {
    ResearchBackend *b = ctx;
    if (b->app_process_open) { svcCloseHandle(b->app_process); b->app_process_open = false; }
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) return rc;
    AppProbe *p = calloc(1, sizeof *p);
    if (!p) return RC_IO;
    p->b = b; p->pid = pid;
    if (!probe_wait(app_proc_fn, p, &p->done, 200)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    if (done && R_SUCCEEDED(p->rc)) { b->app_process = p->handle; b->app_process_open = true; }
    else if (done && p->handle != INVALID_HANDLE) svcCloseHandle(p->handle);
    char line[160];
    const int n = snprintf(line, sizeof line, "APROC %llu %s%08x %08x %llu %016llx %08x %08x\n",
        (unsigned long long)pid, done ? "" : "TIMEOUT-",
        done ? (unsigned)R_VALUE(p->rc) : (unsigned)R_VALUE(RC_IO), done ? (unsigned)p->handle : 0u,
        (unsigned long long)(done ? p->got : 0), (unsigned long long)(done ? p->program : 0),
        done ? (unsigned)R_VALUE(p->pid_rc) : 0u, done ? (unsigned)R_VALUE(p->program_rc) : 0u);
    if (done) free(p);
    return n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
}

static Result app_query(void *ctx, u64 address, ResearchFsRegion *out) {
    ResearchBackend *b = ctx;
    if (!b->app_process_open) return RC_UNAVAILABLE;
    MemoryInfo info = {0};
    Result rc = kaihenQueryApplicationMemory(&b->fs_dmnt, b->app_process, address, &info);
    if (R_FAILED(rc)) return rc;
    if (!info.size || info.addr > address || address - info.addr >= info.size || info.addr > UINT64_MAX - info.size)
        return RC_MISMATCH;
    *out = (ResearchFsRegion){info.addr, info.size, info.type, info.perm, info.attr};
    return 0;
}

static Result app_read(void *ctx, u64 address, void *buffer, size_t size) {
    ResearchBackend *b = ctx;
    if (!size || size > RESEARCH_FS_READ_MAX) return RC_LIMIT;
    ResearchFsRegion region = {0};
    Result rc = app_query(ctx, address, &region);
    if (R_FAILED(rc)) return rc;
    // The code types RO's own mask names, readable and without an attribute; heap memory is not served.
    const bool code = region.type == MemType_CodeStatic || region.type == MemType_CodeMutable ||
                      region.type == MemType_ModuleCodeStatic || region.type == MemType_ModuleCodeMutable ||
                      region.type == MemType_CodeReadOnly || region.type == MemType_CodeWritable;
    if (!code || !(region.permission & Perm_R) || region.attribute || size > region.size ||
        address - region.address > region.size - size)
        return RC_LIMIT;
    u8 bounce[0x4000];   // the form fs_heap_read uses: every piece lands on a stack buffer first
    while (size) {
        const size_t piece = size < sizeof bounce ? size : sizeof bounce;
        rc = kaihenReadApplicationMemory(&b->fs_dmnt, b->app_process, address, bounce, piece);
        if (R_FAILED(rc)) return rc;
        memcpy(buffer, bounce, piece);
        buffer = (u8 *)buffer + piece;
        address += piece;
        size -= piece;
    }
    return 0;
}

static Result app_close(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    if (!b->app_process_open) return RC_UNAVAILABLE;
    svcCloseHandle(b->app_process);
    b->app_process = INVALID_HANDLE;
    b->app_process_open = false;
    return line_send(link, "ACLOSE 00000000\n");
}

// ldr:pm. The session is opened once per identity and kept; that open is the probe which may leak a thread.

typedef struct { ResearchBackend *b; atomic_bool done; Result rc; Handle session; u8 own; } LdrOpenProbe;

static void *ldr_open_fn(void *arg) {
    LdrOpenProbe *p = arg;
    p->session = INVALID_HANDLE;
    p->rc = RC_UNAVAILABLE;
    if (p->own) {
        Service s = {0};
        p->rc = smGetService(&s, "ldr:pm");
        if (R_SUCCEEDED(p->rc)) p->session = s.session;
    } else if (R_SUCCEEDED(hen_ensure(p->b))) {
        p->rc = hen_get_service(p->b, gated_names[SPL_LDR_PM], SVC_TRANSPORT_CMIF, &p->session);
    }
    atomic_store(&p->done, true);
    return NULL;
}

static Result ldr_pm_ensure(ResearchBackend *b, u8 own) {
    if (b->ldr_pm_open && b->ldr_pm_own == own) return 0;
    if (b->ldr_pm_open) { svcCloseHandle(b->ldr_pm); b->ldr_pm_open = false; }
    if (atomic_load(&b->svc_leaked)) return RC_LEAK;
    LdrOpenProbe *p = calloc(1, sizeof *p);
    if (!p) return RC_IO;
    p->b = b; p->own = own;
    if (!probe_wait(ldr_open_fn, p, &p->done, 100)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) { atomic_store(&b->svc_leaked, true); return RC_LEAK; }   // not freed: the blocked thread owns it
    const Result rc = p->rc;
    if (R_SUCCEEDED(rc) && p->session != INVALID_HANDLE) {
        b->ldr_pm = p->session; b->ldr_pm_open = true; b->ldr_pm_own = own;
        atomic_store(&gated_ok[SPL_LDR_PM], true);
    }
    free(p);
    return rc;
}

typedef struct {
    ResearchBackend *b; atomic_bool done; Result rc, pid_rc, program_rc;
    u32 op, flags; u64 a, storage, pin, pid, program; Handle handle; LoaderProgramInfo info;
} LdrProbe;

static void *ldr_pm_fn(void *arg) {
    LdrProbe *p = arg;
    Service *s = ldrPmGetServiceSession();   // the SDK wrappers send on this object: hand it the kept session
    memset(s, 0, sizeof *s);
    serviceCreate(s, p->b->ldr_pm);
    s->own_handle = 0;
    NcmProgramLocation loc = { .program_id = p->a, .storageID = (u8)p->storage };
    LoaderProgramAttributes attrs = {0};
    if (p->op == 0) { memset(&p->info, 0, sizeof p->info); p->rc = ldrPmGetProgramInfo(&loc, &attrs, &p->info); }
    else if (p->op == 1) { p->pin = 0; p->rc = ldrPmPinProgram(&loc, &p->pin); }
    else if (p->op == 2) p->rc = ldrPmUnpinProgram(p->pin);
    else if (p->op == 3) {
        p->handle = INVALID_HANDLE;
        p->rc = ldrPmCreateProcess(p->pin, p->flags, INVALID_HANDLE, &attrs, &p->handle);
        if (R_SUCCEEDED(p->rc) && p->handle != INVALID_HANDLE) {
            p->pid_rc = svcGetProcessId(&p->pid, p->handle);
            p->program_rc = svcGetInfo(&p->program, InfoType_ProgramId, p->handle, 0);
        }
    } else p->rc = RC_UNAVAILABLE;
    atomic_store(&p->done, true);
    return NULL;
}

static Result ldr_pm(void *ctx, NbeLink *link, u32 op, u64 a, u64 b_value, u8 own) {
    ResearchBackend *b = ctx;
    if (op == 4) {   // needs no service: a never-started process is freed when its last handle closes
        const bool had = b->created_open;
        if (had) { svcCloseHandle(b->created); b->created_open = false; }
        char line[64];
        const int n = snprintf(line, sizeof line, "LPCLOSE %d\n", had ? 1 : 0);
        return n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (op == 3) {
        FILE *flag = fopen(LPC_FLAG_PATH, "rb");   // armed from the card, never from the wire
        if (!flag) return RC_UNAVAILABLE;
        fclose(flag);
        if (!b->pinned || b->created_open) return RC_UNAVAILABLE;   // one at a time
    }
    const Result open_rc = ldr_pm_ensure(b, own);
    if (R_FAILED(open_rc)) return open_rc;
    LdrProbe *p = calloc(1, sizeof *p);
    if (!p) return RC_IO;
    p->b = b; p->op = op; p->a = a; p->storage = b_value; p->flags = (u32)a; p->pin = b->pin_id;
    if (!probe_wait(ldr_pm_fn, p, &p->done, op == 3 ? 1200 : 200)) { p->rc = RC_IO; atomic_store(&p->done, true); }
    const bool done = atomic_load(&p->done);
    if (!done) atomic_store(&b->svc_leaked, true);   // not freed: the blocked thread owns it
    const bool ok = done && R_SUCCEEDED(p->rc);
    if (ok && op == 1) { b->pin_id = p->pin; b->pinned = true; }
    if (ok && op == 2) b->pinned = false;
    if (ok && op == 3) { b->created = p->handle; b->created_open = true; }
    else if (done && op == 3 && p->handle != INVALID_HANDLE) svcCloseHandle(p->handle);
    const unsigned rc = done ? (unsigned)R_VALUE(p->rc) : (unsigned)R_VALUE(RC_IO);
    char line[320];
    int n = 0;
    if (op == 0)
        n = snprintf(line, sizeof line, "LPI %016llx %llu %s%08x %u %u %u %u %016llx %u %u %u %u\n",
            (unsigned long long)a, (unsigned long long)b_value, done ? "" : "TIMEOUT-", rc,
            (unsigned)p->info.main_thread_priority, (unsigned)p->info.default_cpu_id,
            (unsigned)p->info.application_type, (unsigned)p->info.main_thread_stack_size,
            (unsigned long long)p->info.program_id, (unsigned)p->info.acid_sac_size,
            (unsigned)p->info.aci0_sac_size, (unsigned)p->info.acid_fac_size, (unsigned)p->info.aci0_fah_size);
    else if (op == 1)
        n = snprintf(line, sizeof line, "LPIN %016llx %llu %s%08x %016llx\n", (unsigned long long)a,
                     (unsigned long long)b_value, done ? "" : "TIMEOUT-", rc, (unsigned long long)(done ? p->pin : 0));
    else if (op == 2)
        n = snprintf(line, sizeof line, "LPUNPIN %016llx %s%08x\n", (unsigned long long)p->pin, done ? "" : "TIMEOUT-", rc);
    else
        n = snprintf(line, sizeof line, "LPC %016llx %u %s%08x %08x %llu %016llx %08x %08x\n",
            (unsigned long long)p->pin, (unsigned)p->flags, done ? "" : "TIMEOUT-", rc, done ? (unsigned)p->handle : 0u,
            (unsigned long long)(done ? p->pid : 0), (unsigned long long)(done ? p->program : 0),
            done ? (unsigned)R_VALUE(p->pid_rc) : 0u, done ? (unsigned)R_VALUE(p->program_rc) : 0u);
    Result out = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    for (size_t off = 0; R_SUCCEEDED(out) && ok && op == 0 && off < sizeof p->info.ac_buffer; off += 128) {
        char hex[2 * 128 + 1];
        size_t at = 0;
        for (size_t i = 0; i < 128 && off + i < sizeof p->info.ac_buffer; i++)
            at += (size_t)snprintf(hex + at, sizeof hex - at, "%02x", p->info.ac_buffer[off + i]);
        n = snprintf(line, sizeof line, "LPIAC %zu %s\n", off / 128, hex);
        out = n > 0 && n < (int)sizeof line ? line_send(link, line) : RC_LIMIT;
    }
    if (done) free(p);
    return out;
}

void research_switch_fs_disconnect(ResearchBackend *b) {
    // p17 handles: a process never started is freed when its last handle closes.
    if (b->created_open) { svcCloseHandle(b->created); b->created_open = false; }
    if (b->app_process_open) { svcCloseHandle(b->app_process); b->app_process_open = false; }
    if (b->ldr_pm_open) { svcCloseHandle(b->ldr_pm); b->ldr_pm_open = false; }
    if (b->fs_dmnt_open) { serviceClose(&b->fs_dmnt); b->fs_dmnt_open = false; }
    if (b->fs_process_open) { svcCloseHandle(b->fs_process); b->fs_process_open = false; }
    if (b->hen_open) { serviceClose(&b->hen); b->hen_open = false; }
    b->fs_process = INVALID_HANDLE;
    b->fs_mem_ready = false;
}

static Result fs_mem_ensure(ResearchBackend *b) {
    if (b->fs_mem_ready) return 0;
    if (atomic_load(&b->svc_leaked)) return RC_LEAK;   // this path opens services
    research_switch_fs_disconnect(b);
    Service ro = {0};
    Result rc = kaihenGetRoSession(&ro);
    if (R_FAILED(rc)) return rc;
    rc = kaihenOpenHomebrewSession(&ro, &b->hen);
    if (R_FAILED(rc)) goto fail;
    b->hen_open = true;
    HenStatus status = {0};
    rc = henGetStatus(&b->hen, &status);
    if (R_FAILED(rc)) goto fail;
    if (status.protocol_version != HEN_PROTOCOL_VERSION ||
        R_FAILED(status.initialization_result)) { rc = RC_UNAVAILABLE; goto fail; }
    rc = henGetFilesystemProcess(&b->hen, &b->fs_process);
    if (R_FAILED(rc)) goto fail;
    b->fs_process_open = true;
    u64 program_id = 0;
    rc = svcGetInfo(&program_id, InfoType_ProgramId, b->fs_process, 0);
    if (R_FAILED(rc)) goto fail;
    if (program_id != FS_PROGRAM_ID) { rc = RC_MISMATCH; goto fail; }
    rc = ouncehenOpenCodePatchService(&b->fs_dmnt);
    if (R_FAILED(rc)) goto fail;
    b->fs_dmnt_open = true;
    b->fs_mem_ready = true;
    return 0;
fail:
    research_switch_fs_disconnect(b);
    return rc;
}

static Result fs_query(void *ctx, u64 address, ResearchFsRegion *out) {
    ResearchBackend *b = ctx;
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) return rc;
    MemoryInfo info = {0};
    rc = ouncehenQueryFsMemory(&b->fs_dmnt, b->fs_process, address, &info);
    if (R_FAILED(rc)) return rc;
    if (!info.size || info.addr > address ||
        address - info.addr >= info.size || info.addr > UINT64_MAX - info.size)
        return RC_MISMATCH;
    *out = (ResearchFsRegion){info.addr, info.size, info.type, info.perm, info.attr};
    return 0;
}

static Result fs_read(void *ctx, u64 address, void *buffer, size_t size) {
    ResearchBackend *b = ctx;
    if (!size || size > RESEARCH_FS_READ_MAX) return RC_LIMIT;
    ResearchFsRegion region = {0};
    Result rc = fs_query(ctx, address, &region);
    if (R_FAILED(rc)) return rc;
    // p12: attribute 0x10 (MemAttr_IsPermissionLocked) is FS's relocated read-only data (the vtable and
    // CFI tables the boot-4 capture had to leave out); reading it is an ordinary read. Every other
    // attribute (borrowed, IPC/device mapped, uncached) stays refused.
    const bool locked_readable = region.attribute == MemAttr_IsPermissionLocked &&
                                 (region.permission & Perm_R) != 0;
    // p17: a ModuleCodeStatic region (type 8, what svcMapProcessCodeMemory maps: a module RO put into FS)
    // is read like code when it is readable and carries no attribute.
    if ((region.type != MemType_CodeStatic &&
         region.type != MemType_CodeMutable &&
         !(region.type == MemType_ModuleCodeStatic && (region.permission & Perm_R) && !region.attribute)) ||
        (region.attribute && !locked_readable) ||
        size > region.size || address - region.address > region.size - size)
        return RC_LIMIT;
    return ouncehenReadFsCode(&b->fs_dmnt, b->fs_process,
                             address, buffer, size);
}

static Result fs_heap_read(void *ctx, u64 address, void *buffer, size_t size) {
    ResearchBackend *b = ctx;
    if (!size || size > RESEARCH_FS_READ_MAX) return RC_LIMIT;
    ResearchFsRegion region = {0};
    Result rc = fs_query(ctx, address, &region);
    if (R_FAILED(rc)) return rc;
    if (region.type != MemType_Heap || region.permission != Perm_Rw ||
        region.attribute || size > region.size ||
        address - region.address > region.size - size)
        return RC_LIMIT;
    // p16: the reply buffer is mapped into RO (MapAlias, the wrapper's own form), and the kernel refuses
    // to map this program's static buffer (0xD401, the answer a large direct file read gives for the
    // same reason). Every piece lands on a stack buffer first, as read_file does.
    u8 bounce[0x4000];
    while (size) {
        const size_t piece = size < sizeof bounce ? size : sizeof bounce;
        Result rc = ouncehenReadFsHeap(&b->fs_dmnt, b->fs_process, address, bounce, piece);
        if (R_FAILED(rc)) return rc;
        memcpy(buffer, bounce, piece);
        buffer = (u8 *)buffer + piece;
        address += piece;
        size -= piece;
    }
    return 0;
}

static Result nextload(void *ctx, const char *expected_sha256) {
    ResearchBackend *b = ctx;
    // A blocked service-open thread cannot be joined: the in-process handoff does not complete with it
    // alive (p3 -> p4, 2026-12-02). Refuse; the operator relaunches the next NRO from hbmenu.
    if (atomic_load(&b->svc_leaked)) return RC_LEAK;
    if (!b->fs_ready || !envHasNextLoad()) return RC_UNAVAILABLE;
    FILE *file = fopen(NEXTLOAD_PATH, "rb");
    if (!file) return RC_UNAVAILABLE;
    Result rc = RC_IO;
    if (fseeko(file, 0, SEEK_END)) goto done;
    off_t size = ftello(file);
    if (size < 0x100 || (u64)size > NEXTLOAD_MAX || fseeko(file, 0, SEEK_SET))
        { rc = RC_LIMIT; goto done; }
    unsigned char *buffer = malloc(0x10000);
    if (!buffer) { rc = RC_IO; goto done; }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    off_t offset = 0;
    while (offset < size) {
        size_t want = size - offset > 0x10000 ? 0x10000 : (size_t)(size - offset);
        if (fread(buffer, 1, want, file) != want) goto free_buffer;
        if (offset == 0 && (want < 20 || memcmp(buffer + 16, "NRO0", 4)))
            { rc = RC_MISMATCH; goto free_buffer; }
        sha256ContextUpdate(&sha, buffer, want);
        offset += (off_t)want;
    }
    unsigned char digest[32]; char actual[65];
    sha256ContextGetHash(&sha, digest);
    const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof digest; ++i) {
        actual[2*i] = digits[digest[i] >> 4];
        actual[2*i+1] = digits[digest[i] & 15];
    }
    actual[64] = 0;
    if (strcmp(actual, expected_sha256)) { rc = RC_MISMATCH; goto free_buffer; }
    rc = envSetNextLoad(NEXTLOAD_PATH, NULL);
    if (R_SUCCEEDED(rc)) atomic_store(&b->nextload_requested, true);
free_buffer:
    free(buffer);
done:
    fclose(file);
    return rc;
}

static Result instance(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    char line[64];
    snprintf(line, sizeof line, "FSREMOTE 0.5.0-p67 %016llx\n",
             (unsigned long long)b->instance_id);
    return line_send(link, line);
}

// ---- v0.5.0-p26: stream one data-id storage (read-only) --------------------------------------------
// Same open as DID, then the whole storage in 64 KiB pieces inside one binary reply: "OK 0 <total>",
// the bytes, and the SHA-256 of everything sent. Never allocates the whole storage.

static Result did_pull(void *ctx, NbeLink *link, u64 data_id, u32 storage, u64 cap) {
    ResearchBackend *b = ctx;
    if (!b->fs_ready) return RC_UNAVAILABLE;
    FsStorage st;
    Result rc = fsOpenDataStorageByDataId(&st, data_id, (NcmStorageId)storage);
    char out[128];
    if (R_FAILED(rc)) {
        snprintf(out, sizeof out, "DIDPULL OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, out);
    }
    s64 size = 0;
    rc = fsStorageGetSize(&st, &size);
    if (R_FAILED(rc) || size < 0) {
        fsStorageClose(&st);
        snprintf(out, sizeof out, "DIDPULL SIZE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, out);
    }
    u64 total = (u64)size;
    if (cap && total > cap) total = cap;
    u8 *buf = malloc(RESEARCH_FS_READ_MAX);
    if (!buf) { fsStorageClose(&st); return RC_IO; }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    snprintf(out, sizeof out, "OK 0 %llu\n", (unsigned long long)total);
    rc = line_send(link, out);
    u64 off = 0;
    while (R_SUCCEEDED(rc) && off < total) {
        u64 n = total - off;
        if (n > RESEARCH_FS_READ_MAX) n = RESEARCH_FS_READ_MAX;
        Result rr = fsStorageRead(&st, (s64)off, buf, n);
        if (R_FAILED(rr)) { rc = rr; break; }
        sha256ContextUpdate(&sha, buf, (size_t)n);
        rc = link->send_all(link->user, buf, (size_t)n);
        off += n;
    }
    free(buf);
    fsStorageClose(&st);
    if (R_FAILED(rc)) return rc;
    u8 hash[32]; char hex[65];
    sha256ContextGetHash(&sha, hash);
    for (size_t i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    snprintf(out, sizeof out, "SHA256 %s\n", hex);
    return line_send(link, out);
}

// ---- v0.5.0-p26: FS code patches and static-data CAS through RO, tracked and reversible --------
// PATCH  -> RO 0x524F0018 (compare-then-store, retained in RO, removable)
// RUNPATCH -> RO 0x524F0019 on the stored record
// FSQ    -> RO 0x524F001A (MemoryInfo of the region that holds the address)
// FSDATA -> RO 0x524F001F (compare-and-replace 8 bytes in FS's writable static data)

#define RO_PATCH_RECORDS 128
static OuncehenCodePatch g_patch[RO_PATCH_RECORDS];
static int g_patch_used[RO_PATCH_RECORDS];

static Result ro_patch(void *ctx, NbeLink *link, u64 va, u32 expected, u32 replacement) {
    ResearchBackend *b = ctx;
    char line[128];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "ROPATCH NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ROPATCH OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    int slot = -1;
    for (int i = 0; i < RO_PATCH_RECORDS; i++) if (!g_patch_used[i]) { slot = i; break; }
    if (slot < 0) {
        serviceClose(&ro);
        snprintf(line, sizeof line, "ROPATCH FULL\n");
        return line_send(link, line);
    }
    u8 exp[4], rep[4];
    for (int i = 0; i < 4; i++) { exp[i] = (u8)(expected >> (8 * i)); rep[i] = (u8)(replacement >> (8 * i)); }
    OuncehenCodePatch rec = {0};
    // RetainOnClose: this command closes the RO session before it returns, and RO reverts an ordinary
    // patch (flags 0) at that close, so the store would never outlive the request. The record stays
    // removable with RUNPATCH and is released when FS exits.
    Result prc = ouncehenInstallFsStagingPatch(&ro, b->fs_process, va, exp, rep, 4, &rec);
    if (rec.active) { g_patch[slot] = rec; g_patch_used[slot] = 1; }
    serviceClose(&ro);
    snprintf(line, sizeof line, "ROPATCH %08x va=%016llx active=%d slot=%d\n",
             (unsigned)R_VALUE(prc), (unsigned long long)va, rec.active ? 1 : 0,
             rec.active ? slot : -1);
    return line_send(link, line);
}

static Result ro_unpatch(void *ctx, NbeLink *link, u32 slot) {
    (void)ctx;
    char line[96];
    if (slot >= RO_PATCH_RECORDS || !g_patch_used[slot]) {
        snprintf(line, sizeof line, "RUNPATCH BADSLOT %u\n", slot);
        return line_send(link, line);
    }
    Service ro;
    Result rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "RUNPATCH OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    Result rrc = ouncehenRemoveFsCodePatch(&ro, &g_patch[slot]);
    serviceClose(&ro);
    if (R_SUCCEEDED(rrc)) g_patch_used[slot] = 0;
    snprintf(line, sizeof line, "RUNPATCH %08x slot=%u\n", (unsigned)R_VALUE(rrc), slot);
    return line_send(link, line);
}

// 4-byte code patch on the long-lived ro:dmnt session (flags 0): active only while this NRO lives,
// removed with RUN16 on that same session. p28 exists because the 16-byte form reports success but
// does not land in a CodeStatic page on this FS build, while the instruction-sized form does.
static Result ro_patch4(void *ctx, NbeLink *link, u64 va, u32 expected, u32 replacement) {
    ResearchBackend *b = ctx;
    char line[128];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "ROP4 NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    if ((va & 3) || (va & 0xfff) > 0xffc) {
        snprintf(line, sizeof line, "ROP4 ALIGN\n");
        return line_send(link, line);
    }
    int slot = -1;
    for (int i = 0; i < RO_PATCH_RECORDS; i++) if (!g_patch_used[i]) { slot = i; break; }
    if (slot < 0) {
        snprintf(line, sizeof line, "ROP4 FULL\n");
        return line_send(link, line);
    }
    u8 exp[4], rep[4];
    for (int i = 0; i < 4; i++) { exp[i] = (u8)(expected >> (8 * i)); rep[i] = (u8)(replacement >> (8 * i)); }
    OuncehenCodePatch rec = {0};
    Result prc = ouncehenInstallFsCodePatch(&b->fs_dmnt, b->fs_process, va, exp, rep, 4, &rec);
    if (rec.active) { g_patch[slot] = rec; g_patch_used[slot] = 1; }
    snprintf(line, sizeof line, "ROP4 %08x va=%016llx active=%d slot=%d\n",
             (unsigned)R_VALUE(prc), (unsigned long long)va, rec.active ? 1 : 0,
             rec.active ? slot : -1);
    return line_send(link, line);
}

// 16-byte code patch on the long-lived ro:dmnt session (flags 0). Unlike ROPATCH, which must use
// RetainOnClose because it closes its session, this one stays active only while b->fs_dmnt is open --
// i.e. for exactly the lifetime of this NRO process -- and RUN16 removes it on that same session.
static Result ro_patch16(void *ctx, NbeLink *link, u64 va, const u8 expected[16], const u8 replacement[16]) {
    ResearchBackend *b = ctx;
    char line[128];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "ROP16 NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    if ((va & 3) || (va & 0xfff) > 0x1000 - 16) {   // instruction-aligned and inside one page
        snprintf(line, sizeof line, "ROP16 ALIGN\n");
        return line_send(link, line);
    }
    int slot = -1;
    for (int i = 0; i < RO_PATCH_RECORDS; i++) if (!g_patch_used[i]) { slot = i; break; }
    if (slot < 0) {
        snprintf(line, sizeof line, "ROP16 FULL\n");
        return line_send(link, line);
    }
    OuncehenCodePatch rec = {0};
    Result prc = ouncehenInstallFsCodePatch(&b->fs_dmnt, b->fs_process, va, expected, replacement, 16, &rec);
    if (rec.active) { g_patch[slot] = rec; g_patch_used[slot] = 1; }
    snprintf(line, sizeof line, "ROP16 %08x va=%016llx active=%d slot=%d\n",
             (unsigned)R_VALUE(prc), (unsigned long long)va, rec.active ? 1 : 0,
             rec.active ? slot : -1);
    return line_send(link, line);
}

static Result ro_remove16(void *ctx, NbeLink *link, u32 slot) {
    ResearchBackend *b = ctx;
    char line[96];
    if (slot >= RO_PATCH_RECORDS || !g_patch_used[slot]) {
        snprintf(line, sizeof line, "RUN16 BADSLOT %u\n", slot);
        return line_send(link, line);
    }
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "RUN16 NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    Result rrc = ouncehenRemoveFsCodePatch(&b->fs_dmnt, &g_patch[slot]);
    if (R_SUCCEEDED(rrc)) g_patch_used[slot] = 0;
    snprintf(line, sizeof line, "RUN16 %08x slot=%u\n", (unsigned)R_VALUE(rrc), slot);
    return line_send(link, line);
}

static Result ro_query(void *ctx, NbeLink *link, u64 va) {
    ResearchBackend *b = ctx;
    char line[160];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) return rc;
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "FSQ OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    MemoryInfo mi = {0};
    Result qrc = ouncehenQueryFsMemory(&ro, b->fs_process, va, &mi);
    serviceClose(&ro);
    snprintf(line, sizeof line, "FSQ %08x addr=%016llx size=%llx type=%u perm=%u attr=%u\n",
             (unsigned)R_VALUE(qrc), (unsigned long long)mi.addr,
             (unsigned long long)mi.size, (unsigned)mi.type, (unsigned)mi.perm,
             (unsigned)mi.attr);
    return line_send(link, line);
}

static Result ro_data(void *ctx, NbeLink *link, u64 va, u64 expected, u64 replacement) {
    ResearchBackend *b = ctx;
    char line[128];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) return rc;
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "FSDATA OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u8 exp[8], rep[8];
    for (int i = 0; i < 8; i++) { exp[i] = (u8)(expected >> (8 * i)); rep[i] = (u8)(replacement >> (8 * i)); }
    Result wrc = ouncehenReplaceFsMutable(&ro, b->fs_process, va, exp, rep, 8);
    serviceClose(&ro);
    snprintf(line, sizeof line, "FSDATA %08x va=%016llx\n", (unsigned)R_VALUE(wrc),
             (unsigned long long)va);
    return line_send(link, line);
}

// ---- v0.5.0-p62: RetainOnClose code patch + interposing stub (one release) -----------------------
// RE (design study, re/agent-codefsinterpose/SUMMARY.md): the CodeFS choke point is fs-code 0xf1980
// (the only site comparing a client path to "/main.npdm"); it hands out an fsa::IFile adapter
// (0x30 B, vptr 0x2b41e0) and Read is that object's vtbl[+0x10], so the Read VA has to be resolved
// live from a returned object. p62 builds the two halves that a Read interposer needs and keeps them
// strictly separate:
//   ARMRETAIN installs a 16-byte prologue through RO 0x524F0018 with flags=RetainOnClose (libounce
//     ouncehenInstallFsStagingPatch / patch_protocol.h OuncehenCodePatchFlag_RetainOnClose = 1), so
//     the store is NOT reverted when the RO session closes -- an ordinary patch (flags 0) is. The
//     prologue is the canary bti c / movz w0,#0xC0DE / movk w0,#0xC0DE,lsl#16 / ret: the patched
//     function returns 0xC0DEC0DE, observable from our side.
//   STUBS installs the interposing stub in HEN's RX tail page (text base + 0x24d000, the page the p36
//     copier/call stubs use) and its state block in the fixed p36 scratch page (data + 0xa7b000).
// RetainOnClose caveat (patch.h): a retained record zeroes its owner, so RO's unpatch (0x524F0019)
// may no longer be able to attribute the range to a session. DISARM therefore tries the documented
// unpatch first and then falls back to the inverse compare-then-store in the same retained form
// (expected = our prologue, replacement = the stored pre-image), always confirming by readback. The
// pre-image is kept in the FS-resident state block as well as in this NRO, so a reboot-free restore
// survives an NRO relaunch. No save or data store is touched; only FS code and FS writable memory.

#define RP_MAGIC        0x32364652u   // bytes "RF62" (little-endian), state-block magic
#define RP_VERSION      2u
#define RP_TEXT_SIZE    0x24d000ULL   // FS's CodeStatic mapping size: base derive + tail-page offset
#define RP_TAIL_OFF     0x24d000ULL   // HEN LayeredFS RX tail page (map: CodeStatic, R|X, 0x1000)
#define RP_TAIL_SPAN    0x1000ULL
#define RP_STUB_OFF     0x900ULL      // our stub inside that page (p36 stubs use +0x9c and +0xe00)
#define RP_STUB_WORDS   24
#define RP_SCRATCH_OFF  0xa7b000ULL   // fixed p36 scratch page (map: CodeMutable, RW, 0x1000)
#define RP_BLOCK_OFF    0x200ULL      // our state block inside that page (p36 state uses 0x0..0x110)
#define RP_BLOCK_SIZE   0x80u
#define RP_B_PRE        0x20
#define RP_B_POST       0x30
#define RP_B_NAME       0x40
#define RP_B_ENTRY      0x48
#define RP_B_ARGS       0x50

// stub/interpose.s, assembled at 0x24d900 and verified with aarch64-none-elf-objdump. The adrp word
// 0xf0ffed8a is the proven p36 idiom: at runtime page(PC) = base + 0x24d000, so x10 = base and
// x12 = scratch page. Contract: magic + armed -> record x0..x3, bump hits, return 0xC0DEC0DE;
// otherwise return 0 (pass-through marker). Branches are intra-stub, so the page moves as one unit.
static const u32 g_rp_stub[RP_STUB_WORDS] = {
    0xd503245f,   // +0x00 bti c
    0xf0ffed8a,   // +0x04 adrp x10, (PC page) - 0x24d000
    0xd296000b,   // +0x08 mov x11, #0xb000
    0xf2a014eb,   // +0x0c movk x11, #0xa7, lsl #16
    0x8b0b014c,   // +0x10 add x12, x10, x11            ; x12 = scratch page
    0xb942018d,   // +0x14 ldr w13, [x12, #0x200]       ; magic
    0x5288ca4e,   // +0x18 mov w14, #0x4652
    0x72a646ce,   // +0x1c movk w14, #0x3236, lsl #16   ; 0x32364652
    0x6b0e01bf,   // +0x20 cmp w13, w14
    0x540001a1,   // +0x24 b.ne unarmed
    0xb942198d,   // +0x28 ldr w13, [x12, #0x218]       ; armed
    0x3400016d,   // +0x2c cbz w13, unarmed
    0x9108018c,   // +0x30 add x12, x12, #0x200         ; state block
    0xa9050580,   // +0x34 stp x0, x1, [x12, #0x50]
    0xa9060d82,   // +0x38 stp x2, x3, [x12, #0x60]
    0xb9401d8d,   // +0x3c ldr w13, [x12, #0x1c]        ; hits
    0x110005ad,   // +0x40 add w13, w13, #1
    0xb9001d8d,   // +0x44 str w13, [x12, #0x1c]
    0x52981bc0,   // +0x48 mov w0, #0xc0de
    0x72b81bc0,   // +0x4c movk w0, #0xc0de, lsl #16
    0xf9003980,   // +0x50 str x0, [x12, #0x70]         ; stub_result
    0xd65f03c0,   // +0x54 ret
    0x52800000,   // +0x58 unarmed: mov w0, #0
    0xd65f03c0,   // +0x5c ret
};

// stub/prologue.s: the 16 bytes ARMRETAIN writes at the chosen site.
static const u8 g_rp_prologue[16] = {
    0x5f, 0x24, 0x03, 0xd5,   // bti c
    0xc0, 0x1b, 0x98, 0x52,   // movz w0, #0xC0DE
    0xc0, 0x1b, 0xb8, 0x72,   // movk w0, #0xC0DE, lsl #16
    0xc0, 0x03, 0x5f, 0xd6,   // ret
};

// This NRO's copy of the last armed site. The FS state block is the durable copy; this one lets
// DISARM work even before the block is read (and when STUBS was never run).
static u8 g_rp_pre[16];
static u64 g_rp_pre_site;
static bool g_rp_pre_valid;
static OuncehenCodePatch g_rp_rec;
static bool g_rp_rec_valid;

static void rp_put32(u8 *p, u32 v) { memcpy(p, &v, 4); }
static void rp_put64(u8 *p, u64 v) { memcpy(p, &v, 8); }
static u32 rp_get32(const u8 *p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rp_get64(const u8 *p) { u64 v; memcpy(&v, p, 8); return v; }

static void rp_hex16(const u8 *b, char out[33]) {
    for (int i = 0; i < 16; i++) snprintf(out + 2 * i, 3, "%02x", b[i]);
    out[32] = 0;
}

// Same walk as STAGE0/POISON: the CodeStatic region whose size is FS's text length starts at FS's
// module base on 23.0.0.
static Result rp_base(ResearchBackend *b, u64 *base) {
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) return rc;
    *base = 0;
    for (u64 a = 0x10000000ULL; a != 0;) {
        ResearchFsRegion r = {0};
        Result q = fs_query(b, a, &r);
        if (R_FAILED(q)) break;
        if (r.type == MemType_CodeStatic && r.size == RP_TEXT_SIZE) { *base = r.address; return 0; }
        u64 n = r.address + r.size;
        if (n <= a) n = a + 0x1000;
        a = n;
    }
    return RC_MISMATCH;
}

static Result rp_read_u32(ResearchBackend *b, u64 va, u32 *out) {
    u8 raw[4];
    Result rc = fs_read(b, va, raw, sizeof raw);
    if (R_FAILED(rc)) return rc;
    *out = rp_get32(raw);
    return 0;
}

static Result rp_block_read(ResearchBackend *b, u64 base, u8 block[RP_BLOCK_SIZE]) {
    if (!base) return RC_UNAVAILABLE;
    return fs_read(b, base + RP_SCRATCH_OFF + RP_BLOCK_OFF, block, RP_BLOCK_SIZE);
}

// Compare-then-store through RO 0x524F001F (FS writable code-data), then verify by readback.
static Result rp_block_write(ResearchBackend *b, u64 base, const u8 *expect, const u8 *want) {
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) return rc;
    if (!base) return RC_UNAVAILABLE;
    u8 exp[RP_BLOCK_SIZE], rep[RP_BLOCK_SIZE], back[RP_BLOCK_SIZE];
    memcpy(exp, expect, sizeof exp);
    memcpy(rep, want, sizeof rep);
    rc = ouncehenReplaceFsMutable(&b->fs_dmnt, b->fs_process,
                                  base + RP_SCRATCH_OFF + RP_BLOCK_OFF, exp, rep, RP_BLOCK_SIZE);
    if (R_FAILED(rc)) return rc;
    rc = rp_block_read(b, base, back);
    if (R_FAILED(rc)) return rc;
    return memcmp(back, rep, sizeof back) ? RC_MISMATCH : 0;
}

// One 4-byte retained code store. The p36 stubs were installed this exact way (install_stubs.py:
// per-word ROPATCH with expected=0 and a readback after each word).
static Result rp_write_word(ResearchBackend *b, u64 va, u32 want) {
    u32 cur = 0;
    Result rc = rp_read_u32(b, va, &cur);
    if (R_FAILED(rc)) return rc;
    if (cur == want) return 0;                                  // already installed
    if (cur != 0) return RC_MISMATCH;                            // not the blank page we expect
    u8 exp[4] = {0, 0, 0, 0}, rep[4];
    for (int i = 0; i < 4; i++) rep[i] = (u8)(want >> (8 * i));
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) return rc;
    OuncehenCodePatch rec = {0};
    Result prc = ouncehenInstallFsStagingPatch(&ro, b->fs_process, va, exp, rep, 4, &rec);
    serviceClose(&ro);
    u32 back = 0;
    if (R_FAILED(rp_read_u32(b, va, &back)) || back != want)
        return R_FAILED(prc) ? prc : RC_MISMATCH;
    return 0;
}

// Inverse retained store: put `orig` back over a word this request wrote.
static Result rp_restore_word(ResearchBackend *b, u64 va, u32 orig) {
    u32 cur = 0;
    Result rc = rp_read_u32(b, va, &cur);
    if (R_FAILED(rc)) return rc;
    if (cur == orig) return 0;
    u8 exp[4], rep[4];
    for (int i = 0; i < 4; i++) { exp[i] = (u8)(cur >> (8 * i)); rep[i] = (u8)(orig >> (8 * i)); }
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) return rc;
    OuncehenCodePatch rec = {0};
    Result prc = ouncehenInstallFsStagingPatch(&ro, b->fs_process, va, exp, rep, 4, &rec);
    serviceClose(&ro);
    u32 back = 0;
    if (R_FAILED(rp_read_u32(b, va, &back)) || back != orig)
        return R_FAILED(prc) ? prc : RC_MISMATCH;
    return 0;
}

// The tail page is R|X on the measured map; if a boot ever leaves it X-only, ask RO 0x524F0020 for
// R|X before reading (the p36 tools read it with FREAD, so R|X is the expected state).
static Result rp_tail_ready(ResearchBackend *b, u64 tail, int *made_rx, u32 *perm_out) {
    ResearchFsRegion r = {0};
    Result rc = fs_query(b, tail, &r);
    if (R_FAILED(rc)) return rc;
    *perm_out = r.permission;
    *made_rx = 0;
    if (!(r.permission & Perm_X) || r.size < RP_TAIL_SPAN) return RC_MISMATCH;
    if (r.permission & Perm_R) return 0;
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) return rc;
    Result prc = ouncehenSetFsTextTailPermission(&ro, b->fs_process, tail, Perm_Rx);
    serviceClose(&ro);
    if (R_FAILED(prc)) return prc;
    *made_rx = 1;
    *perm_out = Perm_Rx;
    return 0;
}

// ARMRETAIN <target-pid> <site-va-hex>
static Result ro_retain_arm(void *ctx, NbeLink *link, u64 pid, u64 site) {
    ResearchBackend *b = ctx;
    char line[192], pre_hex[33], post_hex[33], back_hex[33];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "ARMRETAIN NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u64 actual_pid = 0;
    rc = svcGetProcessId(&actual_pid, b->fs_process);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMRETAIN PID %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    if (pid != actual_pid) {   // the only process this NRO holds a code handle for is FS
        snprintf(line, sizeof line, "ARMRETAIN PID MISMATCH want=%llu fs=%llu\n",
                 (unsigned long long)pid, (unsigned long long)actual_pid);
        return line_send(link, line);
    }
    if ((site & 3) || (site & 0xfff) > 0x1000 - 16) {
        snprintf(line, sizeof line, "ARMRETAIN ALIGN site=%016llx\n", (unsigned long long)site);
        return line_send(link, line);
    }
    ResearchFsRegion region = {0};
    rc = fs_query(b, site, &region);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMRETAIN NOCODE %08x site=%016llx\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)site);
        return line_send(link, line);
    }
    if (region.type != MemType_CodeStatic) {
        snprintf(line, sizeof line, "ARMRETAIN NOTTEXT type=%u site=%016llx\n",
                 (unsigned)region.type, (unsigned long long)site);
        return line_send(link, line);
    }
    u64 base = 0;
    (void)rp_base(b, &base);   // optional: only the durable state block needs it
    u8 pre[16], back[16];
    rc = fs_read(b, site, pre, sizeof pre);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMRETAIN PRE %08x site=%016llx\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)site);
        return line_send(link, line);
    }
    rp_hex16(pre, pre_hex);
    rp_hex16(g_rp_prologue, post_hex);
    if (!memcmp(pre, g_rp_prologue, 16)) {
        // Already our prologue. Safe to accept only if we also know the pre-image (NRO RAM or the
        // FS state block); otherwise this is an orphan and re-arming would destroy the restore path.
        bool have_pre = (g_rp_pre_valid && g_rp_pre_site == site);
        bool block_backed = false;
        u8 block[RP_BLOCK_SIZE];
        if (!R_FAILED(rp_block_read(b, base, block)) &&
            rp_get32(block) == RP_MAGIC && rp_get64(block + 0x10) == site) {
            block_backed = true;
            if (!have_pre) {
                memcpy(g_rp_pre, block + RP_B_PRE, 16);
                g_rp_pre_site = site;
                g_rp_pre_valid = true;
                have_pre = true;
            }
        }
        if (!have_pre) {
            snprintf(line, sizeof line,
                     "ARMRETAIN ORPHAN site=%016llx pre=unknown post=%s\n",
                     (unsigned long long)site, post_hex);
            return line_send(link, line);
        }
        snprintf(line, sizeof line,
                 "ARMRETAIN 00000000 pid=%llu site=%016llx active=1 live=1 already=1 durable=%d\n",
                 (unsigned long long)actual_pid, (unsigned long long)site, block_backed ? 1 : 0);
        rc = line_send(link, line);
        if (R_SUCCEEDED(rc)) {
            snprintf(line, sizeof line, "PRE %s\n", pre_hex);
            rc = line_send(link, line);
        }
        if (R_SUCCEEDED(rc)) {
            snprintf(line, sizeof line, "POST %s\n", post_hex);
            rc = line_send(link, line);
        }
        if (R_SUCCEEDED(rc)) {
            snprintf(line, sizeof line, "READBACK %s\n", post_hex);
            rc = line_send(link, line);
        }
        return rc;
    }

    // The RetainOnClose store: one fresh RO session, install with flag 1, close the session before
    // returning. Closing is what an ordinary patch would not survive -- that is the whole point.
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMRETAIN OPEN %08x site=%016llx\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)site);
        return line_send(link, line);
    }
    OuncehenCodePatch rec = {0};
    Result prc = ouncehenInstallFsStagingPatch(&ro, b->fs_process, site, pre, g_rp_prologue, 16, &rec);
    serviceClose(&ro);
    if (rec.active) { g_rp_rec = rec; g_rp_rec_valid = true; }
    Result rrc = fs_read(b, site, back, sizeof back);
    const bool live = R_SUCCEEDED(rrc) && !memcmp(back, g_rp_prologue, 16);
    if (live) {   // only remember a pre-image that the readback proved we replaced
        memcpy(g_rp_pre, pre, 16);
        g_rp_pre_site = site;
        g_rp_pre_valid = true;
    }
    rp_hex16(back, back_hex);
    Result bw = RC_UNAVAILABLE;
    if (base) {
        u8 block[RP_BLOCK_SIZE], next[RP_BLOCK_SIZE];
        if (!R_FAILED(rp_block_read(b, base, block)) &&
            (rp_get32(block) == RP_MAGIC || !memcmp(block, (u8[RP_BLOCK_SIZE]){0}, RP_BLOCK_SIZE))) {
            const bool ours = rp_get32(block) == RP_MAGIC;
            // Re-arming the same site keeps its hit count and last args: that evidence is the point.
            const bool same_site = ours && rp_get64(block + 0x10) == site;
            const u32 prev_hits = same_site ? rp_get32(block + 0x1c) : 0;
            if (ours) memcpy(next, block, sizeof next);
            else {
                memset(next, 0, sizeof next);
                rp_put32(next, RP_MAGIC);
                rp_put32(next + 0x04, RP_VERSION);
            }
            rp_put64(next + 0x08, actual_pid);
            rp_put64(next + 0x10, site);
            rp_put32(next + 0x18, live ? 1u : 0u);
            rp_put32(next + 0x1c, prev_hits);
            memcpy(next + RP_B_PRE, pre, 16);
            memcpy(next + RP_B_POST, g_rp_prologue, 16);
            if (!same_site) memset(next + RP_B_ARGS, 0, 0x30);
            bw = rp_block_write(b, base, block, next);
        }
    }
    const bool durable = R_SUCCEEDED(bw);
    snprintf(line, sizeof line,
             "ARMRETAIN %08x pid=%llu site=%016llx active=%d live=%d durable=%d blockwrite=%08x\n",
             (unsigned)R_VALUE(prc), (unsigned long long)actual_pid, (unsigned long long)site,
             rec.active ? 1 : 0, live ? 1 : 0, durable ? 1 : 0, (unsigned)R_VALUE(bw));
    rc = line_send(link, line);
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "PRE %s\n", pre_hex);
        rc = line_send(link, line);
    }
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "POST %s\n", post_hex);
        rc = line_send(link, line);
    }
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "READBACK %s\n", back_hex);
        rc = line_send(link, line);
    }
    return rc;
}

// DISARM <site-va-hex>
static Result ro_retain_disarm(void *ctx, NbeLink *link, u64 site) {
    ResearchBackend *b = ctx;
    char line[224], pre_hex[33], cur_hex[33], back_hex[33];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "DISARM NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    if ((site & 3) || (site & 0xfff) > 0x1000 - 16) {
        snprintf(line, sizeof line, "DISARM ALIGN site=%016llx\n", (unsigned long long)site);
        return line_send(link, line);
    }
    u64 base = 0;
    (void)rp_base(b, &base);
    u8 cur[16];
    rc = fs_read(b, site, cur, sizeof cur);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "DISARM CUR %08x site=%016llx\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)site);
        return line_send(link, line);
    }
    rp_hex16(cur, cur_hex);

    // The pre-image: this NRO's record first, then the FS-resident state block. Never guess.
    u8 pre[16];
    const char *from = NULL;
    if (g_rp_pre_valid && g_rp_pre_site == site) { memcpy(pre, g_rp_pre, 16); from = "ram"; }
    if (!from && base) {
        u8 block[RP_BLOCK_SIZE];
        if (!R_FAILED(rp_block_read(b, base, block)) && rp_get32(block) == RP_MAGIC &&
            rp_get64(block + 0x10) == site) {
            memcpy(pre, block + RP_B_PRE, 16);
            from = "block";
        }
    }
    if (!from) {
        snprintf(line, sizeof line, "DISARM BADPRE site=%016llx cur=%s\n",
                 (unsigned long long)site, cur_hex);
        return line_send(link, line);
    }
    rp_hex16(pre, pre_hex);
    if (!memcmp(cur, pre, 16)) {
        if (base) {
            u8 block[RP_BLOCK_SIZE], next[RP_BLOCK_SIZE];
            if (!R_FAILED(rp_block_read(b, base, block)) && rp_get32(block) == RP_MAGIC) {
                memcpy(next, block, sizeof next);
                rp_put32(next + 0x18, 0);
                (void)rp_block_write(b, base, block, next);
            }
        }
        g_rp_pre_valid = false;
        snprintf(line, sizeof line,
                 "DISARM 00000000 site=%016llx live=1 already=1 from=%s readback=%s\n",
                 (unsigned long long)site, from, cur_hex);
        return line_send(link, line);
    }
    if (memcmp(cur, g_rp_prologue, 16)) {   // never clobber bytes we did not write
        snprintf(line, sizeof line,
                 "DISARM MISMATCH site=%016llx cur=%s pre=%s\n",
                 (unsigned long long)site, cur_hex, pre_hex);
        return line_send(link, line);
    }

    // Attempt A: RO's own unpatch (0x524F0019). It may refuse a retained range because the
    // RetainOnClose path zeroed the owner; the refusal is reported, not hidden.
    OuncehenCodePatch rec;
    if (g_rp_rec_valid && g_rp_rec.range.address == site && g_rp_rec.range.size == 16) {
        rec = g_rp_rec;
    } else {
        memset(&rec, 0, sizeof rec);
        Result pidrc = svcGetProcessId(&rec.range.process_id, b->fs_process);
        if (R_FAILED(pidrc)) {
            snprintf(line, sizeof line, "DISARM PID %08x site=%016llx\n",
                     (unsigned)R_VALUE(pidrc), (unsigned long long)site);
            return line_send(link, line);
        }
        rec.range.address = site;
        rec.range.size = 16;
        rec.range.reserved = OuncehenCodePatchFlag_RetainOnClose;
        rec.active = true;
    }
    Result a_rc;
    Service ro;
    Result orc = ouncehenOpenCodePatchService(&ro);
    if (R_SUCCEEDED(orc)) {
        a_rc = ouncehenRemoveFsCodePatch(&ro, &rec);
        serviceClose(&ro);
    } else {
        a_rc = orc;
    }
    Result rrc = fs_read(b, site, cur, sizeof cur);
    bool restored = R_SUCCEEDED(rrc) && !memcmp(cur, pre, 16);
    // A2: the same range with reserved=0, in case the server matches the flag word too.
    Result a2_rc = 0;
    if (!restored && rec.range.reserved) {
        OuncehenCodePatch rec2 = rec;
        rec2.active = true;
        rec2.range.reserved = 0;
        Service ro2;
        Result orc2 = ouncehenOpenCodePatchService(&ro2);
        if (R_SUCCEEDED(orc2)) {
            a2_rc = ouncehenRemoveFsCodePatch(&ro2, &rec2);
            serviceClose(&ro2);
        } else {
            a2_rc = orc2;
        }
        rrc = fs_read(b, site, cur, sizeof cur);
        restored = R_SUCCEEDED(rrc) && !memcmp(cur, pre, 16);
    }
    const char *path = restored ? "unpatch" : NULL;
    Result b_rc = 0;

    if (!restored) {
        // Attempt B: inverse retained store. Same compare-then-store form, expected = the prologue we
        // left, replacement = the stored pre-image; retained so it is not reverted at session close.
        Service ro2;
        Result orc2 = ouncehenOpenCodePatchService(&ro2);
        if (R_SUCCEEDED(orc2)) {
            OuncehenCodePatch irec = {0};
            b_rc = ouncehenInstallFsStagingPatch(&ro2, b->fs_process, site, g_rp_prologue, pre, 16, &irec);
            serviceClose(&ro2);
        } else {
            b_rc = orc2;
        }
        rrc = fs_read(b, site, cur, sizeof cur);
        restored = R_SUCCEEDED(rrc) && !memcmp(cur, pre, 16);
        if (restored) path = "inverse";
    }
    rp_hex16(cur, back_hex);

    if (restored) {
        g_rp_pre_valid = false;
        g_rp_rec_valid = false;
        if (base) {
            u8 block[RP_BLOCK_SIZE], next[RP_BLOCK_SIZE];
            if (!R_FAILED(rp_block_read(b, base, block)) && rp_get32(block) == RP_MAGIC) {
                memcpy(next, block, sizeof next);
                rp_put32(next + 0x18, 0);
                (void)rp_block_write(b, base, block, next);
            }
        }
        snprintf(line, sizeof line,
                 "DISARM 00000000 site=%016llx live=1 path=%s unpatch=%08x unpatch0=%08x inverse=%08x from=%s\n",
                 (unsigned long long)site, path, (unsigned)R_VALUE(a_rc),
                 (unsigned)R_VALUE(a2_rc), (unsigned)R_VALUE(b_rc), from);
        rc = line_send(link, line);
        if (R_SUCCEEDED(rc)) {
            snprintf(line, sizeof line, "PRE %s\n", pre_hex);
            rc = line_send(link, line);
        }
        if (R_SUCCEEDED(rc)) {
            snprintf(line, sizeof line, "READBACK %s\n", back_hex);
            rc = line_send(link, line);
        }
        return rc;
    }
    snprintf(line, sizeof line,
             "DISARM FAILED site=%016llx live=0 unpatch=%08x unpatch0=%08x inverse=%08x readback=%s\n",
             (unsigned long long)site, (unsigned)R_VALUE(a_rc), (unsigned)R_VALUE(a2_rc),
             (unsigned)R_VALUE(b_rc), back_hex);
    return line_send(link, line);
}

// STUBS <name-hex>
static Result ro_stub_install(void *ctx, NbeLink *link, u64 name) {
    ResearchBackend *b = ctx;
    char line[224], words_hex[8 * RP_STUB_WORDS + 1];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "STUBS NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u64 base = 0;
    rc = rp_base(b, &base);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "STUBS NOBASE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    const u64 tail = base + RP_TAIL_OFF;
    int made_rx = 0;
    u32 perm = 0;
    rc = rp_tail_ready(b, tail, &made_rx, &perm);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "STUBS TAIL %08x tail=%016llx perm=%u\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)tail, (unsigned)perm);
        return line_send(link, line);
    }
    const u64 stub = tail + RP_STUB_OFF;
    int installed = 0;
    u32 touched = 0;   // bit i: this request changed word i from blank to the stub
    Result wrc = 0;
    for (int i = 0; i < RP_STUB_WORDS; i++) {
        u32 cur = 0;
        wrc = rp_read_u32(b, stub + 4 * (u64)i, &cur);
        if (R_FAILED(wrc)) break;
        if (cur != g_rp_stub[i]) touched |= 1u << i;
        wrc = rp_write_word(b, stub + 4 * (u64)i, g_rp_stub[i]);
        if (R_FAILED(wrc)) break;
        installed++;
    }
    if (R_FAILED(wrc) && touched) {   // roll this request's words back; nothing jumps here yet
        for (int i = RP_STUB_WORDS - 1; i >= 0; i--) {
            if (!(touched & (1u << i))) continue;
            u32 cur = 0;
            if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)i, &cur))) break;
            if (cur == g_rp_stub[i]) (void)rp_restore_word(b, stub + 4 * (u64)i, 0);
        }
    }
    int all = (installed == RP_STUB_WORDS) ? 1 : 0;
    for (int i = 0; all && i < RP_STUB_WORDS; i++) {
        u32 cur = 0;
        if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)i, &cur)) || cur != g_rp_stub[i]) all = 0;
    }
    if (all) {
        u8 block[RP_BLOCK_SIZE], next[RP_BLOCK_SIZE];
        const u64 block_va = base + RP_SCRATCH_OFF + RP_BLOCK_OFF;
        rc = rp_block_read(b, base, block);
        if (R_FAILED(rc)) {
            snprintf(line, sizeof line, "STUBS BLOCKREAD %08x block=%016llx\n",
                     (unsigned)R_VALUE(rc), (unsigned long long)block_va);
            return line_send(link, line);
        }
        if (rp_get32(block) == RP_MAGIC) {
            memcpy(next, block, sizeof next);   // preserve a live arm: site/pre/armed/hits
        } else if (!memcmp(block, (u8[RP_BLOCK_SIZE]){0}, RP_BLOCK_SIZE)) {
            memset(next, 0, sizeof next);
            rp_put32(next, RP_MAGIC);
            rp_put32(next + 0x04, RP_VERSION);
        } else {
            snprintf(line, sizeof line, "STUBS BLOCKDIRTY block=%016llx magic=%08x\n",
                     (unsigned long long)block_va, (unsigned)rp_get32(block));
            return line_send(link, line);
        }
        rp_put64(next + RP_B_NAME, name);
        rp_put64(next + RP_B_ENTRY, stub);
        rc = rp_block_write(b, base, block, next);
        if (R_FAILED(rc)) {
            snprintf(line, sizeof line, "STUBS BLOCKWRITE %08x block=%016llx\n",
                     (unsigned)R_VALUE(rc), (unsigned long long)block_va);
            return line_send(link, line);
        }
    }
    size_t at = 0;
    for (int i = 0; i < RP_STUB_WORDS; i++)
        at += (size_t)snprintf(words_hex + at, sizeof words_hex - at, "%08x", g_rp_stub[i]);
    snprintf(line, sizeof line,
             "STUBS %08x name=%016llx base=%016llx tail=%016llx stub=%016llx block=%016llx "
             "installed=%d reachable=%d rx=%d wrote=%d\n",
             (unsigned)R_VALUE(wrc), (unsigned long long)name, (unsigned long long)base,
             (unsigned long long)tail, (unsigned long long)stub,
             (unsigned long long)(base + RP_SCRATCH_OFF + RP_BLOCK_OFF), all, all, made_rx,
             touched ? 1 : 0);
    rc = line_send(link, line);
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "STUBBYTES %s\n", words_hex);
        rc = line_send(link, line);
    }
    return rc;
}

// STUBSTATE
static Result ro_stub_state(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    char line[256], pre_hex[33], post_hex[33];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "STUBSTATE NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u64 base = 0;
    rc = rp_base(b, &base);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "STUBSTATE NOBASE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    const u64 tail = base + RP_TAIL_OFF;
    const u64 stub = tail + RP_STUB_OFF;
    int made_rx = 0;
    u32 perm = 0;
    (void)rp_tail_ready(b, tail, &made_rx, &perm);
    int installed = 1, mismatch = -1;
    for (int i = 0; i < RP_STUB_WORDS; i++) {
        u32 cur = 0;
        if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)i, &cur)) || cur != g_rp_stub[i]) {
            installed = 0;
            mismatch = i;
            break;
        }
    }
    u8 block[RP_BLOCK_SIZE];
    rc = rp_block_read(b, base, block);
    snprintf(line, sizeof line,
             "STUBSTATE %08x base=%016llx tail=%016llx stub=%016llx installed=%d mismatch=%d "
             "block=%016llx rx=%d perm=%u\n",
             (unsigned)R_VALUE(rc), (unsigned long long)base, (unsigned long long)tail,
             (unsigned long long)stub, installed, mismatch,
             (unsigned long long)(base + RP_SCRATCH_OFF + RP_BLOCK_OFF), made_rx, (unsigned)perm);
    Result out = line_send(link, line);
    if (R_FAILED(rc)) return out;
    if (rp_get32(block) != RP_MAGIC) {
        if (R_SUCCEEDED(out)) out = line_send(link, "STUBBLOCK absent\n");
        return out;
    }
    snprintf(line, sizeof line,
             "STUBBLOCK magic=%08x version=%u armed=%u hits=%u pid=%llu site=%016llx "
             "name=%016llx entry=%016llx\n",
             (unsigned)rp_get32(block), (unsigned)rp_get32(block + 0x04),
             (unsigned)rp_get32(block + 0x18), (unsigned)rp_get32(block + 0x1c),
             (unsigned long long)rp_get64(block + 0x08), (unsigned long long)rp_get64(block + 0x10),
             (unsigned long long)rp_get64(block + RP_B_NAME),
             (unsigned long long)rp_get64(block + RP_B_ENTRY));
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    snprintf(line, sizeof line,
             "STUBARGS x0=%016llx x1=%016llx x2=%016llx x3=%016llx result=%016llx\n",
             (unsigned long long)rp_get64(block + RP_B_ARGS),
             (unsigned long long)rp_get64(block + RP_B_ARGS + 0x08),
             (unsigned long long)rp_get64(block + RP_B_ARGS + 0x10),
             (unsigned long long)rp_get64(block + RP_B_ARGS + 0x18),
             (unsigned long long)rp_get64(block + 0x70));
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    rp_hex16(block + RP_B_PRE, pre_hex);
    rp_hex16(block + RP_B_POST, post_hex);
    snprintf(line, sizeof line, "STUBPRE %s\n", pre_hex);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    snprintf(line, sizeof line, "STUBPOST %s\n", post_hex);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    return out;
}

// ---- v0.5.0-p65: the CodeFS interposer, site as a parameter (exact pass-through recorder) ----------
// p64 hardcoded text+0xf19dc ("ldr x0,[x21]", the instruction after the code FS mount's inner OpenFile
// succeeds and immediately before the client path is compared with "/main.npdm"). A genuine title
// launch produced hits=0, so that site is not on the path that serves a title's code. p65 takes the
// site as a module-relative offset in the command instead of a constant, so candidate sites can be
// tried without rebuilding the NRO.
//
//   ARMINTERPOSE <title-program-id-hex16> <site-module-offset-hex> [marker]
//
// The offset is added to the live FS base at arm time (base is the CodeStatic region of size 0x24d000,
// the same region rp_base already resolves). It must be 4-byte aligned and inside that region; the
// mapped page at the resolved VA must report CodeStatic (fs_query); the pre-image word must exist and
// is read and reported. A fresh arm replaces exactly one instruction. The stub re-executes that
// instruction, so the pre-image may not be a branch or any PC-relative instruction (moving it would
// change the address it computes): B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, ADR/ADRP and every LDR-literal
// form are refused. A BTI landing pad is refused too (an indirect branch to a patched entry would no
// longer land on BTI). Everything else is safe to relocate because the stub restores the full register
// file and NZCV before re-executing it.
//
// Pass-through proof for ANY accepted site: the stub (stub/interpose63.s) saves and restores
// x0-x11,x16,x17 and NZCV, writes only its own state block at data+0xa7b400 (header) and its capture
// slots at +0x100/+0x140, re-executes the one overwritten instruction and branches to site+4. The
// original instruction stream, every register, the condition flags and SP are exactly those the
// unpatched function would use; the only new effect is a counter increment and the two sample slots.
// The branch replaces a word whose pre-image is read first, used as the exact expected value of the
// compare-then-store, and verified by readback after it.
//
// p66: the recorded registers are the ARGUMENT registers x0..x4 and x30 (LR), not x19/x20/x21. At a
// function entry the callee-saved registers hold the caller's values, so the p63-p65 INTERPOSEARGS line
// was never evidence. x19/x20/x21 are still stored for that legacy line only.
//
// The path capture is kept ONLY for the known OpenFile site (+0xf19dc with pre-image ldr x0,[x21]):
// x21 is a path object there. At any other site x21 is not known to be a string pointer, so the stub
// is assembled without the [x21] load (the copy loop is NOPed). The capture ring never dereferences any
// register: it reads x0..x4/x30 out of the stub's own stack frame.
// `marker` stays refused for every site: an offset is a code address, not a byte-returning read, so
// there is no served byte whose address and effect could be stated. (If a future site were a real
// read, accepting marker would require naming the exact byte changed and proving pass-through without
// marker; nothing here does.)
//
// The stub still lives in the first 0x1000 page of HEN's LayeredFS RX tail region (its adrp-based state
// block address is page(PC)+0x82e400, valid only while page(PC) == module+0x24d000). p64 chose the
// first 16-byte-aligned run of 0x100 zero bytes there; p65 keeps that scan and caps it to the page.

#define IP_MAGIC        0x33364652u   // bytes "RF63" (little-endian), state-block magic
#define IP_VERSION      7u            // v7: + mode/sub-reg/sub-value (p67); v6 was the x0..x4 ring
#define IP_DEFAULT_SITE_OFF 0xf19dcULL // remembered site when neither the block nor RAM has one
#define IP_PATH_SITE_OFF    0xf19dcULL // the OpenFile post-inner-call site: x21 holds the path object
#define IP_PATH_SITE_PRE    0xf94002a0u// ldr x0,[x21]; the only site whose path capture is safe
#define IP_STUB_WORDS   60            // 0xF0 bytes, pass-through stub from stub/interpose63.s
#define IP_STUB_WORDS_SUB 61          // 0xF4 bytes, the same stub with one injected movz word
#define IP_STUB_MAX_WORDS IP_STUB_WORDS_SUB
#define IP_SUB_SLOT     58            // stub word index the injected movz occupies (pass: the pre-image)
#define IP_STUB_WIN     0x100u        // the window a stub must fit in (61 words = 0xF4 fits)
#define IP_STUB_ALIGN   16u           // window and stub offset granularity
#define IP_SCAN_FLOOR_REQ 0x1000u     // reported requested floor (kept for the reply; not used now)
#define IP_SCAN_FLOOR_MIN 0x100u      // floor actually used: first 16-byte slot after HEN's +0x9c stub
#define IP_SCAN_MAX     RP_TAIL_SPAN  // never look past the first 0x1000 page (adrp-state-block math)
#define IP_NONE         0xFFFFFFFFu   // "no window" / "no stub"
#define IP_BLOCK_OFF    0x400ULL      // inside the fixed p36 scratch page (RP_SCRATCH_OFF); p62 uses +0x200
#define IP_BLOCK_SIZE   0x100u        // the v5/v6/v7 header; one retained store is capped at 256 bytes
#define IP_ARGS_OFF     0x100u        // capture slots live immediately after the header (block+0x100)
#define IP_ARGS_BYTES   0x80u         // two 0x40 slots, written by the stub, read/cleared separately
#define IP_MODE_PASS    0u            // stub body = p66, byte-identical
#define IP_MODE_SUB     1u            // stub body = p66 + one `movz w<reg>,#<imm16>` before the pre-image
#define IP_MODE_UNKNOWN 0xFFFFFFFFu    // no state block: the body is not recorded

// The measured map gives the RX tail page exactly 0x1000 bytes (CodeStatic, R|X). The search is capped
// to that page: the stub's `adrp x10,.` builds page(PC)+0x82e400, which is our state block only while
// page(PC) == module+0x24d000. Scanning starts at +0x100 (the first 16-byte-aligned offset after the
// p36 copier stub at +0x9c, which ends below +0xE8). A live occupant is never overwritten because the
// answer must be a zero run.

#define IP_B_MAGIC      0x00
#define IP_B_VERSION    0x04
#define IP_B_SITE       0x08
#define IP_B_BRANCH     0x10
#define IP_B_SITEOFF    0x14
#define IP_B_ARMED      0x18
#define IP_B_HITS       0x1c
#define IP_B_PID        0x20
#define IP_B_NAME       0x28
#define IP_B_MODE       0x30
#define IP_B_STUBOFF    0x34
#define IP_B_STUB       0x38
#define IP_B_PATH       0x40          // 48 bytes, NUL-terminated; the stub writes here
#define IP_B_X19        0x80
#define IP_B_X20        0x88
#define IP_B_X21        0x90          // legacy only: caller's saved register, NOT an argument
#define IP_B_PATHP      0x98
#define IP_B_PRE        0xA0
#define IP_B_POST       0xB0
#define IP_B_DISP       0xC0
#define IP_B_IMM        0xC4
#define IP_B_WORD       0xC8
#define IP_B_BACK       0xCC
#define IP_B_BACKDISP   0xD0
#define IP_B_BACKIMM    0xD4
// p67 (v7): the selected stub body. IP_B_MODE stays at 0x30 (0 passthrough, 1 substitute); the register
// number and the 16-bit value follow, and the injected word is derived from them (no extra field).
#define IP_B_SUBREG     0xD8          // u32: w<N> register index 0..4 (meaningful only when mode==1)
#define IP_B_SUBVALUE   0xDC          // u32: the 0..0xFFFF immediate (meaningful only when mode==1)
// p66 capture ring (v6). The stub writes slot = (hits-1) & 1 at IP_B_ARGS + slot*IP_B_ARGS_SIZE.
// Each slot is a fixed 0x40 bytes so it can be read offline without interpreting the header.
//   +0x00 x0   +0x08 x1   +0x10 x2   +0x18 x3   +0x20 x4   +0x28 x30 (LR)
//   +0x30 hit ordinal (1-based)   +0x38 reserved (zero)
#define IP_B_ARGS       0x100
#define IP_B_ARGS2      0x140
#define IP_B_ARGS_SIZE  0x40
#define IP_B_ARG_X0     0x00
#define IP_B_ARG_X1     0x08
#define IP_B_ARG_X2     0x10
#define IP_B_ARG_X3     0x18
#define IP_B_ARG_X4     0x20
#define IP_B_ARG_LR     0x28
#define IP_B_ARG_HIT    0x30

// stub/interpose63.s, position-independent inside the RX tail page: `adrp x10, .` yields page(PC) and
// +0x82e400 from that page is data+0xa7b400, the state block. Every branch inside the stub is relative,
// so the whole body can sit at any 16-byte-aligned offset in the page -- only the final back-branch
// depends on the address, and ip_stub_build assembles it. Two words are per-site placeholders: word 58
// (the re-executed pre-image) and word 59 (b site+4). p67 substitute mode inserts one `movz` at word 58,
// moving the pre-image to 59 and the back-branch to 60 (61 words). Words 38..47 (the [x21] path copy) are
// NOPed by ip_stub_build unless the site is the known OpenFile site. Words 24..35 are the p66 capture ring.
static const u32 g_ip_stub_tmpl[IP_STUB_WORDS] = {
    0xd10203ff, 0xa90007e0, 0xa9010fe2, 0xa90217e4,   // sub sp,#0x80; stp x0,x1; x2,x3; x4,x5
    0xa9031fe6, 0xa90427e8, 0xa90547f0, 0xa9062fea,   // stp x6,x7; x8,x9; x16,x17; x10,x11
    0xd53b4200, 0xf9003be0, 0x9000000a, 0xd29c800b,   // mrs x0,nzcv; str [sp,#0x70]; adrp x10,. ; movz
    0xf2a0104b, 0x8b0b0140, 0xb9400001, 0x5288ca42,   // movk x11,#0x82; add block; ldr magic; movz w2
    0x72a666c2, 0x6b02003f, 0x540003c1, 0xb9401801,   // "RF63"; cmp; b.ne restore; ldr armed
    0x34000381, 0xb9401c01, 0x11000421, 0xb9001c01,   // cbz restore; ldr hits; hits++; str hits
    0x51000422, 0x12000042, 0x531a6442, 0x8b020002,   // sub w2,hits,#1; and 1; lsl 6; add slot ptr
    0xa94013e3, 0xa9101043, 0xa94113e3, 0xa9111043,   // ldp entry x0,x1; stp [+0x100]; ldp x2,x3; stp
    0xf94013e3, 0xf9009043, 0xf900945e, 0xb9013041,   // ldr entry x4; str x4; str x30; str hit ordinal
    0xa9085013, 0xf9004815, 0xf94002a1, 0xf9004c01,   // stp x19,x20 legacy; str x21; ldr path; str pathptr
    0x91010002, 0x9100bc43, 0x38401424, 0x38001444,   // add x2,#0x40; end=x2+47; copy byte
    0x34000084, 0xeb03005f, 0x54ffff83, 0x3900005f,   // cbz done; cmp; b.lo; strb wzr
    0xf9403be0, 0xd51b4200, 0xa94547f0, 0xa9462fea,   // ldr nzcv; msr nzcv; restore x16,x17; x10,x11
    0xa94427e8, 0xa9431fe6, 0xa94217e4, 0xa9410fe2,   // restore x8,x9; x6,x7; x4,x5; x2,x3
    0xa94007e0, 0x910203ff, 0x00000000, 0x00000000,   // restore x0,x1; add sp,#0x80; pre-image; b site+4
};

static u8 g_ip_pre[4];        // this NRO's copy of the site pre-image (RAM only)
static u64 g_ip_pre_site;
static bool g_ip_pre_valid;
static u32 g_ip_site_off = (u32)IP_DEFAULT_SITE_OFF;   // remembered site offset (RAM copy)
static bool g_ip_site_known;
static OuncehenCodePatch g_ip_rec;
static bool g_ip_rec_valid;
static u32 g_ip_stub[IP_STUB_MAX_WORDS];   // the stub assembled for the chosen offset
static u32 g_ip_words = IP_STUB_WORDS;     // how many words g_ip_stub holds (60 pass / 61 substitute)

// What ip_resolve_stub saw: the window it chose (IP_NONE if none), the range it examined, and where.
typedef struct {
    u32 win;
    u32 lo;         // first candidate offset examined
    u32 hi;         // one past the last byte that could hold a whole window
    u32 floor;      // floor actually used
    u32 scanned;    // bytes read from the region
    u64 region;     // region size the map reported
    const char *src;    // "block" | "site" | "scan" | "free" | NULL
} IpScan;

static u32 ip_b_word(u32 from_off, u32 to_off) {
    const s32 d = (s32)(to_off - from_off);
    return 0x14000000u | (((u32)d >> 2) & 0x03FFFFFFu);
}

// Decode a B: opcode bits must be 101, target = from_off + (sign-extended imm26 << 2).
static bool ip_b_decode(u32 word, u32 from_off, u32 *to_off, s32 *disp) {
    if ((word >> 26) != 5u) return false;
    const s32 imm = (s32)((word & 0x03FFFFFFu) << 6) >> 6;
    const s32 d = imm << 2;
    *disp = d;
    *to_off = from_off + (u32)d;
    return true;
}

// Classify a PC-relative instruction, which cannot be relocated into the stub: moving it would change
// the address it computes. Returns a short kind, or NULL when the instruction is position-independent.
static const char *ip_pcrel_kind(u32 w) {
    if ((w & 0x7C000000u) == 0x14000000u) return "b/bl";          // B, BL
    if ((w & 0xFF000010u) == 0x54000000u) return "b.cond";        // B.cond
    if ((w & 0x7E000000u) == 0x34000000u) return "cbz/cbnz";      // CBZ, CBNZ
    if ((w & 0x7E000000u) == 0x36000000u) return "tbz/tbnz";      // TBZ, TBNZ
    if ((w & 0x1F000000u) == 0x10000000u) return "adr/adrp";      // ADR, ADRP
    if ((w & 0x3B000000u) == 0x18000000u) return "ldr-literal";   // LDR/LDRSW/PRFM/SIMD literal
    return NULL;
}

// `movz w<rd>,#<imm16>` (hw=0). rd 0..4, imm 0..0xffff. Writes no flags and zeroes bits 63:32 of the
// register, which is harmless: the hooked function reads w<N>. movz w2,#2 is 0x52800042.
static u32 ip_movz_w(u32 rd, u32 imm) {
    return 0x52800000u | ((imm & 0xFFFFu) << 5) | (rd & 0x1Fu);
}

static const char *ip_regname(u32 r) {
    static const char *const n[5] = { "w0", "w1", "w2", "w3", "w4" };
    return r < 5u ? n[r] : "?";
}

// Assemble the stub for page offset `stub_off` and module-relative site `site_off`, returning its word
// count. Pass-through (`mode` != IP_MODE_SUB) is p66 exactly: 60 words, pre-image at word 58, back-branch
// at word 59. Substitute inserts `sub_word` at word 58, so the pre-image moves to 59 and the back-branch
// to 60 (61 words, 0xF4, still inside the 0x100 window). Words 38..47 are the [x21] path copy and are
// NOPed unless the site is the known OpenFile site. The capture ring (words 24..35) is unconditional.
static u32 ip_stub_build(u32 *out, u32 stub_off, u32 site_off, u32 pre_word,
                         u32 mode, u32 sub_word) {
    memcpy(out, g_ip_stub_tmpl, sizeof g_ip_stub_tmpl);
    if (site_off != (u32)IP_PATH_SITE_OFF || pre_word != IP_PATH_SITE_PRE) {
        for (int i = 38; i <= 47; i++) out[i] = 0xd503201fu;   // nop
    }
    u32 n;
    if (mode == IP_MODE_SUB) {
        // After the save/restore block (word 57 = `add sp,sp,#0x80`) and before the pre-image: every other
        // register and NZCV are already restored, so only the chosen argument register changes.
        out[IP_SUB_SLOT] = sub_word;
        out[IP_SUB_SLOT + 1] = pre_word;
        n = IP_STUB_WORDS_SUB;
    } else {
        out[IP_STUB_WORDS - 2] = pre_word;
        n = IP_STUB_WORDS;
    }
    const u32 branch_at = (u32)RP_TAIL_OFF + stub_off + 4u * (n - 1u);
    out[n - 1] = ip_b_word(branch_at, site_off + 4u);
    return n;
}

// Is the stub at page+off the one built for (site_off, pre_word, mode)? When the pre-image is not known
// (post-relaunch and no state block), the pre-image word is not compared, and neither is the injected
// word (its value is unknown too); the other words and the address-dependent back-branch still attribute
// the window to us. IP_SUB_SLOT is word 58 in both modes, so the two skipped slots coincide for pass.
static bool ip_stub_match1(const u8 *page, u32 off, u32 site_off, u32 pre_word, bool have_pre,
                           u32 mode, u32 sub_word) {
    u32 want[IP_STUB_MAX_WORDS];
    const u32 n = ip_stub_build(want, off, site_off, pre_word, mode, sub_word);
    for (u32 i = 0; i < n; i++) {
        if (!have_pre && (i == IP_SUB_SLOT || i == n - 2u)) continue;
        if (rp_get32(page + off + 4u * i) != want[i]) return false;
    }
    return true;
}

// IP_MODE_UNKNOWN means "no state block": try both bodies.
static bool ip_stub_there_x(const u8 *page, u32 size, u32 off, u32 site_off, u32 pre_word,
                            bool have_pre, u32 mode, u32 sub_word) {
    if (off == IP_NONE || (off & (IP_STUB_ALIGN - 1u)) || off + IP_STUB_WIN > size) return false;
    if (mode == IP_MODE_UNKNOWN)
        return ip_stub_match1(page, off, site_off, pre_word, have_pre, IP_MODE_PASS, 0) ||
               ip_stub_match1(page, off, site_off, pre_word, have_pre, IP_MODE_SUB, 0);
    return ip_stub_match1(page, off, site_off, pre_word, have_pre, mode, sub_word);
}

static u32 ip_align_up(u32 v, u32 a) { return (v + a - 1u) & ~(a - 1u); }

// First 16-byte-aligned offset >= floor holding IP_STUB_WIN zero bytes, or IP_NONE.
static u32 ip_scan_zero(const u8 *page, u32 size, u32 floor, u32 *lo, u32 *hi) {
    u32 off = ip_align_up(floor, IP_STUB_ALIGN);
    *lo = off; *hi = size;
    for (; off + IP_STUB_WIN <= size; off += IP_STUB_ALIGN) {
        u32 i = 0;
        while (i < IP_STUB_WIN && !page[off + i]) i++;
        if (i == IP_STUB_WIN) return off;
    }
    return IP_NONE;
}

// First 16-byte-aligned offset >= floor already holding a stub built for that offset.
static u32 ip_scan_ours(const u8 *page, u32 size, u32 floor, u32 site_off, u32 pre_word,
                        bool have_pre, u32 mode, u32 sub_word, u32 *lo, u32 *hi) {
    u32 off = ip_align_up(floor, IP_STUB_ALIGN);
    *lo = off; *hi = size;
    for (; off + IP_STUB_WIN <= size; off += IP_STUB_ALIGN)
        if (ip_stub_there_x(page, size, off, site_off, pre_word, have_pre, mode, sub_word))
            return off;
    return IP_NONE;
}

static Result ip_block_read(ResearchBackend *b, u64 base, u8 block[IP_BLOCK_SIZE]) {
    if (!base) return RC_UNAVAILABLE;
    return fs_read(b, base + RP_SCRATCH_OFF + IP_BLOCK_OFF, block, IP_BLOCK_SIZE);
}

static Result ip_block_write(ResearchBackend *b, u64 base, const u8 *expect, const u8 *want) {
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) return rc;
    if (!base) return RC_UNAVAILABLE;
    u8 exp[IP_BLOCK_SIZE], rep[IP_BLOCK_SIZE], back[IP_BLOCK_SIZE];
    memcpy(exp, expect, IP_BLOCK_SIZE);
    memcpy(rep, want, IP_BLOCK_SIZE);
    rc = ouncehenReplaceFsMutable(&b->fs_dmnt, b->fs_process,
                                  base + RP_SCRATCH_OFF + IP_BLOCK_OFF, exp, rep, IP_BLOCK_SIZE);
    if (R_FAILED(rc)) return rc;
    rc = ip_block_read(b, base, back);
    if (R_FAILED(rc)) return rc;
    return memcmp(back, rep, IP_BLOCK_SIZE) ? RC_MISMATCH : 0;
}

// One 4-byte retained store with an arbitrary expected word (the blank-page guard of rp_write_word does
// not apply to a real function body), verified by readback.
static Result ip_store_word(ResearchBackend *b, u64 va, u32 expect, u32 want) {
    u32 cur = 0;
    Result rc = rp_read_u32(b, va, &cur);
    if (R_FAILED(rc)) return rc;
    if (cur == want) return 0;
    if (cur != expect) return RC_MISMATCH;
    u8 exp[4], rep[4];
    for (int i = 0; i < 4; i++) { exp[i] = (u8)(expect >> (8 * i)); rep[i] = (u8)(want >> (8 * i)); }
    Service ro;
    rc = ouncehenOpenCodePatchService(&ro);
    if (R_FAILED(rc)) return rc;
    OuncehenCodePatch rec = {0};
    Result prc = ouncehenInstallFsStagingPatch(&ro, b->fs_process, va, exp, rep, 4, &rec);
    serviceClose(&ro);
    if (rec.active) { g_ip_rec = rec; g_ip_rec_valid = true; }
    u32 back = 0;
    if (R_FAILED(rp_read_u32(b, va, &back)) || back != want)
        return R_FAILED(prc) ? prc : RC_MISMATCH;
    return 0;
}

// -1 when every word matches, else the first index that does not. The count is g_ip_words (60 pass /
// 61 substitute), set by the caller's ip_stub_build.
static int ip_stub_mismatch(ResearchBackend *b, u64 stub, const u32 *words) {
    for (u32 i = 0; i < g_ip_words; i++) {
        u32 cur = 0;
        if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)i, &cur)) || cur != words[i]) return (int)i;
    }
    return -1;
}

// The stub body the state block records: IP_MODE_PASS/SUB, or IP_MODE_UNKNOWN without a block.
static u32 ip_block_mode(const u8 *block, bool block_ok) {
    if (!block_ok || rp_get32(block + IP_B_MAGIC) != IP_MAGIC) return IP_MODE_UNKNOWN;
    return rp_get32(block + IP_B_MODE) == IP_MODE_SUB ? IP_MODE_SUB : IP_MODE_PASS;
}

// The injected word the block records, or 0 when it records none.
static u32 ip_block_subword(const u8 *block, bool block_ok) {
    if (ip_block_mode(block, block_ok) != IP_MODE_SUB) return 0;
    return ip_movz_w(rp_get32(block + IP_B_SUBREG), rp_get32(block + IP_B_SUBVALUE));
}

static bool ip_block_ours(const u8 *block, u64 site) {
    return rp_get32(block + IP_B_MAGIC) == IP_MAGIC && rp_get64(block + IP_B_SITE) == site;
}

// The site offset to act on after a relaunch: the FS state block first, then this NRO's RAM copy, then
// the historical CodeFS OpenFile site. `src` names which one; an out-of-range remembered offset is
// ignored rather than used to touch a random address.
static u32 ip_remembered_site_off(const u8 *block, bool block_ok, const char **src) {
    bool have = false;
    u32 off = (u32)IP_DEFAULT_SITE_OFF;
    const char *from = "default";
    if (block_ok && rp_get32(block + IP_B_MAGIC) == IP_MAGIC) {
        const u32 b = rp_get32(block + IP_B_SITEOFF);
        if (!(b & 3u) && (u64)b + 4u <= RP_TEXT_SIZE) { off = b; from = "block"; have = true; }
    }
    if (!have && g_ip_site_known && !(g_ip_site_off & 3u) &&
        (u64)g_ip_site_off + 4u <= RP_TEXT_SIZE) {
        off = g_ip_site_off; from = "ram"; have = true;
    }
    if (src) *src = from;
    return off;
}

// The site's original instruction, from the state block (same site) or this NRO's RAM copy.
static bool ip_remembered_pre(const u8 *block, bool block_ok, u64 site, u32 *pre) {
    if (block_ok && rp_get32(block + IP_B_MAGIC) == IP_MAGIC &&
        rp_get64(block + IP_B_SITE) == site) {
        *pre = rp_get32(block + IP_B_PRE);
        return true;
    }
    if (g_ip_pre_valid && g_ip_pre_site == site) {
        memcpy(pre, g_ip_pre, 4);
        return true;
    }
    return false;
}

// The capture slots are a second, separate 0x80-byte region at block+0x100 (data+0xa7b500): the
// retained-store RPC is capped at 256 bytes, so they cannot be part of the header write. The stub is the
// only writer during a hit; the arm path only clears them when a DIFFERENT site replaces the block.
static Result ip_args_read(ResearchBackend *b, u64 base, u8 args[IP_ARGS_BYTES]) {
    if (!base) return RC_UNAVAILABLE;
    return fs_read(b, base + RP_SCRATCH_OFF + IP_BLOCK_OFF + IP_ARGS_OFF, args, IP_ARGS_BYTES);
}

static Result ip_args_clear(ResearchBackend *b, u64 base) {
    if (!base) return RC_UNAVAILABLE;
    u8 cur[IP_ARGS_BYTES], zero[IP_ARGS_BYTES], back[IP_ARGS_BYTES];
    Result rc = ip_args_read(b, base, cur);
    if (R_FAILED(rc)) return rc;
    memset(zero, 0, sizeof zero);
    if (!memcmp(cur, zero, sizeof zero)) return 0;
    rc = fs_mem_ensure(b);
    if (R_FAILED(rc)) return rc;
    rc = ouncehenReplaceFsMutable(&b->fs_dmnt, b->fs_process,
                                  base + RP_SCRATCH_OFF + IP_BLOCK_OFF + IP_ARGS_OFF,
                                  cur, zero, IP_ARGS_BYTES);
    if (R_FAILED(rc)) return rc;
    rc = ip_args_read(b, base, back);
    if (R_FAILED(rc)) return rc;
    return memcmp(back, zero, sizeof zero) ? RC_MISMATCH : 0;
}

// A blank block means the v5/v6 header is all zero. The capture-slot extension is read and cleared
// separately and never makes a fresh arm look dirty.
static bool ip_block_zero(const u8 *block) {
    for (unsigned i = 0; i < IP_BLOCK_SIZE; i++) if (block[i]) return false;
    return true;
}

// Read the mapped RX tail page (never past it) and choose the stub offset. Order: the state block's
// record, the branch already at the site, an existing copy of our stub, and finally the first free
// window. site_off is the module-relative site the branch would live at; pre_word is the site's
// instruction when known (used to rebuild a per-site stub for comparison); mode/sub_word identify which
// body (IP_MODE_UNKNOWN when there is no state block: both are tried).
static void ip_resolve_stub(ResearchBackend *b, u64 tail, u32 site_off, u32 pre_word, bool have_pre,
                            u32 siteword, bool ours, const u8 *block, u32 mode, u32 sub_word,
                            IpScan *s) {
    memset(s, 0, sizeof *s);
    s->win = IP_NONE;
    ResearchFsRegion reg = {0};
    if (R_FAILED(fs_query(b, tail, &reg))) return;
    const u64 avail = reg.address + reg.size - tail;   // bytes of this region from the page start
    if (!avail) return;
    const u32 size = (u32)(avail > IP_SCAN_MAX ? IP_SCAN_MAX : avail);
    s->region = reg.size;
    s->scanned = size;
    s->floor = IP_SCAN_FLOOR_MIN;
    s->lo = ip_align_up(s->floor, IP_STUB_ALIGN);
    s->hi = size;
    u8 *page = malloc(size);
    if (!page) return;
    if (R_FAILED(fs_read(b, tail, page, size))) { free(page); return; }

    if (ours && rp_get32(block + IP_B_VERSION) >= 4u) {
        const u32 o = rp_get32(block + IP_B_STUBOFF);
        if (ip_stub_there_x(page, size, o, site_off, pre_word, have_pre, mode, sub_word)) {
            s->win = o; s->src = "block";
        } else if (rp_get32(block + IP_B_ARMED) && rp_get32(block + IP_B_BRANCH) == siteword &&
                   !(o & (IP_STUB_ALIGN - 1u)) && o + IP_STUB_WIN <= size) {
            // Our own armed record names this window and the live word is the branch we stored, but the
            // body is not this build's stub (e.g. a block armed by p64, whose stub is 46 words). Trust
            // the record: disarm must still be able to put the pre-image back.
            s->win = o; s->src = "block";
        }
    }
    if (s->win == IP_NONE && (siteword >> 26) == 5u) {
        u32 tgt = 0;
        s32 d = 0;
        if (ip_b_decode(siteword, site_off, &tgt, &d) &&
            tgt >= (u32)RP_TAIL_OFF && tgt - (u32)RP_TAIL_OFF < size) {
            const u32 o = tgt - (u32)RP_TAIL_OFF;
            if (ip_stub_there_x(page, size, o, site_off, pre_word, have_pre, mode, sub_word)) {
                s->win = o; s->src = "site";
            }
        }
    }
    if (s->win == IP_NONE) {
        const u32 o = ip_scan_ours(page, size, s->floor, site_off, pre_word, have_pre, mode, sub_word,
                                   &s->lo, &s->hi);
        if (o != IP_NONE) { s->win = o; s->src = "scan"; }
    }
    if (s->win == IP_NONE) {
        const u32 o = ip_scan_zero(page, size, s->floor, &s->lo, &s->hi);
        if (o != IP_NONE) { s->win = o; s->src = "free"; }
    }
    free(page);
}

// Parse the optional third argument. 0 = accepted (mode/sub_reg/sub_val set), negative = refused:
//   -1 BADMODE (not passthrough / substitute:... / marker)
//   -2 marker (legacy refusal, handled at its historical place in the arm path)
//   -3 BADREG (not exactly w0..w4)
//   -4 BADVALUE (not 1..4 hex digits, or not hex)
// Pure: touches no FS state, so a refusal writes nothing.
static int ip_parse_mode(const char *s, u32 *mode, u32 *sub_reg, u32 *sub_val) {
    if (!s || !strcmp(s, "passthrough")) {
        *mode = IP_MODE_PASS; *sub_reg = 0; *sub_val = 0;
        return 0;
    }
    if (!strcmp(s, "marker")) return -2;
    if (strncmp(s, "substitute:", 11) != 0) return -1;
    const char *p = s + 11;
    if (p[0] != 'w' || p[1] < '0' || p[1] > '4' || p[2] != ':') return -3;
    const char *v = p + 3;
    if (v[0] == '0' && (v[1] == 'x' || v[1] == 'X')) v += 2;
    u32 acc = 0;
    int digits = 0;
    for (; *v; v++) {
        int d;
        if (*v >= '0' && *v <= '9') d = *v - '0';
        else if (*v >= 'a' && *v <= 'f') d = *v - 'a' + 10;
        else if (*v >= 'A' && *v <= 'F') d = *v - 'A' + 10;
        else return -4;
        if (digits >= 4) return -4;          // more than 16 bits
        acc = (acc << 4) | (u32)d;
        digits++;
    }
    if (!digits) return -4;
    *mode = IP_MODE_SUB;
    *sub_reg = (u32)(p[1] - '0');
    *sub_val = acc & 0xFFFFu;
    return 0;
}

// ARMINTERPOSE <title-program-id-hex16> <site-module-offset-hex> [passthrough|substitute:<reg>:<value>]
static Result ro_interpose_arm(void *ctx, NbeLink *link, u64 title, u64 siteoff, const char *mode_spec) {
    ResearchBackend *b = ctx;
    char line[400];
    u32 mode = IP_MODE_PASS;
    u32 sub_reg = 0, sub_val = 0;
    const int pm = ip_parse_mode(mode_spec, &mode, &sub_reg, &sub_val);
    const bool legacy_marker = pm == -2;
    if (pm < 0 && !legacy_marker) {
        // Nothing has been touched: a malformed mode is refused before any base, page or word is read.
        snprintf(line, sizeof line,
                 "ARMINTERPOSE REFUSED code=%s arg=%s allowed=passthrough|substitute:w0..w4:0..ffff\n",
                 pm == -1 ? "BADMODE" : pm == -3 ? "BADREG" : "BADVALUE",
                 mode_spec ? mode_spec : "");
        return line_send(link, line);
    }
    const u32 sub_word = mode == IP_MODE_SUB ? ip_movz_w(sub_reg, sub_val) : 0;
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "ARMINTERPOSE NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u64 base = 0;
    rc = rp_base(b, &base);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMINTERPOSE NOBASE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    // The site is a module-relative offset into the CodeStatic region rp_base resolved.
    if ((siteoff & 3u) != 0) {
        snprintf(line, sizeof line, "ARMINTERPOSE BADOFF siteoff=%llx reason=unalign\n",
                 (unsigned long long)siteoff);
        return line_send(link, line);
    }
    if (siteoff > RP_TEXT_SIZE - 4u) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE BADOFF siteoff=%llx reason=range textsize=%llx\n",
                 (unsigned long long)siteoff, (unsigned long long)RP_TEXT_SIZE);
        return line_send(link, line);
    }
    const u32 site_off = (u32)siteoff;
    const u64 site = base + (u64)site_off;
    const u64 tail = base + RP_TAIL_OFF;
    const u64 block_va = base + RP_SCRATCH_OFF + IP_BLOCK_OFF;
    ResearchFsRegion sreg = {0};
    Result qrc = fs_query(b, site, &sreg);
    if (R_FAILED(qrc) || sreg.address != base || sreg.size != RP_TEXT_SIZE ||
        sreg.type != MemType_CodeStatic) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE NOTCODE %08x site=%016llx siteoff=%x type=%u reg=%016llx size=%llx\n",
                 (unsigned)R_VALUE(qrc), (unsigned long long)site, (unsigned)site_off,
                 (unsigned)sreg.type, (unsigned long long)sreg.address,
                 (unsigned long long)sreg.size);
        return line_send(link, line);
    }
    if (legacy_marker) {
        // Nothing is armed: a code offset is not a byte-returning read, so there is no served byte
        // whose address and effect could be stated. Saying so is the only honest answer.
        snprintf(line, sizeof line,
                 "ARMINTERPOSE NOMARKER site=%016llx siteoff=%x reason=noservedbytes\n",
                 (unsigned long long)site, (unsigned)site_off);
        return line_send(link, line);
    }
    u64 actual_pid = 0;
    rc = svcGetProcessId(&actual_pid, b->fs_process);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMINTERPOSE PID %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    int made_rx = 0;
    u32 perm = 0;
    rc = rp_tail_ready(b, tail, &made_rx, &perm);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "ARMINTERPOSE NOTAIL %08x tail=%016llx perm=%u\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)tail, (unsigned)perm);
        return line_send(link, line);
    }
    u32 cur = 0;
    Result srr = rp_read_u32(b, site, &cur);
    if (R_FAILED(srr)) {
        snprintf(line, sizeof line, "ARMINTERPOSE SITEREAD %08x site=%016llx siteoff=%x\n",
                 (unsigned)R_VALUE(srr), (unsigned long long)site, (unsigned)site_off);
        return line_send(link, line);
    }
    u8 block[IP_BLOCK_SIZE];
    Result brc = ip_block_read(b, base, block);
    const bool block_ok = R_SUCCEEDED(brc);
    if (!block_ok) memset(block, 0, sizeof block);
    const bool blk_magic = block_ok && rp_get32(block + IP_B_MAGIC) == IP_MAGIC;
    const bool same_site = blk_magic && rp_get64(block + IP_B_SITE) == site;
    const bool blk_armed = blk_magic && rp_get32(block + IP_B_ARMED) != 0;
    const bool blank = block_ok && ip_block_zero(block);
    const bool ours = same_site;
    if (blk_magic && !same_site && blk_armed) {
        // A different site is armed. Arming a second one would orphan the first branch: refuse.
        snprintf(line, sizeof line,
                 "ARMINTERPOSE SITEARMED site=%016llx siteoff=%x armedsite=%016llx armedoff=%x\n",
                 (unsigned long long)site, (unsigned)site_off,
                 (unsigned long long)rp_get64(block + IP_B_SITE),
                 (unsigned)rp_get32(block + IP_B_SITEOFF));
        return line_send(link, line);
    }

    // The pre-image for THIS site: the block's record (same site), this NRO's RAM copy, or -- when the
    // site is not already ours and does not hold a branch -- the word just read. A branch that is not
    // ours is never overwritten.
    u32 pre_word = 0;
    bool have_pre = false;
    bool fresh_from_live = false;
    if (same_site) {
        pre_word = rp_get32(block + IP_B_PRE);
        have_pre = true;
    } else if (g_ip_pre_valid && g_ip_pre_site == site) {
        memcpy(&pre_word, g_ip_pre, 4);
        have_pre = true;
    } else if ((cur >> 26) == 5u) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE SITEBUSY site=%016llx siteoff=%x cur=%08x want=preimage\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned)cur);
        return line_send(link, line);
    } else {
        pre_word = cur;
        have_pre = true;
        fresh_from_live = true;
    }
    if (fresh_from_live) {
        // The stub re-executes this instruction at a different address, so a PC-relative form would
        // change what it computes; a BTI pad must stay a landing pad.
        const char *pcrel = ip_pcrel_kind(cur);
        if (pcrel) {
            snprintf(line, sizeof line,
                     "ARMINTERPOSE SITEPCREL site=%016llx siteoff=%x pre=%08x how=%s\n",
                     (unsigned long long)site, (unsigned)site_off, (unsigned)cur, pcrel);
            return line_send(link, line);
        }
        if ((cur & 0xFFFFFF1Fu) == 0xD503241Fu) {
            snprintf(line, sizeof line,
                     "ARMINTERPOSE SITEBTI site=%016llx siteoff=%x pre=%08x\n",
                     (unsigned long long)site, (unsigned)site_off, (unsigned)cur);
            return line_send(link, line);
        }
    }

    IpScan s;
    ip_resolve_stub(b, tail, site_off, pre_word, have_pre, cur, ours, block, mode, sub_word, &s);
    if (s.win == IP_NONE) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE NOWINDOW site=%016llx siteoff=%x region=%llx scanned=%x floorreq=%x "
                 "floor=%x lo=%x hi=%x step=%x why=nofree%x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned long long)s.region,
                 (unsigned)s.scanned, (unsigned)IP_SCAN_FLOOR_REQ, (unsigned)s.floor,
                 (unsigned)s.lo, (unsigned)s.hi, (unsigned)IP_STUB_ALIGN, (unsigned)IP_STUB_WIN);
        return line_send(link, line);
    }
    const u32 win = s.win;
    const u32 nwords = ip_stub_build(g_ip_stub, win, site_off, pre_word, mode, sub_word);
    g_ip_words = nwords;
    const u64 stub = tail + (u64)win;
    const u32 stub_mod = (u32)RP_TAIL_OFF + win;          // module-relative stub offset
    const u32 bword = ip_b_word(site_off, stub_mod);
    // Disassemble both branch words before anything is stored.
    u32 ftgt = 0, btgt = 0;
    s32 fdisp = 0, bdisp = 0;
    const u32 back_at = stub_mod + 4u * (nwords - 1u);
    const bool fwd_ok = ip_b_decode(bword, site_off, &ftgt, &fdisp) && ftgt == stub_mod;
    const bool back_ok = ip_b_decode(g_ip_stub[nwords - 1u], back_at, &btgt, &bdisp) &&
                         btgt == site_off + 4u;
    if (!fwd_ok || !back_ok) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE ENCODE site=%016llx siteoff=%x stub=%016llx branch=%08x "
                 "backbranch=%08x fwd=%d back=%d\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned long long)stub,
                 (unsigned)bword, (unsigned)g_ip_stub[nwords - 1u], fwd_ok ? 1 : 0,
                 back_ok ? 1 : 0);
        return line_send(link, line);
    }
    const bool already = (cur == bword);
    if (!already && (cur >> 26) == 5u) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE SITEBUSY site=%016llx siteoff=%x cur=%08x want=%08x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned)cur, (unsigned)bword);
        return line_send(link, line);
    }
    if (!already && cur != pre_word) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE SITECHANGED site=%016llx siteoff=%x cur=%08x pre=%08x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned)cur, (unsigned)pre_word);
        return line_send(link, line);
    }
    if (already && ip_stub_mismatch(b, stub, g_ip_stub) >= 0) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE ORPHAN site=%016llx siteoff=%x stub=%016llx stuboff=%x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned long long)stub,
                 (unsigned)win);
        return line_send(link, line);
    }
    // A foreign block with magic is only reusable once it is disarmed (its site is no longer armed).
    if (!already && !blank && !ours && !(blk_magic && !blk_armed)) {
        snprintf(line, sizeof line,
                 "ARMINTERPOSE BLOCKDIRTY block=%016llx magic=%08x armed=%u siteoff=%x\n",
                 (unsigned long long)block_va, (unsigned)rp_get32(block + IP_B_MAGIC),
                 (unsigned)rp_get32(block + IP_B_ARMED), (unsigned)site_off);
        return line_send(link, line);
    }

    u64 wrote = 0;   // bit i: this request changed stub word i from blank to the stub
    if (!already) {
        // Preflight the whole window before touching a word, so a busy window leaves FS untouched.
        for (u32 i = 0; i < nwords; i++) {
            u32 w = 0;
            rc = rp_read_u32(b, stub + 4 * (u64)i, &w);
            if (R_FAILED(rc)) {
                snprintf(line, sizeof line,
                         "ARMINTERPOSE STUBREAD %08x word=%d stub=%016llx stuboff=%x\n",
                         (unsigned)R_VALUE(rc), (int)i, (unsigned long long)stub, (unsigned)win);
                return line_send(link, line);
            }
            if (w != 0 && w != g_ip_stub[i]) {
                snprintf(line, sizeof line,
                         "ARMINTERPOSE STUBBUSY stub=%016llx stuboff=%x word=%d cur=%08x\n",
                         (unsigned long long)stub, (unsigned)win, (int)i, (unsigned)w);
                return line_send(link, line);
            }
        }
        Result wrc = 0;
        u32 i = 0;
        for (; i < nwords; i++) {
            if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)i, &cur))) { wrc = RC_IO; break; }
            if (cur == 0) wrote |= 1ULL << i;
            wrc = rp_write_word(b, stub + 4 * (u64)i, g_ip_stub[i]);
            if (R_FAILED(wrc)) break;
        }
        if (R_FAILED(wrc) || i != nwords) {
            for (u32 k = 0; k < nwords; k++) {   // roll this request's words back
                if (!(wrote & (1ULL << k))) continue;
                u32 w = 0;
                if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)k, &w))) break;
                if (w == g_ip_stub[k]) (void)rp_restore_word(b, stub + 4 * (u64)k, 0);
            }
            snprintf(line, sizeof line,
                     "ARMINTERPOSE STUBWRITE %08x word=%d stub=%016llx stuboff=%x\n",
                     (unsigned)R_VALUE(wrc), (int)i, (unsigned long long)stub, (unsigned)win);
            return line_send(link, line);
        }
    }

    // Build the next state block. Re-arming the same site keeps its hit count; a disarmed block from
    // a different site is replaced wholesale (hits start at 0 for the new site).
    u8 next[IP_BLOCK_SIZE];
    const u32 prev_hits = same_site ? rp_get32(block + IP_B_HITS) : 0;
    if (same_site) memcpy(next, block, sizeof next);
    else {
        memset(next, 0, sizeof next);
        rp_put32(next + IP_B_MAGIC, IP_MAGIC);
    }
    rp_put32(next + IP_B_VERSION, IP_VERSION);
    rp_put64(next + IP_B_SITE, site);
    rp_put32(next + IP_B_BRANCH, bword);
    rp_put32(next + IP_B_SITEOFF, site_off);
    rp_put32(next + IP_B_ARMED, 1);
    rp_put32(next + IP_B_HITS, prev_hits);
    rp_put64(next + IP_B_PID, actual_pid);
    rp_put64(next + IP_B_NAME, title);
    rp_put32(next + IP_B_MODE, mode);
    rp_put32(next + IP_B_SUBREG, mode == IP_MODE_SUB ? sub_reg : 0);
    rp_put32(next + IP_B_SUBVALUE, mode == IP_MODE_SUB ? sub_val : 0);
    rp_put32(next + IP_B_STUBOFF, win);
    rp_put64(next + IP_B_STUB, stub);
    if (!same_site) memset(next + IP_B_PATH, 0, 0x40);
    // p66: a different site starts with no samples. Re-arming the same site keeps its ring, exactly as
    // it keeps its hit counter. Best effort: the hit ordinals stored in each slot also detect staleness.
    if (!same_site) (void)ip_args_clear(b, base);
    rp_put32(next + IP_B_PRE, pre_word);
    rp_put32(next + IP_B_POST, bword);
    rp_put32(next + IP_B_DISP, (u32)fdisp);
    rp_put32(next + IP_B_IMM, bword & 0x03FFFFFFu);
    rp_put32(next + IP_B_WORD, bword);
    rp_put32(next + IP_B_BACK, g_ip_stub[nwords - 1u]);
    rp_put32(next + IP_B_BACKDISP, (u32)bdisp);
    rp_put32(next + IP_B_BACKIMM, g_ip_stub[nwords - 1u] & 0x03FFFFFFu);
    Result bw = ip_block_write(b, base, block, next);
    Result prc = 0;
    if (!already) {
        // The block is ready before the branch, so the first hit already has somewhere to write.
        prc = ip_store_word(b, site, pre_word, bword);
    }
    u32 back = 0;
    const bool live = R_SUCCEEDED(rp_read_u32(b, site, &back)) && back == bword;
    if (!already && !live) {   // leave nothing armed behind: revert block + the stub words we wrote
        u8 fix[IP_BLOCK_SIZE];
        if (R_SUCCEEDED(ip_block_read(b, base, fix)) && ip_block_ours(fix, site)) {
            memcpy(next, fix, sizeof next);
            rp_put32(next + IP_B_ARMED, 0);
            (void)ip_block_write(b, base, fix, next);
        }
        for (u32 k = 0; k < nwords; k++) {
            if (!(wrote & (1ULL << k))) continue;
            u32 w = 0;
            if (R_FAILED(rp_read_u32(b, stub + 4 * (u64)k, &w))) break;
            if (w == g_ip_stub[k]) (void)rp_restore_word(b, stub + 4 * (u64)k, 0);
        }
        snprintf(line, sizeof line,
                 "ARMINTERPOSE FAILED site=%016llx siteoff=%x stub=%016llx stuboff=%x patch=%08x "
                 "readback=%08x block=%08x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned long long)stub,
                 (unsigned)win, (unsigned)R_VALUE(prc), (unsigned)back, (unsigned)R_VALUE(bw));
        return line_send(link, line);
    }
    if (live && !already) {
        for (int i = 0; i < 4; i++) g_ip_pre[i] = (u8)(pre_word >> (8 * i));
        g_ip_pre_site = site;
        g_ip_pre_valid = true;
    }
    g_ip_site_off = site_off;
    g_ip_site_known = true;
    snprintf(line, sizeof line,
             "ARMINTERPOSE %08x pid=%llu title=%016llx site=%016llx siteoff=%x pre=%08x "
             "stub=%016llx stuboff=%x branch=%08x disp=%x imm26=%x backbranch=%08x backdisp=%x "
             "armed=1 mode=%s subreg=%s subvalue=%04x subword=%08x words=%u hits=%u durable=%d "
             "already=%d\n",
             (unsigned)R_VALUE(prc), (unsigned long long)actual_pid, (unsigned long long)title,
             (unsigned long long)site, (unsigned)site_off, (unsigned)pre_word,
             (unsigned long long)stub, (unsigned)win,
             (unsigned)bword, (unsigned)(u32)fdisp, (unsigned)(bword & 0x03FFFFFFu),
             (unsigned)g_ip_stub[nwords - 1u], (unsigned)(u32)bdisp,
             mode == IP_MODE_SUB ? "substitute" : "passthrough",
             mode == IP_MODE_SUB ? ip_regname(sub_reg) : "-",
             (unsigned)sub_val, (unsigned)sub_word, (unsigned)nwords,
             (unsigned)prev_hits, R_SUCCEEDED(bw) ? 1 : 0, already ? 1 : 0);
    rc = line_send(link, line);
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line,
                 "INTERPOSESCAN siteoff=%x region=%llx scanned=%x floorreq=%x floor=%x lo=%x hi=%x "
                 "step=%x win=%x src=%s rx=%d perm=%u\n",
                 (unsigned)site_off, (unsigned long long)s.region, (unsigned)s.scanned,
                 (unsigned)IP_SCAN_FLOOR_REQ, (unsigned)s.floor, (unsigned)s.lo, (unsigned)s.hi,
                 (unsigned)IP_STUB_ALIGN, (unsigned)win, s.src ? s.src : "none", made_rx,
                 (unsigned)perm);
        rc = line_send(link, line);
    }
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "PRE %08x\n", (unsigned)pre_word);
        rc = line_send(link, line);
    }
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "POST %08x\n", (unsigned)bword);
        rc = line_send(link, line);
    }
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line, "READBACK %08x\n", (unsigned)(live ? bword : back));
        rc = line_send(link, line);
    }
    if (R_SUCCEEDED(rc)) {
        snprintf(line, sizeof line,
                 "INTERPOSEWORD word=%08x from=%08x siteoff=%x to=%08x disp=%x imm26=%x back=%08x "
                 "backdisp=%x\n",
                 (unsigned)bword, (unsigned)site_off, (unsigned)site_off, (unsigned)stub_mod,
                 (unsigned)(u32)fdisp, (unsigned)(bword & 0x03FFFFFFu),
                 (unsigned)g_ip_stub[nwords - 1u], (unsigned)(u32)bdisp);
        rc = line_send(link, line);
    }
    return rc;
}

// INTERPOSESTATE
static Result ro_interpose_state(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    char line[400], path_hex[2 * 48 + 1], path_txt[49];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "INTERPOSESTATE NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u64 base = 0;
    rc = rp_base(b, &base);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "INTERPOSESTATE NOBASE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u8 block[IP_BLOCK_SIZE];
    rc = ip_block_read(b, base, block);
    const bool block_ok = R_SUCCEEDED(rc);
    if (!block_ok) memset(block, 0, sizeof block);
    const char *siteoff_src = NULL;
    const u32 site_off = ip_remembered_site_off(block, block_ok, &siteoff_src);
    const u64 site = base + (u64)site_off;
    const u64 tail = base + RP_TAIL_OFF;
    const u64 block_va = base + RP_SCRATCH_OFF + IP_BLOCK_OFF;
    int made_rx = 0;
    u32 perm = 0;
    (void)rp_tail_ready(b, tail, &made_rx, &perm);   // R|X for the page read (p36's tools assume it)
    u32 siteword = 0;
    Result srr = rp_read_u32(b, site, &siteword);
    const bool ours = block_ok && ip_block_ours(block, site);
    u32 pre_word = 0;
    const bool have_pre = ip_remembered_pre(block, block_ok, site, &pre_word);

    // The stub offset is whatever the block recorded (post-relaunch), or what the page itself shows.
    IpScan s;
    // The body the block records decides both the word count and the injected word (-1/0 when absent).
    const u32 blk_mode = ip_block_mode(block, block_ok);
    const u32 blk_subword = ip_block_subword(block, block_ok);
    ip_resolve_stub(b, tail, site_off, pre_word, have_pre, siteword, ours, block, blk_mode, blk_subword,
                    &s);
    u64 stub = 0;
    int mismatch = -1;
    if (s.win != IP_NONE) {
        g_ip_words = ip_stub_build(g_ip_stub, s.win, site_off, pre_word,
                                   blk_mode == IP_MODE_UNKNOWN ? IP_MODE_PASS : blk_mode, blk_subword);
        stub = tail + (u64)s.win;
        mismatch = ip_stub_mismatch(b, stub, g_ip_stub);
    }
    const u32 stuboff = s.win == IP_NONE ? 0u : s.win;
    snprintf(line, sizeof line,
             "INTERPOSESTATE %08x base=%016llx site=%016llx siteoff=%x siteoffsrc=%s stuboff=%x "
             "stub=%016llx stubsrc=%s installed=%d mismatch=%d siteword=%08x expect=%08x "
             "block=%016llx blockread=%08x\n",
             (unsigned)R_VALUE(srr), (unsigned long long)base, (unsigned long long)site,
             (unsigned)site_off, siteoff_src, (unsigned)stuboff, (unsigned long long)stub,
             s.src ? s.src : "none", s.win != IP_NONE && mismatch < 0 ? 1 : 0, mismatch,
             (unsigned)siteword, (unsigned)pre_word, (unsigned long long)block_va,
             (unsigned)R_VALUE(rc));
    Result out = line_send(link, line);
    if (R_SUCCEEDED(out)) {
        snprintf(line, sizeof line,
                 "INTERPOSESCAN siteoff=%x region=%llx scanned=%x floorreq=%x floor=%x lo=%x hi=%x "
                 "step=%x win=%x src=%s rx=%d perm=%u\n",
                 (unsigned)site_off, (unsigned long long)s.region, (unsigned)s.scanned,
                 (unsigned)IP_SCAN_FLOOR_REQ, (unsigned)s.floor, (unsigned)s.lo, (unsigned)s.hi,
                 (unsigned)IP_STUB_ALIGN, (unsigned)stuboff, s.src ? s.src : "none", made_rx,
                 (unsigned)perm);
        out = line_send(link, line);
    }
    if (R_FAILED(rc)) return out;
    if (!ours) {
        if (R_SUCCEEDED(out)) out = line_send(link, "INTERPOSEBLOCK absent\n");
        return out;
    }
    const u32 bword = rp_get32(block + IP_B_WORD);
    const u32 bmode = rp_get32(block + IP_B_MODE);
    const char *mode_s = bmode == IP_MODE_SUB ? "substitute"
                         : bmode == IP_MODE_PASS ? "passthrough" : "unsupported";
    const u32 blk_stuboff = rp_get32(block + IP_B_STUBOFF);
    const u32 backword = rp_get32(block + IP_B_BACK);
    const u32 blk_words = bmode == IP_MODE_SUB ? IP_STUB_WORDS_SUB : IP_STUB_WORDS;
    u32 dtgt = 0, btgt = 0;
    s32 ddisp = 0, bdisp = 0;
    const bool decode_ok = ip_b_decode(bword, site_off, &dtgt, &ddisp);
    const bool back_ok = ip_b_decode(backword,
                                     (u32)RP_TAIL_OFF + blk_stuboff + 4u * (blk_words - 1u),
                                     &btgt, &bdisp);
    snprintf(line, sizeof line,
             "INTERPOSEBLOCK magic=%08x version=%u armed=%u mode=%s hits=%u pid=%llu name=%016llx "
             "branch=%08x pre=%08x post=%08x\n",
             (unsigned)rp_get32(block + IP_B_MAGIC), (unsigned)rp_get32(block + IP_B_VERSION),
             (unsigned)rp_get32(block + IP_B_ARMED), mode_s,
             (unsigned)rp_get32(block + IP_B_HITS), (unsigned long long)rp_get64(block + IP_B_PID),
             (unsigned long long)rp_get64(block + IP_B_NAME), (unsigned)bword,
             (unsigned)rp_get32(block + IP_B_PRE), (unsigned)rp_get32(block + IP_B_POST));
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    snprintf(line, sizeof line,
             "INTERPOSEWORD word=%08x disp=%x imm26=%x decoded_ok=%d decoded_to=%08x siteoff=%08x "
             "stuboff=%x\n",
             (unsigned)bword, (unsigned)rp_get32(block + IP_B_DISP),
             (unsigned)rp_get32(block + IP_B_IMM), decode_ok ? 1 : 0, (unsigned)dtgt,
             (unsigned)rp_get32(block + IP_B_SITEOFF), (unsigned)blk_stuboff);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    snprintf(line, sizeof line,
             "INTERPOSEBACK branch=%08x disp=%x imm26=%x decoded_ok=%d decoded_to=%08x\n",
             (unsigned)backword, (unsigned)rp_get32(block + IP_B_BACKDISP),
             (unsigned)rp_get32(block + IP_B_BACKIMM), back_ok ? 1 : 0, (unsigned)btgt);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    // v7: the stub body. `reg`/`value` are meaningful only for substitute; `word` is the injected
    // instruction (derived from reg/value, printed so the reply states the exact 32-bit word).
    snprintf(line, sizeof line, "INTERPOSESUB mode=%s reg=%s value=%04x word=%08x words=%u\n",
             mode_s,
             bmode == IP_MODE_SUB ? ip_regname(rp_get32(block + IP_B_SUBREG)) : "-",
             (unsigned)(bmode == IP_MODE_SUB ? rp_get32(block + IP_B_SUBVALUE) : 0u), (unsigned)blk_subword,
             (unsigned)blk_words);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    (void)bdisp;
    snprintf(line, sizeof line, "INTERPOSEARGS x19=%016llx x20=%016llx x21=%016llx pathptr=%016llx\n",
             (unsigned long long)rp_get64(block + IP_B_X19),
             (unsigned long long)rp_get64(block + IP_B_X20),
             (unsigned long long)rp_get64(block + IP_B_X21),
             (unsigned long long)rp_get64(block + IP_B_PATHP));
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    // p66: the ACTUAL argument registers, from the separate slot region at block+0x100. slot =
    // (hits-1)&1 is the newest sample; the other one is the sample before it. The hit ordinal stored in
    // each slot makes the order self-describing, and a slot only counts as valid when its ordinal is
    // exactly the hit it should be (so a stale slot from an earlier site is not reported as evidence).
    const u32 hits = rp_get32(block + IP_B_HITS);
    const u32 version = rp_get32(block + IP_B_VERSION);
    u8 args[IP_ARGS_BYTES];
    const Result arc = version >= 6u ? ip_args_read(b, base, args) : RC_UNAVAILABLE;
    if (version >= 6u && R_SUCCEEDED(arc)) {
        const unsigned cur_slot = hits ? (unsigned)((hits - 1u) & 1u) : 0u;
        const unsigned prev_slot = cur_slot ^ 1u;
        const u8 *cs = args + (size_t)cur_slot * IP_B_ARGS_SIZE;
        const u8 *ps = args + (size_t)prev_slot * IP_B_ARGS_SIZE;
        const u32 cur_hit = rp_get32(cs + IP_B_ARG_HIT);
        const u32 prev_hit = rp_get32(ps + IP_B_ARG_HIT);
        snprintf(line, sizeof line,
                 "ARGS2 x0=%016llx x1=%016llx x2=%016llx x3=%016llx x4=%016llx lr=%016llx "
                 "hit=%u slot=%u valid=%d\n",
                 (unsigned long long)rp_get64(cs + IP_B_ARG_X0),
                 (unsigned long long)rp_get64(cs + IP_B_ARG_X1),
                 (unsigned long long)rp_get64(cs + IP_B_ARG_X2),
                 (unsigned long long)rp_get64(cs + IP_B_ARG_X3),
                 (unsigned long long)rp_get64(cs + IP_B_ARG_X4),
                 (unsigned long long)rp_get64(cs + IP_B_ARG_LR),
                 (unsigned)cur_hit, cur_slot, hits && cur_hit == hits ? 1 : 0);
        if (R_SUCCEEDED(out)) out = line_send(link, line);
        snprintf(line, sizeof line,
                 "ARGS2PREV x0=%016llx x1=%016llx x2=%016llx x3=%016llx x4=%016llx lr=%016llx "
                 "hit=%u slot=%u valid=%d\n",
                 (unsigned long long)rp_get64(ps + IP_B_ARG_X0),
                 (unsigned long long)rp_get64(ps + IP_B_ARG_X1),
                 (unsigned long long)rp_get64(ps + IP_B_ARG_X2),
                 (unsigned long long)rp_get64(ps + IP_B_ARG_X3),
                 (unsigned long long)rp_get64(ps + IP_B_ARG_X4),
                 (unsigned long long)rp_get64(ps + IP_B_ARG_LR),
                 (unsigned)prev_hit, prev_slot,
                 hits >= 2u && prev_hit == hits - 1u ? 1 : 0);
        if (R_SUCCEEDED(out)) out = line_send(link, line);
    } else {
        snprintf(line, sizeof line,
                 "ARGS2 absent version=%u read=%08x (capture slots need a v6 block and a readable "
                 "block+%x)\n",
                 (unsigned)version, (unsigned)R_VALUE(arc), (unsigned)IP_ARGS_OFF);
        if (R_SUCCEEDED(out)) out = line_send(link, line);
    }
    for (int i = 0; i < 48; i++) {
        const u8 c = block[IP_B_PATH + i];
        snprintf(path_hex + 2 * i, 3, "%02x", c);
        path_txt[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    path_hex[96] = 0;
    path_txt[48] = 0;
    snprintf(line, sizeof line, "INTERPOSEPATH %s\n", path_txt);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    snprintf(line, sizeof line, "INTERPOSEPATHHEX %s\n", path_hex);
    if (R_SUCCEEDED(out)) out = line_send(link, line);
    return out;
}

// DISARMINTERPOSE — remove the branch; report which path worked, or that none did.
static Result ro_interpose_disarm(void *ctx, NbeLink *link) {
    ResearchBackend *b = ctx;
    char line[400];
    Result rc = fs_mem_ensure(b);
    if (R_FAILED(rc) || !b->fs_process_open) {
        snprintf(line, sizeof line, "DISARMINTERPOSE NOFS %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u64 base = 0;
    rc = rp_base(b, &base);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "DISARMINTERPOSE NOBASE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    u8 block[IP_BLOCK_SIZE];
    const bool block_ok = R_SUCCEEDED(ip_block_read(b, base, block));
    if (!block_ok) memset(block, 0, sizeof block);
    const char *siteoff_src = NULL;
    const u32 site_off = ip_remembered_site_off(block, block_ok, &siteoff_src);
    const u64 site = base + (u64)site_off;
    const u64 tail = base + RP_TAIL_OFF;
    int made_rx = 0;
    u32 perm = 0;
    (void)rp_tail_ready(b, tail, &made_rx, &perm);   // R|X, so the stub can be confirmed by read
    u32 cur = 0;
    rc = rp_read_u32(b, site, &cur);
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE SITEREAD %08x site=%016llx siteoff=%x siteoffsrc=%s\n",
                 (unsigned)R_VALUE(rc), (unsigned long long)site, (unsigned)site_off, siteoff_src);
        return line_send(link, line);
    }
    const bool blk_ours = block_ok && ip_block_ours(block, site);
    u32 pre_word = 0;
    const bool have_pre = ip_remembered_pre(block, block_ok, site, &pre_word);
    const u32 blk_mode = ip_block_mode(block, block_ok);
    const u32 blk_subword = ip_block_subword(block, block_ok);
    IpScan s;
    ip_resolve_stub(b, tail, site_off, pre_word, have_pre, cur, blk_ours, block, blk_mode, blk_subword,
                    &s);
    u64 stub = 0;
    if (s.win != IP_NONE) {
        g_ip_words = ip_stub_build(g_ip_stub, s.win, site_off, pre_word,
                                   blk_mode == IP_MODE_UNKNOWN ? IP_MODE_PASS : blk_mode, blk_subword);
        stub = tail + (u64)s.win;
    }
    const u32 stuboff = s.win == IP_NONE ? 0u : s.win;
    // The word to remove is the one at the site itself. It must equal the branch the armed stub implies
    // (recomputed for this boot's offset, or taken from the block if the page could not be read): never
    // restore a pre-image over a branch we cannot attribute to ourselves.
    u32 want = 0;
    if (s.win != IP_NONE) want = ip_b_word(site_off, (u32)RP_TAIL_OFF + s.win);
    else if (blk_ours) want = rp_get32(block + IP_B_WORD);
    const bool branch_shape = want != 0 && cur == want;
    const u32 bword = branch_shape ? cur : 0;
    u32 pre = 0;
    const char *from = NULL;
    if (have_pre) { pre = pre_word; from = blk_ours ? "block" : "ram"; }
    if (!from) {
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE BADPRE site=%016llx siteoff=%x cur=%08x stuboff=%x stubsrc=%s\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned)cur, (unsigned)stuboff,
                 s.src ? s.src : "none");
        return line_send(link, line);
    }
    if (pre == bword) {   // a block that recorded the branch as its own pre-image is corrupt
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE BADPRE site=%016llx siteoff=%x from=%s pre=%08x is=branch\n",
                 (unsigned long long)site, (unsigned)site_off, from, (unsigned)pre);
        return line_send(link, line);
    }
    if (cur == pre) {
        if (blk_ours) {
            u8 next[IP_BLOCK_SIZE];
            memcpy(next, block, sizeof next);
            rp_put32(next + IP_B_ARMED, 0);
            (void)ip_block_write(b, base, block, next);
        }
        g_ip_pre_valid = false;
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE 00000000 site=%016llx siteoff=%x live=1 already=1 from=%s readback=%08x "
                 "stuboff=%x\n",
                 (unsigned long long)site, (unsigned)site_off, from, (unsigned)cur, (unsigned)stuboff);
        return line_send(link, line);
    }
    if (!branch_shape) {
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE MISMATCH site=%016llx siteoff=%x cur=%08x pre=%08x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned)cur, (unsigned)pre);
        return line_send(link, line);
    }
    // The branch at our site points at a stub; when the state block itself attributes that branch to
    // this window, the body's exact bytes are not needed to restore the pre-image safely.
    const bool blk_trusted = blk_ours && rp_get32(block + IP_B_BRANCH) == cur &&
                             rp_get32(block + IP_B_STUBOFF) == stuboff;
    if (s.win != IP_NONE && !blk_trusted && ip_stub_mismatch(b, stub, g_ip_stub) >= 0) {
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE ORPHAN site=%016llx siteoff=%x cur=%08x stub=%016llx stuboff=%x\n",
                 (unsigned long long)site, (unsigned)site_off, (unsigned)cur,
                 (unsigned long long)stub, (unsigned)stuboff);
        return line_send(link, line);
    }

    // A: RO's own unpatch (0x524F0019). A retained record zeroes its owner, so this can refuse; the
    // refusal is reported, never hidden.
    OuncehenCodePatch rec;
    if (g_ip_rec_valid && g_ip_rec.range.address == site && g_ip_rec.range.size == 4) {
        rec = g_ip_rec;
    } else {
        memset(&rec, 0, sizeof rec);
        Result pidrc = svcGetProcessId(&rec.range.process_id, b->fs_process);
        if (R_FAILED(pidrc)) {
            snprintf(line, sizeof line, "DISARMINTERPOSE PID %08x site=%016llx siteoff=%x\n",
                     (unsigned)R_VALUE(pidrc), (unsigned long long)site, (unsigned)site_off);
            return line_send(link, line);
        }
        rec.range.address = site;
        rec.range.size = 4;
        rec.range.reserved = OuncehenCodePatchFlag_RetainOnClose;
        rec.active = true;
    }
    Result a_rc;
    Service ro;
    Result orc = ouncehenOpenCodePatchService(&ro);
    if (R_SUCCEEDED(orc)) { a_rc = ouncehenRemoveFsCodePatch(&ro, &rec); serviceClose(&ro); }
    else a_rc = orc;
    Result rrc = rp_read_u32(b, site, &cur);
    bool restored = R_SUCCEEDED(rrc) && cur == pre;
    Result a2_rc = 0;
    if (!restored && rec.range.reserved) {
        OuncehenCodePatch rec2 = rec;
        rec2.active = true;
        rec2.range.reserved = 0;
        Service ro2;
        Result orc2 = ouncehenOpenCodePatchService(&ro2);
        if (R_SUCCEEDED(orc2)) { a2_rc = ouncehenRemoveFsCodePatch(&ro2, &rec2); serviceClose(&ro2); }
        else a2_rc = orc2;
        rrc = rp_read_u32(b, site, &cur);
        restored = R_SUCCEEDED(rrc) && cur == pre;
    }
    const char *path = restored ? "unpatch" : NULL;
    Result b_rc = 0;
    if (!restored) {
        // B: inverse retained compare-then-store, expected = our branch, replacement = the pre-image.
        u8 exp[4], rep[4];
        for (int i = 0; i < 4; i++) { exp[i] = (u8)(bword >> (8 * i)); rep[i] = (u8)(pre >> (8 * i)); }
        Service ro2;
        Result orc2 = ouncehenOpenCodePatchService(&ro2);
        if (R_SUCCEEDED(orc2)) {
            OuncehenCodePatch irec = {0};
            b_rc = ouncehenInstallFsStagingPatch(&ro2, b->fs_process, site, exp, rep, 4, &irec);
            serviceClose(&ro2);
        } else b_rc = orc2;
        rrc = rp_read_u32(b, site, &cur);
        restored = R_SUCCEEDED(rrc) && cur == pre;
        if (restored) path = "inverse";
    }
    if (restored) {
        g_ip_pre_valid = false;
        g_ip_rec_valid = false;
        if (blk_ours) {
            u8 next[IP_BLOCK_SIZE];
            memcpy(next, block, sizeof next);
            rp_put32(next + IP_B_ARMED, 0);
            (void)ip_block_write(b, base, block, next);
        }
        snprintf(line, sizeof line,
                 "DISARMINTERPOSE 00000000 site=%016llx siteoff=%x live=1 path=%s unpatch=%08x "
                 "unpatch0=%08x inverse=%08x from=%s readback=%08x stuboff=%x\n",
                 (unsigned long long)site, (unsigned)site_off, path, (unsigned)R_VALUE(a_rc),
                 (unsigned)R_VALUE(a2_rc), (unsigned)R_VALUE(b_rc), from, (unsigned)cur,
                 (unsigned)stuboff);
        return line_send(link, line);
    }
    snprintf(line, sizeof line,
             "DISARMINTERPOSE FAILED site=%016llx siteoff=%x live=0 path=none unpatch=%08x "
             "unpatch0=%08x inverse=%08x from=%s readback=%08x stuboff=%x\n",
             (unsigned long long)site, (unsigned)site_off, (unsigned)R_VALUE(a_rc),
             (unsigned)R_VALUE(a2_rc), (unsigned)R_VALUE(b_rc), from, (unsigned)cur, (unsigned)stuboff);
    return line_send(link, line);
}

// ---- v0.5.0-p26: read-only NCM inventory ----------------------------------------------------------
// ncmInitialize -> one content meta database (or content storage) -> enumerate -> close -> ncmExit.
// Only listing/getter requests are built here; no create, commit, delete, cleanup or verify request.

#define NCM_META_MAX 65536
#define NCM_STOR_MAX 4096
#define NCM_STOR_BATCH 32

static Result ncm_meta(void *ctx, NbeLink *link, u32 storage) {
    (void)ctx;
    const char *tag = storage == 4 ? "NCMDATA" : "NCMMETA";
    char line[160];
    Result rc = ncmInitialize();
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "%s INIT %08x\n", tag, (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    NcmContentMetaDatabase db;
    rc = ncmOpenContentMetaDatabase(&db, (NcmStorageId)storage);
    if (R_FAILED(rc)) {
        ncmExit();
        snprintf(line, sizeof line, "%s OPEN %08x\n", tag, (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    s32 cap = 64, total = 0, written = 0;
    NcmContentMetaKey *keys = malloc((size_t)cap * sizeof *keys);
    if (!keys) { ncmContentMetaDatabaseClose(&db); ncmExit(); return RC_IO; }
    // The filter's "all zeroes" convention is not honoured by every firmware (p19 proved a specific-id
    // filter lists one entry). Try zero filters, then an explicit full id range, then applications.
    // Every attempt is a list request.
    static const struct {
        NcmContentMetaType type;
        u64 lo, hi;
        NcmContentInstallType install;
    } filters[] = {
        { NcmContentMetaType_Unknown,     0, 0,           NcmContentInstallType_Unknown },
        { NcmContentMetaType_Unknown,     0, 0,           NcmContentInstallType_Full },
        { NcmContentMetaType_Unknown,     0, (u64)-1,     NcmContentInstallType_Full },
        { NcmContentMetaType_Unknown,     0, (u64)-1,     NcmContentInstallType_Unknown },
        { NcmContentMetaType_Application, 0, (u64)-1,     NcmContentInstallType_Full },
    };
    for (size_t f = 0; f < sizeof filters / sizeof filters[0]; f++) {
        total = written = 0;
        rc = ncmContentMetaDatabaseList(&db, &total, &written, keys, cap,
                                        filters[f].type, 0, filters[f].lo, filters[f].hi,
                                        filters[f].install);
        if (R_FAILED(rc) || total > 0) break;
    }
    if (R_SUCCEEDED(rc) && total > cap && total <= NCM_META_MAX) {
        NcmContentMetaKey *bigger = realloc(keys, (size_t)total * sizeof *keys);
        if (!bigger) { free(keys); ncmContentMetaDatabaseClose(&db); ncmExit(); return RC_IO; }
        keys = bigger;
        cap = total;
        rc = ncmContentMetaDatabaseList(&db, &total, &written, keys, cap,
                                        NcmContentMetaType_Unknown, 0, 0, (u64)-1,
                                        NcmContentInstallType_Full);
    }
    s32 n = 0;
    if (R_SUCCEEDED(rc)) {
        n = written < total ? written : total;
        if (n > cap) n = cap;
        for (s32 i = 0; i < n; i++) {
            snprintf(line, sizeof line, "%s %d %016llx %u %u\n", tag, (int)i,
                     (unsigned long long)keys[i].id, (unsigned)keys[i].version,
                     (unsigned)keys[i].type);
            Result src = line_send(link, line);
            if (R_FAILED(src)) { n = i; rc = src; break; }
        }
    }
    snprintf(line, sizeof line, "%s COUNT %d rc %08x\n", tag, (int)n, (unsigned)R_VALUE(rc));
    free(keys);
    ncmContentMetaDatabaseClose(&db);
    ncmExit();
    return line_send(link, line);
}

static Result ncm_stor(void *ctx, NbeLink *link, u32 storage) {
    (void)ctx;
    char line[160];
    Result rc = ncmInitialize();
    if (R_FAILED(rc)) {
        snprintf(line, sizeof line, "NCMSTOR INIT %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    NcmContentStorage cs;
    rc = ncmOpenContentStorage(&cs, (NcmStorageId)storage);
    if (R_FAILED(rc)) {
        ncmExit();
        snprintf(line, sizeof line, "NCMSTOR OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, line);
    }
    s32 count = 0;
    rc = ncmContentStorageGetContentCount(&cs, &count);
    Result last = rc;
    s32 index = 0;
    if (R_SUCCEEDED(rc) && count > 0) {
        if (count > NCM_STOR_MAX) count = NCM_STOR_MAX;
        while (index < count) {
            NcmContentId ids[NCM_STOR_BATCH];
            s32 batch = count - index;
            if (batch > NCM_STOR_BATCH) batch = NCM_STOR_BATCH;
            s32 got = 0;
            Result lrc = ncmContentStorageListContentId(&cs, ids, batch, &got, index);
            if (R_FAILED(lrc)) { last = lrc; break; }
            if (got <= 0) break;
            for (s32 i = 0; i < got; i++) {
                s64 size = 0;
                Result src = ncmContentStorageGetSizeFromContentId(&cs, &size, &ids[i]);
                char hex[33];
                for (int b = 0; b < 16; b++) snprintf(hex + 2 * b, 3, "%02x", ids[i].c[b]);
                snprintf(line, sizeof line, "NCMSTOR %d %s %lld\n", (int)(index + i), hex,
                         (long long)(R_SUCCEEDED(src) ? size : -1));
                if (R_FAILED(src)) last = src;
                Result wrc = line_send(link, line);
                if (R_FAILED(wrc)) { last = wrc; goto done; }
            }
            index += got;
        }
    }
done:
    snprintf(line, sizeof line, "NCMSTOR COUNT %d rc %08x\n", (int)index, (unsigned)R_VALUE(last));
    Result wrc = line_send(link, line);
    ncmContentStorageClose(&cs);
    ncmExit();
    return wrc;
}

// ---- v0.5.0-p26: read one content file from NCM (read-only) ------------------------------------------
// ncmInitialize -> open the built-in-system content storage -> size the content id -> stream up to `cap`
// bytes inside one binary reply ("OK 0 <total>", bytes, SHA-256). Getters only: no create, delete, verify,
// cleanup, commit or write request is ever built here.

#define NCM_READ_MAX 65536

static Result ncm_read(void *ctx, NbeLink *link, const u8 id[16], u64 cap) {
    (void)ctx;
    char out[160];
    NcmContentId content_id;
    memcpy(content_id.c, id, sizeof content_id.c);
    if (cap == 0 || cap > NCM_READ_MAX) cap = NCM_READ_MAX;
    Result rc = ncmInitialize();
    if (R_FAILED(rc)) {
        snprintf(out, sizeof out, "NCMREAD INIT %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, out);
    }
    NcmContentStorage cs;
    rc = ncmOpenContentStorage(&cs, NcmStorageId_BuiltInSystem);
    if (R_FAILED(rc)) {
        ncmExit();
        snprintf(out, sizeof out, "NCMREAD OPEN %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, out);
    }
    s64 size = 0;
    rc = ncmContentStorageGetSizeFromContentId(&cs, &size, &content_id);
    if (R_FAILED(rc) || size < 0) {
        ncmContentStorageClose(&cs);
        ncmExit();
        snprintf(out, sizeof out, "NCMREAD SIZE %08x\n", (unsigned)R_VALUE(rc));
        return line_send(link, out);
    }
    u64 total = (u64)size;
    if (total > cap) total = cap;
    u8 *buf = malloc(total ? (size_t)total : 1);
    if (!buf) { ncmContentStorageClose(&cs); ncmExit(); return RC_IO; }
    if (total)
        rc = ncmContentStorageReadContentIdFile(&cs, buf, (size_t)total, &content_id, 0);
    ncmContentStorageClose(&cs);
    ncmExit();
    if (R_FAILED(rc)) { free(buf); return rc; }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    sha256ContextUpdate(&sha, buf, (size_t)total);
    u8 hash[32]; char hex[65];
    sha256ContextGetHash(&sha, hash);
    for (size_t i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    snprintf(out, sizeof out, "OK 0 %llu\n", (unsigned long long)total);
    rc = line_send(link, out);
    if (R_SUCCEEDED(rc) && total)
        rc = link->send_all(link->user, buf, (size_t)total);
    free(buf);
    if (R_FAILED(rc)) return rc;
    snprintf(out, sizeof out, "SHA256 %s\n", hex);
    return line_send(link, out);
}

const ResearchOps research_switch_ops = {
    .list_codefs = codefs_list,
    .list_bcat = bcat_list,
    .state = state,
    .instance = instance,
    .open = open_file,
    .read = read_file,
    .close = backend_close,
    .fs_query = fs_query,
    .fs_read = fs_read,
    .fs_heap_read = fs_heap_read,
    .dataid = dataid_probe,
    .did_pull = did_pull,
    .did_write = did_write,
    .did_poke = did_poke,
    .did_read = did_read,
    .did_prog = did_prog,
    .did_prog_read = did_prog_read,
    .ro_patch = ro_patch,
    .ro_unpatch = ro_unpatch,
    .ro_patch4 = ro_patch4,
    .ro_patch16 = ro_patch16,
    .ro_remove16 = ro_remove16,
    .ro_query = ro_query,
    .ro_data = ro_data,
    // p62: retained (survives session close) code patch + RX-tail-page interposing stub
    .retain_arm = ro_retain_arm,
    .retain_disarm = ro_retain_disarm,
    .stub_install = ro_stub_install,
    .stub_state = ro_stub_state,
    // p63: CodeFS OpenFile interposer (exact pass-through recorder)
    .interpose_arm = ro_interpose_arm,
    .interpose_state = ro_interpose_state,
    .interpose_disarm = ro_interpose_disarm,
    .ncm_meta = ncm_meta,
    .ncm_stor = ncm_stor,
    .ncm_read = ncm_read,
    .nextload = nextload,
    .saves = saves,
    .list_save = list_save,
    .list_save2 = list_save2,
    .list_save3 = list_save3,
    .mount_m2 = mount_m2,
    .save_write = save_write,
    .stage0 = stage0,
    .poison = poison,
    .poisonf = poisonf,
    .portal = portal,
    .rawipc = rawipc,
    .usbcfg = usbcfg,
    .usbchain = usbchain,
    .ipc = ipc,
    .ipcb = ipcb,
    .save_create = save_create,
    .save_delete = save_delete,
    .svc_open = svc_open,
    .sets = sets,
    .plv = plv,
    .cal = cal,
    .calx = calx,
    .splx = splx,
    .ovr = ovr,
    .hen_info = hen_info,
    .hen_svc = hen_svc,
    .pm_dmnt = pm_dmnt,
    .ro_dmnt = ro_dmnt,
    .app_proc = app_proc,
    .app_query = app_query,
    .app_read = app_read,
    .app_close = app_close,
    .ldr_pm = ldr_pm,
};
