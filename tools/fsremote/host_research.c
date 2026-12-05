#define _POSIX_C_SOURCE 200809L
#include "host_research.h"
#include "nbe_fmt.h"
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>

#define RC_TEST MAKERESULT(436, 55)
#define RC_LOCKED 0x00000e02
#define RC_TEST_SMALL_SIZE 32
// p16: one pseudo file of the two own-session selectors is larger than p15's 64 MiB cap.
#define RC_TEST_BIG_SIZE (100ULL * 1024 * 1024 + 12345)
#define RC_TEST_DATA_TITLE 0x0400000000000001ULL   // a system-range title: on the research allow-list
// p17: three more pseudo files of the own-session selectors, with names the p16 rule refused.
#define RC_TEST_SPACE_SIZE 40
#define RC_TEST_UTF8_SIZE 64
#define RC_TEST_PERCENT_SIZE 17
#define RC_TEST_LDR_NOTFOUND 0x0000abcd   // the double's own "no handle parked" code

static Result send_text(NbeLink *link, const char *line) {
    return link->send_all(link->user, line, strlen(line));
}

void host_research_init(HostResearch *b, const char *fixture, const char *bcat_fixture) {
    memset(b, 0, sizeof *b);
    snprintf(b->fixture, sizeof b->fixture, "%s", fixture);
    snprintf(b->bcat_fixture, sizeof b->bcat_fixture, "%s", bcat_fixture);
    for (size_t i = 0; i < sizeof b->info; i++) b->info[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof b->save_info; i++) b->save_info[i] = (unsigned char)(i ^ 0x5a);
}

static void close_file(void *ctx) {
    HostResearch *b = ctx;
    if (b->file) fclose(b->file);
    b->file = NULL;
    b->pseudo = 0;
}

static Result list_codefs(void *ctx, u64 title, u32 storage, NbeLink *link) {
    HostResearch *b = ctx;
    if (!research_allowed(title, storage) || storage != 3) return RC_TEST;
    struct stat st;
    if (stat(b->fixture, &st)) return RC_TEST;
    char line[100];
    snprintf(line, sizeof line, "FILE code-info.bin %zu\n", sizeof b->info);
    Result rc = send_text(link, line);
    if (R_FAILED(rc)) return rc;
    snprintf(line, sizeof line, "FILE main %lld\n", (long long)st.st_size);
    return send_text(link, line);
}

static Result list_bcat(void *ctx, NbeLink *link) {
    HostResearch *b = ctx;
    struct stat st;
    if (stat(b->bcat_fixture, &st)) return RC_TEST;
    char line[100];
    snprintf(line, sizeof line, "FILE /@save-info %zu\n", sizeof b->save_info);
    Result rc = send_text(link, line);
    if (R_FAILED(rc)) return rc;
    snprintf(line, sizeof line, "FILE /policy.bin %lld\n", (long long)st.st_size);
    return send_text(link, line);
}

static Result state(void *ctx, NbeLink *link) {
    (void)ctx;
    Result rc = send_text(link, "FW 00000000 23.0.0\n");
    if (R_FAILED(rc)) return rc;
    rc = send_text(link, "NSVM 00000000 0100000000000000000000000000000000000000000000000000000000000000\n");
    if (R_FAILED(rc)) return rc;
    return send_text(link, "NSSAVE 00000e02\n");
}

static Result open_file(void *ctx, const ResearchRequest *req, u64 *size) {
    HostResearch *b = ctx;
    close_file(ctx);
    if (req->kind == ResearchNsSave) return RC_LOCKED;
    if (req->kind == ResearchOwnBis || req->kind == ResearchDataFs || req->kind == ResearchSysSave) {
        // the listed form ("/own-bis.txt") and the bare name reach the same file, as on the console; the S
        // selector (p17) shares the pseudo files
        const char *path = req->path[0] == '/' ? req->path + 1 : req->path;
        if (req->kind == ResearchOwnBis ? req->save_id != 31 : req->kind == ResearchDataFs && req->title != RC_TEST_DATA_TITLE)
            return RC_TEST;
        if (!strcmp(path, "big.bin")) { b->pseudo = 4; *size = RC_TEST_BIG_SIZE; return 0; }
        // p17: the decoded names (what the backend opens once the wire form is removed)
        if (!strcmp(path, "with space.bin")) { b->pseudo = 5; *size = RC_TEST_SPACE_SIZE; return 0; }
        if (!strcmp(path, "na\xC3\xAFve dir/\xC3\xBCn\xC3\xAF" "code.bin")) { b->pseudo = 6; *size = RC_TEST_UTF8_SIZE; return 0; }
        if (!strcmp(path, "100%.bin")) { b->pseudo = 7; *size = RC_TEST_PERCENT_SIZE; return 0; }
        if (strcmp(path, "own-bis.txt")) return RC_TEST;
        b->pseudo = 3; *size = RC_TEST_SMALL_SIZE; return 0;
    }
    if (req->kind == ResearchCodefs) {
        if (req->storage != 3) return RC_TEST;
        if (!strcmp(req->path, "code-info.bin")) {
            b->pseudo = 1; *size = sizeof b->info; return 0;
        }
        if (strcmp(req->path, "main")) return RC_TEST;
    } else if (req->kind == ResearchBcat) {
        if (!strcmp(req->path, "/@save-info")) {
            b->pseudo = 2; *size = sizeof b->save_info; return 0;
        }
        if (strcmp(req->path, "/policy.bin")) return RC_TEST;
    } else return RC_TEST;
    b->file = fopen(req->kind == ResearchBcat ? b->bcat_fixture : b->fixture, "rb");
    if (!b->file) return RC_TEST;
    if (fseeko(b->file, 0, SEEK_END) != 0) { close_file(ctx); return RC_TEST; }
    off_t n = ftello(b->file);
    if (n < 0) { close_file(ctx); return RC_TEST; }
    *size = (u64)n;
    return 0;
}

static Result read_file(void *ctx, u64 offset, void *data, size_t size, size_t *got) {
    HostResearch *b = ctx;
    if (b->pseudo == 3) {
        if (offset > RC_TEST_SMALL_SIZE || size > RC_TEST_SMALL_SIZE - offset) return RC_TEST;
        for (size_t i = 0; i < size; i++) ((unsigned char *)data)[i] = (unsigned char)((offset + i) * 7 + 3);
        *got = size;
        return 0;
    }
    if (b->pseudo == 5 || b->pseudo == 6 || b->pseudo == 7) {
        const size_t total = b->pseudo == 5 ? RC_TEST_SPACE_SIZE : b->pseudo == 6 ? RC_TEST_UTF8_SIZE : RC_TEST_PERCENT_SIZE;
        if (offset > total || size > total - offset) return RC_TEST;
        for (size_t i = 0; i < size; i++)
            ((unsigned char *)data)[i] = (unsigned char)((offset + i) * (b->pseudo == 5 ? 11 : b->pseudo == 6 ? 13 : 17) +
                                                        (b->pseudo == 5 ? 7 : b->pseudo == 6 ? 5 : 3));
        *got = size;
        return 0;
    }
    if (b->pseudo == 4) {
        if (offset > RC_TEST_BIG_SIZE || size > RC_TEST_BIG_SIZE - offset) return RC_TEST;
        for (size_t i = 0; i < size; i++) ((unsigned char *)data)[i] = (unsigned char)(offset + i + 0x5a);
        *got = size;
        return 0;
    }
    if (b->pseudo) {
        const unsigned char *src = b->pseudo == 1 ? b->info : b->save_info;
        const size_t total = b->pseudo == 1 ? sizeof b->info : sizeof b->save_info;
        if (offset > total || size > total - offset) return RC_TEST;
        memcpy(data, src + offset, size);
        *got = size;
        return 0;
    }
    if (!b->file || fseeko(b->file, (off_t)offset, SEEK_SET) != 0) return RC_TEST;
    *got = fread(data, 1, size, b->file);
    return *got ? 0 : RC_TEST;
}

static Result fs_query(void *ctx, u64 address, ResearchFsRegion *out) {
    (void)ctx;
    if (address < 0x1000) *out = (ResearchFsRegion){0, 0x1000, 0, 0, 0};
    else if (address < 0x2000)
        *out = (ResearchFsRegion){0x1000, 0x1000, 3, 5, 0};
    else if (address < 0x3000)
        *out = (ResearchFsRegion){0x2000, 0x1000, 4, 1, 16};
    else if (address < 0x4000)
        *out = (ResearchFsRegion){0x3000, 0x1000, 5, 3, 0};
    else if (address < 0x5000)
        *out = (ResearchFsRegion){0x4000, 0x1000, 5, 3, 1};
    else if (address < 0x6000)
        *out = (ResearchFsRegion){0x5000, 0x1000, 4, 3, 1};
    else if (address < 0x8000) *out = (ResearchFsRegion){0x6000, 0x2000, 0, 0, 0};
    else if (address < 0x9000)   // p17: a ModuleCodeStatic region, what FREAD now admits on the console
        *out = (ResearchFsRegion){0x8000, 0x1000, 8, 5, 0};
    else *out = (ResearchFsRegion){0x9000, 0x8000000000ULL - 0x9000, 0, 0, 0};
    return 0;
}

static Result fs_read(void *ctx, u64 address, void *data, size_t size) {
    (void)ctx;
    // mirrors the console rule of build p12: 0x2000 (attribute 16, readable) is served, 0x5000 is not
    if (address >= 0x8000 && address < 0x9000) {   // p17: the type-8 region reads like code
        if (size > 0x9000 - address) return RC_TEST;
        for (size_t i = 0; i < size; i++) ((u8 *)data)[i] = (u8)(address + i + 0x11);
        return 0;
    }
    if (address < 0x1000 || address >= 0x3000 ||
        size > (address < 0x2000 ? 0x2000 : 0x3000) - address) return RC_TEST;
    for (size_t i = 0; i < size; i++) ((u8 *)data)[i] = (u8)(address + i);
    return 0;
}

static Result fs_heap_read(void *ctx, u64 address, void *data, size_t size) {
    (void)ctx;
    if (address < 0x3000 || address >= 0x4000 ||
        size > 0x4000 - address) return RC_TEST;
    for (size_t i = 0; i < size; i++) ((u8 *)data)[i] = (u8)(address + i + 0x5a);
    return 0;
}

static Result nextload(void *ctx, const char *expected_sha256) {
    HostResearch *b = ctx;
    FILE *file = fopen(b->fixture, "rb");
    if (!file) return RC_TEST;
    Sha256Context sha;
    sha256ContextCreate(&sha);
    u8 buffer[65536];
    for (;;) {
        size_t n = fread(buffer, 1, sizeof buffer, file);
        if (n) sha256ContextUpdate(&sha, buffer, n);
        if (n < sizeof buffer) break;
    }
    bool okay = !ferror(file);
    fclose(file);
    if (!okay) return RC_TEST;
    u8 hash[32]; char hex[65];
    sha256ContextGetHash(&sha, hash);
    nbe_fmt_hex32(hash, hex);
    return strcmp(hex, expected_sha256) == 0 ? 0 : RC_TEST;
}

static Result instance(void *ctx, NbeLink *link) {
    (void)ctx;
    return send_text(link, "FSREMOTE 0.4.1 0000000000000001\n");
}

// Wire-framing doubles for the p5 commands (there is no service manager on the host; the console
// builds carry the real ones in research_switch.c). Same byte layout as calx(): header line, raw hex
// (0x40 bytes), then '\n' + buffer hex when a buffer was requested.
static Result svc_open(void *ctx, NbeLink *link, const char *name) {
    (void)ctx;
    char line[96];
    int n = snprintf(line, sizeof line, "SVC %s 00000000\n", name);
    if (n <= 0 || n >= (int)sizeof line) return RC_TEST;
    return link->send_all(link->user, line, (size_t)n);   // Result: 0 = all of it sent
}

static Result calx(void *ctx, NbeLink *link, u32 cmd, u32 length, u32 mode) {
    (void)ctx;
    static char hex[2 * 0x40 + 2 * 0x4000 + 4];
    char line[96];
    int n = snprintf(line, sizeof line, "CALX %u %u %u 00000000 5784487263\n", (unsigned)cmd,
                     (unsigned)length, (unsigned)mode);
    if (n <= 0 || n >= (int)sizeof line) return RC_TEST;
    Result rc = link->send_all(link->user, line, (size_t)n);
    if (R_SUCCEEDED(rc)) {
        for (size_t i = 0; i < 0x40; i++) snprintf(hex + i * 2, 3, "%02x", (unsigned)(i < 8 ? i + 1 : 0));
        size_t at = 2 * 0x40;
        if (length) {
            hex[at++] = '\n';
            for (size_t i = 0; i < length; i++) snprintf(hex + at + i * 2, 3, "%02x", (unsigned)(i & 0xff));
            at += 2 * length;
        }
        hex[at++] = '\n'; hex[at] = 0;
        rc = link->send_all(link->user, hex, at);
    }
    return rc;
}

// SPLX framing double: "SPLX <which> <cmd> 00000000 <raw_len> <buf_len>\n" + raw hex + "\n" + buffer hex +
// "\n" (empty line for a zero length). Raw output echoes the raw input; the buffer counts 00,01,.., so the
// test sees exactly what reached the backend. The two buffer encodings are added to the two lengths in
// the header, so a test can tell which modes arrived.
static Result splx(void *ctx, NbeLink *link, const SplRequest *r) {
    (void)ctx;
    static char hex[2 * SPL_BUF_MAX + 2];
    char line[96];
    int n = snprintf(line, sizeof line, "SPLX %zu %u 00000000 %zu %zu\n", r->which, (unsigned)r->cmd,
                     r->out_len + r->in_mode, r->out_buf_len + r->out_mode);
    if (n <= 0 || n >= (int)sizeof line) return RC_TEST;
    const size_t raw_len = r->out_len + r->in_mode, buf_len = r->out_buf_len + r->out_mode;
    Result rc = link->send_all(link->user, line, (size_t)n);
    for (size_t i = 0; R_SUCCEEDED(rc) && i < raw_len; i++)
        snprintf(hex + i * 2, 3, "%02x", r->in_len && i < r->out_len ? r->in[i % r->in_len] : 0);
    if (R_FAILED(rc)) return rc;
    hex[2 * raw_len] = '\n'; hex[2 * raw_len + 1] = 0;
    rc = link->send_all(link->user, hex, 2 * raw_len + 1);
    for (size_t i = 0; R_SUCCEEDED(rc) && i < buf_len; i++) snprintf(hex + i * 2, 3, "%02x", (unsigned)(i & 0xff));
    if (R_FAILED(rc)) return rc;
    hex[2 * buf_len] = '\n'; hex[2 * buf_len + 1] = 0;
    rc = link->send_all(link->user, hex, 2 * buf_len + 1);
    // p9: the flags token is reported on a third line when it is nonzero.
    if (R_FAILED(rc) || !r->flags) return rc;
    n = snprintf(line, sizeof line, "FLAGS %u\n", (unsigned)r->flags);
    return n > 0 && n < (int)sizeof line ? link->send_all(link->user, line, (size_t)n) : RC_TEST;
}

// p9 doubles: one override entry; fixed HEN status lines; HSVC answers success for a gated name.
static Result send_cstr(NbeLink *link, const char *text) {
    return link->send_all(link->user, text, strlen(text));
}

static Result ovr(void *ctx, NbeLink *link) {
    (void)ctx;
    return send_cstr(link, "OVR 5 fsp-ldr 000000b1\nOVR COUNT 1 OF 329\n");
}

static Result hen_info(void *ctx, NbeLink *link) {
    (void)ctx;
    return send_cstr(link,
        "HEN STATUS 00000000 210 14 00000000\n"
        "HEN LAYEREDFS 00000000 9 00000000 0000000000000000\n"
        "HEN LAUNCH 00000000 00000000 00000000 211 01004d300c5ae001 3 3 0 00000000 0 0 205\n"
        "HEN PLUGINS 00000000 1\n"
        "HEN PLUGIN 0 00000000 remote-ops\n");
}

// The service-open probe answers success; the host double has no service manager to refuse anything.
static Result svc_answer(void *ctx, NbeLink *link, const char *tag, const char *name, u8 transport) {
    (void)ctx;
    char line[96];
    const int n = snprintf(line, sizeof line, "%s %s %s 00000000\n", tag, name,
                           transport == SVC_TRANSPORT_TIPC ? "tipc" : "cmif");
    return n > 0 && n < (int)sizeof line ? link->send_all(link->user, line, (size_t)n) : RC_TEST;
}

static Result hen_svc(void *ctx, NbeLink *link, const char *name, u8 transport) {
    return svc_answer(ctx, link, "HSVC", name, transport);
}

// p16 double: each own-session selector lists its small file and the big one.
static Result list_save(void *ctx, const ResearchRequest *req, NbeLink *link) {
    ResearchRequest full = *req;
    snprintf(full.path, sizeof full.path, "own-bis.txt");
    u64 size = 0;
    Result rc = open_file(ctx, &full, &size);
    if (R_FAILED(rc)) return rc;
    close_file(ctx);
    char line[100];
    int n = snprintf(line, sizeof line, "FILE /own-bis.txt %llu\n", (unsigned long long)size);
    rc = n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
    if (R_FAILED(rc)) return rc;
    n = snprintf(line, sizeof line, "FILE /big.bin %llu\n", (unsigned long long)RC_TEST_BIG_SIZE);
    if (R_FAILED(rc = n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST)) return rc;
    // p17: each component through the shared encoder, as the console's walker composes a path
    char name[RESEARCH_WIRE_PATH_MAX], path[RESEARCH_WIRE_PATH_MAX];
    const char *components[3][2] = {{"with space.bin", NULL}, {"na\xC3\xAFve dir", "\xC3\xBCn\xC3\xAF" "code.bin"},
                                    {"100%.bin", NULL}};
    for (size_t i = 0; R_SUCCEEDED(rc) && i < 3; i++) {
        research_escape(components[i][0], name, sizeof name);
        snprintf(path, sizeof path, "/%s", name);
        if (components[i][1]) {
            research_escape(components[i][1], name, sizeof name);
            snprintf(path + strlen(path), sizeof path - strlen(path), "/%s", name);
        }
        n = snprintf(line, sizeof line, "FILE %s %d\n", path, i == 0 ? RC_TEST_SPACE_SIZE : i == 1 ? RC_TEST_UTF8_SIZE : RC_TEST_PERCENT_SIZE);
        rc = n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
    }
    return rc;
}

// p17 double: the info reader lists one system save (the row has the console's nine fields; the uid field
// is all zeroes here — a real one is never printed or stored by the clients).
static Result saves(void *ctx, NbeLink *link, u32 space) {
    (void)ctx;
    char line[160];
    const int n = snprintf(line, sizeof line, "SAVE %016llx %u 0 %s %016llx %016llx %llu 0 0\n",
                           0x8000000000000003ULL, (unsigned)space, "00000000000000000000000000000000", 0x8000000000000003ULL,
                           0x0400000000000001ULL, 442368ULL);
    return n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
}

// p17 doubles. No process exists here: the queries print fixed shapes; LPC is "armed" when the request
// names this process's own identity (own) and refused otherwise, so both protocol paths are exercised.
static bool app_open;

static Result pm_dmnt(void *ctx, NbeLink *link, u32 op, u64 id) {
    (void)ctx;
    char line[96];
    const int n = snprintf(line, sizeof line, "%s %016llx 00000000 %016llx\n",
                           op == 0 ? "PMD" : op == 1 ? "PMI" : "PMA", (unsigned long long)id,
                           (unsigned long long)(op == 1 ? 0x04004d300c5ae001ULL : 211ULL));
    return n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
}

static Result ro_dmnt(void *ctx, NbeLink *link, u64 pid) {
    (void)ctx;
    if (pid != 211) return RC_TEST;
    return send_cstr(link, "RMI 211 00000000 2\n"
        "MODULE 0 00112233445566778899aabbccddeeff00112233 4096 8192\n"
        "MODULE 1 ffeeddccbbaa99887766554433221100ffeeddccbbaa 24576 4096\n");
}

static Result app_proc(void *ctx, NbeLink *link, u64 pid) {
    (void)ctx;
    app_open = pid == 211;
    char line[160];
    const int n = snprintf(line, sizeof line, "APROC %llu %08x %08x %llu 04004d300c5ae001 00000000 00000000\n",
        (unsigned long long)pid, app_open ? 0u : RC_TEST_LDR_NOTFOUND, app_open ? 0x1f0u : 0u,
        (unsigned long long)(app_open ? pid : 0));
    return n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
}

static Result app_query(void *ctx, u64 address, ResearchFsRegion *out) {
    (void)ctx;
    if (!app_open) return RC_TEST;
    if (address >= 0x7000 && address < 0x8000) *out = (ResearchFsRegion){0x7000, 0x1000, 3, 5, 0};
    else *out = (ResearchFsRegion){address >= 0x8000 ? 0x8000 : 0x6000, 0x8000000000ULL - 0x8000, 0, 0, 0};
    return 0;
}

static Result app_read(void *ctx, u64 address, void *data, size_t size) {
    (void)ctx;
    if (!app_open || address < 0x7000 || address >= 0x8000 || size > 0x8000 - address) return RC_TEST;
    for (size_t i = 0; i < size; i++) ((unsigned char *)data)[i] = (unsigned char)(address + i + 0x33);
    return 0;
}

static Result app_close(void *ctx, NbeLink *link) {
    (void)ctx;
    if (!app_open) return RC_TEST;   // as on the console: nothing is open
    app_open = false;
    return send_cstr(link, "ACLOSE 00000000\n");
}

static Result ldr_pm(void *ctx, NbeLink *link, u32 op, u64 a, u64 b, u8 own) {
    (void)ctx;
    char line[320];
    int n;
    if (op == 4) return send_cstr(link, "LPCLOSE 0\n");
    if (op == 3) {
        if (!own) return RC_TEST;   // not armed
        return send_cstr(link, "LPC 000000000000002a 0 00000000 000002b0 260 0400000000010000 00000000 00000000\n");
    }
    if (op == 0) {
        n = snprintf(line, sizeof line, "LPI %016llx %llu 00000000 44 0 1 983040 %016llx 3 3 0 0\n",
                     (unsigned long long)a, (unsigned long long)b, (unsigned long long)a);
        Result rc = n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
        for (size_t off = 0; R_SUCCEEDED(rc) && off < 0x3E0; off += 128) {
            char hex[2 * 128 + 1];
            size_t at = 0;
            for (size_t i = 0; i < 128 && off + i < 0x3E0; i++) at += (size_t)snprintf(hex + at, sizeof hex - at, "%02x", (unsigned)(((off + i) * 7 + 1) & 0xff));
            n = snprintf(line, sizeof line, "LPIAC %zu %s\n", off / 128, hex);
            rc = n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
        }
        return rc;
    }
    if (op == 1) {
        n = snprintf(line, sizeof line, "LPIN %016llx %llu 00000000 000000000000002a\n", (unsigned long long)a, (unsigned long long)b);
        return n > 0 && n < (int)sizeof line ? send_cstr(link, line) : RC_TEST;
    }
    return send_cstr(link, "LPUNPIN 000000000000002a 00000000\n");
}

const ResearchOps host_research_ops = {
    .list_codefs = list_codefs,
    .list_bcat = list_bcat,
    .state = state,
    .instance = instance,
    .open = open_file,
    .read = read_file,
    .close = close_file,
    .fs_query = fs_query,
    .fs_read = fs_read,
    .fs_heap_read = fs_heap_read,
    .nextload = nextload,
    .svc_open = svc_open,
    .calx = calx,
    .splx = splx,
    .ovr = ovr,
    .hen_info = hen_info,
    .hen_svc = hen_svc,
    .list_save = list_save,
    .pm_dmnt = pm_dmnt,
    .ro_dmnt = ro_dmnt,
    .app_proc = app_proc,
    .app_query = app_query,
    .app_read = app_read,
    .app_close = app_close,
    .ldr_pm = ldr_pm,
    .saves = saves,
};
