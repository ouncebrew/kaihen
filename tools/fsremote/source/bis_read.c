// Read-only network subset of cheeky-nands bis.c (MIT, copyright 2026 ave).
// Source commit 0f4e4cc. Only BIS open, size and read are reachable.
#include "bis.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "nbe_fmt.h"

// ---------------------------------------------------------------------------------------------
// Static partition table
//
// Names are libnx's FsBisPartitionId identifiers (libounce, the Switch 2 SDK, uses the same
// enum and adds id 39). "alias" is the familiar Switch 1 GPT label where one is in common use;
// Switch 2 may lay its storage out differently, which is why the table is only a starting
// point: bis_scan() asks the system which ids actually open.
// ---------------------------------------------------------------------------------------------

typedef struct {
    u32 id;
    const char* name;
    const char* alias;
} BisKnown;

static const BisKnown g_known[] = {
    {  0, "BootPartition1Root",              "BOOT0" },
    { 10, "BootPartition2Root",              "BOOT1" },
    { 20, "UserDataRoot",                    NULL },
    { 21, "BootConfigAndPackage2Part1",      "BCPKG2-1-Normal-Main" },
    { 22, "BootConfigAndPackage2Part2",      "BCPKG2-2-Normal-Sub" },
    { 23, "BootConfigAndPackage2Part3",      "BCPKG2-3-SafeMode-Main" },
    { 24, "BootConfigAndPackage2Part4",      "BCPKG2-4-SafeMode-Sub" },
    { 25, "BootConfigAndPackage2Part5",      "BCPKG2-5-Repair-Main" },
    { 26, "BootConfigAndPackage2Part6",      "BCPKG2-6-Repair-Sub" },
    { 27, "CalibrationBinary",               "PRODINFO" },
    { 28, "CalibrationFile",                 "PRODINFOF" },
    { 29, "SafeMode",                        "SAFE" },
    { 30, "User",                            "USER" },
    { 31, "System",                          "SYSTEM" },
    { 32, "SystemProperEncryption",          NULL },
    { 33, "SystemProperPartition",           NULL },
    { 34, "SignedSystemPartitionOnSafeMode", NULL },
    { 35, "DeviceTreeBlob",                  NULL },
    { 36, "System0",                         NULL },
    { 39, "Switch2Unidentified39",           NULL },
};

static const BisKnown* find_known(u32 id) {
    for (size_t i = 0; i < sizeof g_known / sizeof g_known[0]; i++)
        if (g_known[i].id == id) return &g_known[i];
    return NULL;
}

void bis_scan(BisTable* t) {
    bis_scan_as(t, nbe_is_switch2());
}

// Ids a Switch 2 has no Bis storage for. It answers 0x002EE202 for each of them, so there is
// nothing to list or dump; on a Switch 1 the same ids are real partitions (or are answered
// differently), so they stay in the table there.
static const u32 g_absent_on_switch2[] = {
    21, 22, 23, 24, 25, 26, // BootConfigAndPackage2Part1..6
    29,                     // SafeMode
    32,                     // SystemProperEncryption
    34,                     // SignedSystemPartitionOnSafeMode
    36,                     // System0
    39,                     // Switch2Unidentified39
};

bool bis_absent_on_switch2(u32 id) {
    for (size_t i = 0; i < sizeof g_absent_on_switch2 / sizeof g_absent_on_switch2[0]; i++)
        if (g_absent_on_switch2[i] == id) return true;
    return false;
}

void bis_scan_as(BisTable* t, bool switch2) {
    memset(t, 0, sizeof *t);

    for (u32 id = 0; id <= BIS_SCAN_MAX_ID; id++) {
        const BisKnown* k = find_known(id);
        FsStorage st;
        s64 size = -1;

        Result rc = fsOpenBisStorage(&st, (FsBisPartitionId)id);
        if (R_SUCCEEDED(rc)) {
            rc = fsStorageGetSize(&st, &size);
            fsStorageClose(&st);
            if (R_SUCCEEDED(rc) && size < 0) rc = NBE_RC_BAD_SIZE;
        }

        const bool ok = R_SUCCEEDED(rc);
        if (!ok && !k) continue; // nothing here and nothing named: not worth a row
        if (!ok && switch2 && bis_absent_on_switch2(id)) continue; // no such storage on a Switch 2
        if (t->count >= BIS_MAX_PARTITIONS) { t->truncated = true; break; }

        BisPartition* p = &t->parts[t->count++];
        p->id = id;
        p->known = k != NULL;
        p->openable = ok;
        p->open_rc = rc;
        p->size = ok ? size : 0;
        if (k) {
            snprintf(p->name, sizeof p->name, "%s", k->name);
            p->alias = k->alias;
        } else {
            snprintf(p->name, sizeof p->name, "Unknown_%u", id);
            p->alias = NULL;
        }
        if (ok) {
            t->openable_count++;
            t->openable_total += size;
        }
    }
}

#define RC_BUFFER_UNUSABLE 0xD401

static u8 g_chunk[BIS_CHUNK_SIZE] __attribute__((aligned(0x1000)));

static Result io_read(FsStorage* st, s64 off, u8* buf, size_t n) {
    Result rc = fsStorageRead(st, off, buf, n);
    if (R_VALUE(rc) != RC_BUFFER_UNUSABLE) return rc;

    u8 tmp[0x4000];
    for (size_t d = 0; d < n; d += sizeof tmp) {
        const size_t m = n - d < sizeof tmp ? n - d : sizeof tmp;
        rc = fsStorageRead(st, off + (s64)d, tmp, m);
        if (R_FAILED(rc)) return rc;
        memcpy(buf + d, tmp, m);
    }
    return 0;
}

u64 bis_now_ns(void) {
#ifdef NBE_HOST_TEST
    return shim_now_ns(); // the real clock, or a scripted one (test/ui_shim.c)
#else
    return armTicksToNs(armGetSystemTick());
#endif
}

static const BisPartition* bis_table_find(const BisTable* t, u32 id) {
    for (int i = 0; i < t->count; i++)
        if (t->parts[i].id == id) return &t->parts[i];
    return NULL;
}

static Result link_line(NbeLink* link, const char* text) {
    return link->send_all(link->user, text, strlen(text));
}

// "ERR <code> <stage>": the request was refused, and the connection stays usable.
static Result link_err(NbeLink* link, Result rc, const char* stage) {
    char line[96];
    snprintf(line, sizeof line, "ERR %08x %s\n", (unsigned)R_VALUE(rc), stage);
    return link_line(link, line);
}

static Result serve_list(NbeLink* link, const BisTable* t) {
    char line[160];
    for (int i = 0; i < t->count; i++) {
        const BisPartition* p = &t->parts[i];
        snprintf(line, sizeof line, "PART %u %d %lld %08x %s\n", p->id, p->openable ? 1 : 0,
                 (long long)p->size, (unsigned)R_VALUE(p->open_rc), p->name);
        const Result rc = link_line(link, line);
        if (R_FAILED(rc)) return rc;
    }
    return link_line(link, t->truncated ? "END truncated\n" : "END\n");
}

// READ and HASH: "OK <start> <length> <size>", the bytes (READ only), "SHA256 <hex>".
// Returns false when the reader is left with an incomplete READ: the connection has to be
// closed then, so that nothing can be taken for the rest of the data.

// A decimal number at *s: digits only, no sign. Past 2^64 - 1 it stays there ("endless").
static bool take_number(const char** s, unsigned long long* out) {
    if (**s < '0' || **s > '9') return false;
    unsigned long long v = 0;
    while (**s >= '0' && **s <= '9') {
        const unsigned d = (unsigned)(**s - '0');
        if (v > (~0ULL - d) / 10) v = ~0ULL;
        else v = v * 10 + d;
        (*s)++;
    }
    *out = v;
    return true;
}

static void take_spaces(const char** s) {
    while (**s == ' ' || **s == '\t') (*s)++;
}

static bool serve_range(NbeLink* link, const char* args, const BisTable* t, bool sending,
                        const BisCallbacks* cb, BisServeResult* r) {
    unsigned long long id = 0, start = 0, length = 0;
    char head[96], tail[80], hex[65];
    FsStorage st;
    Sha256Context sha;
    BisPartition anon;
    const BisPartition* shown;
    const u64 t0 = bis_now_ns();
    s64 size = 0, sent = 0;
    Result rc;

    r->start = r->length = r->sent = 0;
    r->refused = false;
    r->stage = "parse";
    // "<id> <start> [<length>]": decimal numbers, blanks between them, and nothing else. A
    // length that is not a number is refused, not read as 0 (which would mean "to the end").
    const char* p = args;
    take_spaces(&p);
    bool ok = take_number(&p, &id);
    take_spaces(&p);
    ok = ok && take_number(&p, &start);
    take_spaces(&p);
    if (ok && *p != '\0') {
        ok = take_number(&p, &length);
        take_spaces(&p);
    }
    if (!ok || *p != '\0' || id > 0xFFFFFFFFULL || start > 0x7FFFFFFFFFFFFFFFULL) {
        rc = NBE_RC_NET_REQUEST;
        (void)link_err(link, rc, "parse");
        r->rc = rc;
        r->refused = true;
        return true;
    }
    r->start = (s64)start;
    r->length = (s64)length;

    r->stage = "open";
    rc = fsOpenBisStorage(&st, (FsBisPartitionId)(u32)id);
    if (R_FAILED(rc)) goto refused;
    rc = fsStorageGetSize(&st, &size);
    if (R_SUCCEEDED(rc) && size < 0) rc = NBE_RC_BAD_SIZE;
    if (R_FAILED(rc)) {
        fsStorageClose(&st);
        goto refused;
    }
    if (r->start >= size) {
        rc = NBE_RC_NET_RANGE;
        fsStorageClose(&st);
        goto refused;
    }
    // 0 means "to the end"; so does a length past the end, or one that wrapped past 2^63.
    if (r->length <= 0 || r->length > size - r->start) r->length = size - r->start;

    snprintf(head, sizeof head, "OK %lld %lld %lld\n", (long long)r->start, (long long)r->length,
             (long long)size);
    r->stage = "send";
    rc = link_line(link, head);
    if (R_FAILED(rc)) goto dropped;

    shown = t ? bis_table_find(t, (u32)id) : NULL;
    if (!shown) { // not in the table (it was scanned before, or the id never answered)
        memset(&anon, 0, sizeof anon);
        anon.id = (u32)id;
        anon.size = size;
        snprintf(anon.name, sizeof anon.name, "Id_%u", anon.id);
        shown = &anon;
    }

    sha256ContextCreate(&sha);
    while (sent < r->length) {
        const s64 rest = r->length - sent;
        const size_t n = rest < (s64)BIS_CHUNK_SIZE ? (size_t)rest : (size_t)BIS_CHUNK_SIZE;

        r->stage = "read";
        rc = io_read(&st, r->start + sent, g_chunk, n);
        if (R_FAILED(rc)) goto dropped; // nothing of this chunk was sent
        sha256ContextUpdate(&sha, g_chunk, n);
        if (sending) {
            r->stage = "send";
            rc = link->send_all(link->user, g_chunk, n);
            if (R_FAILED(rc)) goto dropped;
            r->sent = sent + (s64)n;
        }
        sent += (s64)n;
        if (cb && cb->progress) {
            BisProgress pg;
            memset(&pg, 0, sizeof pg);
            pg.part = shown;
            pg.part_index = 0;
            pg.parts = 1;
            pg.path = "network";
            pg.done = sent;
            pg.total = r->length;
            pg.elapsed_ns = bis_now_ns() - t0;
            pg.network = true;
            pg.note = r->request;
            if (!cb->progress(cb->user, &pg)) {
                r->cancelled = true;
                rc = 0;
                goto dropped;
            }
        }
    }
    sha256ContextGetHash(&sha, r->sha256);
    nbe_fmt_hex32(r->sha256, hex);
    snprintf(tail, sizeof tail, "SHA256 %s\n", hex);
    r->stage = "send";
    rc = link_line(link, tail);
    if (R_FAILED(rc)) goto dropped;

    fsStorageClose(&st);
    r->rc = 0;
    r->stage = "done";
    r->elapsed_ns = bis_now_ns() - t0;
    return true;

dropped:
    fsStorageClose(&st);
    r->rc = rc;
    r->elapsed_ns = bis_now_ns() - t0;
    return false;

refused:
    (void)link_err(link, rc, r->stage);
    r->rc = rc;
    r->refused = true;
    r->elapsed_ns = bis_now_ns() - t0;
    return true;
}

void bis_serve(NbeLink* link, const BisTable* table, const BisCallbacks* cb, BisServeResult* r) {
    char line[256];

    memset(r, 0, sizeof *r);
    for (;;) {
        // At the top of every pass `r` tells of the last request in full: rc, stage, refused.
        const int got = link->recv_line(link->user, line, sizeof line);
        if (got < 0) { // the connection failed while a request was awaited
            r->rc = NBE_RC_NET;
            r->stage = "recv";
            return;
        }
        if (got == 0) { // the reader closed the connection: `r` stays as it is. When there was
                        // no request, nothing went wrong.
            if (r->request[0] == '\0') r->stage = "done";
            return;
        }
        snprintf(r->request, sizeof r->request, "%.95s", line);
        r->rc = 0;
        r->refused = false;
        r->stage = "done";
        if (strcmp(line, "PING") == 0) {
            r->rc = link_line(link, "PONG\n");
            if (R_FAILED(r->rc)) {
                r->stage = "send";
                return;
            }
        } else if (strcmp(line, "LIST") == 0) {
            r->rc = serve_list(link, table);
            if (R_FAILED(r->rc)) {
                r->stage = "send";
                return;
            }
        } else if (strncmp(line, "READ ", 5) == 0) {
            if (!serve_range(link, line + 5, table, true, cb, r)) return;
        } else if (strncmp(line, "HASH ", 5) == 0) {
            if (!serve_range(link, line + 5, table, false, cb, r)) return;
        } else {
            r->rc = NBE_RC_NET_REQUEST;
            r->stage = "parse";
            r->refused = true;
            if (R_FAILED(link_err(link, r->rc, "parse"))) {
                r->stage = "send";
                return;
            }
        }
    }
}

