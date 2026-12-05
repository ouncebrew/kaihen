// Bounded read-only CodeFS/save protocol, shared by NRO and host fixture tests.
#include "research.h"
#include "nbe_fmt.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "title_ids.h"

#define RESEARCH_RC_PARSE MAKERESULT(436, 40)
#define RESEARCH_RC_RANGE MAKERESULT(436, 41)
#define RESEARCH_RC_READ  MAKERESULT(436, 42)
#define RESEARCH_RC_NET   MAKERESULT(436, 43)
#define RESEARCH_RC_ALLOW MAKERESULT(436, 44)
#define RESEARCH_RC_AUTH  MAKERESULT(436, 45)
#define RESEARCH_RC_FS_CAP MAKERESULT(436, 46)
#define BALATRO_ID 0x0100CD801CE5E000ULL
#define RESEARCH_CHUNK 0x10000
#define RESEARCH_FS_MAX_VA 0x8000000000ULL

#ifdef NBE_HOST_TEST
#define NBE_FS_PROBE_TOKEN "00000000000000000000000000000000"
#else
#include "fs_probe_auth_private.h"
#endif

static u8 chunk[RESEARCH_CHUNK] __attribute__((aligned(0x1000)));

static Result send_text(NbeLink *link, const char *text) {
    return link->send_all(link->user, text, strlen(text));
}

static Result send_error(NbeLink *link, Result rc, const char *stage) {
    char line[96];
    snprintf(line, sizeof line, "ERR %08x %s\n", (unsigned)R_VALUE(rc), stage);
    return send_text(link, line);
}

// p13: system title ranges are admitted for CodeFS requests even when the 90-title catalog does not
// list them — that catalog was a fixed candidate list and the boot modules were never asked for.
static bool system_range(u64 title) {
    if (title >> 32 != 0x04000000ull) return false;
    const u32 low = (u32)title & 0xffffff00u;
    return low == 0x00000000u || low == 0x00001000u || low == 0x00000800u || low == 0x0000b200u;
}

bool research_allowed(u64 title, u32 storage) {
    if (title == BALATRO_ID) return storage == 2 || storage == 4 || storage == 5;
    if (storage != 3) return false;
    for (size_t i = 0; i < sizeof title_ids / sizeof title_ids[0]; i++)
        if (title_ids[i] == title) return true;
    return system_range(title);
}

// p16: what one kind will serve. Saves, partitions and data filesystems go to the save cap; the code,
// BCAT and NS files keep the limits they had.
u64 research_file_limit(const ResearchRequest *request) {
    return request->kind == ResearchCodefs ? RESEARCH_FILE_MAX
         : request->kind == ResearchBcat ? 16ULL * 1024 * 1024
         : request->kind == ResearchNsSave ? 1ULL * 1024 * 1024
                                           : RESEARCH_SAVE_FILE_MAX;
}

bool research_name(const char *name, bool nested) {
    const size_t n = strnlen(name, 256);
    if (n == 0 || n >= 256 || (!nested && n > 100)) return false;
    size_t component = 0, start = 0;
    for (size_t i = 0; i <= n; i++) {
        const unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == 0) {
            if (i == 0 && nested && c == '/') { start = 1; continue; }
            if (component == 0 || component > 100 || (i - start == 1 && name[start] == '.') ||
                (i - start == 2 && name[start] == '.' && name[start + 1] == '.')) return false;
            if (c == '/' && !nested) return false;
            component = 0; start = i + 1;
            continue;
        }
        if (c < 33 || c > 126 || c == ':' || c == '\\') return false;
        component++;
    }
    return true;
}

static int hex_value(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

// The wire form: research_name's rule, with %XX for any other byte. A component may hold 765 wire characters
// (255 escaped units, the filesystem's own name limit) and the whole path stays under RESEARCH_WIRE_PATH_MAX.
bool research_wire_name(const char *name, bool nested) {
    const size_t n = strnlen(name, RESEARCH_WIRE_PATH_MAX);
    if (n == 0 || n >= RESEARCH_WIRE_PATH_MAX) return false;
    size_t component = 0, start = 0;
    for (size_t i = 0; i <= n; i++) {
        const unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == 0) {
            if (i == 0 && nested && c == '/') { start = 1; continue; }
            if (component == 0 || component > 765 || (i - start == 1 && name[start] == '.') ||
                (i - start == 2 && name[start] == '.' && name[start + 1] == '.')) return false;
            if (c == '/' && !nested) return false;
            component = 0; start = i + 1;
            continue;
        }
        if (c == '%') {
            if (hex_value(name[i + 1]) < 0 || hex_value(name[i + 2]) < 0) return false;   // name[n] is the NUL
            i += 2; component += 3;
            continue;
        }
        if (c < 33 || c > 126 || c == ':' || c == '\\') return false;
        component++;
    }
    return true;
}

size_t research_escape(const char *utf8, char *out, size_t cap) {
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)utf8; *p; p++) {
        const unsigned char c = *p;
        if (c >= 33 && c < 127 && c != '%' && c != ':' && c != '\\') {
            if (n + 1 >= cap) return (size_t)-1;
            out[n++] = (char)c;
        } else {
            if (n + 3 >= cap) return (size_t)-1;
            out[n++] = '%';
            out[n++] = "0123456789abcdef"[c >> 4];
            out[n++] = "0123456789abcdef"[c & 15];
        }
    }
    out[n] = 0;
    return n;
}

// One UTF-8 character starting at s: its byte length (1..4) and its UTF-16 units (1 or 2); 0 = not valid.
static int utf8_step(const unsigned char *s, size_t left, unsigned *units) {
    const unsigned char c = s[0];
    if (c < 0x80) { *units = 1; return 1; }
    unsigned value, length, i;
    if ((c & 0xE0) == 0xC0) { value = c & 0x1F; length = 2; }
    else if ((c & 0xF0) == 0xE0) { value = c & 0x0F; length = 3; }
    else if ((c & 0xF8) == 0xF0) { value = c & 0x07; length = 4; }
    else return 0;
    if (left < length) return 0;
    for (i = 1; i < length; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        value = value << 6 | (s[i] & 0x3F);
    }
    if ((length == 2 && value < 0x80) || (length == 3 && value < 0x800) || (length == 4 && value < 0x10000)) return 0;
    if ((value >= 0xD800 && value <= 0xDFFF) || value > 0x10FFFF) return 0;
    *units = value >= 0x10000 ? 2 : 1;
    return (int)length;
}

// Decode into out (cap bytes). The decoded path must pass the old rule in UTF-16 units: components of 1..255
// units, no "." or "..", no NUL (a separator may arrive escaped; the structure is checked after decoding).
bool research_unescape(const char *wire, char *out, size_t cap) {
    const size_t n = strlen(wire);
    if (!n || n >= RESEARCH_WIRE_PATH_MAX) return false;
    size_t o = 0;
    for (size_t i = 0; i < n;) {
        if (wire[i] == '%') {
            if (hex_value(wire[i + 1]) < 0 || hex_value(wire[i + 2]) < 0) return false;
            out[o] = (char)(hex_value(wire[i + 1]) << 4 | hex_value(wire[i + 2]));
            i += 3;
        } else out[o] = wire[i++];
        if (++o >= cap) return false;
    }
    out[o] = 0;
    // Both the listed form ("/name") and the bare name ("name") are accepted, as before p17.
    if (!o || out[o - 1] == '/') return false;
    size_t i = out[0] == '/' ? 1 : 0;
    while (i < o) {
        size_t start = i;
        unsigned units = 0;
        while (i < o && out[i] != '/') {
            unsigned step_units;
            const int step = utf8_step((const unsigned char *)out + i, o - i, &step_units);
            if (!step || out[i] == 0) return false;
            units += step_units;
            i += (size_t)step;
        }
        const size_t bytes = i - start;
        if (!bytes || units > 255 || (bytes == 1 && out[start] == '.') ||
            (bytes == 2 && out[start] == '.' && out[start + 1] == '.')) return false;
        if (i < o) i++;   // the separator
    }
    return true;
}

// F, D and S paths arrive in the wire form; the request keeps the decoded bytes.
static bool take_path(const char *name, char *out, size_t cap) {
    if (!name) return false;
    if (!strcmp(name, "/")) { out[0] = '/'; out[1] = 0; return true; }
    return research_wire_name(name, true) && research_unescape(name, out, cap);
}

static bool decimal(const char *s, u64 *out) {
    if (!s || !*s) return false;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return false;
    errno = 0;
    unsigned long long n = strtoull(s, NULL, 10);
    if (errno) return false;
    *out = n;
    return true;
}

static bool title_hex(const char *s, u64 *out) {
    if (!s || strlen(s) != 16) return false;
    for (const char *p = s; *p; p++)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
              (*p >= 'A' && *p <= 'F'))) return false;
    *out = strtoull(s, NULL, 16);
    return true;
}

// p62: a virtual address or an opaque tag. Hex only, with an optional 0x/0X prefix, 1..16 digits.
static bool va_hex(const char *s, u64 *out) {
    if (!s) return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    const size_t n = strlen(s);
    if (n < 1 || n > 16) return false;
    u64 v = 0;
    for (size_t i = 0; i < n; i++) {
        const int h = hex_value(s[i]);
        if (h < 0) return false;
        v = (v << 4) | (u64)h;
    }
    *out = v;
    return true;
}

static char *next_token(char **cursor) {
    return strtok_r(NULL, " ", cursor);
}

static bool no_more(char **cursor) { return next_token(cursor) == NULL; }

// Exactly eight lowercase/uppercase hex digits -> one 32-bit word.
static bool hex_word(const char *s, u32 *out) {
    if (!s || strlen(s) != 8) return false;
    u32 v = 0;
    for (int i = 0; i < 8; i++) {
        int h = hex_value(s[i]);
        if (h < 0) return false;
        v = (v << 4) | (u32)h;
    }
    *out = v;
    return true;
}

// Optional trailing request-form token of a service open (p10): none or "cmif" or "tipc" (research.h).
static bool transport_opt(char **cursor, u64 *transport) {
    const char *t = next_token(cursor);
    *transport = SVC_TRANSPORT_CMIF;
    if (!t) return true;
    if (!strcmp(t, "tipc")) *transport = SVC_TRANSPORT_TIPC;
    else if (strcmp(t, "cmif")) return false;
    return true;
}

// One service name, 1..32 chars of [A-Za-z0-9:_-.]: it goes to the service manager verbatim.
static bool service_name_ok(const char *name) {
    // 8 characters: the runtime's SmServiceName holds 8 and silently truncates longer strings (a 9-character
    // name would be sent as a different name).
    if (!name) return false;
    const size_t n = strlen(name);
    if (!n || n > 8) return false;
    for (size_t i = 0; i < n; i++) {
        const char c = name[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == ':' || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return true;
}

// Lower-case or upper-case hex, even length, at most max bytes. Rejects anything else.
static bool hex_bytes(const char *s, u8 *out, size_t max, size_t *length) {
    if (!s || !*s) return false;
    const size_t n = strlen(s);
    if (n % 2 || n / 2 > max) return false;
    for (size_t i = 0; i < n; i += 2) {
        int hi, lo;
        const char a = s[i], b = s[i + 1];
        hi = a >= '0' && a <= '9' ? a - '0' : a >= 'a' && a <= 'f' ? a - 'a' + 10 : a >= 'A' && a <= 'F' ? a - 'A' + 10 : -1;
        lo = b >= '0' && b <= '9' ? b - '0' : b >= 'a' && b <= 'f' ? b - 'a' + 10 : b >= 'A' && b <= 'F' ? b - 'A' + 10 : -1;
        if (hi < 0 || lo < 0) return false;
        out[i / 2] = (u8)(hi << 4 | lo);
    }
    *length = n / 2;
    return true;
}

static bool token_matches(const char *given) {
    if (!given || strlen(given) != 32) return false;
    unsigned mismatch = 0;
    for (size_t i = 0; i < 32; i++)
        mismatch |= (unsigned char)given[i] ^ (unsigned char)NBE_FS_PROBE_TOKEN[i];
    return mismatch == 0;
}

static bool sha256_hex(const char *value) {
    if (!value || strlen(value) != 64) return false;
    for (size_t i = 0; i < 64; ++i)
        if (!((value[i] >= '0' && value[i] <= '9') ||
              (value[i] >= 'a' && value[i] <= 'f'))) return false;
    return true;
}

static bool parse_target(char **cursor, u64 *title, u32 *storage) {
    u64 n = 0;
    const char *tid = next_token(cursor), *store = next_token(cursor);
    if (!title_hex(tid, title) || !decimal(store, &n) || n > UINT32_MAX ||
        !no_more(cursor)) return false;
    *storage = (u32)n;
    return research_allowed(*title, *storage);
}

// The "<start> <length>" pair every range ends with.
static bool range_tail(char **cursor, u64 *start, u64 *length) {
    const char *a = next_token(cursor), *b = next_token(cursor);
    return decimal(a, start) && decimal(b, length) && no_more(cursor);
}

// "F bis <id> <path>": a BIS partition opened as a filesystem on this process's OWN session, shared by
// FFILES/READ/HASH. p16's only partition selector: the HEN-root clone p14/p15 served under H is gone.
static bool parse_own_bis(char **cursor, ResearchRequest *request) {
    memset(request, 0, sizeof *request);
    const char *what = next_token(cursor), *id = next_token(cursor);
    const char *name = next_token(cursor);
    if (!what || !id || !name || strcmp(what, "bis")) return false;
    request->kind = ResearchOwnBis;
    if (!decimal(id, &request->save_id) || request->save_id > RESEARCH_BIS_MAX) return false;
    return take_path(name, request->path, sizeof request->path);
}

// p16, "D <16-hex program id> <path>": the DECRYPTED data filesystem FS opens for a title by program id,
// shared by DFILES/READ/HASH. Any title on the research allow-list, whatever storage the entry names.
static bool parse_data(char **cursor, ResearchRequest *request) {
    memset(request, 0, sizeof *request);
    const char *tid = next_token(cursor), *name = next_token(cursor);
    if (!tid || !name || !title_hex(tid, &request->title)) return false;
    bool allowed = false;
    for (u32 storage = 0; storage <= 6 && !allowed; storage++) allowed = research_allowed(request->title, storage);
    if (!allowed || !take_path(name, request->path, sizeof request->path)) return false;
    request->kind = ResearchDataFs;
    return true;
}

static bool parse_range(char **cursor, ResearchRequest *request,
                        u64 *start, u64 *length) {
    const char *kind = next_token(cursor);
    if (!kind) return false;
    memset(request, 0, sizeof *request);
    if (!strcmp(kind, "C")) {
        u64 store = 0;
        const char *tid = next_token(cursor), *s = next_token(cursor);
        const char *name = next_token(cursor);
        if (!title_hex(tid, &request->title) || !decimal(s, &store) ||
            store > UINT32_MAX || !name || !research_name(name, false) ||
            !research_allowed(request->title, (u32)store)) return false;
        request->kind = ResearchCodefs;
        request->storage = (u32)store;
        snprintf(request->path, sizeof request->path, "%s", name);
    } else if (!strcmp(kind, "B")) {
        const char *path = next_token(cursor);
        if (!path || !take_path(path, request->path, sizeof request->path)) return false;
        request->kind = ResearchBcat;
    } else if (!strcmp(kind, "N")) {
        const char *name = next_token(cursor);
        if (!name || strcmp(name, "entry")) return false;
        request->kind = ResearchNsSave;
        snprintf(request->path, sizeof request->path, "/entry");
    } else if (!strcmp(kind, "S")) {
        const char *id = next_token(cursor), *sp = next_token(cursor), *ty = next_token(cursor);
        const char *name = next_token(cursor);
        u64 space = 0, type = 0;
        if (!id || strlen(id) != 16 || !decimal(sp, &space) || space > 101 ||
            !decimal(ty, &type) || type > 255 || !name) return false;
        for (const char *p = id; *p; p++)
            if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
        request->kind = ResearchSysSave;
        request->save_id = strtoull(id, NULL, 16);
        request->save_space = (u8)space;
        request->save_type = (u8)type;
        if (!take_path(name, request->path, sizeof request->path)) return false;
    } else if (!strcmp(kind, "F")) {
        if (!parse_own_bis(cursor, request)) return false;
    } else if (!strcmp(kind, "D")) {
        if (!parse_data(cursor, request)) return false;
    } else return false;
    return range_tail(cursor, start, length);
}

// p33: "S <saveid16> <space> <type> <path>" — the write-side save selector. Same fields as parse_save
// plus a path; the caller then consumes its own trailing arguments.
static bool parse_save_target(char **cursor, ResearchRequest *request) {
    const char *kind = next_token(cursor);
    if (!kind || strcmp(kind, "S")) return false;
    const char *id = next_token(cursor), *sp = next_token(cursor), *ty = next_token(cursor);
    const char *name = next_token(cursor);
    u64 space = 0, type = 0;
    if (!id || strlen(id) != 16 || !decimal(sp, &space) || space > 101 ||
        !decimal(ty, &type) || type > 255 || !name) return false;
    for (const char *p = id; *p; p++)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
    memset(request, 0, sizeof *request);
    request->kind = ResearchSysSave;
    request->save_id = strtoull(id, NULL, 16);
    request->save_space = (u8)space;
    request->save_type = (u8)type;
    return take_path(name, request->path, sizeof request->path);
}

// p57: the optional save-mount descriptor of "S <saveid16> <space> <type> [desc]". FS builds the
// descriptor {u8 flags @+0, u32 mode @+4} inside its own mount core (0x1631e0 on 23.0.0) and no client
// command carries it, so the only descriptors a client can ask for are the three the three mount entries
// produce. `desc` names one of them, either as a small selector (0/1/2) or as the two descriptor bytes
// written together as flags | mode << 8 (0x0000, 0x0101, 0x0201). Anything else is refused rather than
// silently mapped: a fourth shape does not exist on the wire.
static bool descriptor_token(const char *t, u8 *out) {
    if (!t || !*t) return false;
    u64 v = 0;
    if (t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        if (!t[2]) return false;
        for (const char *p = t + 2; *p; p++) {
            const int h = hex_value(*p);
            if (h < 0 || v > 0xFFF) return false;   // at most the two descriptor bytes
            v = (v << 4) | (u64)h;
        }
    } else if (!decimal(t, &v)) {
        return false;
    }
    switch (v) {
        case 0x0000: *out = 0; return true;   // {flags 0, mode 0}
        case 0x0001: case 0x0101: *out = 1; return true;   // {flags 1, mode 1}
        case 0x0002: case 0x0201: *out = 2; return true;   // {flags 1, mode 2}
        default: return false;
    }
}

// "S <saveid16> <space> <type> [desc]": the read-only system/device save selector shared by SFILES/READ/HASH.
static bool parse_save(char **cursor, ResearchRequest *request) {
    memset(request, 0, sizeof *request);
    const char *id = next_token(cursor), *sp = next_token(cursor), *ty = next_token(cursor);
    const char *desc = next_token(cursor);
    u64 space = 0, type = 0;
    if (!id || strlen(id) != 16 || !decimal(sp, &space) || space > 101 ||
        !decimal(ty, &type) || type > 255) return false;
    for (const char *p = id; *p; p++)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
    if (desc && !descriptor_token(desc, &request->save_desc)) return false;
    if (!no_more(cursor)) return false;
    request->kind = ResearchSysSave;
    request->save_id = strtoull(id, NULL, 16);
    request->save_space = (u8)space;
    request->save_type = (u8)type;
    request->save_desc_set = desc != NULL;
    snprintf(request->path, sizeof request->path, "/");
    return true;
}

static bool range_serve(NbeLink *link, const ResearchOps *ops, void *ctx,
                        const ResearchRequest *req, u64 start, u64 length, bool send_bytes) {
    u64 size = 0;
    Result rc = ops->open(ctx, req, &size);
    if (R_FAILED(rc)) { send_error(link, rc, "open"); return true; }
    if (size > research_file_limit(req) || start >= size) {
        ops->close(ctx);
        send_error(link, RESEARCH_RC_RANGE, "range");
        return true;
    }
    u64 count = size - start;
    if (length && length < count) count = length;
    if (count > RESEARCH_RANGE_MAX) count = RESEARCH_RANGE_MAX;
    char line[100];
    snprintf(line, sizeof line, "OK %llu %llu %llu\n",
             (unsigned long long)start, (unsigned long long)count,
             (unsigned long long)size);
    if (R_FAILED(send_text(link, line))) { ops->close(ctx); return false; }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    u64 done = 0;
    while (done < count) {
        const size_t want = count - done < RESEARCH_CHUNK ? (size_t)(count - done) : RESEARCH_CHUNK;
        size_t got = 0;
        rc = ops->read(ctx, start + done, chunk, want, &got);
        if (R_FAILED(rc) || got == 0 || got > want) { ops->close(ctx); return false; }
        sha256ContextUpdate(&sha, chunk, got);
        if (send_bytes && R_FAILED(link->send_all(link->user, chunk, got))) {
            ops->close(ctx); return false;
        }
        done += got;
    }
    ops->close(ctx);
    u8 digest[32]; char hex[65];
    sha256ContextGetHash(&sha, digest);
    nbe_fmt_hex32(digest, hex);
    snprintf(line, sizeof line, "SHA256 %s\n", hex);
    return R_SUCCEEDED(send_text(link, line));
}

// Longest legal command line was a full-size SPLX (raw 64 B + in-buffer 304 B + two modes = 763 chars). p59's
// DIDPOKE carries up to 4096 bytes as one hex token (8192 chars), so the cap is 12288; the transport closes
// the connection on a line that does not fit, so every command's worst case must stay under this.
#define RESEARCH_LINE_CAP 12288

void research_serve(NbeLink *link, const ResearchOps *ops, void *ctx) {
    char line[RESEARCH_LINE_CAP];
    bool fs_authorized = false;
    u64 fs_bytes_sent = 0;
    while (link->recv_line(link->user, line, sizeof line) == 1) {
        char *save = NULL;
        char *cmd = strtok_r(line, " ", &save);
        if (!cmd) { if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "parse"))) return; continue; }
        if (!strcmp(cmd, "AUTH")) {
            const char *given = next_token(&save);
            if (!given || !no_more(&save) || !token_matches(given)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "auth"))) return;
                continue;
            }
            fs_authorized = true;
            if (R_FAILED(send_text(link, "AUTH OK\n"))) return;
        } else if (!strcmp(cmd, "FMAP")) {
            u64 address = 0;
            const char *at = next_token(&save);
            if (!fs_authorized || !decimal(at, &address) ||
                address >= RESEARCH_FS_MAX_VA || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "fs-map"))) return;
                continue;
            }
            ResearchFsRegion region = {0};
            Result rc = ops->fs_query ? ops->fs_query(ctx, address, &region) :
                        RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) {
                if (R_FAILED(send_error(link, rc, "fs-map"))) return;
                continue;
            }
            char out[160];
            snprintf(out, sizeof out, "MAP %llu %llu %u %u %u\n",
                     (unsigned long long)region.address,
                     (unsigned long long)region.size,
                     region.type, region.permission, region.attribute);
            if (R_FAILED(send_text(link, out))) return;
        } else if (!strcmp(cmd, "FREAD") || !strcmp(cmd, "HREAD")) {
            const bool heap = !strcmp(cmd, "HREAD");
            u64 address = 0, length = 0;
            const char *at = next_token(&save), *count = next_token(&save);
            if (!fs_authorized || !decimal(at, &address) ||
                !decimal(count, &length) || !no_more(&save) || !length ||
                length > RESEARCH_FS_READ_MAX ||
                address >= RESEARCH_FS_MAX_VA ||
                length > RESEARCH_FS_MAX_VA - address ||
                fs_bytes_sent > RESEARCH_FS_SESSION_MAX - length) {
                if (R_FAILED(send_error(link, RESEARCH_RC_FS_CAP, "fs-range"))) return;
                continue;
            }
            Result rc = heap ?
                (ops->fs_heap_read ? ops->fs_heap_read(ctx, address, chunk,
                    (size_t)length) : RESEARCH_RC_FS_CAP) :
                (ops->fs_read ? ops->fs_read(ctx, address, chunk,
                    (size_t)length) : RESEARCH_RC_FS_CAP);
            if (R_FAILED(rc)) {
                if (R_FAILED(send_error(link, rc, heap ? "fs-heap" : "fs-read"))) return;
                continue;
            }
            Sha256Context sha;
            sha256ContextCreate(&sha);
            sha256ContextUpdate(&sha, chunk, (size_t)length);
            u8 hash[32]; char hex[65], out[96];
            sha256ContextGetHash(&sha, hash);
            nbe_fmt_hex32(hash, hex);
            snprintf(out, sizeof out, "OK %llu %llu\n",
                     (unsigned long long)address, (unsigned long long)length);
            if (R_FAILED(send_text(link, out)) ||
                R_FAILED(link->send_all(link->user, chunk, (size_t)length))) return;
            fs_bytes_sent += length;
            snprintf(out, sizeof out, "SHA256 %s\n", hex);
            if (R_FAILED(send_text(link, out))) return;
        } else if (!strcmp(cmd, "NEXTLOAD")) {
            const char *digest = next_token(&save);
            if (!fs_authorized || !sha256_hex(digest) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "nextload"))) return;
                continue;
            }
            Result rc = ops->nextload ? ops->nextload(ctx, digest) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) {
                if (R_FAILED(send_error(link, rc, "nextload"))) return;
                continue;
            }
            if (R_FAILED(send_text(link, "NEXTLOAD READY\n"))) return;
        } else if (!strcmp(cmd, "PROBES") && no_more(&save)) {
            if (R_FAILED(send_text(link, "PROBES DID DIDW DIDPOKE DIDPROG DIDREAD DIDPROGREAD DIDPULL ROPATCH RUNPATCH ROP4 ROP16 RUN16 FSQ FSDATA ARMRETAIN DISARM STUBS STUBSTATE ARMINTERPOSE INTERPOSESTATE DISARMINTERPOSE NCMMETA NCMDATA NCMSTOR NCMREAD SAVES SFILES SFILES2 SFILES3 MOUNTM2 WRITE-S CREATE-S DELETE-S STAGE0 PORTAL USB USBCHAIN POISON POISONF IPC IPCB RAWIPC READ-S HASH-S FFILES READ-F HASH-F DFILES READ-D HASH-D SVC SETS PLV CAL CALX SPLX OVR HEN HSVC PMD PMI PMA RMI APROC AMAP AREAD ACLOSE LPI LPIN LPUNPIN LPC LPCLOSE\nEND\n"))) return;
        } else if (!strcmp(cmd, "SVC")) {
            const char *name = next_token(&save);
            if (!fs_authorized || !service_name_ok(name) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "svc"))) return;
                continue;
            }
            Result rc = ops->svc_open ? ops->svc_open(ctx, link, name) : RESEARCH_RC_FS_CAP;  // ONE name
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "svc"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "SAVES")) {
            const char *sp = next_token(&save); u64 space = 0;
            if (!fs_authorized || !decimal(sp, &space) || space > 101 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "saves"))) return;
                continue;
            }
            Result rc = ops->saves ? ops->saves(ctx, link, (u32)space) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "saves"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "SFILES2")) {
            // Same selector as SFILES, opened through the other FS mount entry point (its other slot).
            ResearchRequest req;
            if (!fs_authorized || !parse_save(&save, &req)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "sfiles2"))) return;
                continue;
            }
            Result rc = ops->list_save2 ? ops->list_save2(ctx, &req, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "sfiles2"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "SFILES3")) {
            // Same selector as SFILES, opened through the other FS mount entry point (its other slot).
            ResearchRequest req;
            if (!fs_authorized || !parse_save(&save, &req)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "sfiles3"))) return;
                continue;
            }
            Result rc = ops->list_save3 ? ops->list_save3(ctx, &req, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "sfiles3"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "MOUNTM2") && no_more(&save)) {
            // p57: the mode-2 discriminator. Mount 0x8000000000000240 through the BySystemSaveDataId entry
            // with a literal attribute, print its raw result, list the root, close. Read-only.
            if (!fs_authorized) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "mountm2"))) return;
                continue;
            }
            Result rc = ops->mount_m2 ? ops->mount_m2(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "mountm2"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "USBCHAIN")) {
            // "USBCHAIN <selector> <iface> <size>" — root cmd0 -> client cmd2 -> iface cmd11, hex-returned. READ-ONLY.
            const char *s_s = next_token(&save), *i_s = next_token(&save), *z_s = next_token(&save);
            u64 sel = 0, iface = 0, size = 0;
            if (!fs_authorized || !s_s || !i_s || !z_s || !decimal(s_s, &sel) || sel > 0xFFFF ||
                !decimal(i_s, &iface) || iface > 0xFF || !decimal(z_s, &size) || size == 0 || size > 0x8000 ||
                !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "usbchain"))) return;
            } else {
                Result rc = ops->usbchain ? ops->usbchain(ctx, link, (u32)sel, (u32)iface, (u32)size) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "usbchain"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "USB")) {
            // "USB <cmd-id> <interface> <size>" — p48: one usb:hs command with an OUT buffer of <size> bytes,
            // returned as hex lines. GetConfigDescriptor is command 9. READ-ONLY: nothing is written to any save.
            const char *c_s = next_token(&save), *i_s = next_token(&save), *z_s = next_token(&save),
                       *m_s = next_token(&save), *n_s = next_token(&save), *o_s = next_token(&save), *t_s = next_token(&save);
            u64 cid = 0, iface = 0, size = 0, mode = 0, insize = 4, outsize = 4, trans = 0;
            if (!fs_authorized || !c_s || !i_s || !z_s || !decimal(c_s, &cid) || cid > 0xFFFF ||
                !decimal(i_s, &iface) || iface > 0xFF || !decimal(z_s, &size) || size > 0x8000 ||
                (m_s && !decimal(m_s, &mode)) || mode > 4 ||
                (n_s && !decimal(n_s, &insize)) || insize > 8 ||
                (o_s && !decimal(o_s, &outsize)) || outsize > 0x40 ||
                (t_s && !decimal(t_s, &trans)) || trans > 2 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "usb"))) return;
            } else {
                Result rc = ops->usbcfg ? ops->usbcfg(ctx, link, (u32)cid, (u32)iface, (u32)size, (u32)mode, (u32)insize, (u32)outsize, (u32)trans) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "usb"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "PORTAL")) {
            // "PORTAL <state 0..3>" — p47 one-mount write of the saved ns state byte at /entry+0x10, plus the
            // record-A gate fix. Run it as the FIRST command after a launch (the save's registry node is
            // unlinked later in the boot). One mount, read back inside it, commit after close.
            const char *st_s = next_token(&save);
            u64 st = 0;
            if (!fs_authorized || !st_s || !decimal(st_s, &st) || st > 3 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "portal"))) return;
            } else {
                Result rc = ops->portal ? ops->portal(ctx, link, (u32)st) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "portal"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "RAWIPC")) {
            // "RAWIPC <name> <cmd> <in-hex|-> <in-size> <out-size> <buf-size>": p53. A RAW (non-domain) session and
            // one CMIF dispatch, with the Out|MapAlias buffer hex-dumped. smGetService domain-converts, which puts
            // the domain token in the command word and makes a CMIF-only server answer its bad-command code.
            const char *name_s = next_token(&save), *cmd_s = next_token(&save), *hex_s = next_token(&save),
                       *isz = next_token(&save), *osz = next_token(&save), *bsz = next_token(&save);
            u64 cmd_id = 0, in_size = 0, out_size = 0, buf_size = 0;
            u8 in[0xC0]; size_t hlen = 0;
            bool ok = fs_authorized && name_s && cmd_s && hex_s && isz && osz && bsz &&
                      strlen(name_s) >= 1 && strlen(name_s) <= 8 &&
                      decimal(cmd_s, &cmd_id) && cmd_id <= 0xFFFF &&
                      decimal(isz, &in_size) && in_size <= sizeof in &&
                      decimal(osz, &out_size) && out_size <= 0x40 &&
                      decimal(bsz, &buf_size) && buf_size <= 0x2000 && no_more(&save);
            if (ok) {
                if (!strcmp(hex_s, "-")) ok = (in_size == 0);
                else ok = hex_bytes(hex_s, in, sizeof in, &hlen) && hlen == in_size;
            }
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "rawipc"))) return; }
            else {
                Result rc = ops->rawipc ? ops->rawipc(ctx, link, name_s, (u32)cmd_id, (u32)in_size, in,
                                                      (u32)out_size, buf_size) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "rawipc"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "IPCB")) {
            // "IPCB <name> <cmd> <in-size> <out-size> <transport 0=cmif 1=tipc> <dir i|o> <in-hex|-> <buf-hex|->"
            // p44: one hipc buffer with an explicit direction. A path or struct a command needs goes in buf-hex.
            const char *name_s = next_token(&save), *cmd_s = next_token(&save), *in_sz = next_token(&save),
                       *out_sz = next_token(&save), *tr_s = next_token(&save), *dir_s = next_token(&save),
                       *hex_s = next_token(&save), *buf_s = next_token(&save);
            u64 cmd_id = 0, in_size = 0, out_size = 0, transport = 0;
            u8 indent[0xC0], buf[0x1000]; size_t hlen = 0, blen = 0;  // 4 KiB: the handler thread stack is 0x10000
            bool ok = fs_authorized && name_s && cmd_s && in_sz && out_sz && tr_s && dir_s && hex_s && buf_s &&
                      strlen(name_s) >= 1 && strlen(name_s) <= 8 &&
                      decimal(cmd_s, &cmd_id) && cmd_id <= 0xFFFF &&
                      decimal(in_sz, &in_size) && in_size <= sizeof indent &&
                      decimal(out_sz, &out_size) && out_size <= 0x1000 &&
                      decimal(tr_s, &transport) && transport <= 1 &&
                      (dir_s[0] == 'i' || dir_s[0] == 'o') && dir_s[1] == 0 && no_more(&save);
            if (ok) {
                if (!strcmp(hex_s, "-")) ok = (in_size == 0);
                else ok = hex_bytes(hex_s, indent, sizeof indent, &hlen) && hlen == in_size;
            }
            if (ok && strcmp(buf_s, "-")) ok = hex_bytes(buf_s, buf, sizeof buf, &blen) && blen > 0;
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "ipcb"))) return; }
            else {
                Result rc = ops->ipcb ? ops->ipcb(ctx, link, name_s, (u32)cmd_id, (u32)in_size, indent,
                                                  (u32)out_size, (u32)transport, (u32)dir_s[0], buf,
                                                  (u32)blen) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ipcb"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "IPC")) {
            // "IPC <name> <cmd-id> <in-size> <out-size> <in-hex|-> [buf-size]" — p43 raw CMIF dispatch to one
            // service name that has already answered. The name is 1..8 chars (SM's limit); in-hex must be
            // exactly in-size bytes, or "-" for none. buf-size adds one hipc OUT buffer prefilled with 0xCC.
            const char *name_s = next_token(&save), *cmd_s = next_token(&save), *in_sz = next_token(&save),
                       *out_sz = next_token(&save), *hex_s = next_token(&save), *buf_s = next_token(&save);
            u64 cmd_id = 0, in_size = 0, out_size = 0, buf_size = 0;
            u8 indent[0xC0]; size_t hlen = 0;
            bool ok = fs_authorized && name_s && cmd_s && in_sz && out_sz && hex_s &&
                      strlen(name_s) >= 1 && strlen(name_s) <= 8 &&
                      decimal(cmd_s, &cmd_id) && cmd_id <= 0xFFFF &&
                      decimal(in_sz, &in_size) && in_size <= sizeof indent &&
                      decimal(out_sz, &out_size) && out_size <= 0x1000 &&
                      (!buf_s || (decimal(buf_s, &buf_size) && buf_size <= 0x200000)) && no_more(&save);
            if (ok) {
                if (!strcmp(hex_s, "-")) ok = (in_size == 0);
                else ok = hex_bytes(hex_s, indent, sizeof indent, &hlen) && hlen == in_size;
            }
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "ipc"))) return; }
            else {
                Result rc = ops->ipc ? ops->ipc(ctx, link, name_s, (u32)cmd_id, (u32)in_size, indent,
                                                (u32)out_size, buf_size) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ipc"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "POISONF")) {
            // "POISONF <id16> <dest-path> <sdmc-src-path> [newsize]" — p42: write a WHOLE SD file into a save
            // in one mount (the payload can exceed one wire request). Both paths are validated: absolute, no
            // ':' or '..' in the save path; the source must be sdmc:/ and free of "..".
            const char *id_s = next_token(&save), *dest_s = next_token(&save), *src_s = next_token(&save),
                       *size_s = next_token(&save);
            u64 id = 0, newsize = 0;
            bool ok = fs_authorized && id_s && dest_s && src_s && title_hex(id_s, &id) &&
                      dest_s[0] == '/' && !strstr(dest_s, "..") && !strchr(dest_s, ':') &&
                      strlen(dest_s) < FS_MAX_PATH && !strncmp(src_s, "sdmc:/", 6) && !strstr(src_s, "..") &&
                      strlen(src_s) < FS_MAX_PATH && (!size_s || decimal(size_s, &newsize)) && no_more(&save);
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "poisonf"))) return; }
            else {
                Result rc = ops->poisonf ? ops->poisonf(ctx, link, id, dest_s, src_s, newsize) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "poisonf"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "POISON")) {
            // "POISON <id16> <path> <offset> <hex bytes> [newsize]" — p41 one-shot in-place patch in ANY save,
            // in ONE mount (see poison in research_switch.c). The path is a plain absolute save path; ':' and
            // '..' are refused so the patch cannot leave the mounted save. At most 0x200 bytes per request.
            const char *id_s = next_token(&save), *path_s = next_token(&save), *off_s = next_token(&save),
                       *hex_s = next_token(&save), *size_s = next_token(&save);
            u64 id = 0, offset = 0, newsize = 0;
            u8 payload[0x200]; size_t plen = 0;
            bool ok = fs_authorized && id_s && path_s && off_s && hex_s && title_hex(id_s, &id) &&
                      path_s[0] == '/' && !strstr(path_s, "..") && !strchr(path_s, ':') &&
                      strlen(path_s) < FS_MAX_PATH && decimal(off_s, &offset) &&
                      hex_bytes(hex_s, payload, sizeof payload, &plen) && plen > 0 &&
                      (!size_s || decimal(size_s, &newsize)) && no_more(&save);
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "poison"))) return; }
            else {
                Result rc = ops->poison ? ops->poison(ctx, link, id, path_s, offset, payload,
                                                      (u32)plen, newsize) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "poison"))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
            }
        } else if (!strcmp(cmd, "STAGE0") && no_more(&save)) {
            // "STAGE0": the p37 one-shot boot write (see stage0 in research_switch.c). Safe to repeat: the
            // write is 8 zero bytes and the precondition checks refuse a record whose shape does not match.
            Result rc = ops->stage0 ? ops->stage0(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "stage0"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "WRITE-S")) {
            // "WRITE-S S <id16> <space> <type> <path> <offset> <hex bytes>" — at most 0x200 bytes per
            // request so the line stays inside the transport cap; a commit follows each write.
            ResearchRequest req; u8 payload[0x200]; size_t plen = 0; u64 offset = 0;
            bool ok = fs_authorized && parse_save_target(&save, &req);
            const char *off_s = ok ? next_token(&save) : NULL;
            const char *hex_s = ok ? next_token(&save) : NULL;
            if (ok) ok = off_s && hex_s && decimal(off_s, &offset) && no_more(&save) &&
                         hex_bytes(hex_s, payload, sizeof payload, &plen) && plen != 0;
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "write-s"))) return;
                continue;
            }
            u8 stage = 0xff;
            Result rc = ops->save_write ? ops->save_write(ctx, &req, offset, payload, plen, &stage) :
                        RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) {
                char why[24];
                snprintf(why, sizeof why, "write-s@%02x", stage);
                if (R_FAILED(send_error(link, rc, why))) return;
            }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "CREATE-S")) {
            // "CREATE-S S <id16> <space> <type> <path> <size>"
            ResearchRequest req; u64 size = 0;
            bool ok = fs_authorized && parse_save_target(&save, &req);
            const char *size_s = ok ? next_token(&save) : NULL;
            if (ok) ok = size_s && decimal(size_s, &size) && no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "create-s"))) return;
                continue;
            }
            Result rc = ops->save_create ? ops->save_create(ctx, &req, size) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "create-s"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DELETE-S")) {
            // "DELETE-S S <id16> <space> <type> <path>"
            ResearchRequest req;
            if (!fs_authorized || !parse_save_target(&save, &req) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "delete-s"))) return;
                continue;
            }
            Result rc = ops->save_delete ? ops->save_delete(ctx, &req) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "delete-s"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "SFILES")) {
            ResearchRequest req;
            if (!fs_authorized || !parse_save(&save, &req)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "sfiles"))) return;
                continue;
            }
            Result rc = ops->list_save ? ops->list_save(ctx, &req, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "sfiles"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DFILES")) {
            // "DFILES D <program id>": the data filesystem's root listing.
            ResearchRequest req;
            const char *kind = next_token(&save);
            if (!fs_authorized || !kind || strcmp(kind, "D") || !parse_data(&save, &req) ||
                strcmp(req.path, "/") || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "dfiles"))) return;
                continue;
            }
            Result rc = ops->list_save ? ops->list_save(ctx, &req, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "dfiles"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DID")) {
            // "DID <content id hex16> <storage> [cap]": one data-id storage, read-only.
            const char *id_s = next_token(&save);
            const char *st_s = next_token(&save);
            u64 data_id = 0, storage = 0, cap = 0x10000;
            bool ok = fs_authorized && id_s && st_s && title_hex(id_s, &data_id) &&
                      decimal(st_s, &storage) && storage <= 6;
            const char *cap_s = ok ? next_token(&save) : NULL;
            if (ok && cap_s) ok = decimal(cap_s, &cap);
            if (ok) ok = no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "did"))) return;
                continue;
            }
            Result rc = ops->dataid ? ops->dataid(ctx, link, data_id, (u32)storage, cap) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "did"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DIDPULL")) {
            // "DIDPULL <content id hex16> <storage> [cap]": the whole storage, one binary reply.
            const char *id_s = next_token(&save);
            const char *st_s = next_token(&save);
            u64 data_id = 0, storage = 0, cap = 0;
            bool ok = fs_authorized && id_s && st_s && title_hex(id_s, &data_id) &&
                      decimal(st_s, &storage) && storage <= 6;
            const char *cap_s = ok ? next_token(&save) : NULL;
            if (ok && cap_s) ok = decimal(cap_s, &cap);
            if (ok) ok = no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "didpull"))) return;
                continue;
            }
            Result rc = ops->did_pull ? ops->did_pull(ctx, link, data_id, (u32)storage, cap) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "didpull"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DIDW")) {
            // "DIDW <content id hex16> <storage> <offset> [len]": read, write the same bytes back, verify.
            const char *id_s = next_token(&save), *st_s = next_token(&save), *off_s = next_token(&save);
            u64 data_id = 0, storage = 0, offset = 0, len = 64;
            bool ok = fs_authorized && id_s && st_s && off_s && title_hex(id_s, &data_id) &&
                      decimal(st_s, &storage) && storage <= 6 && decimal(off_s, &offset);
            const char *len_s = ok ? next_token(&save) : NULL;
            if (ok && len_s) ok = decimal(len_s, &len);
            if (ok) ok = no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "didw"))) return;
                continue;
            }
            Result rc = ops->did_write ? ops->did_write(ctx, link, data_id, (u32)storage, offset, len) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "didw"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DIDPOKE")) {
            // "DIDPOKE <content id hex16> <storage> <offset> <hex bytes>": write CHOSEN bytes, verified.
            const char *id_s = next_token(&save), *st_s = next_token(&save), *off_s = next_token(&save);
            const char *hex_s = next_token(&save);
            u64 data_id = 0, storage = 0, offset = 0;
            u8 *bytes = malloc(RESEARCH_DID_POKE_MAX);
            size_t nbytes = 0;
            bool ok = fs_authorized && bytes && id_s && st_s && off_s && hex_s &&
                      title_hex(id_s, &data_id) && decimal(st_s, &storage) && storage <= 6 &&
                      decimal(off_s, &offset) && hex_bytes(hex_s, bytes, RESEARCH_DID_POKE_MAX, &nbytes) &&
                      nbytes >= 1;
            if (ok) ok = no_more(&save);
            if (!ok) {
                free(bytes);
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "didpoke"))) return;
                continue;
            }
            Result rc = ops->did_poke ? ops->did_poke(ctx, link, data_id, (u32)storage, offset,
                                                     bytes, nbytes) : RESEARCH_RC_FS_CAP;
            free(bytes);   // the backend copied the bytes before it started its worker
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "didpoke"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DIDPROG")) {
            // "DIDPROG <program id hex16> <offset> <hex bytes>": write CHOSEN bytes through the program-id
            // open, then prove them on a second handle (see did_prog).
            const char *id_s = next_token(&save), *off_s = next_token(&save);
            const char *hex_s = next_token(&save);
            u64 program_id = 0, offset = 0;
            u8 *bytes = malloc(RESEARCH_DID_POKE_MAX);
            size_t nbytes = 0;
            bool ok = fs_authorized && bytes && id_s && off_s && hex_s &&
                      title_hex(id_s, &program_id) && decimal(off_s, &offset) &&
                      hex_bytes(hex_s, bytes, RESEARCH_DID_POKE_MAX, &nbytes) && nbytes >= 1;
            if (ok) ok = no_more(&save);
            if (!ok) {
                free(bytes);
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "didprog"))) return;
                continue;
            }
            Result rc = ops->did_prog ? ops->did_prog(ctx, link, program_id, offset, bytes, nbytes)
                                      : RESEARCH_RC_FS_CAP;
            free(bytes);   // the backend copied the bytes before it started its worker
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "didprog"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DIDPROGREAD")) {
            // "DIDPROGREAD <program id hex16> <offset> <len>": read-only hex dump through the program-id open.
            const char *id_s = next_token(&save), *off_s = next_token(&save);
            const char *len_s = next_token(&save);
            u64 program_id = 0, offset = 0, len = 0;
            bool ok = fs_authorized && id_s && off_s && len_s && title_hex(id_s, &program_id) &&
                      decimal(off_s, &offset) && decimal(len_s, &len) && len >= 1 &&
                      len <= RESEARCH_DID_READ_MAX;
            if (ok) ok = no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "didprogread"))) return;
                continue;
            }
            Result rc = ops->did_prog_read ? ops->did_prog_read(ctx, link, program_id, offset, len)
                                           : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "didprogread"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DIDREAD")) {
            // "DIDREAD <content id hex16> <storage> <offset> <len>": read-only hex dump (at most 256 bytes).
            const char *id_s = next_token(&save), *st_s = next_token(&save);
            const char *off_s = next_token(&save), *len_s = next_token(&save);
            u64 data_id = 0, storage = 0, offset = 0, len = 0;
            bool ok = fs_authorized && id_s && st_s && off_s && len_s && title_hex(id_s, &data_id) &&
                      decimal(st_s, &storage) && storage <= 6 && decimal(off_s, &offset) &&
                      decimal(len_s, &len) && len >= 1 && len <= RESEARCH_DID_READ_MAX;
            if (ok) ok = no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "didread"))) return;
                continue;
            }
            Result rc = ops->did_read ? ops->did_read(ctx, link, data_id, (u32)storage, offset, len) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "didread"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "ROPATCH")) {
            const char *va_s = next_token(&save), *e_s = next_token(&save), *r_s = next_token(&save);
            u64 va = 0; u32 exp = 0, rep = 0;
            if (!fs_authorized || !va_s || !e_s || !r_s || !decimal(va_s, &va) ||
                !hex_word(e_s, &exp) || !hex_word(r_s, &rep) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ropatch"))) return;
                continue;
            }
            Result rc = ops->ro_patch ? ops->ro_patch(ctx, link, va, exp, rep) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ropatch"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "RUNPATCH")) {
            const char *sl_s = next_token(&save);
            u64 slot = 0;
            if (!fs_authorized || !sl_s || !decimal(sl_s, &slot) || slot > 7 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "runpatch"))) return;
                continue;
            }
            Result rc = ops->ro_unpatch ? ops->ro_unpatch(ctx, link, (u32)slot) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "runpatch"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "ROP4")) {
            // "ROP4 <va> <expected-word-8-hex> <replacement-word-8-hex>": instruction-sized patch owned
            // by the long-lived ro:dmnt session (flags 0), so it lives as long as this NRO does.
            const char *va_s = next_token(&save), *e_s = next_token(&save), *r_s = next_token(&save);
            u64 va = 0; u32 exp = 0, rep = 0;
            if (!fs_authorized || !va_s || !e_s || !r_s || !decimal(va_s, &va) ||
                !hex_word(e_s, &exp) || !hex_word(r_s, &rep) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "rop4"))) return;
                continue;
            }
            Result rc = ops->ro_patch4 ? ops->ro_patch4(ctx, link, va, exp, rep) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "rop4"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "ROP16")) {
            // "ROP16 <va> <expected-32-hex> <replacement-32-hex>": one 16-byte patch owned by the
            // long-lived ro:dmnt session, so it stays active while this NRO runs and dies with it.
            const char *va_s = next_token(&save), *e_s = next_token(&save), *r_s = next_token(&save);
            u64 va = 0; u8 exp[16], rep[16]; size_t el = 0, rl = 0;
            if (!fs_authorized || !va_s || !e_s || !r_s || !decimal(va_s, &va) ||
                !hex_bytes(e_s, exp, sizeof exp, &el) || el != sizeof exp ||
                !hex_bytes(r_s, rep, sizeof rep, &rl) || rl != sizeof rep || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "rop16"))) return;
                continue;
            }
            Result rc = ops->ro_patch16 ? ops->ro_patch16(ctx, link, va, exp, rep) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "rop16"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "RUN16")) {
            const char *sl_s = next_token(&save);
            u64 slot = 0;
            if (!fs_authorized || !sl_s || !decimal(sl_s, &slot) || slot > 63 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "run16"))) return;
                continue;
            }
            Result rc = ops->ro_remove16 ? ops->ro_remove16(ctx, link, (u32)slot) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "run16"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "FSQ")) {
            const char *va_s = next_token(&save);
            u64 va = 0;
            if (!fs_authorized || !va_s || !decimal(va_s, &va) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "fsq"))) return;
                continue;
            }
            Result rc = ops->ro_query ? ops->ro_query(ctx, link, va) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "fsq"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "FSDATA")) {
            const char *va_s = next_token(&save), *e_s = next_token(&save), *r_s = next_token(&save);
            u64 va = 0, exp = 0, rep = 0;
            if (!fs_authorized || !va_s || !e_s || !r_s || !decimal(va_s, &va) ||
                !title_hex(e_s, &exp) || !title_hex(r_s, &rep) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "fsdata"))) return;
                continue;
            }
            Result rc = ops->ro_data ? ops->ro_data(ctx, link, va, exp, rep) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "fsdata"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "ARMRETAIN")) {
            // "ARMRETAIN <target-pid> <site-va-hex>": one RetainOnClose 16-byte canary prologue at the
            // site (bti c; movz/movk w0,#0xC0DE; ret). The pid must be the FS process this NRO holds.
            const char *pid_s = next_token(&save), *va_s = next_token(&save);
            u64 pid = 0, va = 0;
            if (!fs_authorized || !pid_s || !va_s || !decimal(pid_s, &pid) || pid == 0 ||
                !va_hex(va_s, &va) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "armretain"))) return;
                continue;
            }
            Result rc = ops->retain_arm ? ops->retain_arm(ctx, link, pid, va) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "armretain"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DISARM")) {
            // "DISARM <site-va-hex>": restore the stored pre-image over our prologue, verified by readback.
            const char *va_s = next_token(&save);
            u64 va = 0;
            if (!fs_authorized || !va_s || !va_hex(va_s, &va) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "disarm"))) return;
                continue;
            }
            Result rc = ops->retain_disarm ? ops->retain_disarm(ctx, link, va) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "disarm"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "STUBS")) {
            // "STUBS <name-hex>": install the interposing stub in the RX tail page and its state block.
            const char *name_s = next_token(&save);
            u64 name = 0;
            if (!fs_authorized || !name_s || !va_hex(name_s, &name) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "stubs"))) return;
                continue;
            }
            Result rc = ops->stub_install ? ops->stub_install(ctx, link, name) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "stubs"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "STUBSTATE") && no_more(&save)) {
            // "STUBSTATE": the p62 state block (armed, hit counter, last args) plus the stub readback.
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "stubstate"))) return;
                continue; }
            Result rc = ops->stub_state ? ops->stub_state(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "stubstate"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "ARMINTERPOSE")) {
            // "ARMINTERPOSE <title-program-id-hex16> <site-module-offset-hex>
            //               [passthrough|substitute:<reg>:<value>]": one retained relative B at the chosen
            // CodeStatic site (a module-relative offset, added to the live FS base at arm time) to the
            // recorder stub. p67: the optional third token selects the stub body (pass-through, or one
            // argument rewritten). `marker` is still refused at every site. The token is parsed and
            // refused by the backend, which alone knows what it changed.
            const char *t_s = next_token(&save), *o_s = next_token(&save), *m_s = next_token(&save);
            u64 title = 0, siteoff = 0;
            if (!fs_authorized || !t_s || !o_s || !title_hex(t_s, &title) || !va_hex(o_s, &siteoff) ||
                !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "arminterpose"))) return;
                continue;
            }
            Result rc = ops->interpose_arm ? ops->interpose_arm(ctx, link, title, siteoff, m_s)
                                           : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "arminterpose"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "INTERPOSESTATE") && no_more(&save)) {
            // "INTERPOSESTATE": mode, hits, title, last path, branch word and the live readbacks.
            if (!fs_authorized) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "interposestate"))) return;
                continue;
            }
            Result rc = ops->interpose_state ? ops->interpose_state(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "interposestate"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "DISARMINTERPOSE") && no_more(&save)) {
            // "DISARMINTERPOSE": restore the pre-image over the branch, by whichever RO path works.
            if (!fs_authorized) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "disarminterpose"))) return;
                continue;
            }
            Result rc = ops->interpose_disarm ? ops->interpose_disarm(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "disarminterpose"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "NCMMETA") && no_more(&save)) {
            // Installed content metadata on the built-in system storage (read-only).
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ncmmeta"))) return;
                continue; }
            Result rc = ops->ncm_meta ? ops->ncm_meta(ctx, link, 3) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ncmmeta"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "NCMDATA") && no_more(&save)) {
            // Installed content metadata on the built-in user storage (read-only).
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ncmdata"))) return;
                continue; }
            Result rc = ops->ncm_meta ? ops->ncm_meta(ctx, link, 4) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ncmdata"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "NCMSTOR") && no_more(&save)) {
            // Content ids and sizes on the built-in system storage (read-only).
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ncmstor"))) return;
                continue; }
            Result rc = ops->ncm_stor ? ops->ncm_stor(ctx, link, 3) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ncmstor"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "NCMREAD")) {
            // "NCMREAD <content id hex32> [len]": one content file, read-only binary reply.
            const char *id_s = next_token(&save);
            u8 id[16]; size_t id_len = 0;
            u64 cap = 0;
            bool ok = fs_authorized && id_s && hex_bytes(id_s, id, sizeof id, &id_len) &&
                      id_len == sizeof id;
            const char *cap_s = ok ? next_token(&save) : NULL;
            if (ok && cap_s) ok = decimal(cap_s, &cap);
            if (ok) ok = no_more(&save);
            if (!ok) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ncmread"))) return;
                continue;
            }
            Result rc = ops->ncm_read ? ops->ncm_read(ctx, link, id, cap) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ncmread"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "FFILES")) {
            // "FFILES F bis <id>": the partition through this process's OWN FS session.
            ResearchRequest req;
            const char *kind = next_token(&save);
            if (!fs_authorized || !kind || strcmp(kind, "F") || !parse_own_bis(&save, &req) ||
                strcmp(req.path, "/") || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ffiles"))) return;
                continue;
            }
            Result rc = ops->list_save ? ops->list_save(ctx, &req, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ffiles"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "SETS") && no_more(&save)) {
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "sets"))) return;
                continue; }
            Result rc = ops->sets ? ops->sets(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "sets"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "PLV") && no_more(&save)) {
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "plv"))) return;
                continue; }
            Result rc = ops->plv ? ops->plv(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "plv"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "CAL")) {
            const char *ix = next_token(&save); u64 index = 0;
            if (!fs_authorized || !decimal(ix, &index) || index > 31 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "cal"))) return;
                continue;
            }
            Result rc = ops->cal ? ops->cal(ctx, link, (u32)index) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "cal"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "CALX")) {
            const char *c = next_token(&save), *l = next_token(&save), *m = next_token(&save);
            u64 cmd_id = 0, length = 0, mode = 0;
            if (!fs_authorized || !decimal(c, &cmd_id) || !decimal(l, &length) || !decimal(m, &mode) ||
                cmd_id > 0x77 || length > 0x4000 || mode > 3 || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "calx"))) return;
                continue;
            }
            Result rc = ops->calx ? ops->calx(ctx, link, (u32)cmd_id, (u32)length, (u32)mode) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "calx"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "OVR") && no_more(&save)) {
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "ovr"))) return;
                continue; }
            Result rc = ops->ovr ? ops->ovr(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "ovr"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "HEN") && no_more(&save)) {
            if (!fs_authorized) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "hen"))) return;
                continue; }
            Result rc = ops->hen_info ? ops->hen_info(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "hen"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "HSVC")) {
            const char *name = next_token(&save);
            u64 transport = SVC_TRANSPORT_CMIF;
            if (!fs_authorized || !service_name_ok(name) || !transport_opt(&save, &transport) || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "hsvc"))) return;
                continue;
            }
            // ONE name, ONE request form: HEN's SM-proxy session (FS's identity). p16 removed OSVC, the
            // own-identity twin: its raw session was never initialised, so every name answered 0x415.
            Result rc = ops->hen_svc ? ops->hen_svc(ctx, link, name, (u8)transport) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "hsvc"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "SPLX")) {
            const char *w = next_token(&save), *c = next_token(&save), *ih = next_token(&save), *ol = next_token(&save);
            const char *ib = next_token(&save), *ob = next_token(&save);
            const char *im = next_token(&save), *om = next_token(&save), *fl = next_token(&save);
            u8 raw[SPL_RAW_MAX], buf[SPL_INBUF_MAX];
            u64 which = 0, cmd_id = 0, out_len = 0, out_buf_len = 0, in_mode = 0, out_mode = 0, flags = 0;
            size_t raw_len = 0, buf_len = 0;
            // SPLX <which> <cmd> <raw-hex|-> <raw-out-len> [<inbuf-hex|-> <outbuf-len> [<in-mode> <out-mode>
            // [<flags>]]] (flags: 1 PID, 2 copy of own process handle, 4 handle outputs, 8 HEN's SM session,
            // 16 open the session with the TIPC request form).
            // The backend refuses the call unless the service was opened successfully by SVC in this process.
            bool ok = fs_authorized && decimal(w, &which) && decimal(c, &cmd_id) && decimal(ol, &out_len) &&
                      which < SPL_SERVICES && cmd_id <= 0xFFFF && out_len <= SPL_RAW_OUT_MAX &&
                      (!strcmp(ih, "-") || hex_bytes(ih, raw, sizeof raw, &raw_len));
            if (ok && ib) {
                ok = (!strcmp(ib, "-") || hex_bytes(ib, buf, sizeof buf, &buf_len)) &&
                     decimal(ob, &out_buf_len) && out_buf_len <= SPL_BUF_MAX;
                if (ok && im)
                    ok = decimal(im, &in_mode) && decimal(om, &out_mode) && in_mode < SPL_IN_MODES && out_mode < SPL_OUT_MODES;
                if (ok && fl)
                    ok = decimal(fl, &flags) && flags <= SPL_FLAG_MAX;
            }
            // The three HEN-identity-only names never travel on this process's own session; ldr:pm (p17) does.
            if (ok && which >= SPL_OWN_NAMES && which != SPL_LDR_PM && !(flags & SPL_FLAG_HEN_SM)) ok = false;
            if (!ok || !no_more(&save)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, "splx"))) return;
                continue;
            }
            const SplRequest request = {
                .which = (size_t)which, .cmd = (u32)cmd_id,
                .in = raw, .in_len = raw_len, .out_len = (size_t)out_len,
                .in_buf = ib && strcmp(ib, "-") ? buf : NULL, .in_buf_len = buf_len, .in_mode = (u8)in_mode,
                .out_buf_len = (size_t)out_buf_len, .out_mode = (u8)out_mode, .flags = (u8)flags,
            };
            Result rc = ops->splx ? ops->splx(ctx, link, &request) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "splx"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "PMD") || !strcmp(cmd, "PMI") || !strcmp(cmd, "PMA") || !strcmp(cmd, "RMI") ||
                   !strcmp(cmd, "APROC")) {
            // "PMD <title16>" title -> pid; "PMI <pid>" pid -> title; "PMA" the application's pid; "RMI <pid>" a
            // pid's modules; "APROC <pid>" RO's handle for that process. One query per line.
            const u32 op = !strcmp(cmd, "PMD") ? 0 : !strcmp(cmd, "PMI") ? 1 : 2;
            const bool by_title = !strcmp(cmd, "PMD");
            u64 id = 0;
            bool ok = fs_authorized;
            if (!strcmp(cmd, "PMA")) ok = ok && no_more(&save);
            else {
                const char *t = next_token(&save);
                ok = ok && t && no_more(&save) && (by_title ? title_hex(t, &id) : (decimal(t, &id) && id && id <= UINT32_MAX));
            }
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, cmd))) return; continue; }
            if (!strcmp(cmd, "RMI") || !strcmp(cmd, "APROC")) {
                Result rc = !strcmp(cmd, "RMI") ? (ops->ro_dmnt ? ops->ro_dmnt(ctx, link, id) : RESEARCH_RC_FS_CAP)
                                                : (ops->app_proc ? ops->app_proc(ctx, link, id) : RESEARCH_RC_FS_CAP);
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, cmd))) return; }
                else if (R_FAILED(send_text(link, "END\n"))) return;
                continue;
            }
            Result rc = ops->pm_dmnt ? ops->pm_dmnt(ctx, link, op, id) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, cmd))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "AMAP") || !strcmp(cmd, "AREAD")) {
            // The application's memory, on the handle APROC left: "AMAP <decimal address>" is FMAP's twin;
            // "AREAD <decimal address> <decimal length>" FREAD's (the backend admits readable code types only).
            u64 address = 0, length = 0;
            const bool read = !strcmp(cmd, "AREAD");
            const char *a = next_token(&save), *l = read ? next_token(&save) : NULL;
            bool ok = fs_authorized && decimal(a, &address) && address < RESEARCH_FS_MAX_VA && no_more(&save);
            if (read) ok = ok && decimal(l, &length) && length && length <= RESEARCH_FS_READ_MAX &&
                             length <= RESEARCH_FS_MAX_VA - address && fs_bytes_sent <= RESEARCH_FS_SESSION_MAX - length;
            if (!ok) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, cmd))) return; continue; }
            if (!read) {
                ResearchFsRegion region = {0};
                Result rc = ops->app_query ? ops->app_query(ctx, address, &region) : RESEARCH_RC_FS_CAP;
                if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "amap"))) return; continue; }
                char out[160];
                snprintf(out, sizeof out, "AMAP %llu %llu %u %u %u\n", (unsigned long long)region.address,
                         (unsigned long long)region.size, region.type, region.permission, region.attribute);
                if (R_FAILED(send_text(link, out))) return;
                continue;
            }
            Result rc = ops->app_read ? ops->app_read(ctx, address, chunk, (size_t)length) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "aread"))) return; continue; }
            Sha256Context sha;
            sha256ContextCreate(&sha);
            sha256ContextUpdate(&sha, chunk, (size_t)length);
            u8 digest[32]; char hex[65], out[96];
            sha256ContextGetHash(&sha, digest);
            nbe_fmt_hex32(digest, hex);
            snprintf(out, sizeof out, "OK %llu %llu\n", (unsigned long long)address, (unsigned long long)length);
            if (R_FAILED(send_text(link, out)) || R_FAILED(link->send_all(link->user, chunk, (size_t)length))) return;
            fs_bytes_sent += length;
            snprintf(out, sizeof out, "SHA256 %s\n", hex);
            if (R_FAILED(send_text(link, out))) return;
        } else if (!strcmp(cmd, "ACLOSE")) {
            if (!fs_authorized || !no_more(&save)) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, cmd))) return; continue; }
            Result rc = ops->app_close ? ops->app_close(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, cmd))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "LPI") || !strcmp(cmd, "LPIN") || !strcmp(cmd, "LPUNPIN") ||
                   !strcmp(cmd, "LPC") || !strcmp(cmd, "LPCLOSE")) {
            // ldr:pm on the Loader's own request shapes (the SDK's wrappers). "LPI|LPIN <title16> <storage 0..6>
            // [own|hen]"; "LPUNPIN [own|hen]"; "LPC <flags> [own|hen]" (refused by the backend unless armed);
            // "LPCLOSE". own = this process's identity, hen = HEN's proxy. The open is watchdogged like HSVC.
            const u32 op = !strcmp(cmd, "LPI") ? 0 : !strcmp(cmd, "LPIN") ? 1 : !strcmp(cmd, "LPUNPIN") ? 2 : !strcmp(cmd, "LPC") ? 3 : 4;
            const char *t = next_token(&save), *s = op <= 1 ? next_token(&save) : NULL;
            const char *m = op == 2 ? t : op == 3 || op <= 1 ? next_token(&save) : NULL;   // LPUNPIN's only token
            u64 a = 0, b = 0, own = 1;
            bool ok = fs_authorized;
            if (op <= 1) ok = ok && title_hex(t, &a) && decimal(s, &b) && b <= 6;
            else if (op == 3) ok = ok && decimal(t, &a) && a <= 0xFFFF;
            else if (op == 4) ok = ok && !t;
            if (m) {
                if (!strcmp(m, "own")) own = 1;
                else if (!strcmp(m, "hen")) own = 0;
                else ok = false;
            }
            if (!ok || !no_more(&save)) { if (R_FAILED(send_error(link, RESEARCH_RC_AUTH, cmd))) return; continue; }
            Result rc = ops->ldr_pm ? ops->ldr_pm(ctx, link, op, a, b, (u8)own) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, cmd))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "CAPS") && no_more(&save)) {
            if (R_FAILED(send_text(link,
                "CAP NAND_READ\nCAP SD_FTP_READ\nCAP CODEFS_READ\n"
                "CAP BCAT_READ\nCAP NS_STATE_READ\nCAP FS_MAP\n"
                "CAP FS_CODE_READ\nCAP FS_HEAP_READ\nCAP INSTANCE\nCAP DATA_FS_READ\n"
                "CAP APP_MEM_READ\nCAP PROCESS_QUERY\nCAP LDR_PM\n"
                "CAP FS_RETAIN_PATCH\nCAP FS_RETAIN_DISARM\nCAP FS_INTERPOSE_STUB\n"
                "CAP FS_INTERPOSE_CODEFS\nCAP FS_INTERPOSE_DISARM\n"
                "END\n"))) return;
        } else if (!strcmp(cmd, "INSTANCE") && no_more(&save)) {
            Result rc = ops->instance ? ops->instance(ctx, link) : RESEARCH_RC_FS_CAP;
            if (R_FAILED(rc) && R_FAILED(send_error(link, rc, "instance"))) return;
        } else if (!strcmp(cmd, "PING") && no_more(&save)) {
            if (R_FAILED(send_text(link, "PONG\n"))) return;
        } else if (!strcmp(cmd, "TARGETS") && no_more(&save)) {
            char out[64];
            for (size_t i = 0; i < sizeof title_ids / sizeof title_ids[0]; i++) {
                snprintf(out, sizeof out, "TARGET %016llx 3\n", title_ids[i]);
                if (R_FAILED(send_text(link, out))) return;
            }
            for (u32 storage = 2; storage <= 5; storage++) {
                if (storage == 3) continue;
                snprintf(out, sizeof out, "TARGET %016llx %u\n", BALATRO_ID, storage);
                if (R_FAILED(send_text(link, out))) return;
            }
            if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "CFILES")) {
            u64 title; u32 storage;
            if (!parse_target(&save, &title, &storage)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_ALLOW, "target"))) return;
                continue;
            }
            Result rc = ops->list_codefs(ctx, title, storage, link);
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "list"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "BFILES") && no_more(&save)) {
            Result rc = ops->list_bcat(ctx, link);
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "list"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "STATE") && no_more(&save)) {
            Result rc = ops->state(ctx, link);
            if (R_FAILED(rc)) { if (R_FAILED(send_error(link, rc, "state"))) return; }
            else if (R_FAILED(send_text(link, "END\n"))) return;
        } else if (!strcmp(cmd, "READ") || !strcmp(cmd, "HASH")) {
            ResearchRequest req; u64 start, length;
            if (!parse_range(&save, &req, &start, &length)) {
                if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "parse"))) return;
                continue;
            }
            if (!range_serve(link, ops, ctx, &req, start, length, !strcmp(cmd, "READ"))) return;
        } else if (R_FAILED(send_error(link, RESEARCH_RC_PARSE, "parse"))) return;
    }
}
