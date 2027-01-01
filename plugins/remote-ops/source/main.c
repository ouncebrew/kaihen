// SPDX-License-Identifier: MIT
// Private, opt-in kaiHEN plugin. SD reads and new-file staging only.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <switch.h>
#include <kaihen/plugin.h>
#include "remote_ops_key_private.h"

u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x400000;
void __appInit(void) {}
void __appExit(void) {}

// Instance port. More than one instance can run at the same time, so each one
// needs its own port: 28902 (original), 28903 (stage0 sibling), 28904 (BIS/staging).
// The hardcoded value in the research tree was edited per build; here it is a
// build parameter instead: make PLUGIN_PORT=28903
#ifndef PLUGIN_PORT
#define PLUGIN_PORT 28902
#endif
#define LINE_CAP 512
#define CHUNK 65536
#define GET_MAX (1024 * 1024)
#define PUT_MAX (16 * 1024 * 1024)
#define HASH_MAX (512ULL * 1024 * 1024)
#define INBOX "/switch/ns2-remote-inbox/"
#define INBOX_DEVICE "sdmc:/switch/ns2-remote-inbox"

static unsigned char io_buffer[CHUNK] __attribute__((aligned(0x1000)));

static void hex_encode(const unsigned char *src, size_t n, char *dst) {
    const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        dst[2*i] = digits[src[i] >> 4];
        dst[2*i+1] = digits[src[i] & 15];
    }
    dst[2*n] = 0;
}

static void hash_bytes(const void *src, size_t n, unsigned char out[32]) {
    Sha256Context ctx;
    sha256ContextCreate(&ctx);
    sha256ContextUpdate(&ctx, src, n);
    sha256ContextGetHash(&ctx, out);
}

static void hmac_nonce(const unsigned char nonce[32], unsigned char out[32]) {
    unsigned char inner_pad[64], outer_pad[64], inner[32];
    memset(inner_pad, 0x36, sizeof inner_pad);
    memset(outer_pad, 0x5c, sizeof outer_pad);
    for (size_t i = 0; i < sizeof remote_ops_key; ++i) {
        inner_pad[i] ^= remote_ops_key[i];
        outer_pad[i] ^= remote_ops_key[i];
    }
    Sha256Context ctx;
    sha256ContextCreate(&ctx);
    sha256ContextUpdate(&ctx, inner_pad, sizeof inner_pad);
    sha256ContextUpdate(&ctx, nonce, 32);
    sha256ContextGetHash(&ctx, inner);
    sha256ContextCreate(&ctx);
    sha256ContextUpdate(&ctx, outer_pad, sizeof outer_pad);
    sha256ContextUpdate(&ctx, inner, sizeof inner);
    sha256ContextGetHash(&ctx, out);
    memset(inner, 0, sizeof inner);
    memset(inner_pad, 0, sizeof inner_pad);
    memset(outer_pad, 0, sizeof outer_pad);
}

static bool send_exact(int fd, const void *src, size_t n) {
    const unsigned char *p = src;
    while (n) {
        ssize_t sent = send(fd, p, n, 0);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return false;
        p += sent; n -= (size_t)sent;
    }
    return true;
}

static bool send_line(int fd, const char *line) {
    return send_exact(fd, line, strlen(line));
}

static bool read_exact(int fd, void *dst, size_t n) {
    unsigned char *p = dst;
    while (n) {
        ssize_t got = recv(fd, p, n, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        p += got; n -= (size_t)got;
    }
    return true;
}

static bool read_line(int fd, char out[LINE_CAP]) {
    size_t n = 0;
    for (;;) {
        unsigned char c;
        if (!read_exact(fd, &c, 1)) return false;
        if (c == '\n') { out[n] = 0; return true; }
        if (c == '\r') continue;
        if (c < 32 || c > 126 || n + 1 >= LINE_CAP) return false;
        out[n++] = (char)c;
    }
}

static bool decimal(const char *text, unsigned long long *value) {
    if (!text || !*text) return false;
    for (const char *p = text; *p; ++p) if (*p < '0' || *p > '9') return false;
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno || *end) return false;
    *value = parsed;
    return true;
}

static bool lower_hex64(const char *text) {
    if (!text || strlen(text) != 64) return false;
    for (size_t i = 0; i < 64; ++i)
        if (!((text[i] >= '0' && text[i] <= '9') ||
              (text[i] >= 'a' && text[i] <= 'f'))) return false;
    return true;
}

static bool valid_path(const char *path, bool inbox_only) {
    if (!path || path[0] != '/' || strlen(path) > 220) return false;
    if (inbox_only && strncmp(path, INBOX, sizeof INBOX - 1)) return false;
    const char *part = path + 1;
    if (!*part) return false;
    for (const char *p = part;; ++p) {
        if (*p == '/' || *p == 0) {
            size_t n = (size_t)(p - part);
            if (!n || (n == 1 && part[0] == '.') ||
                (n == 2 && part[0] == '.' && part[1] == '.')) return false;
            if (!*p) break;
            part = p + 1;
        } else if (!( (*p >= '0' && *p <= '9') ||
                      (*p >= 'A' && *p <= 'Z') ||
                      (*p >= 'a' && *p <= 'z') ||
                      *p == '-' || *p == '_' || *p == '.' )) return false;
    }
    if (inbox_only) {
        const char *name = path + sizeof INBOX - 1;
        if (!*name || strchr(name, '/') || !strcmp(name, "audit.log") ||
            strstr(name, ".partial")) return false;
    }
    return true;
}

static bool device_path(const char *path, char out[256]) {
    if (!valid_path(path, false)) return false;
    int n = snprintf(out, 256, "sdmc:%s", path);
    return n > 0 && n < 256;
}

static bool authenticate(int fd) {
    unsigned char nonce[32], expected[32];
    char line[LINE_CAP], challenge[80], digest[65];
    randomGet(nonce, sizeof nonce);
    hex_encode(nonce, sizeof nonce, digest);
    snprintf(challenge, sizeof challenge, "CHALLENGE %s\n", digest);
    if (!send_line(fd, challenge) || !read_line(fd, line)) return false;
    hmac_nonce(nonce, expected);
    hex_encode(expected, sizeof expected, digest);
    unsigned diff = 0;
    if (strlen(line) != 69 || strncmp(line, "AUTH ", 5)) diff = 1;
    else for (size_t i = 0; i < 64; ++i) diff |= (unsigned)(line[5+i] ^ digest[i]);
    memset(nonce, 0, sizeof nonce);
    memset(expected, 0, sizeof expected);
    if (diff) { send_line(fd, "ERR AUTH\n"); return false; }
    return send_line(fd, "OK AUTH\n");
}

static bool get_file(int fd, char *path, char *start_text, char *size_text) {
    unsigned long long start, wanted;
    char native[256];
    if (!device_path(path, native) || !decimal(start_text, &start) ||
        !decimal(size_text, &wanted) || !wanted || wanted > GET_MAX ||
        start > INT64_MAX || wanted > INT64_MAX - start)
        return send_line(fd, "ERR GET_ARGS\n");
    FILE *file = fopen(native, "rb");
    if (!file) return send_line(fd, "ERR GET_OPEN\n");
    bool okay = false, header_sent = false;
    if (fseeko(file, 0, SEEK_END)) goto done;
    off_t total = ftello(file);
    if (total < 0 || start > (unsigned long long)total ||
        wanted > (unsigned long long)total - start ||
        fseeko(file, (off_t)start, SEEK_SET)) goto done;
    unsigned char *buffer = malloc((size_t)wanted);
    if (!buffer) goto done;
    if (fread(buffer, 1, (size_t)wanted, file) == (size_t)wanted) {
        unsigned char hash[32]; char digest[65], header[128];
        hash_bytes(buffer, (size_t)wanted, hash);
        hex_encode(hash, sizeof hash, digest);
        snprintf(header, sizeof header, "DATA %llu %llu %lld %s\n",
                 start, wanted, (long long)total, digest);
        header_sent = send_line(fd, header);
        okay = header_sent && send_exact(fd, buffer, (size_t)wanted);
    }
    free(buffer);
done:
    fclose(file);
    if (!okay) return header_sent ? false : send_line(fd, "ERR GET_READ\n");
    return true;
}

static bool hash_file(int fd, char *path) {
    char native[256];
    if (!device_path(path, native)) return send_line(fd, "ERR HASH_ARGS\n");
    FILE *file = fopen(native, "rb");
    if (!file) return send_line(fd, "ERR HASH_OPEN\n");
    if (fseeko(file, 0, SEEK_END)) { fclose(file); return send_line(fd, "ERR HASH_SIZE\n"); }
    off_t size = ftello(file);
    if (size < 0 || (unsigned long long)size > HASH_MAX ||
        fseeko(file, 0, SEEK_SET)) {
        fclose(file); return send_line(fd, "ERR HASH_SIZE\n");
    }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    off_t left = size;
    while (left) {
        size_t count = left > CHUNK ? CHUNK : (size_t)left;
        if (fread(io_buffer, 1, count, file) != count) {
            fclose(file); return send_line(fd, "ERR HASH_READ\n");
        }
        sha256ContextUpdate(&sha, io_buffer, count);
        left -= (off_t)count;
    }
    fclose(file);
    unsigned char hash[32]; char digest[65], reply[100];
    sha256ContextGetHash(&sha, hash);
    hex_encode(hash, sizeof hash, digest);
    snprintf(reply, sizeof reply, "HASH %lld %s\n", (long long)size, digest);
    return send_line(fd, reply);
}

static bool file_digest(const char *native, unsigned long long *out_size,
                        char out_hex[65]) {
    FILE *file = fopen(native, "rb");
    if (!file) return false;
    if (fseeko(file, 0, SEEK_END)) { fclose(file); return false; }
    off_t size = ftello(file);
    if (size < 0 || (unsigned long long)size > HASH_MAX ||
        fseeko(file, 0, SEEK_SET)) { fclose(file); return false; }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    off_t left = size;
    while (left) {
        size_t count = left > CHUNK ? CHUNK : (size_t)left;
        if (fread(io_buffer, 1, count, file) != count) { fclose(file); return false; }
        sha256ContextUpdate(&sha, io_buffer, count);
        left -= (off_t)count;
    }
    if (fclose(file)) return false;
    unsigned char hash[32];
    sha256ContextGetHash(&sha, hash);
    hex_encode(hash, sizeof hash, out_hex);
    *out_size = (unsigned long long)size;
    return true;
}

static bool stat_file(int fd, const char *path) {
    char native[256], reply[100];
    struct stat st;
    if (!device_path(path, native)) return send_line(fd, "ERR STAT_ARGS\n");
    if (stat(native, &st) || !S_ISREG(st.st_mode))
        return send_line(fd, "ERR STAT_OPEN\n");
    snprintf(reply, sizeof reply, "STAT %lld %lld\n",
             (long long)st.st_size, (long long)st.st_mtime);
    return send_line(fd, reply);
}

static bool mutable_target(const char *path) {
    if (!valid_path(path, false) ||
        (strncmp(path, "/switch/", 8) && strncmp(path, "/kaihen/", 8)) ||
        !strncmp(path, INBOX, sizeof INBOX - 1) ||
        strstr(path, ".remote-bak") || strstr(path, ".remote-failed")) return false;
    return true;
}

static bool audit_event(const char *event, const char *stage, const char *target,
                        const char *old_hash, const char *new_hash) {
    FILE *audit = fopen(INBOX_DEVICE "/audit.log", "ab");
    if (!audit) return false;
    bool okay = fprintf(audit, "%s %s %s %s %s\n", event, stage, target,
                        old_hash, new_hash) > 0 &&
                fflush(audit) == 0 && fsync(fileno(audit)) == 0;
    if (fclose(audit)) okay = false;
    return okay;
}

static bool install_file(int fd, const char *stage, const char *target,
                         const char *expected_sha256) {
    char stage_native[256], target_native[256], actual[65];
    unsigned long long size = 0, confirmed_size = 0;
    if (!valid_path(stage, true) || !mutable_target(target) ||
        !lower_hex64(expected_sha256) ||
        !device_path(stage, stage_native) || !device_path(target, target_native))
        return send_line(fd, "ERR INSTALL_ARGS\n");
    struct stat st;
    if (stat(target_native, &st) == 0) return send_line(fd, "ERR INSTALL_EXISTS\n");
    if (!file_digest(stage_native, &size, actual) || size > PUT_MAX ||
        strcmp(actual, expected_sha256)) return send_line(fd, "ERR INSTALL_HASH\n");
    if (!audit_event("INSTALL_BEGIN", stage, target, "-", actual))
        return send_line(fd, "ERR INSTALL_AUDIT\n");
    if (rename(stage_native, target_native)) return send_line(fd, "ERR INSTALL_RENAME\n");
    char confirmed[65];
    if (!file_digest(target_native, &confirmed_size, confirmed) ||
        confirmed_size != size || strcmp(confirmed, expected_sha256)) {
        bool restored = rename(target_native, stage_native) == 0;
        return send_line(fd, restored ? "ERR INSTALL_VERIFY_RESTORED\n" :
                                        "ERR INSTALL_MANUAL_RECOVERY_NEEDED\n");
    }
    if (!audit_event("INSTALL_DONE", stage, target, "-", actual))
        return send_line(fd, "ERR INSTALL_AUDIT_AFTER_COMMIT\n");
    return send_line(fd, "INSTALLED\n");
}

static bool delete_inbox(int fd, const char *path, const char *expected_sha256) {
    char native[256], actual[65];
    unsigned long long size = 0;
    if (!valid_path(path, true) || !lower_hex64(expected_sha256) ||
        !device_path(path, native)) return send_line(fd, "ERR DELETE_ARGS\n");
    if (!file_digest(native, &size, actual) || strcmp(actual, expected_sha256))
        return send_line(fd, "ERR DELETE_HASH\n");
    if (!audit_event("DELETE_BEGIN", path, path, actual, "-"))
        return send_line(fd, "ERR DELETE_AUDIT\n");
    if (unlink(native)) return send_line(fd, "ERR DELETE_UNLINK\n");
    if (!audit_event("DELETE_DONE", path, path, actual, "-"))
        return send_line(fd, "ERR DELETE_AUDIT_AFTER_COMMIT\n");
    return send_line(fd, "DELETED\n");
}

static bool replace_file(int fd, const char *stage, const char *target,
                         const char *expected_old, const char *expected_new) {
    char stage_native[256], target_native[256], backup[272], failed[272];
    unsigned long long old_size = 0, new_size = 0;
    char old_hash[65], new_hash[65];
    if (!valid_path(stage, true) || !mutable_target(target) ||
        !lower_hex64(expected_old) || !lower_hex64(expected_new) ||
        !device_path(stage, stage_native) || !device_path(target, target_native))
        return send_line(fd, "ERR REPLACE_ARGS\n");
    snprintf(backup, sizeof backup, "%s.remote-bak", target_native);
    snprintf(failed, sizeof failed, "%s.remote-failed", target_native);
    struct stat st;
    if (stat(backup, &st) == 0 || stat(failed, &st) == 0)
        return send_line(fd, "ERR REPLACE_RECOVERY_EXISTS\n");
    if (!file_digest(stage_native, &new_size, new_hash) || new_size > PUT_MAX ||
        strcmp(new_hash, expected_new) ||
        !file_digest(target_native, &old_size, old_hash) ||
        strcmp(old_hash, expected_old))
        return send_line(fd, "ERR REPLACE_HASH\n");
    if (!audit_event("REPLACE_BEGIN", stage, target, old_hash, new_hash))
        return send_line(fd, "ERR REPLACE_AUDIT\n");
    if (rename(target_native, backup)) return send_line(fd, "ERR REPLACE_BACKUP\n");
    unsigned long long confirmed_old_size = 0;
    char confirmed_old_hash[65];
    if (!file_digest(backup, &confirmed_old_size, confirmed_old_hash) ||
        confirmed_old_size != old_size || strcmp(confirmed_old_hash, expected_old)) {
        bool restored = rename(backup, target_native) == 0;
        return send_line(fd, restored ? "ERR REPLACE_SOURCE_CHANGED\n" :
                                      "ERR REPLACE_MANUAL_RECOVERY_NEEDED\n");
    }
    if (rename(stage_native, target_native)) {
        bool restored = rename(backup, target_native) == 0;
        return send_line(fd, restored ? "ERR REPLACE_RESTORED\n" :
                                      "ERR REPLACE_BACKUP_RECOVERY_NEEDED\n");
    }
    unsigned long long confirmed_size = 0;
    char confirmed_hash[65];
    if (!file_digest(target_native, &confirmed_size, confirmed_hash) ||
        confirmed_size != new_size || strcmp(confirmed_hash, expected_new)) {
        bool preserved = rename(target_native, failed) == 0;
        bool restored = rename(backup, target_native) == 0;
        return send_line(fd, preserved && restored ? "ERR REPLACE_VERIFY_RESTORED\n" :
                                                 "ERR REPLACE_MANUAL_RECOVERY_NEEDED\n");
    }
    if (!audit_event("REPLACE_DONE", stage, target, old_hash, new_hash))
        return send_line(fd, "ERR REPLACE_AUDIT_AFTER_COMMIT\n");
    return send_line(fd, "REPLACED\n");
}

static bool rollback_file(int fd, const char *target,
                          const char *expected_current, const char *expected_backup) {
    char target_native[256], backup[272], failed[272];
    unsigned long long current_size = 0, backup_size = 0;
    char current_hash[65], backup_hash[65];
    if (!mutable_target(target) || !lower_hex64(expected_current) ||
        !lower_hex64(expected_backup) || !device_path(target, target_native))
        return send_line(fd, "ERR ROLLBACK_ARGS\n");
    snprintf(backup, sizeof backup, "%s.remote-bak", target_native);
    snprintf(failed, sizeof failed, "%s.remote-failed", target_native);
    struct stat st;
    if (stat(failed, &st) == 0) return send_line(fd, "ERR ROLLBACK_FAILED_EXISTS\n");
    if (!file_digest(target_native, &current_size, current_hash) ||
        strcmp(current_hash, expected_current) ||
        !file_digest(backup, &backup_size, backup_hash) ||
        strcmp(backup_hash, expected_backup))
        return send_line(fd, "ERR ROLLBACK_HASH\n");
    if (!audit_event("ROLLBACK_BEGIN", backup, target, current_hash, backup_hash))
        return send_line(fd, "ERR ROLLBACK_AUDIT\n");
    if (rename(target_native, failed)) return send_line(fd, "ERR ROLLBACK_PRESERVE\n");
    unsigned long long confirmed_current_size = 0;
    char confirmed_current_hash[65];
    if (!file_digest(failed, &confirmed_current_size, confirmed_current_hash) ||
        confirmed_current_size != current_size ||
        strcmp(confirmed_current_hash, expected_current)) {
        bool restored = rename(failed, target_native) == 0;
        return send_line(fd, restored ? "ERR ROLLBACK_SOURCE_CHANGED\n" :
                                      "ERR ROLLBACK_MANUAL_RECOVERY_NEEDED\n");
    }
    if (rename(backup, target_native)) {
        bool restored = rename(failed, target_native) == 0;
        return send_line(fd, restored ? "ERR ROLLBACK_RESTORED\n" :
                                      "ERR ROLLBACK_MANUAL_RECOVERY_NEEDED\n");
    }
    unsigned long long confirmed_size = 0;
    char confirmed_hash[65];
    if (!file_digest(target_native, &confirmed_size, confirmed_hash) ||
        confirmed_size != backup_size || strcmp(confirmed_hash, expected_backup)) {
        bool preserved = rename(target_native, backup) == 0;
        bool restored = rename(failed, target_native) == 0;
        return send_line(fd, preserved && restored ? "ERR ROLLBACK_VERIFY_RESTORED\n" :
                                                 "ERR ROLLBACK_MANUAL_RECOVERY_NEEDED\n");
    }
    if (!audit_event("ROLLBACK_DONE", backup, target, current_hash, backup_hash))
        return send_line(fd, "ERR ROLLBACK_AUDIT_AFTER_COMMIT\n");
    return send_line(fd, "ROLLED_BACK\n");
}

#ifndef REMOTE_OPS_HOST_TEST
static bool probe_identity(int fd) {
    u64 pid = 0, program = 0;
    Result pid_rc = svcGetProcessId(&pid, CUR_PROCESS_HANDLE);
    Result program_rc = svcGetInfo(&program, InfoType_ProgramId,
                                   CUR_PROCESS_HANDLE, 0);
    char reply[128];
    snprintf(reply, sizeof reply, "WHOAMI %08x %llu %08x %016llx\n",
             (unsigned)pid_rc, (unsigned long long)pid,
             (unsigned)program_rc, (unsigned long long)program);
    return send_line(fd, reply);
}

static bool probe_process(int fd, const char *title_text) {
    if (!title_text || strlen(title_text) != 16)
        return send_line(fd, "ERR PROCESS_ARGS\n");
    u64 title = 0;
    for (size_t i = 0; i < 16; ++i) {
        char c = title_text[i];
        unsigned nibble = c >= '0' && c <= '9' ? (unsigned)(c - '0') :
                          c >= 'a' && c <= 'f' ? (unsigned)(c - 'a' + 10) : 16;
        if (nibble > 15) return send_line(fd, "ERR PROCESS_ARGS\n");
        title = (title << 4) | nibble;
    }
    Result init_rc = pmdmntInitialize();
    Result lookup_rc = 0, reverse_rc = 0;
    u64 pid = 0, reverse = 0;
    if (R_SUCCEEDED(init_rc)) {
        lookup_rc = pmdmntGetProcessId(&pid, title);
        if (R_SUCCEEDED(lookup_rc))
            reverse_rc = pmdmntGetProgramId(&reverse, pid);
        pmdmntExit();
    }
    char reply[160];
    snprintf(reply, sizeof reply, "PROCESS %016llx %08x %08x %llu %08x %016llx\n",
             (unsigned long long)title, (unsigned)init_rc, (unsigned)lookup_rc,
             (unsigned long long)pid, (unsigned)reverse_rc,
             (unsigned long long)reverse);
    return send_line(fd, reply);
}

static bool probe_service(int fd, const char *name) {
    static const char *allowed[] = {
        "spl:mig", "spl:", "pm:dmnt", "pl:s", "nim", "ns:am2", "fsp-srv"
    };
    bool admitted = false;
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; ++i)
        if (!strcmp(name, allowed[i])) admitted = true;
    if (!admitted) return send_line(fd, "ERR SERVICE_NAME\n");
    Service service = {0};
    Result rc = smGetService(&service, name);
    if (R_SUCCEEDED(rc)) serviceClose(&service);
    char reply[96];
    snprintf(reply, sizeof reply, "SERVICE %s %08x\n", name, (unsigned)rc);
    return send_line(fd, reply);
}

static bool probe_ns49(int fd) {
    FsSaveDataAttribute attr = {0};
    attr.system_save_data_id = 0x8000000000000049ULL;
    attr.save_data_type = FsSaveDataType_System;
    FsFileSystem fs = {0};
    Result open_rc = fsOpenReadOnlySaveDataFileSystem(
        &fs, FsSaveDataSpaceId_System, &attr);
    Result entry_rc = 0;
    s64 size = -1;
    if (R_SUCCEEDED(open_rc)) {
        FsFile entry = {0};
        char path[FS_MAX_PATH] = "/entry";
        entry_rc = fsFsOpenFile(&fs, path, FsOpenMode_Read, &entry);
        if (R_SUCCEEDED(entry_rc)) {
            entry_rc = fsFileGetSize(&entry, &size);
            fsFileClose(&entry);
        }
        fsFsClose(&fs);
    }
    char reply[128];
    snprintf(reply, sizeof reply, "NS49 %08x %08x %lld\n",
             (unsigned)open_rc, (unsigned)entry_rc, (long long)size);
    return send_line(fd, reply);
}


// ENSURE_STAGE0 — one mount, read-decide-write: open save 0x8000000000000049 read-write, look at the
// update/stage field at /entry+0x10, and if it is not zero write 8 zero bytes and commit. Reporting the
// pre-state is what answers "does the change survive a boot?", and doing read+write on the SAME mount
// means no boot window is wasted. No raw memory access, no armed calls: a failure is just a Result.
#define NS49_SAVE_ID 0x8000000000000049ULL

typedef struct {
    u64 before;
    Result open_rc, file_rc, read_rc, write_rc, commit_rc;
    bool wrote;
} Stage0Result;

// One mount does everything: open the save read-write, read /entry+0x10, write zeros only if it is not
// already zero, close the file, commit, close the fs. Any failure is a Result — nothing here can block on a
// foreign lock or leave a handle behind, so it cannot wedge FS the way an in-FS call can.
static Stage0Result stage0_core(void) {
    Stage0Result r = {0};
    FsSaveDataAttribute attr = {0};
    attr.system_save_data_id = NS49_SAVE_ID;
    attr.save_data_type = FsSaveDataType_System;
    FsFileSystem fs = {0};
    r.open_rc = fsOpenSaveDataFileSystemBySystemSaveDataId(&fs, FsSaveDataSpaceId_System, &attr);
    if (R_FAILED(r.open_rc)) return r;
    FsFile file = {0};
    char path[FS_MAX_PATH] = "/entry";
    r.file_rc = fsFsOpenFile(&fs, path, FsOpenMode_Read | FsOpenMode_Write, &file);
    if (R_SUCCEEDED(r.file_rc)) {
        u8 head[0x20] = {0};
        u64 got = 0;
        r.read_rc = fsFileRead(&file, 0, head, sizeof head, FsReadOption_None, &got);
        if (R_SUCCEEDED(r.read_rc)) memcpy(&r.before, head + 0x10, 8);
        if (R_SUCCEEDED(r.read_rc) && r.before != 0) {
            static const u8 zeros[8] = {0};
            r.write_rc = fsFileWrite(&file, 0x10, zeros, sizeof zeros, FsWriteOption_Flush);
            r.wrote = R_SUCCEEDED(r.write_rc);
        }
        fsFileClose(&file);
        if (r.wrote) r.commit_rc = fsFsCommit(&fs);
    }
    fsFsClose(&fs);
    return r;
}


// BIS<->client: NAND partition access through the ordinary FS API, from the plugin's own process. No in-FS
// calls, no raw memory: fsOpenBisFileSystem + directory/file reads. This is the "elevating/dumping" lane in a
// form that cannot wedge FS — every failure is a Result and every handle is closed.
#define BIS_ENTRIES_MAX 64

static bool bis_list(int fd, const char *id_s, const char *path) {
    char *end = NULL;
    long id = strtol(id_s, &end, 0);
    if (!end || *end || id < 0 || id > 15) return send_line(fd, "ERR BIS_ID\n");
    FsFileSystem fs = {0};
    Result rc = fsOpenBisFileSystem(&fs, (FsBisPartitionId)id, "");
    if (R_FAILED(rc)) { char r[48]; snprintf(r, sizeof r, "ERR BIS_OPEN_%08x\n", (unsigned)rc); return send_line(fd, r); }
    FsDir dir = {0};
    rc = fsFsOpenDirectory(&fs, path, FsDirOpenMode_ReadDirs | FsDirOpenMode_ReadFiles, &dir);
    if (R_FAILED(rc)) {
        fsFsClose(&fs);
        char r[48]; snprintf(r, sizeof r, "ERR BIS_DIR_%08x\n", (unsigned)rc); return send_line(fd, r);
    }
    char line[FS_MAX_PATH + 64];
    unsigned n = 0;
    for (; n < BIS_ENTRIES_MAX; n++) {
        FsDirectoryEntry e = {0};
        s64 got = 0;
        if (R_FAILED(fsDirRead(&dir, &got, 1, &e)) || got != 1) break;
        snprintf(line, sizeof line, "ENT %u %lld %s\n", (unsigned)e.type, (long long)e.file_size, e.name);
        if (!send_line(fd, line)) break;
    }
    fsDirClose(&dir);
    fsFsClose(&fs);
    snprintf(line, sizeof line, "BISDIR %s %u\n", id_s, n);
    return send_line(fd, line);
}

static bool bis_read(int fd, const char *id_s, const char *path, const char *off_s, const char *len_s) {
    char *end = NULL;
    long id = strtol(id_s, &end, 0);
    if (!end || *end || id < 0 || id > 15) return send_line(fd, "ERR BIS_ID\n");
    long long off = strtoll(off_s, &end, 0);
    if (!end || *end || off < 0) return send_line(fd, "ERR BIS_OFF\n");
    long len = strtol(len_s, &end, 0);
    if (!end || *end || len <= 0 || len > 0x1000) return send_line(fd, "ERR BIS_LEN\n");
    FsFileSystem fs = {0};
    Result rc = fsOpenBisFileSystem(&fs, (FsBisPartitionId)id, "");
    if (R_FAILED(rc)) { char r[48]; snprintf(r, sizeof r, "ERR BIS_OPEN_%08x\n", (unsigned)rc); return send_line(fd, r); }
    FsFile f = {0};
    rc = fsFsOpenFile(&fs, path, FsOpenMode_Read, &f);
    if (R_FAILED(rc)) {
        fsFsClose(&fs);
        char r[48]; snprintf(r, sizeof r, "ERR BIS_FILE_%08x\n", (unsigned)rc); return send_line(fd, r);
    }
    static u8 buf[0x1000];
    u64 got = 0;
    rc = fsFileRead(&f, off, buf, (u64)len, FsReadOption_None, &got);
    fsFileClose(&f);
    fsFsClose(&fs);
    if (R_FAILED(rc)) { char r[48]; snprintf(r, sizeof r, "ERR BIS_READ_%08x\n", (unsigned)rc); return send_line(fd, r); }
    char head[64];
    snprintf(head, sizeof head, "BIS %s %lld %llu\n", id_s, off, (unsigned long long)got);
    if (!send_line(fd, head)) return false;
    char hex[3];
    for (u64 i = 0; i < got; i++) { snprintf(hex, sizeof hex, "%02x", buf[i]); if (!send_line(fd, hex)) return false; }
    return send_line(fd, "BISEND\n");
}

static bool ensure_stage0(int fd) {
    Stage0Result r = stage0_core();
    char reply[200];
    snprintf(reply, sizeof reply,
             "STAGE0 before %016llx action %s open %08x file %08x read %08x write %08x commit %08x\n",
             (unsigned long long)r.before, r.wrote ? "written" : "none", (unsigned)r.open_rc,
             (unsigned)r.file_rc, (unsigned)r.read_rc, (unsigned)r.write_rc, (unsigned)r.commit_rc);
    return send_line(fd, reply);
}

static bool probe_dataid(int fd, const char *id) {
    u64 title = 0;
    if (!strcmp(id, "0819")) title = 0x0400000000000819ULL;
    else if (!strcmp(id, "081b")) title = 0x040000000000081bULL;
    else return send_line(fd, "ERR DATAID_NAME\n");
    FsStorage storage = {0};
    Result open_rc = fsOpenDataStorageByDataId(
        &storage, title, NcmStorageId_BuiltInSystem);
    Result size_rc = 0, read_rc = 0;
    s64 size = -1;
    char digest[65] = "-";
    if (R_SUCCEEDED(open_rc)) {
        size_rc = fsStorageGetSize(&storage, &size);
        if (R_SUCCEEDED(size_rc) && size > 0) {
            u64 count = size < 4096 ? (u64)size : 4096;
            read_rc = fsStorageRead(&storage, 0, io_buffer, count);
            if (R_SUCCEEDED(read_rc)) {
                unsigned char hash[32];
                hash_bytes(io_buffer, (size_t)count, hash);
                hex_encode(hash, sizeof hash, digest);
            }
        }
        fsStorageClose(&storage);
    }
    char reply[160];
    snprintf(reply, sizeof reply, "DATAID %s %08x %08x %08x %lld %s\n",
             id, (unsigned)open_rc, (unsigned)size_rc,
             (unsigned)read_rc, (long long)size, digest);
    return send_line(fd, reply);
}

typedef Result (*CaptureRead)(void *source, s64 offset, void *buffer,
                              u64 wanted, u64 *got);

static Result capture_storage_read(void *source, s64 offset, void *buffer,
                                   u64 wanted, u64 *got) {
    Result rc = fsStorageRead((FsStorage *)source, offset, buffer, wanted);
    *got = R_SUCCEEDED(rc) ? wanted : 0;
    return rc;
}

static Result capture_file_read(void *source, s64 offset, void *buffer,
                                u64 wanted, u64 *got) {
    return fsFileRead((FsFile *)source, offset, buffer, wanted,
                      FsReadOption_None, got);
}

static bool capture_to_inbox(int fd, const char *label, s64 size,
                             CaptureRead read_source, void *source) {
    if (size <= 0 || size > 128LL * 1024 * 1024)
        return send_line(fd, "ERR CAPTURE_SIZE\n");
    if (mkdir(INBOX_DEVICE, 0777) != 0 && errno != EEXIST)
        return send_line(fd, "ERR CAPTURE_DIR\n");
    char logical[256], native[256], partial[264];
    snprintf(logical, sizeof logical, INBOX "%s-%016llx.bin", label,
             (unsigned long long)randomGet64());
    if (!device_path(logical, native))
        return send_line(fd, "ERR CAPTURE_PATH\n");
    snprintf(partial, sizeof partial, "%s.partial", native);
    struct stat st;
    if (stat(native, &st) == 0 || stat(partial, &st) == 0)
        return send_line(fd, "ERR CAPTURE_EXISTS\n");
    if (!audit_event("CAPTURE_BEGIN", label, logical, "-", "-"))
        return send_line(fd, "ERR CAPTURE_AUDIT\n");
    FILE *file = fopen(partial, "wb");
    if (!file) return send_line(fd, "ERR CAPTURE_OPEN\n");
    Sha256Context sha;
    sha256ContextCreate(&sha);
    s64 offset = 0;
    bool okay = true;
    while (offset < size) {
        u64 wanted = (u64)(size - offset);
        if (wanted > CHUNK) wanted = CHUNK;
        u64 got = 0;
        Result rc = read_source(source, offset, io_buffer, wanted, &got);
        if (R_FAILED(rc) || !got || got > wanted ||
            fwrite(io_buffer, 1, (size_t)got, file) != got) {
            okay = false; break;
        }
        sha256ContextUpdate(&sha, io_buffer, (size_t)got);
        offset += (s64)got;
    }
    if (okay && (fflush(file) || fsync(fileno(file)))) okay = false;
    if (fclose(file)) okay = false;
    if (!okay || offset != size || rename(partial, native))
        return send_line(fd, "ERR CAPTURE_INCOMPLETE\n"); // .partial retained
    unsigned char hash[32]; char digest[65], reply[400];
    sha256ContextGetHash(&sha, hash);
    hex_encode(hash, sizeof hash, digest);
    if (!audit_event("CAPTURE_DONE", label, logical, "-", digest))
        return send_line(fd, "ERR CAPTURE_AUDIT_AFTER_COMMIT\n");
    snprintf(reply, sizeof reply, "CAPTURE %s %s %lld %s\n", label,
             logical, (long long)size, digest);
    return send_line(fd, reply);
}

static bool dump_ns49(int fd) {
    FsSaveDataAttribute attr = {0};
    attr.system_save_data_id = 0x8000000000000049ULL;
    attr.save_data_type = FsSaveDataType_System;
    FsFileSystem fs = {0};
    Result rc = fsOpenReadOnlySaveDataFileSystem(
        &fs, FsSaveDataSpaceId_System, &attr);
    if (R_FAILED(rc)) {
        char reply[64]; snprintf(reply, sizeof reply, "ERR NS49_OPEN_%08x\n", (unsigned)rc);
        return send_line(fd, reply);
    }
    FsFile entry = {0};
    char path[FS_MAX_PATH] = "/entry";
    rc = fsFsOpenFile(&fs, path, FsOpenMode_Read, &entry);
    if (R_FAILED(rc)) {
        fsFsClose(&fs);
        char reply[64]; snprintf(reply, sizeof reply, "ERR NS49_ENTRY_%08x\n", (unsigned)rc);
        return send_line(fd, reply);
    }
    s64 size = 0;
    rc = fsFileGetSize(&entry, &size);
    bool result = R_FAILED(rc) ? send_line(fd, "ERR NS49_SIZE\n") :
                  size > (1LL << 20) ? send_line(fd, "ERR NS49_SIZE_CAP\n") :
                  capture_to_inbox(fd, "ns49-entry", size,
                                   capture_file_read, &entry);
    fsFileClose(&entry);
    fsFsClose(&fs);
    return result;
}

static bool dump_dataid(int fd, const char *id) {
    u64 title = 0;
    if (!strcmp(id, "0819")) title = 0x0400000000000819ULL;
    else if (!strcmp(id, "081b")) title = 0x040000000000081bULL;
    else return send_line(fd, "ERR DATAID_NAME\n");
    FsStorage storage = {0};
    Result rc = fsOpenDataStorageByDataId(
        &storage, title, NcmStorageId_BuiltInSystem);
    if (R_FAILED(rc)) {
        char reply[64]; snprintf(reply, sizeof reply, "ERR DATAID_OPEN_%08x\n", (unsigned)rc);
        return send_line(fd, reply);
    }
    s64 size = 0;
    rc = fsStorageGetSize(&storage, &size);
    bool result = R_FAILED(rc) ? send_line(fd, "ERR DATAID_SIZE\n") :
                  capture_to_inbox(fd, !strcmp(id, "0819") ? "boot0819" : "boot081b",
                                   size, capture_storage_read, &storage);
    fsStorageClose(&storage);
    return result;
}
#else
static bool probe_identity(int fd) { return send_line(fd, "WHOAMI HOST_TEST\n"); }
static bool probe_process(int fd, const char *title_text) {
    (void)title_text; return send_line(fd, "PROCESS HOST_TEST\n");
}
static bool probe_service(int fd, const char *name) {
    (void)name; return send_line(fd, "SERVICE HOST_TEST\n");
}
static bool probe_ns49(int fd) { return send_line(fd, "NS49 HOST_TEST\n"); }
static bool probe_dataid(int fd, const char *id) {
    (void)id; return send_line(fd, "DATAID HOST_TEST\n");
}
static bool dump_ns49(int fd) { return send_line(fd, "CAPTURE HOST_TEST\n"); }
static bool dump_dataid(int fd, const char *id) {
    (void)id; return send_line(fd, "CAPTURE HOST_TEST\n");
}
#endif

static bool put_file(int fd, char *path, char *size_text, char *expected_hex) {
    unsigned long long size;
    char native[256], partial[264];
    if (!valid_path(path, true) || !device_path(path, native) ||
        !decimal(size_text, &size) || !size || size > PUT_MAX ||
        !lower_hex64(expected_hex)) return send_line(fd, "ERR PUT_ARGS\n");
    struct stat st;
    if (stat(native, &st) == 0) return send_line(fd, "ERR PUT_EXISTS\n");
    if (mkdir(INBOX_DEVICE, 0777) != 0 && errno != EEXIST)
        return send_line(fd, "ERR PUT_DIR\n");
    FILE *audit = fopen(INBOX_DEVICE "/audit.log", "ab");
    if (!audit) return send_line(fd, "ERR PUT_AUDIT\n");
    bool logged = fprintf(audit, "BEGIN %s %llu %s\n", path, size, expected_hex) > 0 &&
                  fflush(audit) == 0 && fsync(fileno(audit)) == 0;
    if (fclose(audit)) logged = false;
    if (!logged) return send_line(fd, "ERR PUT_AUDIT\n");
    snprintf(partial, sizeof partial, "%s.partial", native);
    FILE *file = fopen(partial, "wb");
    if (!file) return send_line(fd, "ERR PUT_OPEN\n");
    if (!send_line(fd, "READY\n")) { fclose(file); unlink(partial); return false; }
    Sha256Context sha;
    sha256ContextCreate(&sha);
    bool okay = true;
    unsigned long long left = size;
    while (left) {
        size_t count = left > CHUNK ? CHUNK : (size_t)left;
        if (!read_exact(fd, io_buffer, count) ||
            fwrite(io_buffer, 1, count, file) != count) { okay = false; break; }
        sha256ContextUpdate(&sha, io_buffer, count);
        left -= count;
    }
    if (okay && (fflush(file) || fsync(fileno(file)))) okay = false;
    if (fclose(file)) okay = false;
    unsigned char hash[32]; char actual[65];
    sha256ContextGetHash(&sha, hash);
    hex_encode(hash, sizeof hash, actual);
    if (!okay || left || strcmp(actual, expected_hex) || stat(native, &st) == 0 ||
        rename(partial, native)) {
        unlink(partial);
        return send_line(fd, "ERR PUT_VERIFY\n");
    }
    audit = fopen(INBOX_DEVICE "/audit.log", "ab");
    if (!audit) return send_line(fd, "ERR PUT_AUDIT\n");
    logged = fprintf(audit, "STORED %s %llu %s\n", path, size, actual) > 0 &&
             fflush(audit) == 0 && fsync(fileno(audit)) == 0;
    if (fclose(audit)) logged = false;
    if (!logged) return send_line(fd, "ERR PUT_AUDIT\n");
    char reply[80];
    snprintf(reply, sizeof reply, "STORED %s\n", actual);
    return send_line(fd, reply);
}

static void serve_client(int fd) {
    struct timeval timeout = { .tv_sec = 15, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    if (!authenticate(fd)) return;
    char line[LINE_CAP];
    for (unsigned commands = 0; commands < 64 && read_line(fd, line); ++commands) {
        char *save = NULL;
        char *op = strtok_r(line, " ", &save);
        char *a = strtok_r(NULL, " ", &save);
        char *b = strtok_r(NULL, " ", &save);
        char *c = strtok_r(NULL, " ", &save);
        char *d = strtok_r(NULL, " ", &save);
        char *extra = strtok_r(NULL, " ", &save);
        if (extra || !op) { send_line(fd, "ERR SYNTAX\n"); continue; }
        if (!strcmp(op, "INFO") && !a && !d)
            { if (!send_line(fd, "REMOTE_OPS 2 HASH GET PUT_INBOX INSTALL REPLACE ROLLBACK DELETE_INBOX STAT WHOAMI PROCESS SERVICE NS49 DATAID DUMP_NS49 DUMP_DATAID ENSURE_STAGE0 BISDIR BISREAD\n")) break; }
        else if (!strcmp(op, "HASH") && a && !b && !d)
            { if (!hash_file(fd, a)) break; }
        else if (!strcmp(op, "STAT") && a && !b)
            { if (!stat_file(fd, a)) break; }
        else if (!strcmp(op, "GET") && a && b && c && !d)
            { if (!get_file(fd, a, b, c)) break; }
        else if (!strcmp(op, "PUT") && a && b && c && !d)
            { if (!put_file(fd, a, b, c)) break; }
        else if (!strcmp(op, "INSTALL") && a && b && c && !d)
            { if (!install_file(fd, a, b, c)) break; }
        else if (!strcmp(op, "DELETE_INBOX") && a && b && !c)
            { if (!delete_inbox(fd, a, b)) break; }
        else if (!strcmp(op, "REPLACE") && a && b && c && d)
            { if (!replace_file(fd, a, b, c, d)) break; }
        else if (!strcmp(op, "ROLLBACK") && a && b && c && !d)
            { if (!rollback_file(fd, a, b, c)) break; }
        else if (!strcmp(op, "WHOAMI") && !a)
            { if (!probe_identity(fd)) break; }
        else if (!strcmp(op, "PROCESS") && a && !b)
            { if (!probe_process(fd, a)) break; }
        else if (!strcmp(op, "SERVICE") && a && !b)
            { if (!probe_service(fd, a)) break; }
        else if (!strcmp(op, "NS49") && !a)
            { if (!probe_ns49(fd)) break; }
        else if (!strcmp(op, "DATAID") && a && !b)
            { if (!probe_dataid(fd, a)) break; }
        else if (!strcmp(op, "DUMP_NS49") && !a)
            { if (!dump_ns49(fd)) break; }
        else if (!strcmp(op, "BISDIR") && a && b && !c)
            { if (!bis_list(fd, a, b)) break; }
        else if (!strcmp(op, "BISREAD") && a && b && c && d)
            { if (!bis_read(fd, a, b, c, d)) break; }
        else if (!strcmp(op, "ENSURE_STAGE0") && !a)
            { if (!ensure_stage0(fd)) break; }
        else if (!strcmp(op, "DUMP_DATAID") && a && !b)
            { if (!dump_dataid(fd, a)) break; }
        else if (!strcmp(op, "QUIT") && !a && !d) { send_line(fd, "BYE\n"); break; }
        else if (!send_line(fd, "ERR COMMAND\n")) break;
    }
}

int main(void) {
    Handle ready = INVALID_HANDLE;
    Result rc = pluginRuntimeInitialize(&ready);
    if (R_FAILED(rc)) return rc;
    rc = fsInitialize();
    if (R_FAILED(rc)) goto exit_plugin;
    rc = fsdevMountSdmc();
    if (R_FAILED(rc)) goto exit_fs;
    rc = svcSignalEvent(ready);
    if (R_FAILED(rc)) goto exit_sd;
    // Opt-in automatic re-apply: if /switch/ns2-remote-inbox/stage0.auto exists, make the ns stage 0 as the very first
    // thing after the SD mount. This is the earliest moment a plugin can act, which is when the save is most
    // likely still free; nothing is reported and a failure is silent.
    { FILE *flag = fopen("/switch/ns2-remote-inbox/stage0.auto", "rb");
      if (flag) { fclose(flag); (void)stage0_core(); } }
    // A missing network at HEN startup must not remove the resident plugin.
    for (;;) {
        if (R_FAILED(socketInitializeDefault())) {
            svcSleepThread(5000 * 1000 * 1000LL);
            continue;
        }
        int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener >= 0) {
            int one = 1;
            setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            struct sockaddr_in addr = {0};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(PLUGIN_PORT);
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            if (bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0 &&
                listen(listener, 1) == 0) {
                for (;;) {
                    int client = accept(listener, NULL, NULL);
                    if (client < 0) break;
                    serve_client(client);
                    close(client);
                }
            }
            close(listener);
        }
        socketExit();
        svcSleepThread(5000 * 1000 * 1000LL);
    }
exit_sd:
    fsdevUnmountDevice("sdmc");
exit_fs:
    fsExit();
exit_plugin:
    pluginRuntimeExit();
    return R_FAILED(rc) ? rc : 1;
}
