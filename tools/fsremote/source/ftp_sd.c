// FTP on libounce's SD IFileSystem: LIST/NLST/SIZE/RETR/REST plus p54 STOR/DELE/MKD/RMD. No OunceShell code.
#include "ftp_sd.h"
#include "net.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define PATH_CAP 512
#define LINE_CAP 1024
#define LIST_CAP 4096
#define IO_CHUNK 65536
#define IDLE_NS (10ULL * 1000000000ULL)

static u8 file_buffer[IO_CHUNK] __attribute__((aligned(0x1000)));
volatile int ftp_sd_last_status;
FtpSdTelemetry ftp_sd_telemetry;

void ftp_sd_reset_telemetry(void) {
    memset(&ftp_sd_telemetry, 0, sizeof ftp_sd_telemetry);
    ftp_sd_telemetry.greeting_rc = -2;
    ftp_sd_telemetry.first_recv_rc = -2;
    ftp_sd_last_status = 0;
}

static bool ftp_idle(void *user, u64 idle_ns) {
    volatile bool *running = user;
    return *running && idle_ns < IDLE_NS;
}

static bool send_all(NetConn *conn, const void *data, size_t size, volatile bool *running) {
    return *running && R_SUCCEEDED(conn->link.send_all(conn->link.user, data, size));
}

static bool say(NetConn *conn, const char *line, volatile bool *running) {
    return send_all(conn, line, strlen(line), running);
}

static bool valid_component(const char *s) {
    if (!*s || !strcmp(s, ".") || !strcmp(s, "..")) return false;
    for (; *s; s++) {
        const unsigned char c = (unsigned char)*s;
        if (c < 32 || c > 126 || c == ':' || c == '\\') return false;
    }
    return true;
}

// FS receives an absolute path in a full FS_MAX_PATH buffer, never a device prefix.
// Reject dot components rather than normalizing them, including when inside a valid root.
static bool path_from(const char *cwd, const char *arg, char out[FS_MAX_PATH]) {
    if (!arg || !*arg) arg = cwd;
    char raw[PATH_CAP];
    int n = snprintf(raw, sizeof raw, "%s%s%s", arg[0] == '/' ? "" : cwd,
                     arg[0] == '/' || !strcmp(cwd, "/") ? "" : "/", arg);
    if (n < 0 || n >= (int)sizeof raw) return false;
    memset(out, 0, FS_MAX_PATH);
    size_t used = 0;
    out[used++] = '/';
    char *save = NULL;
    for (char *part = strtok_r(raw, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        if (!valid_component(part)) return false;
        size_t len = strlen(part);
        if (used + len + 1 >= PATH_CAP) return false;
        if (used > 1) out[used++] = '/';
        memcpy(out + used, part, len);
        used += len;
    }
    out[used] = 0;
    return true;
}

static bool correct_type(FsFileSystem *sd, char path[FS_MAX_PATH], FsDirEntryType want) {
    FsDirEntryType got;
    return R_SUCCEEDED(fsFsGetEntryType(sd, path, &got)) && got == want;
}

static int passive_open(int control, unsigned *ip, unsigned *port) {
    struct sockaddr_in local = {0};
    socklen_t len = sizeof local;
    if (getsockname(control, (struct sockaddr *)&local, &len) != 0 ||
        local.sin_family != AF_INET) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    local.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0 || listen(fd, 1) != 0 ||
        getsockname(fd, (struct sockaddr *)&local, &len) != 0) { close(fd); return -1; }
    *ip = ntohl(local.sin_addr.s_addr);
    *port = ntohs(local.sin_port);
    return fd;
}

static int passive_accept(int *passive, int control, volatile bool *running) {
    const int listening = *passive;
    *passive = -1;
    if (listening < 0) return -1;
    struct sockaddr_in control_peer = {0}, data_peer = {0};
    socklen_t len = sizeof control_peer;
    if (getpeername(control, (struct sockaddr *)&control_peer, &len) != 0) {
        close(listening); return -1;
    }
    int data = -1;
    for (int waited = 0; waited < 30 && *running; waited++) {
        struct pollfd p = { .fd = listening, .events = POLLIN };
        if (poll(&p, 1, 100) <= 0) continue;
        len = sizeof data_peer;
        data = accept(listening, (struct sockaddr *)&data_peer, &len);
        break;
    }
    close(listening);
    if (data < 0) return -1;
    if (data_peer.sin_family != AF_INET ||
        data_peer.sin_addr.s_addr != control_peer.sin_addr.s_addr) {
        close(data); return -1;
    }
    return data;
}

static bool list_dir(NetConn *data, FsFileSystem *sd, char path[FS_MAX_PATH],
                     bool names, volatile bool *running) {
    FsDir dir;
    Result rc = fsFsOpenDirectory(sd, path, FsDirOpenMode_ReadDirs | FsDirOpenMode_ReadFiles, &dir);
    if (R_FAILED(rc)) return false;
    bool okay = true, eof = false;
    for (unsigned count = 0; count <= LIST_CAP && *running; count++) {
        FsDirectoryEntry e = {0};
        s64 got = 0;
        rc = fsDirRead(&dir, &got, 1, &e);
        if (R_FAILED(rc) || got < 0 || got > 1) { okay = false; break; }
        if (!got) { eof = true; break; }
        if (count == LIST_CAP) { okay = false; break; }
        if (strnlen(e.name, FS_MAX_PATH) >= FS_MAX_PATH || !valid_component(e.name)) {
            okay = false; break;
        }
        if (e.type != FsDirEntryType_Dir && e.type != FsDirEntryType_File) {
            okay = false; break;
        }
        char line[FS_MAX_PATH + 100];
        int n = names ? snprintf(line, sizeof line, "%s\r\n", e.name) :
            snprintf(line, sizeof line, "%cr--r--r-- 1 owner group %lld Jan 01 00:00 %s\r\n",
                     e.type == FsDirEntryType_Dir ? 'd' : '-',
                     (long long)e.file_size, e.name);
        if (n <= 0 || n >= (int)sizeof line || !send_all(data, line, (size_t)n, running)) {
            okay = false; break;
        }
    }
    fsDirClose(&dir);
    return okay && eof;
}

static Result read_file(FsFile *f, s64 offset, u64 size, u64 *got) {
    Result rc = fsFileRead(f, offset, file_buffer, size, FsReadOption_None, got);
    if (R_VALUE(rc) != 0xD401) return rc;
    if (size > 0x4000) size = 0x4000;
    u8 bounce[0x4000];
    rc = fsFileRead(f, offset, bounce, size, FsReadOption_None, got);
    if (R_SUCCEEDED(rc) && *got <= size) memcpy(file_buffer, bounce, (size_t)*got);
    return rc;
}

static bool retrieve(NetConn *data, FsFileSystem *sd, char path[FS_MAX_PATH],
                     s64 offset, volatile bool *running) {
    FsFile f;
    Result rc = fsFsOpenFile(sd, path, FsOpenMode_Read, &f);
    if (R_FAILED(rc)) return false;
    s64 total = -1;
    rc = fsFileGetSize(&f, &total);
    if (R_FAILED(rc) || total < 0 || offset > total) { fsFileClose(&f); return false; }
    bool okay = true;
    while (offset < total && *running) {
        u64 want = (u64)(total - offset);
        if (want > IO_CHUNK) want = IO_CHUNK;
        u64 got = 0;
        rc = read_file(&f, offset, want, &got);
        if (R_FAILED(rc) || got == 0 || got > want ||
            !send_all(data, file_buffer, (size_t)got, running)) { okay = false; break; }
        offset += (s64)got;
    }
    fsFileClose(&f);
    return okay && *running && offset == total;
}

// p54: write support. The link only carries lines, so STOR reads the data socket directly; the connection is
// non-blocking, so a bounded poll keeps the idle rule (a stalled peer cannot hold the worker).
static int recv_into(int fd, void *buf, size_t cap, volatile bool *running) {
    while (*running) {
        struct pollfd p = {0};
        p.fd = fd;
        p.events = POLLIN;
        int pr = poll(&p, 1, 200);
        if (pr < 0) { if (errno == EINTR) continue; return -1; }
        if (pr == 0) { if (!ftp_idle((void *)running, 0)) return -1; continue; }
        ssize_t n = recv(fd, buf, cap, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
        return (int)n;
    }
    return -1;
}

// STOR through libounce's devoptab (the same `sdmc:` layer the plugins use): fopen/fwrite/fflush/fclose. The raw
// fsFsOpenFile(..., FsOpenMode_Write) path answers 0x307202 on a file we just created, so it is not used here.
static Result store(NetConn *data, FsFileSystem *sd, char path[FS_MAX_PATH], s64 rest, volatile bool *running, s64 *written) {
    (void)sd;
    char device[FS_MAX_PATH + 8];
    int dn = snprintf(device, sizeof device, "sdmc:%s", path);
    if (dn <= 0 || dn >= (int)sizeof device) return MAKERESULT(436, 80);
    FILE *fp = fopen(device, rest ? "a+b" : "wb");
    if (!fp) return MAKERESULT(436, 81);
    if (rest && fseek(fp, (long)rest, SEEK_SET) != 0) { fclose(fp); return MAKERESULT(436, 82); }
    s64 off = rest;
    for (;;) {
        int n = recv_into(data->fd, file_buffer, IO_CHUNK, running);
        if (n < 0) { fclose(fp); return MAKERESULT(436, 83); }
        if (n == 0) break;
        size_t put = fwrite(file_buffer, 1, (size_t)n, fp);
        if (put != (size_t)n) { fclose(fp); return MAKERESULT(436, 84); }
        off += (s64)n;
    }
    fflush(fp);
    fclose(fp);
    *written = off - rest;
    return 0;
}

void ftp_sd_client(int control_fd, FsFileSystem *sd, volatile bool *running) {
    ftp_sd_telemetry.accepted++;
    ftp_sd_last_status = 1;
    NetConn control_conn;
    net_conn_init(&control_conn, control_fd);
    ftp_sd_telemetry.nonblocking = control_conn.nonblocking ? 1 : 0;
    if (!control_conn.nonblocking) {
        ftp_sd_last_status = 2;
        ftp_sd_telemetry.greeting_rc = -3;
        ftp_sd_telemetry.greeting_errno = errno;
        close(control_fd);
        return;
    }
    net_conn_set_idle(&control_conn, ftp_idle, (void *)running);
    NetConn *control = &control_conn;
    char cwd[PATH_CAP] = "/";
    int passive = -1;
    s64 rest = 0;
    errno = 0;
    const bool greeting_ok = say(control, "220 SD FTP: read/write\r\n", running);
    ftp_sd_telemetry.greeting_rc = greeting_ok ? 0 : -1;
    ftp_sd_telemetry.greeting_errno = greeting_ok ? 0 : errno;
    if (!greeting_ok) {
        ftp_sd_last_status = 3;
        close(control_fd);
        return;
    }
    ftp_sd_last_status = 4;
    char line[LINE_CAP];
    bool first_recv = true;
    while (*running) {
        errno = 0;
        int got = control->link.recv_line(control->link.user, line, sizeof line);
        if (first_recv) {
            ftp_sd_telemetry.first_recv_rc = got;
            ftp_sd_telemetry.first_recv_errno = got == 1 ? 0 : errno;
            first_recv = false;
        }
        if (got != 1) break;
        ftp_sd_last_status = 6;
        char *arg = strchr(line, ' ');
        if (arg) { *arg++ = 0; while (*arg == ' ') arg++; }
        else arg = "";
        for (char *p = line; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
        if (!strcmp(line, "USER")) say(control, "331 Password accepted without authentication\r\n", running);
        else if (!strcmp(line, "PASS")) say(control, "230 Logged in\r\n", running);
        else if (!strcmp(line, "SYST")) say(control, "215 UNIX Type: L8\r\n", running);
        else if (!strcmp(line, "TYPE") || !strcmp(line, "NOOP")) say(control, "200 OK\r\n", running);
        else if (!strcmp(line, "PWD")) {
            char answer[PATH_CAP + 32];
            snprintf(answer, sizeof answer, "257 \"%s\"\r\n", cwd);
            say(control, answer, running);
        } else if (!strcmp(line, "CWD")) {
            char path[FS_MAX_PATH];
            if (!path_from(cwd, arg, path) || !correct_type(sd, path, FsDirEntryType_Dir))
                say(control, "550 Directory unavailable\r\n", running);
            else {
                size_t length = strnlen(path, sizeof cwd);
                if (length >= sizeof cwd) say(control, "550 Path too long\r\n", running);
                else {
                    memcpy(cwd, path, length + 1);
                    say(control, "250 Directory changed\r\n", running);
                }
            }
        } else if (!strcmp(line, "CDUP")) {
            char *last = strrchr(cwd, '/');
            if (last && last != cwd) *last = 0;
            else snprintf(cwd, sizeof cwd, "/");
            say(control, "200 Directory changed\r\n", running);
        } else if (!strcmp(line, "PASV")) {
            if (passive >= 0) close(passive);
            unsigned ip, port;
            passive = passive_open(control_fd, &ip, &port);
            if (passive < 0) say(control, "425 No data socket\r\n", running);
            else {
                char answer[128];
                snprintf(answer, sizeof answer, "227 Entering Passive Mode (%u,%u,%u,%u,%u,%u)\r\n",
                         (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255,
                         (port >> 8) & 255, port & 255);
                say(control, answer, running);
            }
        } else if (!strcmp(line, "REST")) {
            char *end;
            errno = 0;
            unsigned long long n = strtoull(arg, &end, 10);
            if (!*arg || *end || errno || n > INT64_MAX)
                say(control, "501 Invalid offset\r\n", running);
            else { rest = (s64)n; say(control, "350 Restart position accepted\r\n", running); }
        } else if (!strcmp(line, "SIZE") || !strcmp(line, "RETR") ||
                   !strcmp(line, "LIST") || !strcmp(line, "NLST")) {
            bool listing = !strcmp(line, "LIST") || !strcmp(line, "NLST");
            char path[FS_MAX_PATH];
            if (!path_from(cwd, arg, path) ||
                !correct_type(sd, path, listing ? FsDirEntryType_Dir : FsDirEntryType_File)) {
                say(control, "550 Path unavailable\r\n", running); continue;
            }
            if (!strcmp(line, "SIZE")) {
                FsFile f;
                s64 size = -1;
                Result rc = fsFsOpenFile(sd, path, FsOpenMode_Read, &f);
                if (R_SUCCEEDED(rc)) { rc = fsFileGetSize(&f, &size); fsFileClose(&f); }
                if (R_FAILED(rc) || size < 0) say(control, "550 Size unavailable\r\n", running);
                else {
                    char answer[96];
                    snprintf(answer, sizeof answer, "213 %lld\r\n", (long long)size);
                    say(control, answer, running);
                }
                continue;
            }
            if (passive < 0) { say(control, "425 Use PASV first\r\n", running); continue; }
            say(control, "150 Opening data connection\r\n", running);
            int data_fd = passive_accept(&passive, control_fd, running);
            if (data_fd < 0) { say(control, "425 Data connection failed\r\n", running); continue; }
            NetConn data;
            net_conn_init(&data, data_fd);
            if (!data.nonblocking) {
                close(data_fd);
                say(control, "451 Data socket unavailable\r\n", running);
                continue;
            }
            net_conn_set_idle(&data, ftp_idle, (void *)running);
            bool okay = listing ? list_dir(&data, sd, path, !strcmp(line, "NLST"), running)
                                : retrieve(&data, sd, path, rest, running);
            rest = 0;
            close(data_fd);
            say(control, okay ? "226 Transfer complete\r\n" : "451 Transfer failed\r\n", running);
        } else if (!strcmp(line, "STOR")) {
            char path[FS_MAX_PATH];
            if (!path_from(cwd, arg, path)) { say(control, "550 Invalid path\r\n", running); continue; }
            if (passive < 0) { say(control, "425 Use PASV first\r\n", running); continue; }
            say(control, "150 Opening data connection\r\n", running);
            int data_fd = passive_accept(&passive, control_fd, running);
            if (data_fd < 0) { say(control, "425 Data connection failed\r\n", running); continue; }
            NetConn data;
            net_conn_init(&data, data_fd);
            Result src = MAKERESULT(436, 71);
            s64 written = 0;
            if (data.nonblocking) {
                net_conn_set_idle(&data, ftp_idle, (void *)running);
                src = store(&data, sd, path, rest, running, &written);
            }
            rest = 0;
            close(data_fd);
            if (R_SUCCEEDED(src)) {
                char a[96];
                snprintf(a, sizeof a, "226 Stored %lld bytes\r\n", (long long)written);
                say(control, a, running);
            } else {
                char a[96];
                snprintf(a, sizeof a, "451 Transfer failed: %08x\r\n", (unsigned)R_VALUE(src));
                say(control, a, running);
            }
        } else if (!strcmp(line, "DELE") || !strcmp(line, "MKD") || !strcmp(line, "RMD")) {
            char path[FS_MAX_PATH];
            if (!path_from(cwd, arg, path)) { say(control, "550 Invalid path\r\n", running); continue; }
            Result rc;
            if (!strcmp(line, "DELE")) rc = fsFsDeleteFile(sd, path);
            else if (!strcmp(line, "MKD")) rc = fsFsCreateDirectory(sd, path);
            else rc = fsFsDeleteDirectory(sd, path);
            if (R_SUCCEEDED(rc)) rc = fsFsCommit(sd);
            if (R_FAILED(rc)) { say(control, "550 Operation failed\r\n", running); continue; }
            if (!strcmp(line, "MKD")) { char a[PATH_CAP + 32]; snprintf(a, sizeof a, "257 \"%s\" created\r\n", path); say(control, a, running); }
            else say(control, "250 Done\r\n", running);
        } else if (!strcmp(line, "QUIT")) { say(control, "221 Goodbye\r\n", running); break; }
        else say(control, "502 Command not implemented\r\n", running);
    }
    ftp_sd_last_status = 5;
    if (passive >= 0) close(passive);
    close(control_fd);
}
