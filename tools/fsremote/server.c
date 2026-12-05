// Offline, loopback-only integration harness. No Switch service or NAS access.
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "bis.h"
#include "net.h"
#include "shim.h"
#include "host_research.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static volatile sig_atomic_t stopped;
static int sd_root;
static BisTable table;
static int nand_listener, ftp_listener, research_listener;
static HostResearch research_backend;

static void stop_now(int signum) { (void)signum; stopped = 1; }

static int loopback_listener(unsigned *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u);
    a.sin_port = 0;
    socklen_t n = sizeof a;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 2) ||
        getsockname(fd, (struct sockaddr *)&a, &n)) { close(fd); return -1; }
    *port = ntohs(a.sin_port);
    return fd;
}

static int accept_ready(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, 100) <= 0) return -1;
    return accept(fd, NULL, NULL);
}

static bool nand_idle(void *unused, u64 idle_ns) {
    (void)unused;
    return !stopped && idle_ns < 10ULL * 1000000000ULL;
}

static void *nand_worker(void *unused) {
    (void)unused;
    while (!stopped) {
        int fd = accept_ready(nand_listener);
        if (fd < 0) continue;
        NetConn c;
        BisServeResult result;
        net_conn_init(&c, fd);
        net_conn_set_idle(&c, nand_idle, NULL);
        bis_serve(&c.link, &table, NULL, &result);
        close(fd);
    }
    return NULL;
}

static void *research_worker(void *unused) {
    (void)unused;
    while (!stopped) {
        int fd = accept_ready(research_listener);
        if (fd < 0) continue;
        NetConn c;
        net_conn_init(&c, fd);
        net_conn_set_idle(&c, nand_idle, NULL);
        research_serve(&c.link, &host_research_ops, &research_backend);
        close(fd);
    }
    host_research_ops.close(&research_backend);
    return NULL;
}

static bool send_all(int fd, const void *buffer, size_t n) {
    const unsigned char *p = buffer;
    while (n) {
        ssize_t sent = send(fd, p, n, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return false;
        p += sent;
        n -= (size_t)sent;
    }
    return true;
}

static bool line_read(int fd, char *out, size_t cap) {
    size_t n = 0;
    for (;;) {
        char ch;
        ssize_t got = recv(fd, &ch, 1, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        if (ch == '\n') { out[n] = 0; return true; }
        if (ch == '\r') continue;
        if (n + 1 >= cap) return false;
        out[n++] = ch;
    }
}

static bool reply(int fd, const char *s) { return send_all(fd, s, strlen(s)); }

// Logical paths have no dot segments. The root descriptor is never exposed to clients.
static bool logical_path(const char *cwd, const char *arg, char out[512]) {
    if (!arg || !*arg) arg = cwd;
    char raw[512];
    int n = snprintf(raw, sizeof raw, "%s%s%s", arg[0] == '/' ? "" : cwd,
                     arg[0] == '/' || !strcmp(cwd, "/") ? "" : "/", arg);
    if (n < 0 || n >= (int)sizeof raw) return false;
    size_t used = 0;
    out[used++] = '/';
    for (char *part = strtok(raw, "/"); part; part = strtok(NULL, "/")) {
        if (!strcmp(part, ".") || !strcmp(part, "..")) return false;
        size_t len = strlen(part);
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)part[i];
            if (c < 33 || c > 126 || c == '\\' || c == ':') return false;
        }
        if (used + len + 1 >= 512) return false;
        if (used > 1) out[used++] = '/';
        memcpy(out + used, part, len);
        used += len;
    }
    out[used] = 0;
    return true;
}

static int open_inside(const char *logical, bool directory) {
    int fd = dup(sd_root);
    if (fd < 0) return -1;
    if (!strcmp(logical, "/")) {
        if (directory) return fd;
        close(fd);
        return -1;
    }
    char path[512];
    snprintf(path, sizeof path, "%s", logical + 1);
    char *save = NULL;
    for (char *part = strtok_r(path, "/", &save); part;) {
        char *next = strtok_r(NULL, "/", &save);
        int flags = O_RDONLY | O_NOFOLLOW | ((next || directory) ? O_DIRECTORY : 0);
        int child = openat(fd, part, flags);
        close(fd);
        if (child < 0) return -1;
        fd = child;
        part = next;
    }
    struct stat st;
    if (fstat(fd, &st) || (directory ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))) {
        close(fd);
        return -1;
    }
    return fd;
}

static int data_accept(int *passive) {
    if (*passive < 0) return -1;
    int listening = *passive;
    *passive = -1;
    struct pollfd p = { .fd = listening, .events = POLLIN };
    int fd = poll(&p, 1, 3000) > 0 ? accept(listening, NULL, NULL) : -1;
    close(listening);
    return fd;
}

static bool ftp_list(int data, const char *path, bool names_only) {
    int fd = open_inside(path, true);
    if (fd < 0) return false;
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return false; }
    struct dirent *entry;
    char line[768];
    bool okay = true;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        struct stat st;
        if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) ||
            (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) continue;
        int len = names_only ? snprintf(line, sizeof line, "%s\r\n", entry->d_name) :
            snprintf(line, sizeof line, "%cr--r--r-- 1 owner group %lld Jan 01 00:00 %s\r\n",
                     S_ISDIR(st.st_mode) ? 'd' : '-', (long long)st.st_size, entry->d_name);
        if (len <= 0 || len >= (int)sizeof line || !send_all(data, line, (size_t)len)) {
            okay = false; break;
        }
    }
    closedir(dir);
    return okay;
}

static bool ftp_retr(int data, int file, uint64_t offset) {
    unsigned char buffer[65536];
    if (lseek(file, (off_t)offset, SEEK_SET) < 0) return false;
    for (;;) {
        ssize_t n = read(file, buffer, sizeof buffer);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (!n) return true;
        if (!send_all(data, buffer, (size_t)n)) return false;
    }
}

static void ftp_client(int control) {
    char cwd[512] = "/";
    int passive = -1;
    uint64_t rest = 0;
    reply(control, "220 Offline read-only SD fixture FTP\r\n");
    char line[1024];
    while (!stopped && line_read(control, line, sizeof line)) {
        char *arg = strchr(line, ' ');
        if (arg) { *arg++ = 0; while (*arg == ' ') arg++; }
        else arg = "";
        for (char *p = line; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
        if (!strcmp(line, "USER")) reply(control, "331 Password accepted without authentication\r\n");
        else if (!strcmp(line, "PASS")) reply(control, "230 Read-only session\r\n");
        else if (!strcmp(line, "SYST")) reply(control, "215 UNIX Type: L8\r\n");
        else if (!strcmp(line, "TYPE")) reply(control, "200 Type set\r\n");
        else if (!strcmp(line, "NOOP")) reply(control, "200 OK\r\n");
        else if (!strcmp(line, "PWD")) {
            char answer[600];
            snprintf(answer, sizeof answer, "257 \"%s\"\r\n", cwd);
            reply(control, answer);
        } else if (!strcmp(line, "CWD")) {
            char path[512];
            int fd = logical_path(cwd, arg, path) ? open_inside(path, true) : -1;
            if (fd < 0) reply(control, "550 Directory unavailable\r\n");
            else { close(fd); snprintf(cwd, sizeof cwd, "%s", path); reply(control, "250 Directory changed\r\n"); }
        } else if (!strcmp(line, "CDUP")) {
            char *last = strrchr(cwd, '/');
            if (last && last != cwd) *last = 0;
            else snprintf(cwd, sizeof cwd, "/");
            reply(control, "200 Directory changed\r\n");
        } else if (!strcmp(line, "PASV")) {
            if (passive >= 0) close(passive);
            unsigned port;
            passive = loopback_listener(&port);
            if (passive < 0) reply(control, "425 No data socket\r\n");
            else {
                char answer[128];
                snprintf(answer, sizeof answer, "227 Entering Passive Mode (127,0,0,1,%u,%u)\r\n", port >> 8, port & 255);
                reply(control, answer);
            }
        } else if (!strcmp(line, "REST")) {
            char *end;
            errno = 0;
            unsigned long long n = strtoull(arg, &end, 10);
            if (!*arg || *end || errno || n > INT64_MAX) reply(control, "501 Invalid offset\r\n");
            else { rest = n; reply(control, "350 Restart position accepted\r\n"); }
        } else if (!strcmp(line, "SIZE") || !strcmp(line, "RETR") ||
                   !strcmp(line, "LIST") || !strcmp(line, "NLST")) {
            char path[512];
            bool listing = !strcmp(line, "LIST") || !strcmp(line, "NLST");
            int file = logical_path(cwd, arg, path) ? open_inside(path, listing) : -1;
            if (file < 0) { reply(control, "550 Path unavailable\r\n"); continue; }
            if (!strcmp(line, "SIZE")) {
                struct stat st; fstat(file, &st);
                char answer[96];
                snprintf(answer, sizeof answer, "213 %lld\r\n", (long long)st.st_size);
                reply(control, answer); close(file); continue;
            }
            close(file);
            if (passive < 0) { reply(control, "425 Use PASV first\r\n"); continue; }
            reply(control, "150 Opening data connection\r\n");
            int data = data_accept(&passive);
            if (data < 0) { reply(control, "425 Data connection timed out\r\n"); continue; }
            bool okay;
            if (listing) okay = ftp_list(data, path, !strcmp(line, "NLST"));
            else {
                file = open_inside(path, false);
                okay = file >= 0 && ftp_retr(data, file, rest);
                if (file >= 0) close(file);
                rest = 0;
            }
            close(data);
            reply(control, okay ? "226 Transfer complete\r\n" : "451 Transfer failed\r\n");
        } else if (!strcmp(line, "QUIT")) { reply(control, "221 Goodbye\r\n"); break; }
        else reply(control, "502 Command unavailable in read-only mode\r\n");
    }
    if (passive >= 0) close(passive);
    close(control);
}

static void *ftp_worker(void *unused) {
    (void)unused;
    while (!stopped) {
        int fd = accept_ready(ftp_listener);
        if (fd >= 0) ftp_client(fd);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s FIXTURE_SD_DIR FIXTURE_NAND_FILE\n", argv[0]); return 2; }
    struct stat st;
    if (stat(argv[2], &st) || !S_ISREG(st.st_mode)) return 2;
    sd_root = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (sd_root < 0) return 2;
    shim_init(argv[1]);
    shim_storage_set(20, argv[2]);
    char bcat_fixture[1200];
    char codefs_fixture[1200];
    snprintf(bcat_fixture, sizeof bcat_fixture, "%s/captures/probe.bin", argv[1]);
    snprintf(codefs_fixture, sizeof codefs_fixture, "%s/captures/large.bin", argv[1]);
    host_research_init(&research_backend, codefs_fixture, bcat_fixture);
    table.count = table.openable_count = 1;
    table.parts[0].id = 20;
    table.parts[0].openable = true;
    table.parts[0].size = st.st_size;
    snprintf(table.parts[0].name, sizeof table.parts[0].name, "UserDataRoot_fixture");
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, stop_now);
    signal(SIGINT, stop_now);
    unsigned nand_port, ftp_port, research_port;
    nand_listener = loopback_listener(&nand_port);
    ftp_listener = loopback_listener(&ftp_port);
    research_listener = loopback_listener(&research_port);
    if (nand_listener < 0 || ftp_listener < 0 || research_listener < 0) return 1;
    pthread_t nand_thread, ftp_thread, research_thread;
    if (pthread_create(&nand_thread, NULL, nand_worker, NULL) ||
        pthread_create(&ftp_thread, NULL, ftp_worker, NULL) ||
        pthread_create(&research_thread, NULL, research_worker, NULL)) return 1;
    printf("NAND_PORT=%u FTP_PORT=%u RESEARCH_PORT=%u\n", nand_port, ftp_port, research_port);
    fflush(stdout);
    pthread_join(nand_thread, NULL);
    pthread_join(ftp_thread, NULL);
    pthread_join(research_thread, NULL);
    close(nand_listener); close(ftp_listener); close(research_listener); close(sd_root);
    return 0;
}
