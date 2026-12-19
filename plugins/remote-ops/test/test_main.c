#define _DARWIN_C_SOURCE 1
#define REMOTE_OPS_HOST_TEST 1
#define main plugin_entry
#include "../source/main.c"
#undef main
#include <assert.h>
#include <pthread.h>
#include <openssl/hmac.h>

Result pluginRuntimeInitialize(Handle *ready) { *ready = 1; return 1; }
void pluginRuntimeExit(void) {}
Result fsInitialize(void) { return 1; }
void fsExit(void) {}
Result fsdevMountSdmc(void) { return 1; }
int fsdevUnmountDevice(const char *name) { (void)name; return 0; }
Result socketInitializeDefault(void) { return 1; }
void socketExit(void) {}
Result svcSignalEvent(Handle ready) { (void)ready; return 1; }
void svcSleepThread(int64_t ns) { (void)ns; }
void randomGet(void *out, size_t n) { memset(out, 0x5a, n); }

typedef struct {
    int fd;
    char *path;
    char *size;
    char *sha;
    bool result;
} PutTask;

static void *put_worker(void *arg) {
    PutTask *task = arg;
    task->result = put_file(task->fd, task->path, task->size, task->sha);
    close(task->fd);
    return NULL;
}

static void *session_worker(void *arg) {
    int fd = *(int *)arg;
    serve_client(fd);
    close(fd);
    return NULL;
}

static void check_sessions(void) {
    int ends[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, session_worker, &ends[1]) == 0);
    char reply[LINE_CAP];
    assert(read_line(ends[0], reply) && strncmp(reply, "CHALLENGE ", 10) == 0);
    unsigned char nonce[32], digest[EVP_MAX_MD_SIZE]; unsigned n = 0;
    assert(strlen(reply) == 74);
    for (size_t i = 0; i < 32; ++i) {
        unsigned x = 0;
        assert(sscanf(reply + 10 + 2*i, "%2x", &x) == 1);
        nonce[i] = (unsigned char)x;
    }
    assert(HMAC(EVP_sha256(), remote_ops_key, sizeof remote_ops_key,
                nonce, sizeof nonce, digest, &n) && n == 32);
    char hex[65], auth[80];
    hex_encode(digest, n, hex);
    snprintf(auth, sizeof auth, "AUTH %s\n", hex);
    assert(send_exact(ends[0], auth, strlen(auth)));
    assert(read_line(ends[0], reply) && strcmp(reply, "OK AUTH") == 0);
    assert(send_exact(ends[0], "INFO\n", 5));
    assert(read_line(ends[0], reply) &&
           strcmp(reply, "REMOTE_OPS 2 HASH GET PUT_INBOX INSTALL REPLACE ROLLBACK DELETE_INBOX STAT WHOAMI PROCESS SERVICE NS49 DATAID DUMP_NS49 DUMP_DATAID") == 0);
    assert(send_exact(ends[0], "WHOAMI\n", 7));
    assert(read_line(ends[0], reply) && strcmp(reply, "WHOAMI HOST_TEST") == 0);
    assert(send_exact(ends[0], "PROCESS 040000000000003a\n", 25));
    assert(read_line(ends[0], reply) && strcmp(reply, "PROCESS HOST_TEST") == 0);
    assert(send_exact(ends[0], "NS49\n", 5));
    assert(read_line(ends[0], reply) && strcmp(reply, "NS49 HOST_TEST") == 0);
    assert(send_exact(ends[0], "DATAID 0819\n", 12));
    assert(read_line(ends[0], reply) && strcmp(reply, "DATAID HOST_TEST") == 0);
    assert(send_exact(ends[0], "DUMP_NS49\n", 10));
    assert(read_line(ends[0], reply) && strcmp(reply, "CAPTURE HOST_TEST") == 0);
    assert(send_exact(ends[0], "QUIT\n", 5));
    assert(read_line(ends[0], reply) && strcmp(reply, "BYE") == 0);
    assert(pthread_join(thread, NULL) == 0);
    close(ends[0]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(pthread_create(&thread, NULL, session_worker, &ends[1]) == 0);
    assert(read_line(ends[0], reply));
    assert(send_exact(ends[0],
           "AUTH 0000000000000000000000000000000000000000000000000000000000000000\n", 70));
    assert(read_line(ends[0], reply) && strcmp(reply, "ERR AUTH") == 0);
    assert(pthread_join(thread, NULL) == 0);
    close(ends[0]);
}

static void check_paths(void) {
    assert(valid_path("/switch/ns2-remote-inbox/next.nro", true));
    assert(valid_path("/kaihen/payload.js", false));
    assert(!valid_path("/switch/ns2-remote-inbox/../kaihen/main", true));
    assert(!valid_path("/switch/ns2-remote-inbox//next.nro", true));
    assert(!valid_path("/switch/ns2-remote-inbox/nested/next.nro", true));
    assert(!valid_path("/switch/ns2-remote-inbox/audit.log", true));
    assert(!valid_path("/switch/ns2-remote-inbox/next.partial", true));
    assert(!valid_path("sdmc:/switch/next.nro", false));
}

static void check_hmac(void) {
    unsigned char nonce[32], ours[32], expected[EVP_MAX_MD_SIZE];
    unsigned out_size = 0;
    memset(nonce, 0xa7, sizeof nonce);
    hmac_nonce(nonce, ours);
    assert(HMAC(EVP_sha256(), remote_ops_key, sizeof remote_ops_key,
                nonce, sizeof nonce, expected, &out_size));
    assert(out_size == 32 && memcmp(ours, expected, 32) == 0);
}

static void check_transfer(void) {
    char dir[] = "/tmp/remote-ops-test-XXXXXX";
    assert(mkdtemp(dir));
    assert(chdir(dir) == 0);
    assert(mkdir("sdmc:", 0700) == 0);
    assert(mkdir("sdmc:/switch", 0700) == 0);
    const char payload[] = "verified private staging bytes";
    unsigned char hash[32]; char digest[65];
    hash_bytes(payload, sizeof payload - 1, hash);
    hex_encode(hash, sizeof hash, digest);
    int ends[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    PutTask task = {ends[1], "/switch/ns2-remote-inbox/next.nro", "30", digest, false};
    assert(sizeof payload - 1 == 30);
    pthread_t thread; assert(pthread_create(&thread, NULL, put_worker, &task) == 0);
    char reply[LINE_CAP];
    assert(read_line(ends[0], reply) && strcmp(reply, "READY") == 0);
    assert(send_exact(ends[0], payload, sizeof payload - 1));
    assert(read_line(ends[0], reply));
    char expected_reply[80]; snprintf(expected_reply, sizeof expected_reply, "STORED %s", digest);
    assert(strcmp(reply, expected_reply) == 0);
    assert(pthread_join(thread, NULL) == 0 && task.result);
    close(ends[0]);
    FILE *stored = fopen("sdmc:/switch/ns2-remote-inbox/next.nro", "rb");
    assert(stored);
    char observed[sizeof payload] = {0};
    assert(fread(observed, 1, sizeof payload - 1, stored) == sizeof payload - 1);
    fclose(stored);
    assert(memcmp(observed, payload, sizeof payload - 1) == 0);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(stat_file(ends[1], task.path));
    assert(read_line(ends[0], reply) && strncmp(reply, "STAT 30 ", 8) == 0);
    close(ends[0]); close(ends[1]);

    // Re-upload cannot silently overwrite a staged file.
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(put_file(ends[1], task.path, task.size, task.sha));
    assert(read_line(ends[0], reply) && strcmp(reply, "ERR PUT_EXISTS") == 0);
    close(ends[0]); close(ends[1]);

    // A bad digest must leave no final file.
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    PutTask bad = {ends[1], "/switch/ns2-remote-inbox/bad.nro", "30",
                   "0000000000000000000000000000000000000000000000000000000000000000", false};
    assert(pthread_create(&thread, NULL, put_worker, &bad) == 0);
    assert(read_line(ends[0], reply) && strcmp(reply, "READY") == 0);
    assert(send_exact(ends[0], payload, sizeof payload - 1));
    assert(read_line(ends[0], reply) && strcmp(reply, "ERR PUT_VERIFY") == 0);
    assert(pthread_join(thread, NULL) == 0 && bad.result);
    close(ends[0]);
    struct stat st;
    assert(stat("sdmc:/switch/ns2-remote-inbox/bad.nro", &st) != 0);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(hash_file(ends[1], task.path));
    assert(read_line(ends[0], reply));
    char expected_hash[100]; snprintf(expected_hash, sizeof expected_hash, "HASH 30 %s", digest);
    assert(strcmp(reply, expected_hash) == 0);
    close(ends[0]); close(ends[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(get_file(ends[1], task.path, "0", "30"));
    assert(read_line(ends[0], reply));
    assert(strncmp(reply, "DATA 0 30 30 ", 13) == 0);
    assert(read_exact(ends[0], observed, 30));
    assert(memcmp(observed, payload, 30) == 0);
    close(ends[0]); close(ends[1]);
}

static void check_replace_and_rollback(void) {
    assert(mkdir("sdmc:/kaihen", 0700) == 0);
    const char old_data[] = "old-payload";
    const char new_data[] = "new-payload";
    FILE *file = fopen("sdmc:/kaihen/payload.js", "wb");
    assert(file && fwrite(old_data, 1, sizeof old_data - 1, file) == sizeof old_data - 1);
    assert(fclose(file) == 0);
    file = fopen("sdmc:/switch/ns2-remote-inbox/replacement.js", "wb");
    assert(file && fwrite(new_data, 1, sizeof new_data - 1, file) == sizeof new_data - 1);
    assert(fclose(file) == 0);
    unsigned char raw[32]; char old_hash[65], new_hash[65];
    hash_bytes(old_data, sizeof old_data - 1, raw); hex_encode(raw, 32, old_hash);
    hash_bytes(new_data, sizeof new_data - 1, raw); hex_encode(raw, 32, new_hash);
    int ends[2]; char reply[LINE_CAP];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(replace_file(ends[1], "/switch/ns2-remote-inbox/replacement.js",
                        "/kaihen/payload.js", new_hash, new_hash));
    assert(read_line(ends[0], reply) && strcmp(reply, "ERR REPLACE_HASH") == 0);
    close(ends[0]); close(ends[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(replace_file(ends[1], "/switch/ns2-remote-inbox/replacement.js",
                        "/kaihen/payload.js", old_hash, new_hash));
    assert(read_line(ends[0], reply) && strcmp(reply, "REPLACED") == 0);
    close(ends[0]); close(ends[1]);
    unsigned long long size; char digest[65];
    assert(file_digest("sdmc:/kaihen/payload.js", &size, digest) &&
           size == sizeof new_data - 1 && strcmp(digest, new_hash) == 0);
    assert(file_digest("sdmc:/kaihen/payload.js.remote-bak", &size, digest) &&
           size == sizeof old_data - 1 && strcmp(digest, old_hash) == 0);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(rollback_file(ends[1], "/kaihen/payload.js", new_hash, old_hash));
    assert(read_line(ends[0], reply) && strcmp(reply, "ROLLED_BACK") == 0);
    close(ends[0]); close(ends[1]);
    assert(file_digest("sdmc:/kaihen/payload.js", &size, digest) &&
           size == sizeof old_data - 1 && strcmp(digest, old_hash) == 0);
    assert(file_digest("sdmc:/kaihen/payload.js.remote-failed", &size, digest) &&
           size == sizeof new_data - 1 && strcmp(digest, new_hash) == 0);
}

static void check_install_and_delete(void) {
    const char content[] = "remote-install-control";
    const char *stage = "/switch/ns2-remote-inbox/install-smoke.txt";
    const char *target = "/switch/installed-smoke.txt";
    FILE *file = fopen("sdmc:/switch/ns2-remote-inbox/install-smoke.txt", "wb");
    assert(file && fwrite(content, 1, sizeof content - 1, file) == sizeof content - 1);
    assert(fclose(file) == 0);
    unsigned char raw[32]; char digest[65], reply[LINE_CAP];
    hash_bytes(content, sizeof content - 1, raw); hex_encode(raw, 32, digest);
    int ends[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(install_file(ends[1], stage, target, digest));
    assert(read_line(ends[0], reply) && strcmp(reply, "INSTALLED") == 0);
    close(ends[0]); close(ends[1]);
    unsigned long long size = 0; char observed[65];
    assert(file_digest("sdmc:/switch/installed-smoke.txt", &size, observed));
    assert(size == sizeof content - 1 && strcmp(observed, digest) == 0);

    const char *remaining = "/switch/ns2-remote-inbox/next.nro";
    file = fopen("sdmc:/switch/ns2-remote-inbox/next.nro", "rb");
    assert(file); char bytes[64]; size_t n = fread(bytes, 1, sizeof bytes, file);fclose(file);
    hash_bytes(bytes, n, raw);hex_encode(raw, 32, digest);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(delete_inbox(ends[1], remaining,
           "0000000000000000000000000000000000000000000000000000000000000000"));
    assert(read_line(ends[0], reply) && strcmp(reply, "ERR DELETE_HASH") == 0);
    close(ends[0]); close(ends[1]);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    assert(delete_inbox(ends[1], remaining, digest));
    assert(read_line(ends[0], reply) && strcmp(reply, "DELETED") == 0);
    close(ends[0]); close(ends[1]);
    struct stat st;
    assert(stat("sdmc:/switch/ns2-remote-inbox/next.nro", &st) != 0);
}

int main(void) {
    check_paths();
    check_hmac();
    check_sessions();
    check_transfer();
    check_replace_and_rollback();
    check_install_and_delete();
    puts("remote ops host controls: PASS");
    return 0;
}
