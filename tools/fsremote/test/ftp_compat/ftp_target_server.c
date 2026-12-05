#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ftp_sd.h"
#include "shim.h"

static volatile bool running = true;
static void stop_server(int signal_number) { (void)signal_number; running = false; }

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    signal(SIGTERM, stop_server);
    signal(SIGINT, stop_server);
    signal(SIGPIPE, SIG_IGN);
    shim_init(argv[1]);
    FsFileSystem fs = { .root = argv[1] };
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return 2;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u);
    socklen_t len = sizeof a;
    if (bind(listener, (struct sockaddr *)&a, len) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&a, &len)) return 2;
    printf("FTP_TARGET_PORT=%u\n", ntohs(a.sin_port));
    fflush(stdout);
    while (running) {
        struct pollfd p = { .fd = listener, .events = POLLIN };
        if (poll(&p, 1, 100) <= 0) continue;
        int fd = accept(listener, NULL, NULL);
        if (fd >= 0) ftp_sd_client(fd, &fs, &running);
    }
    close(listener);
    return 0;
}
