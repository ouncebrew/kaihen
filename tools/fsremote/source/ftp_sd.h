#pragma once
#include <switch.h>

// Diagnostic for offline/hardware gate: 1 accepted, 2 nonblocking failed,
// 3 greeting send failed, 4 greeting sent, 5 closed while waiting, 6 command received.
extern volatile int ftp_sd_last_status;
typedef struct {
    volatile u32 accepted;
    volatile int nonblocking;
    volatile int greeting_rc;
    volatile int greeting_errno;
    volatile int first_recv_rc;
    volatile int first_recv_errno;
} FtpSdTelemetry;
extern FtpSdTelemetry ftp_sd_telemetry;
void ftp_sd_reset_telemetry(void);

// Runs one read-only control client at a time. Caller owns the socket and SD FS.
void ftp_sd_client(int control, FsFileSystem *sd, volatile bool *running);
