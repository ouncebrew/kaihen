// One NRO, three read services and a hash-gated next-load request.
#include <switch.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "bis.h"
#include "ftp_sd.h"
#include "net.h"
#include "research.h"

#ifndef __SWITCH2__
#error This application requires the libounce Switch 2 target.
#endif

#define FTP_PORT 1337
#define CLIENT_IDLE_NS (10ULL * 1000000000ULL)
#define RC_SLEEP_VERIFY MAKERESULT(436, 54)

static volatile bool running;
static int nand_listener = -1, ftp_listener = -1, research_listener = -1;
static Thread nand_thread, ftp_thread, research_thread;
static FsFileSystem *sd;
static BisTable table;
static ResearchBackend research_backend;
static bool socket_ready, fs_owned, nand_started, ftp_started, research_started;
static bool sleep_override_active, sleep_was_disabled, sleep_readback;
static Result sleep_start_rc, sleep_verify_rc, sleep_restore_rc;

static bool keep_nand(void *unused, u64 idle_ns) {
    (void)unused;
    return running && idle_ns < CLIENT_IDLE_NS;
}

static void nand_worker(void *unused) {
    (void)unused;
    while (running) {
        int client = net_accept(nand_listener);
        if (client < 0) { svcSleepThread(16 * 1000 * 1000LL); continue; }
        NetConn conn;
        BisServeResult result;
        net_conn_init(&conn, client);
        if (conn.nonblocking) {
            net_conn_set_idle(&conn, keep_nand, NULL);
            bis_serve(&conn.link, &table, NULL, &result);
        }
        net_close(client);
    }
}

static void ftp_worker(void *unused) {
    (void)unused;
    while (running) {
        int client = net_accept(ftp_listener);
        if (client < 0) { svcSleepThread(16 * 1000 * 1000LL); continue; }
        ftp_sd_client(client, sd, &running);
    }
}

static void research_worker(void *unused) {
    (void)unused;
    while (running) {
        int client = net_accept(research_listener);
        if (client < 0) { svcSleepThread(16 * 1000 * 1000LL); continue; }
        NetConn conn;
        net_conn_init(&conn, client);
        if (conn.nonblocking) {
            net_conn_set_idle(&conn, keep_nand, NULL);
            research_serve(&conn.link, &research_switch_ops, &research_backend);
        }
        research_switch_fs_disconnect(&research_backend);
        net_close(client);
    }
}

static void stop_services(void) {
    running = false;
    net_close(nand_listener);
    net_close(ftp_listener);
    net_close(research_listener);
    nand_listener = ftp_listener = research_listener = -1;
    if (nand_started) { threadWaitForExit(&nand_thread); threadClose(&nand_thread); nand_started = false; }
    if (ftp_started) { threadWaitForExit(&ftp_thread); threadClose(&ftp_thread); ftp_started = false; }
    if (research_started) { threadWaitForExit(&research_thread); threadClose(&research_thread); research_started = false; }
    research_switch_ops.close(&research_backend);
    research_switch_fs_disconnect(&research_backend);
    if (research_backend.loader_ready) { fsldrExit(); research_backend.loader_ready = false; }
    research_backend.fs_ready = false;
    if (fs_owned) { fsExit(); fs_owned = false; } // Runtime retains its own reference.
    if (socket_ready) { socketExit(); socket_ready = false; }
    if (sleep_override_active) {
        sleep_restore_rc = appletSetAutoSleepDisabled(sleep_was_disabled);
        if (R_SUCCEEDED(sleep_restore_rc)) {
            bool restored = false;
            sleep_restore_rc = appletIsAutoSleepDisabled(&restored);
            if (R_SUCCEEDED(sleep_restore_rc) && restored != sleep_was_disabled)
                sleep_restore_rc = RC_SLEEP_VERIFY;
            if (R_SUCCEEDED(sleep_restore_rc)) sleep_override_active = false;
        }
    }
}

static Result start_services(void) {
    if (running) return 0;
    if (!sd) return NBE_RC_NET;
    if (sleep_override_active) return sleep_restore_rc;
    sleep_readback = false;
    sleep_verify_rc = 0;
    sleep_start_rc = appletIsAutoSleepDisabled(&sleep_was_disabled);
    if (R_FAILED(sleep_start_rc)) return sleep_start_rc;
    sleep_override_active = true; // Restore the saved state even if the setter reports failure.
    sleep_start_rc = appletSetAutoSleepDisabled(true);
    if (R_FAILED(sleep_start_rc)) {
        Result failure = sleep_start_rc;
        stop_services();
        return failure;
    }
    sleep_verify_rc = appletIsAutoSleepDisabled(&sleep_readback);
    Result rc = sleep_verify_rc;
    if (R_FAILED(rc)) goto failed;
    if (!sleep_readback) { sleep_verify_rc = rc = RC_SLEEP_VERIFY; goto failed; }
    rc = fsInitialize();
    if (R_FAILED(rc)) goto failed;
    fs_owned = true;
    research_backend.fs_ready = true;
    ftp_sd_reset_telemetry();
    // Read-only inventory. Do not promote a failing partition to "openable".
    bis_scan_as(&table, true);
    if (smGetServiceOverride(smEncodeName("fsp-ldr")) != INVALID_HANDLE)
        research_backend.loader_ready = R_SUCCEEDED(fsldrInitialize());
    rc = net_init();
    if (R_FAILED(rc)) goto failed;
    socket_ready = true;
    nand_listener = net_listen_port(&rc, NBE_NET_PORT);
    if (nand_listener < 0) goto failed;
    ftp_listener = net_listen_port(&rc, FTP_PORT);
    if (ftp_listener < 0) goto failed;
    research_listener = net_listen_port(&rc, RESEARCH_PORT);
    if (research_listener < 0) goto failed;
    rc = threadCreate(&nand_thread, nand_worker, NULL, NULL, 0x10000, 0x2C, -2);
    if (R_FAILED(rc)) goto failed;
    rc = threadCreate(&ftp_thread, ftp_worker, NULL, NULL, 0x10000, 0x2C, -2);
    if (R_FAILED(rc)) { threadClose(&nand_thread); goto failed; }
    rc = threadCreate(&research_thread, research_worker, NULL, NULL, 0x10000, 0x2C, -2);
    if (R_FAILED(rc)) { threadClose(&nand_thread); threadClose(&ftp_thread); goto failed; }
    running = true;
    rc = threadStart(&nand_thread);
    if (R_FAILED(rc)) { running = false; threadClose(&nand_thread); threadClose(&ftp_thread); threadClose(&research_thread); goto failed; }
    nand_started = true;
    rc = threadStart(&ftp_thread);
    if (R_FAILED(rc)) { threadClose(&ftp_thread); threadClose(&research_thread); goto failed; }
    ftp_started = true;
    rc = threadStart(&research_thread);
    if (R_FAILED(rc)) { threadClose(&research_thread); goto failed; }
    research_started = true;
    return 0;
failed:
    stop_services();
    return rc;
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    consoleInit(NULL);
    PadState pad;
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    padInitializeDefault(&pad);
    sd = fsdevGetDeviceFileSystem("sdmc");
    // hbloader may reload an NRO in the same process with the same kernel
    // entropy seed; include the current tick so a reload changes INSTANCE.
    research_backend.instance_id = randomGet64() ^ svcGetSystemTick();
    // This remote variant starts its readers as soon as the hbloader launches it.
    Result last = start_services();
    while (appletMainLoop()) {
        if (atomic_load(&research_backend.nextload_requested)) {
            svcSleepThread(200 * 1000 * 1000LL); // Let the READY reply leave TCP.
            break;
        }
        consoleClear();
        printf("NS2 FS Remote 0.5.0-p26 - read-only probes\n\n");
        printf("SD filesystem: %s\n", sd ? "available" : "unavailable");
        printf("Services: %s\n", running ? "ON" : "OFF");
        printf("Sleep guard: %s; start readback: %s\n",
               sleep_override_active ? "active" : "off", sleep_readback ? "true" : "false");
        printf("Sleep set=%08x check=%08x restore=%08x\n",
               (unsigned)R_VALUE(sleep_start_rc), (unsigned)R_VALUE(sleep_verify_rc),
               (unsigned)R_VALUE(sleep_restore_rc));
        if (running) {
            printf("NAND PING/LIST/READ/HASH port %d\n", NBE_NET_PORT);
            printf("SD FTP LIST/SIZE/REST/RETR port %d\n", FTP_PORT);
            printf("CodeFS/BCAT/NS + gated FS map/read port %d\n", RESEARCH_PORT);
            printf("FS memory reads require a private token; other services do not.\n");
            printf("NEXTLOAD is hash-gated and also requires that token.\n");
            printf("FTP accepted=%u nonblock=%d status=%d\n",
                   ftp_sd_telemetry.accepted, ftp_sd_telemetry.nonblocking,
                   ftp_sd_last_status);
            printf("FTP greet rc=%d errno=%d; recv rc=%d errno=%d\n",
                   ftp_sd_telemetry.greeting_rc, ftp_sd_telemetry.greeting_errno,
                   ftp_sd_telemetry.first_recv_rc, ftp_sd_telemetry.first_recv_errno);
        }
        if (R_FAILED(last)) printf("Last start error: 0x%08x\n", last);
        printf("\n[A] start  [B] stop  [+] exit\n");
        consoleUpdate(NULL);
        padUpdate(&pad);
        u64 down = padGetButtonsDown(&pad);
        if (down & HidNpadButton_Plus) break;
        if (down & HidNpadButton_B) stop_services();
        if (down & HidNpadButton_A) last = start_services();
        svcSleepThread(50 * 1000 * 1000LL);
    }
    stop_services();
    consoleExit(NULL);
    return 0;
}
