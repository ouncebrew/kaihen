/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// Host concurrency tests for the two-thread RO split (ldr:ro main thread vs
// ro:dmnt worker thread):
// 1. Proves no RO mutex (g_clients_lock / g_diagnostics_lock) is held across
//    blocking HenServer IPC (roControlCreateHomebrewSession / roControlAdopt),
//    eliminating the circular ldr:ro -> HenServer -> ro:dmnt deadlock.
// 2. Proves roIsGetApplicationProcessRequest identifies only GetApplicationProcess.
// 3. Stress-tests concurrent Initialize / GetHomebrewSession / roSessionClose
//    on ldr:ro against roLockClients + GetApplicationProcess + simulated
//    SendReply + roGetDiagnostics + roRecordAcceptedSession on ro:dmnt,
//    asserting zero handle use-after-close TOCTOU.
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>

#include "../source/application_memory.h"
#include "../source/code_write.h"
#include "../source/control.h"
#include "../source/process_memory.h"
#include "../source/session.h"
#include "switch/result.h"
extern "C" {
#include "switch/arm/cache.h"
#include "switch/kernel/svc.h"
#include "switch/kernel/virtmem.h"
}
#include "switch/sf/cmif.h"
#include "switch/sf/hipc.h"

namespace {

constexpr u64 GamePid = 0x81;
constexpr u64 GameProgramId = 0x0400486024dec000ULL;
constexpr u32 MaxTestHandles = 4096;

// Tracks liveness of mock client process handles (index = handle - 100).
std::atomic<bool> g_handle_alive[MaxTestHandles];

std::mutex g_ipc_gate_mu;
std::condition_variable g_ipc_gate_cv;
bool g_block_control_calls = false;
bool g_entered_control_call = false;
bool g_release_control_call = false;

bool isTrackedHandle(Handle h) {
    return h >= 100 && h < 100 + MaxTestHandles;
}

void buildLdrRequest(u32 words[64], u32 cmd_id, u32 num_data_words, u32 special, Handle handle) {
    std::memset(words, 0, 64 * sizeof(*words));
    words[0] = 6;
    words[1] = 0x80000000u | num_data_words;
    words[2] = special;
    words[3] = static_cast<u32>(GamePid);
    words[5] = handle;
    words[8] = 0x49434653u;
    words[9] = 1;
    words[10] = cmd_id;
}

void buildDmntRequest(u32 words[64], u32 command, const void* payload, u32 payload_size,
                      Handle process) {
    std::memset(words, 0, 64 * sizeof(*words));
    HipcRequest hipc = hipcMakeRequestInline(
        words, .type = CmifCommandType_Request,
        .num_data_words = u32((sizeof(CmifInHeader) + payload_size + 0x10 + 3) / 4),
        .num_copy_handles = process ? 1u : 0u);
    if (process)
        hipc.copy_handles[0] = process;
    auto* header = static_cast<CmifInHeader*>(cmifGetAlignedDataStart(hipc.data_words, words));
    header->magic = CMIF_IN_HEADER_MAGIC;
    header->command_id = command;
    if (payload && payload_size)
        std::memcpy(header + 1, payload, payload_size);
}

Result dmntReplyResult(u32 words[64]) {
    const HipcParsedRequest reply = hipcParseRequest(words);
    const auto* header =
        static_cast<const CmifOutHeader*>(cmifGetAlignedDataStart(reply.data.data_words, words));
    return header->result;
}

Handle dmntReplyHandle(u32 words[64]) {
    const HipcParsedRequest reply = hipcParseRequest(words);
    return reply.meta.num_copy_handles ? reply.data.copy_handles[0] : INVALID_HANDLE;
}

void waitForControlGate() {
    std::unique_lock<std::mutex> lk(g_ipc_gate_mu);
    if (!g_block_control_calls)
        return;
    g_entered_control_call = true;
    g_ipc_gate_cv.notify_all();
    const bool ok = g_ipc_gate_cv.wait_for(lk, std::chrono::seconds(2), [] {
        return g_release_control_call;
    });
    assert(ok && "Deadlock: control IPC call was never released by ro:dmnt thread");
}

void testRequestClassifier() {
    u32 words[64];
    const u64 pid = GamePid;
    buildDmntRequest(words, KaihenRoMemoryCommand_GetApplicationProcess, &pid, sizeof(pid), 0);
    assert(roIsGetApplicationProcessRequest(words));

    const KaihenApplicationMemoryRange range = {GamePid, 0x80000000, 4};
    buildDmntRequest(words, KaihenRoMemoryCommand_QueryApplicationMemory, &range, sizeof(range),
                     100);
    assert(!roIsGetApplicationProcessRequest(words));
    buildDmntRequest(words, KaihenRoMemoryCommand_ReadApplicationMemory, &range, sizeof(range),
                     100);
    assert(!roIsGetApplicationProcessRequest(words));
    buildDmntRequest(words, KaihenRoMemoryCommand_WriteApplicationMemory, &range, sizeof(range),
                     100);
    assert(!roIsGetApplicationProcessRequest(words));
    buildDmntRequest(words, RoDiagnosticsCommand, nullptr, 0, 0);
    assert(!roIsGetApplicationProcessRequest(words));

    // A Control message carrying the same command ID must NOT classify as
    // GetApplicationProcess (or acquire g_clients_lock).
    buildDmntRequest(words, KaihenRoMemoryCommand_GetApplicationProcess, &pid, sizeof(pid), 0);
    words[0] = (words[0] & ~0xffffu) | CmifCommandType_Control;
    assert(!roIsGetApplicationProcessRequest(words));
}

void testNoDeadlockAcrossHenServerIpc() {
    RoSession clients[4] = {};
    const Handle game_handle = 100;
    g_handle_alive[game_handle - 100].store(true, std::memory_order_release);

    u32 init_words[64];
    buildLdrRequest(init_words, RoCmd_Initialize, 10, 3, game_handle);
    roDispatch(clients, 4, 0, init_words);
    assert(init_words[6] == 0 && clients[0].process_handle == game_handle);

    // Scenario 1: ldr:ro blocks inside roControlCreateHomebrewSession (simulating
    // waiting on HenServer while HenServer is simultaneously calling ro:dmnt).
    {
        std::lock_guard<std::mutex> lk(g_ipc_gate_mu);
        g_block_control_calls = true;
        g_entered_control_call = false;
        g_release_control_call = false;
    }

    Handle hb_handle = INVALID_HANDLE;
    std::thread ldr_thread([&] {
        u32 req[64];
        buildLdrRequest(req, RoCmd_GetHomebrewSession, 10, 1, 0);
        hb_handle = roDispatch(clients, 4, 0, req);
        assert(req[6] == 0 && hb_handle == 77);
    });

    // Wait until ldr_thread is parked inside roControlCreateHomebrewSession.
    {
        std::unique_lock<std::mutex> lk(g_ipc_gate_mu);
        const bool entered = g_ipc_gate_cv.wait_for(lk, std::chrono::seconds(2), [] {
            return g_entered_control_call;
        });
        assert(entered);
    }

    // While ldr_thread is blocked in HenServer IPC, ro:dmnt MUST make forward
    // progress on GetApplicationProcess (acquiring roLockClients), diagnostics,
    // and accepted-session recording without blocking on ldr_thread.
    u32 dmnt_words[64];
    const u64 pid = GamePid;
    buildDmntRequest(dmnt_words, KaihenRoMemoryCommand_GetApplicationProcess, &pid, sizeof(pid), 0);
    assert(roIsGetApplicationProcessRequest(dmnt_words));
    roLockClients();
    assert(roServeApplicationMemory(dmnt_words, clients, 4));
    assert(dmntReplyResult(dmnt_words) == 0);
    assert(dmntReplyHandle(dmnt_words) == game_handle);
    assert(g_handle_alive[game_handle - 100].load(std::memory_order_acquire));
    roUnlockClients();

    roRecordAcceptedSession(2);
    const RoDiagnostics diag = roGetDiagnostics();
    assert(diag.accepted_dmnt >= 1);

    // Now unblock HenServer -> ldr:ro finishes cleanly.
    {
        std::lock_guard<std::mutex> lk(g_ipc_gate_mu);
        g_release_control_call = true;
        g_block_control_calls = false;
    }
    g_ipc_gate_cv.notify_all();
    ldr_thread.join();
    assert(hb_handle == 77);

    // Scenario 2: Same invariant for RoCmd_ProvisionHenControl (roControlAdopt).
    {
        std::lock_guard<std::mutex> lk(g_ipc_gate_mu);
        g_block_control_calls = true;
        g_entered_control_call = false;
        g_release_control_call = false;
    }

    std::thread adopt_thread([&] {
        u32 req[64];
        buildLdrRequest(req, RoCmd_ProvisionHenControl, 10, 3, 55);
        roDispatch(clients, 4, 0, req);
        assert(req[6] == 0 && req[8] == 321);
    });

    {
        std::unique_lock<std::mutex> lk(g_ipc_gate_mu);
        const bool entered = g_ipc_gate_cv.wait_for(lk, std::chrono::seconds(2), [] {
            return g_entered_control_call;
        });
        assert(entered);
    }

    buildDmntRequest(dmnt_words, KaihenRoMemoryCommand_GetApplicationProcess, &pid, sizeof(pid), 0);
    roLockClients();
    assert(roServeApplicationMemory(dmnt_words, clients, 4));
    assert(dmntReplyResult(dmnt_words) == 0 && dmntReplyHandle(dmnt_words) == game_handle);
    roUnlockClients();
    (void)roGetDiagnostics();

    {
        std::lock_guard<std::mutex> lk(g_ipc_gate_mu);
        g_release_control_call = true;
        g_block_control_calls = false;
    }
    g_ipc_gate_cv.notify_all();
    adopt_thread.join();

    assert(R_SUCCEEDED(roSessionClose(&clients[0])));
    assert(!g_handle_alive[game_handle - 100].load(std::memory_order_acquire));
}

void testConcurrentClientLifecycleAndLookup() {
    RoSession clients[4] = {};
    constexpr u32 Iterations = 2000;
    std::atomic<bool> dmnt_ready{false};
    std::atomic<bool> done{false};
    std::atomic<u32> found_count{0};

    // Thread B (ro:dmnt): repeatedly queries GetApplicationProcess under
    // roLockClients(), asserts the returned handle is still alive (simulating
    // kernel SendReply copying the handle before unlock), and reads diagnostics.
    std::thread dmnt_thread([&] {
        u32 words[64];
        const u64 pid = GamePid;
        dmnt_ready.store(true, std::memory_order_release);
        do {
            buildDmntRequest(words, KaihenRoMemoryCommand_GetApplicationProcess, &pid, sizeof(pid),
                             0);
            roLockClients();
            const bool handled = roServeApplicationMemory(words, clients, 4);
            assert(handled);
            const Result rc = dmntReplyResult(words);
            if (R_SUCCEEDED(rc)) {
                const Handle h = dmntReplyHandle(words);
                assert(isTrackedHandle(h));
                // Must still be open while roLockClients() is held (zero TOCTOU).
                assert(g_handle_alive[h - 100].load(std::memory_order_acquire));
                found_count.fetch_add(1, std::memory_order_relaxed);
            } else {
                assert(rc == MAKERESULT(Module_Libnx, LibnxError_NotFound));
            }
            roUnlockClients();

            roRecordAcceptedSession(2);
            (void)roGetDiagnostics();
        } while (!done.load(std::memory_order_acquire));
    });

    while (!dmnt_ready.load(std::memory_order_acquire))
        std::this_thread::yield();

    // Thread A (ldr:ro): repeatedly binds a fresh process handle, calls
    // GetHomebrewSession, and closes the session (which closes the handle).
    u32 words[64];
    for (u32 i = 0; i < Iterations; i++) {
        const Handle h = 100 + (i % MaxTestHandles);
        g_handle_alive[h - 100].store(true, std::memory_order_release);

        buildLdrRequest(words, RoCmd_Initialize, 10, 3, h);
        roDispatch(clients, 4, 0, words);
        assert(words[6] == 0);

        buildLdrRequest(words, RoCmd_GetHomebrewSession, 10, 1, 0);
        const Handle copied = roDispatch(clients, 4, 0, words);
        assert(words[6] == 0 && copied == 77);

        roRecordAcceptedSession(0);
        static const u8 dummy_hdr[sizeof(RoDiagnostics::last_image_header)] = {};
        if ((i & 7u) == 0) {
            roRecordImageRejection(dummy_hdr, 0x1000, 0x1000);
        }
        assert(R_SUCCEEDED(roSessionClose(&clients[0])));
        assert(!g_handle_alive[h - 100].load(std::memory_order_acquire));
    }

    done.store(true, std::memory_order_release);
    dmnt_thread.join();
    // Sanity check: both threads actually ran concurrently and recorded diagnostics.
    const RoDiagnostics final_diag = roGetDiagnostics();
    assert(final_diag.accepted_dmnt >= 2);
    assert(final_diag.image_rejections >= Iterations / 8);
    (void)found_count.load();
}

} // namespace

//-----------------------------------------------------------------------------
// Mocked kernel / RO dependencies
//-----------------------------------------------------------------------------

Result roControlAdopt(Handle, u64, u64* pid) {
    waitForControlGate();
    *pid = 321;
    return 0;
}

Result roControlCreateHomebrewSession(Handle process, Handle* out) {
    assert(isTrackedHandle(process));
    assert(g_handle_alive[process - 100].load(std::memory_order_acquire));
    waitForControlGate();
    // ldr:ro is single-threaded: process handle cannot be closed during call.
    assert(g_handle_alive[process - 100].load(std::memory_order_acquire));
    *out = 77;
    return 0;
}

Result svcCloseHandle(Handle handle) {
    if (isTrackedHandle(handle)) {
        const bool was_alive = g_handle_alive[handle - 100].exchange(false, std::memory_order_acq_rel);
        assert(was_alive && "Double close of client process handle");
    }
    return 0;
}

Result svcGetProcessId(u64* pid, Handle handle) {
    if (!isTrackedHandle(handle) || !g_handle_alive[handle - 100].load(std::memory_order_acquire))
        return KERNELRESULT(InvalidHandle);
    *pid = GamePid;
    return 0;
}

Result svcGetInfo(u64* out, u32 type, Handle process, u64) {
    assert(type == InfoType_ProgramId);
    assert(isTrackedHandle(process));
    // Must NEVER be called on a closed handle.
    assert(g_handle_alive[process - 100].load(std::memory_order_acquire));
    *out = GameProgramId;
    return 0;
}

Result svcQueryMemory(MemoryInfo*, u32*, u64) { return 0; }
Result svcQueryProcessMemory(MemoryInfo*, u32*, Handle, u64) { return 0; }
Result svcMapProcessMemory(void*, Handle, u64, u64) { return 0; }
Result svcUnmapProcessMemory(void*, Handle, u64, u64) { return 0; }
Result svcMapProcessCodeMemory(Handle, u64, u64, u64) { return 0; }
Result svcUnmapProcessCodeMemory(Handle, u64, u64, u64) { return 0; }
Result svcSetProcessMemoryPermission(Handle, u64, u64, u32) { return 0; }
Result roMapImage(Handle, const RoImageRequest&, RoLoadedImage*, const RoLoadedImage*, u32, u64*) {
    return 0;
}
Result roUnmapImage(Handle, RoLoadedImage*) { return 0; }
Result roWriteProcessCode(Handle, const RoCodeWriteRequest&, u64*) { return 0; }

extern "C" void virtmemLock(void) {}
extern "C" void virtmemUnlock(void) {}
extern "C" void* virtmemFindAslr(size_t, size_t) { return nullptr; }
extern "C" void armDCacheFlush(void*, size_t) {}
extern "C" void armDCacheClean(void*, size_t) {}
extern "C" void armICacheInvalidate(void*, size_t) {}

int main() {
    testRequestClassifier();
    testNoDeadlockAcrossHenServerIpc();
    testConcurrentClientLifecycleAndLookup();
    return 0;
}
