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

#include <cstring>
#include <switch.h>
#include "ips_patches.hpp"
#include "application_memory.h"
#include "handle.hpp"
#include "fs_memory.h"
#include "ro_lock.hpp"
#include "session.h"

namespace {

constexpr u32 MaxSessions = 32;
constexpr u32 MaxDmntSessions = 4;
constexpr u32 LdrPortCount = 2;
constexpr u32 DmntPortIndex = 2;
constexpr u32 PortCount = 3;
static_assert(PortCount + MaxSessions + MaxDmntSessions <= 64);
constexpr u64 RegistrationRetryNs = 50000000;
constexpr size_t DmntStackSize = 0x10000;
// 0400000000000037_ro/main.npdm: MainThreadPriority=49 (0x31), allowed [28..59].
constexpr s32 DefaultDmntThreadPriority = 0x31;

// Native RO registers ldr:ro in service space sets 1 and 2 with 16 sessions
// each (matching stock 0400000000000037_ro), and ro:dmnt in set 1. ro:dmnt
// runs on a dedicated worker thread so ldr:ro's synchronous HenServer calls
// (GetHomebrewSession / ProvisionHenControl) can never circular-deadlock
// against HenServer's synchronous ro:dmnt calls.
struct RoPort {
    const char* name;
    u32 space;
    u32 max_sessions;
};
constexpr RoPort ServicePorts[PortCount] = {
    {"ldr:ro", 1, 16},
    {"ldr:ro", 2, 16},
    {"ro:dmnt", 1, MaxDmntSessions},
};
static_assert(ServicePorts[0].max_sessions + ServicePorts[1].max_sessions <= MaxSessions);
static_assert(ServicePorts[DmntPortIndex].max_sessions <= MaxDmntSessions);

class RoServer {
  public:
    void run() {
        // Attempt all three registrations before starting the ro:dmnt worker.
        // On normal boot all three succeed here with zero SM contention; on a
        // hot reload while the previous RO is still exiting, each server thread
        // retries its own port(s) under sm_lock_ until the old RO terminates.
        registerLdrPorts();
        registerDmntPort();
        startDmntThread();

        for (;;) {
            registerLdrPorts();
            if (!dmnt_thread_started_) {
                registerDmntPort();
                serveAllOnce();
            } else {
                serveLdrOnce();
            }
        }
    }

  private:
    static void dmntThreadEntry(void* arg) {
        static_cast<RoServer*>(arg)->runDmnt();
    }

    void startDmntThread() {
        s32 priority = DefaultDmntThreadPriority;
        if (R_FAILED(svcGetThreadPriority(&priority, CUR_THREAD_HANDLE)) ||
            priority < 0 || priority > 0x3f) {
            priority = DefaultDmntThreadPriority;
        }

        Result rc = threadCreate(&dmnt_thread_, &RoServer::dmntThreadEntry, this, nullptr,
                                 DmntStackSize, priority, -2);
        if (R_FAILED(rc)) {
            return;
        }
        rc = threadStart(&dmnt_thread_);
        if (R_FAILED(rc)) {
            threadClose(&dmnt_thread_);
            return;
        }
        dmnt_thread_started_ = true;
    }

    void runDmnt() {
        for (;;) {
            registerDmntPort();
            serveDmntOnce();
        }
    }

    void registerPortHandle(ounce::HandleOwner& slot, u32 port_index) {
        if (slot.get() != INVALID_HANDLE) {
            return;
        }

        Handle port = INVALID_HANDLE;
        Result rc = 0;
        {
            ro::ScopedLock guard(sm_lock_);
            rc = smRegisterServiceInSpace(&port, ServicePorts[port_index].space,
                                          smEncodeName(ServicePorts[port_index].name), false,
                                          ServicePorts[port_index].max_sessions);
        }
        if (R_SUCCEEDED(rc)) {
            slot.reset(port);
        }
    }

    void registerLdrPorts() {
        for (u32 i = 0; i < LdrPortCount; i++) {
            registerPortHandle(ldr_ports_[i], i);
        }
    }

    void registerDmntPort() {
        registerPortHandle(dmnt_port_, DmntPortIndex);
    }

    void acceptLdrSession(u32 port) {
        Handle session = INVALID_HANDLE;
        Result rc = svcAcceptSession(&session, ldr_ports_[port].get());
        if (R_FAILED(rc)) {
            return;
        }

        for (u32 i = 0; i < MaxSessions; i++) {
            if (ldr_sessions_[i].get() != INVALID_HANDLE) {
                continue;
            }
            ldr_sessions_[i].reset(session);
            clients_[i].port_index = port;
            roRecordAcceptedSession(port);
            return;
        }
        svcCloseHandle(session);
    }

    void closeLdrSession(u32 slot) {
        // roSessionClose always releases the client, so the slot can serve
        // the next one; RoDiagnostics counts views it could not unmap.
        roSessionClose(&clients_[slot]);
        ldr_sessions_[slot].reset();
    }

    void dispatchAndReplyLdr(u32 client, void* message) {
        const Handle copied_client = roDispatch(clients_, MaxSessions, client, message);
        s32 index = -1;
        const Result rc = svcReplyAndReceive(&index, nullptr, 0, ldr_sessions_[client].get(), 0);
        if (copied_client != INVALID_HANDLE) {
            svcCloseHandle(copied_client);
        }
        if (rc == KERNELRESULT(ConnectionClosed)) {
            closeLdrSession(client);
        }
    }

    void acceptDmntSession() {
        Handle session = INVALID_HANDLE;
        Result rc = svcAcceptSession(&session, dmnt_port_.get());
        if (R_FAILED(rc)) {
            return;
        }

        for (u32 i = 0; i < MaxDmntSessions; i++) {
            if (dmnt_sessions_[i].get() != INVALID_HANDLE) {
                continue;
            }
            if (dmnt_retry_fs_cleanup_[i]) {
                dmnt_cleanup_results_[i] = roFsMemoryClose(&dmnt_fs_sessions_[i]);
                dmnt_retry_fs_cleanup_[i] = R_FAILED(dmnt_cleanup_results_[i]);
            }
            if (R_SUCCEEDED(dmnt_cleanup_results_[i])) {
                dmnt_sessions_[i].reset(session);
                roRecordAcceptedSession(DmntPortIndex);
                return;
            }
        }
        svcCloseHandle(session);
    }

    void closeDmntSession(u32 slot) {
        dmnt_cleanup_results_[slot] = roFsMemoryClose(&dmnt_fs_sessions_[slot]);
        dmnt_retry_fs_cleanup_[slot] = R_FAILED(dmnt_cleanup_results_[slot]);
        dmnt_sessions_[slot].reset();
    }

    void dispatchAndReplyDmnt(u32 client, void* message) {
        // GetApplicationProcess reads clients_[] and returns a borrowed
        // process handle copied by the kernel during SendReply below. Hold the
        // client-table lock across lookup + non-blocking reply (count=0,
        // timeout=0) so ldr:ro cannot close the handle before SendReply copies
        // it. All other ro:dmnt commands never touch clients_[].
        bool hold_clients_lock = roIsGetApplicationProcessRequest(message);
        if (hold_clients_lock) {
            roLockClients();
        }
        const bool handled = roServeApplicationMemory(message, clients_, MaxSessions);
        if (!handled) {
            if (hold_clients_lock) {
                roUnlockClients();
                hold_clients_lock = false;
            }
            roFsMemoryDispatch(message, &dmnt_fs_sessions_[client]);
        }
        s32 index = -1;
        const Result rc = svcReplyAndReceive(&index, nullptr, 0, dmnt_sessions_[client].get(), 0);
        if (hold_clients_lock) {
            roUnlockClients();
        }
        if (rc == KERNELRESULT(ConnectionClosed)) {
            closeDmntSession(client);
        }
    }

    void serveLdrOnce() {
        Handle handles[LdrPortCount + MaxSessions];
        u32 slots[LdrPortCount + MaxSessions];
        s32 count = 0;

        bool all_ports_ready = true;
        for (u32 i = 0; i < LdrPortCount; i++) {
            if (ldr_ports_[i].get() != INVALID_HANDLE) {
                handles[count] = ldr_ports_[i].get();
                slots[count++] = i;
            } else {
                all_ports_ready = false;
            }
        }
        for (u32 i = 0; i < MaxSessions; i++) {
            if (ldr_sessions_[i].get() != INVALID_HANDLE) {
                handles[count] = ldr_sessions_[i].get();
                slots[count++] = LdrPortCount + i;
            }
        }
        if (!count) {
            svcSleepThread(RegistrationRetryNs);
            return;
        }

        void* message = armGetTls();
        std::memset(message, 0, 0x100);
        s32 index = -1;
        const u64 timeout = all_ports_ready ? UINT64_MAX : RegistrationRetryNs;
        const Result rc = svcReplyAndReceive(&index, handles, count, INVALID_HANDLE, timeout);
        if (index < 0 || index >= count) {
            return;
        }

        const u32 slot = slots[index];
        if (slot < LdrPortCount) {
            if (R_SUCCEEDED(rc)) {
                acceptLdrSession(slot);
            }
            return;
        }

        const u32 client = slot - LdrPortCount;
        if (R_FAILED(rc)) {
            if (rc == KERNELRESULT(ConnectionClosed)) {
                closeLdrSession(client);
            }
            return;
        }
        if (hipcParseRequest(message).meta.type == CmifCommandType_Close) {
            closeLdrSession(client);
            return;
        }

        dispatchAndReplyLdr(client, message);
    }

    void serveDmntOnce() {
        Handle handles[1 + MaxDmntSessions];
        u32 slots[1 + MaxDmntSessions];
        s32 count = 0;

        const bool port_ready = dmnt_port_.get() != INVALID_HANDLE;
        if (port_ready) {
            handles[count] = dmnt_port_.get();
            slots[count++] = 0;
        }
        for (u32 i = 0; i < MaxDmntSessions; i++) {
            if (dmnt_sessions_[i].get() != INVALID_HANDLE) {
                handles[count] = dmnt_sessions_[i].get();
                slots[count++] = 1 + i;
            }
        }
        if (!count) {
            svcSleepThread(RegistrationRetryNs);
            return;
        }

        void* message = armGetTls();
        std::memset(message, 0, 0x100);
        s32 index = -1;
        const u64 timeout = port_ready ? UINT64_MAX : RegistrationRetryNs;
        const Result rc = svcReplyAndReceive(&index, handles, count, INVALID_HANDLE, timeout);
        if (index < 0 || index >= count) {
            return;
        }

        const u32 slot = slots[index];
        if (slot == 0) {
            if (R_SUCCEEDED(rc)) {
                acceptDmntSession();
            }
            return;
        }

        const u32 client = slot - 1;
        if (R_FAILED(rc)) {
            if (rc == KERNELRESULT(ConnectionClosed)) {
                closeDmntSession(client);
            }
            return;
        }
        if (hipcParseRequest(message).meta.type == CmifCommandType_Close) {
            closeDmntSession(client);
            return;
        }

        dispatchAndReplyDmnt(client, message);
    }

    // Single-threaded fallback used only if creating/starting dmnt_thread_ fails.
    void serveAllOnce() {
        constexpr u32 DmntSessionBase = PortCount + MaxSessions;
        Handle handles[PortCount + MaxSessions + MaxDmntSessions];
        u32 slots[PortCount + MaxSessions + MaxDmntSessions];
        s32 count = 0;

        bool all_ports_ready = true;
        for (u32 i = 0; i < LdrPortCount; i++) {
            if (ldr_ports_[i].get() != INVALID_HANDLE) {
                handles[count] = ldr_ports_[i].get();
                slots[count++] = i;
            } else {
                all_ports_ready = false;
            }
        }
        if (dmnt_port_.get() != INVALID_HANDLE) {
            handles[count] = dmnt_port_.get();
            slots[count++] = DmntPortIndex;
        } else {
            all_ports_ready = false;
        }
        for (u32 i = 0; i < MaxSessions; i++) {
            if (ldr_sessions_[i].get() != INVALID_HANDLE) {
                handles[count] = ldr_sessions_[i].get();
                slots[count++] = PortCount + i;
            }
        }
        for (u32 i = 0; i < MaxDmntSessions; i++) {
            if (dmnt_sessions_[i].get() != INVALID_HANDLE) {
                handles[count] = dmnt_sessions_[i].get();
                slots[count++] = DmntSessionBase + i;
            }
        }
        if (!count) {
            svcSleepThread(RegistrationRetryNs);
            return;
        }

        void* message = armGetTls();
        std::memset(message, 0, 0x100);
        s32 index = -1;
        const u64 timeout = all_ports_ready ? UINT64_MAX : RegistrationRetryNs;
        const Result rc = svcReplyAndReceive(&index, handles, count, INVALID_HANDLE, timeout);
        if (index < 0 || index >= count) {
            return;
        }

        const u32 slot = slots[index];
        if (slot < LdrPortCount) {
            if (R_SUCCEEDED(rc)) {
                acceptLdrSession(slot);
            }
            return;
        }
        if (slot == DmntPortIndex) {
            if (R_SUCCEEDED(rc)) {
                acceptDmntSession();
            }
            return;
        }
        if (slot < DmntSessionBase) {
            const u32 client = slot - PortCount;
            if (R_FAILED(rc)) {
                if (rc == KERNELRESULT(ConnectionClosed)) {
                    closeLdrSession(client);
                }
                return;
            }
            if (hipcParseRequest(message).meta.type == CmifCommandType_Close) {
                closeLdrSession(client);
                return;
            }
            dispatchAndReplyLdr(client, message);
            return;
        }

        const u32 client = slot - DmntSessionBase;
        if (R_FAILED(rc)) {
            if (rc == KERNELRESULT(ConnectionClosed)) {
                closeDmntSession(client);
            }
            return;
        }
        if (hipcParseRequest(message).meta.type == CmifCommandType_Close) {
            closeDmntSession(client);
            return;
        }
        dispatchAndReplyDmnt(client, message);
    }

    ro::Lock sm_lock_;
    Thread dmnt_thread_ = {};
    bool dmnt_thread_started_ = false;

    ounce::HandleOwner ldr_ports_[LdrPortCount];
    ounce::HandleOwner ldr_sessions_[MaxSessions];
    RoSession clients_[MaxSessions] = {};

    ounce::HandleOwner dmnt_port_;
    ounce::HandleOwner dmnt_sessions_[MaxDmntSessions];
    RoFsPatchSession dmnt_fs_sessions_[MaxDmntSessions] = {};
    Result dmnt_cleanup_results_[MaxDmntSessions] = {};
    bool dmnt_retry_fs_cleanup_[MaxDmntSessions] = {};
};

RoServer g_server;

} // namespace

// libounce-nx runtime hooks must have C linkage.
extern "C" {
u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;

void __appInit(void) {
}

void __appExit(void) {
    roClosePatchFilesystem();
}
}

int main(int argc, char** argv) {
    NX_IGNORE_ARG(argc);
    NX_IGNORE_ARG(argv);
    Result rc = smInitialize();
    if (R_FAILED(rc)) {
        return static_cast<int>(rc);
    }
    g_server.run();
}
