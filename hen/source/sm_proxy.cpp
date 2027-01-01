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

#include "sm_proxy.hpp"

#include <cstring>
#include "../../libkaihen/source/cmif_server.hpp"

using ounce::sm::Command;
using ounce::sm::Protocol;
using ounce::sm::Request;
using ounce::sm::RequestKind;

namespace {

/// The result for a well-formed request that the proxy does not serve.
constexpr Result UnsupportedCommand = MAKERESULT(Module_Libnx, LibnxError_NotFound);

/// Holds a mutex for a scope.
class LockGuard {
  public:
    explicit LockGuard(Mutex* mutex) : mutex_(mutex) { mutexLock(mutex_); }
    ~LockGuard() { mutexUnlock(mutex_); }
    LockGuard(const LockGuard&) = delete;
    LockGuard& operator=(const LockGuard&) = delete;

  private:
    Mutex* mutex_;
};

/// Closes the handles that a request carried. The proxy accepts no handles,
/// but the kernel has already put them into HEN.
void closeCarriedHandles(void* message) {
    const HipcParsedRequest hipc = hipcParseRequest(message);
    for (u32 index = 0; index < hipc.meta.num_copy_handles; index++)
        svcCloseHandle(hipc.data.copy_handles[index]);
    for (u32 index = 0; index < hipc.meta.num_move_handles; index++)
        svcCloseHandle(hipc.data.move_handles[index]);
}

} // namespace

SmProxy::~SmProxy() {
    stop();
}

void SmProxy::stop() {
    bool join_worker = false;
    {
        LockGuard guard(&lock_);
        master_ = INVALID_HANDLE;
        stop_.store(true, std::memory_order_release);
        if (wake_write_ != INVALID_HANDLE)
            svcSignalEvent(wake_write_);
        join_worker = worker_started_;
        worker_started_ = false;
    }
    if (join_worker) {
        threadWaitForExit(&worker_);
        threadClose(&worker_);
    }
    LockGuard guard(&lock_);
    for (Handle& session : sessions_) {
        ounce::closeHandle(&session);
    }
    ounce::closeHandle(&wake_write_);
    ounce::closeHandle(&wake_read_);
}

void SmProxy::setMaster(Handle master) {
    LockGuard guard(&lock_);
    master_ = master;
}

Result SmProxy::ensureWorkerStartedLocked() {
    if (worker_started_)
        return 0;

    Result rc = svcCreateEvent(&wake_write_, &wake_read_);
    if (R_FAILED(rc))
        return rc;

    stop_.store(false, std::memory_order_release);
    rc = threadCreate(&worker_, workerMain, this, nullptr, ThreadStackSize, ThreadPriority, -2);
    if (R_SUCCEEDED(rc)) {
        rc = threadStart(&worker_);
        if (R_FAILED(rc))
            threadClose(&worker_);
    }
    if (R_FAILED(rc)) {
        ounce::closeHandle(&wake_write_);
        ounce::closeHandle(&wake_read_);
        return rc;
    }

    worker_started_ = true;
    return 0;
}

Result SmProxy::openSession(Handle* out_client) {
    if (!out_client)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_client = INVALID_HANDLE;

    LockGuard guard(&lock_);
    if (master_ == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    Result rc = ensureWorkerStartedLocked();
    if (R_FAILED(rc))
        return rc;

    u32 free_slot = MaxSessions;
    for (u32 slot = 0; slot < MaxSessions; slot++) {
        if (sessions_[slot] == INVALID_HANDLE) {
            free_slot = slot;
            break;
        }
    }
    if (free_slot == MaxSessions)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    Handle server = INVALID_HANDLE;
    Handle client = INVALID_HANDLE;
    rc = svcCreateSession(&server, &client, 0, 0);
    if (R_FAILED(rc))
        return rc;

    sessions_[free_slot] = server;
    *out_client = client;
    svcSignalEvent(wake_write_);
    return 0;
}

Result SmProxy::openService(const char* name, Handle* out_handle) {
    if (!name || !out_handle)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_handle = INVALID_HANDLE;
    const SmServiceName encoded = smEncodeName(name);
    if (!ounce::sm::isValidServiceName(encoded))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return lookUpService(encoded, out_handle);
}

void SmProxy::workerMain(void* argument) {
    static_cast<SmProxy*>(argument)->runWorker();
}

void SmProxy::closeSlot(u32 slot) {
    if (slot >= MaxSessions)
        return;
    Handle handle = INVALID_HANDLE;
    {
        LockGuard guard(&lock_);
        handle = sessions_[slot];
        sessions_[slot] = INVALID_HANDLE;
    }
    ounce::closeHandle(&handle);
}

void SmProxy::runWorker() {
    static_assert(1 + MaxSessions <= 64);
    for (;;) {
        if (stop_.load(std::memory_order_acquire))
            break;

        Handle handles[1 + MaxSessions];
        u32 slots[1 + MaxSessions];
        s32 count = 0;
        handles[count] = wake_read_;
        slots[count++] = MaxSessions;
        {
            LockGuard guard(&lock_);
            for (u32 slot = 0; slot < MaxSessions; slot++) {
                if (sessions_[slot] != INVALID_HANDLE) {
                    handles[count] = sessions_[slot];
                    slots[count++] = slot;
                }
            }
        }

        std::memset(armGetTls(), 0, ounce::sm::MessageSize);
        s32 index = -1;
        const Result rc = svcReplyAndReceive(&index, handles, count, INVALID_HANDLE, UINT64_MAX);
        if (stop_.load(std::memory_order_acquire))
            break;
        if (index < 0 || index >= count) {
            if (R_FAILED(rc) && rc != KERNELRESULT(Cancelled))
                break;
            continue;
        }
        if (index == 0) {
            // Clear before rebuilding the wait list so a concurrent openSession()
            // re-signals wake_write_ without losing the wakeup.
            svcClearEvent(wake_read_);
            continue;
        }

        const u32 slot = slots[index];
        const Handle session = handles[index];
        if (R_FAILED(rc)) {
            if (rc == KERNELRESULT(ConnectionClosed))
                closeSlot(slot);
            continue;
        }
        serveRequest(slot, session);
    }
}

void SmProxy::serveRequest(u32 slot, Handle session) {
    void* const message = armGetTls();
    // A forwarded request reuses the message buffer: decode the program's
    // request completely first.
    const Request request = ounce::sm::decodeRequest(message);

    Handle moved_handle = INVALID_HANDLE;
    switch (request.kind) {
    case RequestKind::Close:
    case RequestKind::Invalid:
        closeCarriedHandles(message);
        closeSlot(slot);
        return;
    case RequestKind::QueryPointerBufferSize:
        ounce::sm::writePointerBufferSizeReply(message);
        break;
    case RequestKind::UnsupportedCommand:
        ounce::sm::writeReply(message, request.protocol, UnsupportedCommand);
        break;
    case RequestKind::Command: {
        Handle handle = INVALID_HANDLE;
        Result rc = 0;
        switch (request.command) {
        case Command::RegisterClient:
        case Command::DetachClient:
            // The master is registered once, as FS. A program must not change
            // that registration for the others.
            rc = 0;
            break;
        case Command::GetServiceHandle:
            rc = lookUpService(request.name, &handle);
            break;
        case Command::RegisterService:
        case Command::UnregisterService:
            // A registration through the master would be FS's, and would
            // outlive the program. Programs register with SM sessions of their
            // own.
            rc = UnsupportedCommand;
            break;
        }
        moved_handle = R_SUCCEEDED(rc) ? handle : INVALID_HANDLE;
        ounce::sm::writeReply(message, request.protocol, rc, moved_handle);
        if (R_FAILED(rc))
            ounce::closeHandle(&handle);
        break;
    }
    }

    // Reply-only send (required for single-thread multiplexing so replying to
    // one session cannot fail pre-reply on another wait handle). On
    // ConnectionClosed (0xf601), Horizon's KServerSession::SendReply already
    // closes HipcMove handles via CleanupServerHandles; only close
    // moved_handle on pre-SendReply errors (e.g., InvalidHandle/InvalidState).
    const Result send_rc = ounce::sendReply(session);
    if (R_FAILED(send_rc)) {
        if (send_rc != KERNELRESULT(ConnectionClosed))
            ounce::closeHandle(&moved_handle);
        closeSlot(slot);
    }
}

Result SmProxy::lookUpService(const SmServiceName& name, Handle* out_handle) {
    Handle master = INVALID_HANDLE;
    {
        LockGuard guard(&lock_);
        master = master_;
    }
    if (master == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    Service service;
    serviceCreate(&service, master);
    service.own_handle = false;
    return serviceDispatchIn(&service, static_cast<u32>(Command::GetServiceHandle), name,
        .out_handle_attrs = { SfOutHandleAttr_HipcMove },
        .out_handles = out_handle,
    );
}
