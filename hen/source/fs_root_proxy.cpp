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

#include "fs_root_proxy.hpp"

#include "../../libkaihen/source/cmif_server.hpp"

using ounce::fs_root::RequestKind;

namespace {

constexpr Result UnsupportedCommand = MAKERESULT(Module_Libnx, LibnxError_NotFound);

class LockGuard {
  public:
    explicit LockGuard(Mutex* mutex) : mutex_(mutex) { mutexLock(mutex_); }
    ~LockGuard() { mutexUnlock(mutex_); }
    LockGuard(const LockGuard&) = delete;
    LockGuard& operator=(const LockGuard&) = delete;

  private:
    Mutex* mutex_;
};

void closeCarriedHandles(void* message) {
    const HipcParsedRequest hipc = hipcParseRequest(message);
    for (u32 index = 0; index < hipc.meta.num_copy_handles; index++)
        svcCloseHandle(hipc.data.copy_handles[index]);
    for (u32 index = 0; index < hipc.meta.num_move_handles; index++)
        svcCloseHandle(hipc.data.move_handles[index]);
}

} // namespace

FsRootProxy::~FsRootProxy() {
    LockGuard guard(&lock_);
    for (Handle& session : sessions_) {
        ounce::closeHandle(&session);
    }
    root_ = INVALID_HANDLE;
}

void FsRootProxy::setRoot(Handle root) {
    u16 ptr_size = 0;
    if (root != INVALID_HANDLE) {
        if (R_FAILED(cmifQueryPointerBufferSize(root, &ptr_size)))
            ptr_size = 0;
    }
    LockGuard guard(&lock_);
    root_ = root;
    pointer_buffer_size_ = ptr_size;
}

Result FsRootProxy::openSession(Handle* out_client) {
    if (!out_client)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    *out_client = INVALID_HANDLE;

    Handle root = INVALID_HANDLE;
    {
        LockGuard guard(&lock_);
        root = root_;
        if (root == INVALID_HANDLE)
            return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

        for (Handle& slot : sessions_) {
            if (slot != INVALID_HANDLE)
                continue;
            Handle server = INVALID_HANDLE;
            Handle client = INVALID_HANDLE;
            const Result rc = svcCreateSession(&server, &client, 0, 0);
            if (R_FAILED(rc))
                return rc;
            slot = server;
            *out_client = client;
            return 0;
        }
    }

    // All proxy slots are occupied: fall back to a direct FS root clone.
    return cmifCloneCurrentObject(root, out_client);
}

u32 FsRootProxy::collectSessions(Handle* out_handles, u32* out_slots) const {
    LockGuard guard(&lock_);
    u32 count = 0;
    for (u32 slot = 0; slot < MaxSessions; slot++) {
        if (sessions_[slot] != INVALID_HANDLE) {
            out_handles[count] = sessions_[slot];
            out_slots[count] = slot;
            count++;
        }
    }
    return count;
}

void FsRootProxy::closeSlot(u32 slot) {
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

Result FsRootProxy::cloneRoot(Handle* out_handle) const {
    *out_handle = INVALID_HANDLE;
    Handle root = INVALID_HANDLE;
    {
        LockGuard guard(&lock_);
        root = root_;
    }
    if (root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    return cmifCloneCurrentObject(root, out_handle);
}

Result FsRootProxy::openSdCard(Handle* out_handle) const {
    *out_handle = INVALID_HANDLE;
    Handle root = INVALID_HANDLE;
    {
        LockGuard guard(&lock_);
        root = root_;
    }
    if (root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);

    Service root_service = {};
    serviceCreate(&root_service, root);
    root_service.own_handle = false;
    FsFileSystem sd = {};
    const Result rc = serviceDispatch(&root_service, ounce::fs_root::FsProxyCommand_OpenSdCardFileSystem,
        .out_num_objects = 1,
        .out_objects = &sd.s,
    );
    if (R_SUCCEEDED(rc))
        *out_handle = sd.s.session;
    return rc;
}

void FsRootProxy::serve(u32 slot) {
    if (slot >= MaxSessions)
        return;
    Handle session = INVALID_HANDLE;
    {
        LockGuard guard(&lock_);
        session = sessions_[slot];
    }
    if (session == INVALID_HANDLE)
        return;

    void* const message = armGetTls();
    const RequestKind kind = ounce::fs_root::decodeRequest(message);
    if (kind == RequestKind::Close || kind == RequestKind::Invalid) {
        closeCarriedHandles(message);
        closeSlot(slot);
        return;
    }

    Handle moved_handle = INVALID_HANDLE;
    switch (kind) {
    case RequestKind::QueryPointerBufferSize: {
        u16 ptr_size = 0;
        {
            LockGuard guard(&lock_);
            ptr_size = pointer_buffer_size_;
        }
        ounce::fs_root::writePointerBufferSizeReply(message, ptr_size);
        break;
    }
    case RequestKind::SetCurrentProcess:
        ounce::fs_root::writeReply(message, 0);
        break;
    case RequestKind::CloneCurrentObject: {
        const Result rc = cloneRoot(&moved_handle);
        ounce::fs_root::writeReply(message, rc, R_SUCCEEDED(rc) ? moved_handle : INVALID_HANDLE);
        if (R_FAILED(rc))
            ounce::closeHandle(&moved_handle);
        break;
    }
    case RequestKind::OpenSdCardFileSystem: {
        const Result rc = openSdCard(&moved_handle);
        ounce::fs_root::writeReply(message, rc, R_SUCCEEDED(rc) ? moved_handle : INVALID_HANDLE);
        if (R_FAILED(rc))
            ounce::closeHandle(&moved_handle);
        break;
    }
    case RequestKind::UnsupportedCommand:
        ounce::fs_root::writeReply(message, UnsupportedCommand);
        break;
    case RequestKind::Close:
    case RequestKind::Invalid:
        return;
    }

    // Reply-only send: on ConnectionClosed (0xf601), Horizon's
    // KServerSession::SendReply already closes HipcMove handles via
    // CleanupServerHandles; only close moved_handle on pre-SendReply errors.
    const Result send_rc = ounce::sendReply(session);
    if (R_FAILED(send_rc)) {
        if (send_rc != KERNELRESULT(ConnectionClosed))
            ounce::closeHandle(&moved_handle);
        closeSlot(slot);
    }
}
