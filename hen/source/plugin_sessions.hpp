// SPDX-License-Identifier: ISC
// The sessions that let plugins call HEN, such as henOpenPlugin. The server
// loop serves the server ends. The launcher's thread opens a plugin's session
// while it starts the plugin, so the slots are atomic.
#pragma once

#include <atomic>
#include <switch.h>
#include <kaihen/protocol.h>

class PluginSessions {
  public:
    static constexpr u32 Count = HEN_MAX_PLUGINS;

    /// Creates a session and keeps its server end in a free slot. On success
    /// *out_client is the caller's: give it to a plugin, or close it.
    Result open(Handle* out_client) {
        Handle server = INVALID_HANDLE;
        Handle client = INVALID_HANDLE;
        R_TRY(svcCreateSession(&server, &client, 0, 0));
        for (u32 index = 0; index < Count; index++) {
            Handle expected = INVALID_HANDLE;
            if (slots_[index].compare_exchange_strong(expected, server,
                                                      std::memory_order_acq_rel)) {
                *out_client = client;
                return 0;
            }
        }
        svcCloseHandle(server);
        svcCloseHandle(client);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    /// The server end in a slot, or INVALID_HANDLE.
    Handle get(u32 index) const { return slots_[index].load(std::memory_order_acquire); }

    /// Takes the server end out of a slot. The caller closes it.
    Handle take(u32 index) {
        return slots_[index].exchange(INVALID_HANDLE, std::memory_order_acq_rel);
    }

  private:
    std::atomic<Handle> slots_[Count] = {};
};
