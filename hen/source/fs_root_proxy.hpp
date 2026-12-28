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

#pragma once

#include <switch.h>
#include "fs_root_request.hpp"

/// Lazy FS root proxy for plugins, served directly inside HenServer's wait
/// loop (zero extra threads).
///
/// Plugins receive a session on this proxy as their "fsp-srv" override handle
/// instead of an eagerly cloned fsp-srv ServerSession. When libounce/libnx
/// calls fsInitialize(), it clones on demand (CloneCurrentObjectEx) and owns
/// the resulting fsp-srv session directly; the override handle itself stays
/// free of any fsp-srv ServerSession slot. If all proxy slots are in use,
/// openSession() falls back cleanly to a direct cmifCloneCurrentObject().
class FsRootProxy {
  public:
    static constexpr u32 MaxSessions = 24;

    FsRootProxy() = default;
    ~FsRootProxy();
    FsRootProxy(const FsRootProxy&) = delete;
    FsRootProxy& operator=(const FsRootProxy&) = delete;

    /// Sets HEN's retained FS root. HEN keeps ownership of it.
    void setRoot(Handle root);

    /// Opens a proxy session for a plugin (thread-safe: called from both
    /// HenServer's main loop and PluginLauncher's handoff worker). Falls back
    /// to cloning the underlying FS root if all proxy slots are occupied.
    Result openSession(Handle* out_client);

    /// Copies the currently active server handles and their slot indices into
    /// @p out_handles / @p out_slots. Returns the number written (<= MaxSessions).
    u32 collectSessions(Handle* out_handles, u32* out_slots) const;

    /// Serves one request already received into the caller's TLS for @p slot.
    void serve(u32 slot);

    /// Closes @p slot. Must only be called on HenServer's main thread.
    void closeSlot(u32 slot);

  private:
    Result cloneRoot(Handle* out_handle) const;
    Result openSdCard(Handle* out_handle) const;

    mutable Mutex lock_ = {};
    Handle root_ = INVALID_HANDLE;
    u16 pointer_buffer_size_ = 0;
    Handle sessions_[MaxSessions] = {};
};
