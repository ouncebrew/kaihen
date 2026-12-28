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

#include <atomic>
#include <switch.h>
#include "sm_request.hpp"

/// HEN's SM proxy. HEN keeps FS's initialized SM session (the master) to
/// itself and gives each homebrew program and plugin a session of its own on
/// this proxy instead of a copy of the master. Every program shared the master
/// before, so one malformed request, after which SM closes the session, took
/// SM away from all homebrew until HEN restarted.
///
/// A proxy session speaks SM's protocol (CMIF and TIPC), so the program's
/// sm: override works unchanged. The proxy answers RegisterClient and
/// DetachClient itself, and forwards GetServiceHandle as a request that it
/// builds from the decoded name (sm_request.hpp): the master never receives
/// the program's bytes. A request that the proxy cannot decode closes that
/// program's session only.
///
/// It refuses RegisterService and UnregisterService. A registration through
/// the master would be FS's, and would outlive the program that made it.
/// HEN, RO and the plugin runtime register with SM sessions of their own.
///
/// All proxy sessions are multiplexed onto a single worker thread (up to
/// MaxSessions = 63 sessions plus one wake event = 64 kernel wait handles).
/// Because every forwarded GetServiceHandle serializes through the single
/// master session anyway, multiplexing eliminates per-client thread and stack
/// overhead without changing lookup concurrency, and ensures HEN's main loop
/// stays responsive while a lookup waits in SM.
class SmProxy {
  public:
    /// 63 client sessions + 1 wake event = 64 (Horizon svcReplyAndReceive cap).
    static constexpr u32 MaxSessions = 63;

    SmProxy() = default;
    ~SmProxy();
    SmProxy(const SmProxy&) = delete;
    SmProxy& operator=(const SmProxy&) = delete;

    /// Sets the master session. HEN keeps ownership of it.
    void setMaster(Handle master);

    /// Stops the proxy worker thread and closes all proxy sessions. Safe to
    /// call before closing the underlying master SM handle.
    void stop();

    /// Creates a proxy session on the multiplexed worker thread (starting the
    /// thread on the first call). *out_client is the client end, which the
    /// caller gives to the program (and closes).
    Result openSession(Handle* out_client);

    /// Opens one named service for HEN's own setup through the retained FS
    /// master. The caller owns the returned session handle.
    Result openService(const char* name, Handle* out_handle);

  private:
    static constexpr size_t ThreadStackSize = 0x4000;
    static constexpr int ThreadPriority = 0x2C;

    static void workerMain(void* argument);
    void runWorker();
    Result ensureWorkerStartedLocked();
    void serveRequest(u32 slot, Handle session);
    void closeSlot(u32 slot);
    /// Asks SM for the service on the master session. The session SM returns
    /// is in *out_handle.
    Result lookUpService(const SmServiceName& name, Handle* out_handle);

    Mutex lock_ = {};
    Handle master_ = INVALID_HANDLE;
    Handle sessions_[MaxSessions] = {};
    Handle wake_write_ = INVALID_HANDLE;
    Handle wake_read_ = INVALID_HANDLE;
    Thread worker_ = {};
    bool worker_started_ = false;
    std::atomic<bool> stop_{false};
};
