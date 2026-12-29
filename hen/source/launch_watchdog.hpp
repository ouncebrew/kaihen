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

/// Starts a held application when HEN does not release it in time.
///
/// PM holds each new application after its creation event until HEN calls
/// StartProcess. HEN prepares the title's LayeredFS view in that window, on
/// its main thread, through FS, NCM and RO calls that can block. The
/// watchdog runs on a thread of its own and starts the application itself
/// when the hold lasts longer than its limit, so a stalled preparation can
/// delay a launch but not hang it.
///
/// The main thread and the watchdog agree through one state word:
/// - Idle: no launch is held.
/// - Armed: a launch is held and the watchdog may start it at the deadline.
/// - Publishing: the main thread is publishing a view. The view must not
///   appear while the application already runs, so the watchdog waits.
/// - Resuming: the main thread is starting the application itself.
/// - Fired: the watchdog started the application. The main thread must not
///   publish a view or start the process; it ends that launch, and later
///   launches are prepared as usual.
class LaunchWatchdog {
  public:
    ~LaunchWatchdog();

    /// Creates the watchdog's thread. Call once, from the main thread.
    Result start();

    /// Main thread: a launch is now held. The watchdog fires after
    /// limit_ns unless the main thread releases the launch first.
    void arm(u64 limit_ns);
    /// Main thread: the held application's process ID, once known. Without
    /// it the watchdog asks PM for the application's process ID.
    void setProcess(u64 process_id);
    /// Main thread: claims the right to publish a view. False when the
    /// watchdog already started the application.
    bool claimPublication();
    /// Main thread: claims the right to start the application. False when
    /// the watchdog already started it.
    bool claimResume();
    /// Main thread: the main thread's StartProcess failed. The watchdog may
    /// start the application again at the deadline.
    void resumeFailed();
    /// Main thread: no launch is held any more.
    void disarm();

    bool idle() const;
    bool fired() const;
    /// The process the watchdog started, and the result of its StartProcess.
    u64 firedProcess() const;
    Result firedResult() const;

  private:
    enum State : u32 {
        State_Idle,
        State_Armed,
        State_Publishing,
        State_Resuming,
        State_Fired,
    };

    static void threadMain(void* argument);
    void run();
    void fire();
    void wake();

    Thread thread_ = {};
    Handle wake_write_ = INVALID_HANDLE;
    Handle wake_read_ = INVALID_HANDLE;
    bool thread_started_ = false;
    std::atomic<bool> running_{false};
    std::atomic<u32> state_{State_Idle};
    std::atomic<u64> deadline_tick_{0};
    std::atomic<u64> process_id_{0};
    std::atomic<u32> fired_result_{0};
};
