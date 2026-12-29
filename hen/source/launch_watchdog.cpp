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

#include <switch/arm/counter.h>
#include "../../libkaihen/source/cmif_server.hpp"
#include "launch_watchdog.hpp"

namespace {

/// Retry interval if the deadline passed before PM exposed a process ID.
constexpr u64 RetryIntervalNs = 50000000;
constexpr size_t ThreadStackSize = 0x4000;
/// Above HEN's main thread, so that a busy main loop cannot starve it.
constexpr int ThreadPriority = 0x2B;

} // namespace

LaunchWatchdog::~LaunchWatchdog() {
    if (thread_started_) {
        running_.store(false, std::memory_order_release);
        wake();
        threadWaitForExit(&thread_);
        threadClose(&thread_);
        thread_started_ = false;
    }
    ounce::closeHandle(&wake_write_);
    ounce::closeHandle(&wake_read_);
}

Result LaunchWatchdog::start() {
    if (thread_started_) return 0;
    Result rc = svcCreateEvent(&wake_write_, &wake_read_);
    if (R_FAILED(rc)) return rc;

    running_.store(true, std::memory_order_release);
    rc = threadCreate(&thread_, threadMain, this, nullptr,
                      ThreadStackSize, ThreadPriority, -2);
    if (R_SUCCEEDED(rc)) {
        rc = threadStart(&thread_);
        if (R_FAILED(rc)) threadClose(&thread_);
    }
    if (R_FAILED(rc)) {
        running_.store(false, std::memory_order_release);
        ounce::closeHandle(&wake_write_);
        ounce::closeHandle(&wake_read_);
        return rc;
    }
    thread_started_ = true;
    return 0;
}

void LaunchWatchdog::wake() {
    if (wake_write_ != INVALID_HANDLE) {
        svcSignalEvent(wake_write_);
    }
}

void LaunchWatchdog::arm(u64 limit_ns) {
    process_id_.store(0, std::memory_order_relaxed);
    fired_result_.store(0, std::memory_order_relaxed);
    deadline_tick_.store(armGetSystemTick() + armNsToTicks(limit_ns),
                         std::memory_order_relaxed);
    state_.store(State_Armed, std::memory_order_release);
    wake();
}

void LaunchWatchdog::setProcess(u64 process_id) {
    process_id_.store(process_id, std::memory_order_release);
}

bool LaunchWatchdog::claimPublication() {
    u32 expected = State_Armed;
    return state_.compare_exchange_strong(expected, State_Publishing,
                                          std::memory_order_acq_rel);
}

bool LaunchWatchdog::claimResume() {
    u32 state = state_.load(std::memory_order_acquire);
    while (state == State_Armed || state == State_Publishing) {
        if (state_.compare_exchange_weak(state, State_Resuming,
                                         std::memory_order_acq_rel))
            return true;
    }
    return state == State_Resuming;
}

void LaunchWatchdog::resumeFailed() {
    u32 expected = State_Resuming;
    if (state_.compare_exchange_strong(expected, State_Armed,
                                       std::memory_order_acq_rel)) {
        wake();
    }
}

void LaunchWatchdog::disarm() {
    state_.store(State_Idle, std::memory_order_release);
    wake();
}

bool LaunchWatchdog::idle() const {
    return state_.load(std::memory_order_acquire) == State_Idle;
}

bool LaunchWatchdog::fired() const {
    return state_.load(std::memory_order_acquire) == State_Fired;
}

u64 LaunchWatchdog::firedProcess() const {
    return process_id_.load(std::memory_order_acquire);
}

Result LaunchWatchdog::firedResult() const {
    return fired_result_.load(std::memory_order_acquire);
}

void LaunchWatchdog::threadMain(void* argument) {
    static_cast<LaunchWatchdog*>(argument)->run();
}

void LaunchWatchdog::run() {
    for (;;) {
        // Clear the wake event before observing state/running so an arm(),
        // disarm(), or destructor wake arriving after the clear wakes the wait.
        svcClearEvent(wake_read_);
        if (!running_.load(std::memory_order_acquire)) break;

        u64 wait_ns = UINT64_MAX;
        if (state_.load(std::memory_order_acquire) == State_Armed) {
            const u64 now = armGetSystemTick();
            const u64 deadline = deadline_tick_.load(std::memory_order_relaxed);
            if (now >= deadline) {
                fire();
                wait_ns = state_.load(std::memory_order_acquire) == State_Armed
                              ? RetryIntervalNs
                              : UINT64_MAX;
            } else {
                wait_ns = armTicksToNs(deadline - now);
                if (wait_ns == 0) wait_ns = 1;
            }
        }
        svcWaitSynchronizationSingle(wake_read_, wait_ns);
    }
}

/// Starts the held application. The main thread may be blocked in any
/// service call, so the watchdog uses only pm:dmnt, which is safe to share
/// between threads.
void LaunchWatchdog::fire() {
    u64 process_id = process_id_.load(std::memory_order_acquire);
    if (!process_id &&
        (R_FAILED(pmdmntGetApplicationProcessId(&process_id)) || !process_id))
        return; // PM has no application yet: try again at the next poll.

    u32 expected = State_Armed;
    if (!state_.compare_exchange_strong(expected, State_Fired,
                                        std::memory_order_acq_rel))
        return; // The main thread claimed the launch first.

    process_id_.store(process_id, std::memory_order_release);
    fired_result_.store(pmdmntStartProcess(process_id),
                        std::memory_order_release);
}
