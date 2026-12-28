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

// Lightweight non-recursive mutex for RO's two server threads (ldr:ro main
// thread and ro:dmnt worker thread). Uses libounce's svcArbitrateLock-backed
// Mutex on Switch 2 and std::mutex in host test builds.
#pragma once

#if defined(LIBNX_HOST_TEST_TLS)
#include <mutex>
#else
extern "C" {
#include <switch/kernel/mutex.h>
}
#endif

namespace ro {

class Lock {
  public:
#if defined(LIBNX_HOST_TEST_TLS)
    Lock() = default;
    void lock() { mutex_.lock(); }
    void unlock() { mutex_.unlock(); }
#else
    constexpr Lock() = default;
    void lock() { mutexLock(&mutex_); }
    void unlock() { mutexUnlock(&mutex_); }
#endif

    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;

  private:
#if defined(LIBNX_HOST_TEST_TLS)
    std::mutex mutex_;
#else
    Mutex mutex_ = 0;
#endif
};

class ScopedLock {
  public:
    explicit ScopedLock(Lock& lock) : lock_(lock) { lock_.lock(); }
    ~ScopedLock() { lock_.unlock(); }

    ScopedLock(const ScopedLock&) = delete;
    ScopedLock& operator=(const ScopedLock&) = delete;

  private:
    Lock& lock_;
};

} // namespace ro
