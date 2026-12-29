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

#include <cstdint>

namespace ounce {

/// Returns the smaller of two wait durations (treating UINT64_MAX as infinite).
constexpr std::uint64_t minWaitNs(std::uint64_t a, std::uint64_t b) {
    return a < b ? a : b;
}

/// Converts a future tick deadline into remaining ticks (0 when already due).
constexpr std::uint64_t remainingTicks(std::uint64_t now_tick, std::uint64_t deadline_tick) {
    return now_tick >= deadline_tick ? 0 : (deadline_tick - now_tick);
}

/// Two-phase non-blocking HID override-button sampling window.
/// Phase 1 records each connected controller's baseline sampling number and
/// arms a deadline; Phase 2 runs once the deadline is reached without blocking
/// HEN's main loop in svcSleepThread().
struct OverrideSampleWindow {
    static constexpr std::uint32_t MaxPads = 9;
    bool pending = false;
    std::uint64_t ready_tick = 0;
    std::uint64_t previous[MaxPads] = {};
    bool baseline_valid[MaxPads] = {};

    void reset() {
        pending = false;
        ready_tick = 0;
        for (std::uint32_t i = 0; i < MaxPads; i++) {
            previous[i] = 0;
            baseline_valid[i] = false;
        }
    }

    void begin(std::uint64_t now_tick, std::uint64_t interval_ticks) {
        pending = true;
        ready_tick = now_tick + interval_ticks;
    }

    bool ready(std::uint64_t now_tick) const {
        return pending && now_tick >= ready_tick;
    }
};

} // namespace ounce
