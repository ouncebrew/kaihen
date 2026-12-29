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

#include <cassert>
#include <cstdint>
#include "../source/loop_timing.hpp"

int main() {
    // minWaitNs: treats UINT64_MAX as infinite and picks the smallest finite timeout.
    assert(ounce::minWaitNs(UINT64_MAX, UINT64_MAX) == UINT64_MAX);
    assert(ounce::minWaitNs(UINT64_MAX, 50000000ULL) == 50000000ULL);
    assert(ounce::minWaitNs(1000000ULL, UINT64_MAX) == 1000000ULL);
    assert(ounce::minWaitNs(50000000ULL, 1000000ULL) == 1000000ULL);
    assert(ounce::minWaitNs(0ULL, 50000000ULL) == 0ULL);

    // remainingTicks: clamps past or equal deadlines to 0.
    assert(ounce::remainingTicks(100, 100) == 0);
    assert(ounce::remainingTicks(150, 100) == 0);
    assert(ounce::remainingTicks(100, 250) == 150);
    assert(ounce::remainingTicks(0, 0) == 0);

    // OverrideSampleWindow: two-phase non-blocking HID sampling window.
    ounce::OverrideSampleWindow w;
    assert(!w.pending);
    assert(!w.ready(0));
    assert(!w.ready(1000));

    w.previous[0] = 42;
    w.baseline_valid[0] = true;
    w.previous[8] = 99;
    w.baseline_valid[8] = true;
    w.begin(1000, 500);
    assert(w.pending);
    assert(w.ready_tick == 1500);
    assert(!w.ready(1000));
    assert(!w.ready(1499));
    assert(w.ready(1500));
    assert(w.ready(2000));
    assert(w.previous[0] == 42 && w.baseline_valid[0]);
    assert(w.previous[8] == 99 && w.baseline_valid[8]);
    assert(!w.baseline_valid[1]);

    w.reset();
    assert(!w.pending);
    assert(w.ready_tick == 0);
    assert(!w.ready(2000));
    for (std::uint32_t i = 0; i < ounce::OverrideSampleWindow::MaxPads; i++) {
        assert(w.previous[i] == 0);
        assert(!w.baseline_valid[i]);
    }
    return 0;
}
