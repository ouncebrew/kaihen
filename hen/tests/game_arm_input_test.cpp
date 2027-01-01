// SPDX-License-Identifier: GPL-2.0-only
#include <cassert>
#include <cstdint>
#include <initializer_list>

#include "../source/game_arm_input.hpp"

namespace {

void testIgnoreOverrideInput() {
    for (bool application_running : {false, true}) {
        int calls = 0;
        auto applicationRunning = [&] {
            ++calls;
            return application_running;
        };
        // A released or unknown sample must not query PM at all.
        assert(hen::ignoreOverrideInput(false, applicationRunning));
        assert(calls == 0);

        // Issue #62: gameplay input must not arm a future launch.
        assert(hen::ignoreOverrideInput(true, applicationRunning) == application_running);
        assert(calls == 1);
    }
}

void testIdleBeforeFirstMount() {
    constexpr std::uint64_t deadline = 100;
    for (bool held : {false, true}) {
        // Issue #62: a tap on HOME stops affecting future launches once
        // released. The second-mount deadline must not be used here.
        for (std::uint64_t tick : {deadline - 1, deadline, deadline + 1}) {
            int button_reads = 0;
            int clock_reads = 0;
            const bool cancel = hen::cancelIdleOverride(true,
                [&] { ++button_reads; return held; },
                [&] { ++clock_reads; return tick; }, deadline);
            assert(cancel == !held);
            assert(button_reads == 1 && clock_reads == 0);
        }
    }
}

void testIdleAfterFirstMount() {
    constexpr std::uint64_t deadline = 100;
    for (bool held : {false, true}) {
        // Once the first mount arrived, the second-mount deadline governs
        // cancellation, regardless of controller input.
        for (std::uint64_t tick : {deadline - 1, deadline, deadline + 1}) {
            int button_reads = 0;
            int clock_reads = 0;
            const bool cancel = hen::cancelIdleOverride(false,
                [&] { ++button_reads; return held; },
                [&] { ++clock_reads; return tick; }, deadline);
            assert(cancel == (tick >= deadline));
            assert(button_reads == 0 && clock_reads == 1);
        }
    }
}

void testReleasedWhileWaiting() {
    bool held = true;
    auto buttonHeld = [&] { return held; };
    auto getTick = [] { return std::uint64_t{0}; };
    // An idle wait stays armed while the button is held.
    assert(!hen::cancelIdleOverride(true, buttonHeld, getTick, 100));
    // Before any mount arrives, release must cancel the idle wait.
    held = false;
    assert(hen::cancelIdleOverride(true, buttonHeld, getTick, 100));
}

} // namespace

int main() {
    testIgnoreOverrideInput();
    testIdleBeforeFirstMount();
    testIdleAfterFirstMount();
    testReleasedWhileWaiting();
}
