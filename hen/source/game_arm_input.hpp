// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <cstdint>

namespace hen {

// Keep the input decisions independent of PM, HID and the clock so that
// they can be checked by the host tests.
template <class ApplicationRunning>
constexpr bool ignoreOverrideInput(bool pressed, ApplicationRunning application_running) {
    // Do not query PM unless there is a fresh press.
    return !pressed || application_running();
}

template <class ButtonHeld, class GetTick>
constexpr bool cancelIdleOverride(bool first_mount_pending, ButtonHeld button_held,
                                  GetTick get_tick, std::uint64_t second_mount_deadline) {
    // Before the first mount, releasing the button cancels the idle wait.
    // Once a mount was seen, only the second-mount deadline applies.
    return first_mount_pending ? !button_held() : get_tick() >= second_mount_deadline;
}

} // namespace hen
