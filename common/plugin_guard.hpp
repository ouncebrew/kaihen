// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <cstdint>

namespace ounce {

enum class GuardNotice { None, Pending, CannotArm, CannotClear };

constexpr const char* guardMessage(GuardNotice notice) {
    switch (notice) {
    case GuardNotice::Pending: return "not started: safe mode (check .kaihen-pending)";
    case GuardNotice::CannotArm: return "not started: cannot save plugin start marker";
    case GuardNotice::CannotClear: return "cannot clear .kaihen-pending";
    default: return "";
    }
}

/// A leftover marker means an interrupted start or a storage error, not
/// proof of a crash. A normal return includes a handled failure or a readiness
/// timeout (the plugin can still be running). Never overwrite stale markers.
/// The caller serializes starts and supplies a store scoped to this plugin.
template <class Store, class Start>
std::uint32_t guardedPluginStart(bool automatic, Store& store, GuardNotice& notice, Start start) {
    notice = GuardNotice::None;
    if (!automatic) return start();

    bool pending = false;
    auto rc = store.claim(pending);
    if (rc != 0) {
        notice = pending ? GuardNotice::Pending : GuardNotice::CannotArm;
        return rc;
    }

    rc = start();
    // Never turn a live process into a failed launch due to a cleanup error.
    if (store.clear() != 0) notice = GuardNotice::CannotClear;
    return rc;
}

} // namespace ounce
