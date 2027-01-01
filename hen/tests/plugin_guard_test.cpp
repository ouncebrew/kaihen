// SPDX-License-Identifier: GPL-2.0-only
#include <cassert>
#include <initializer_list>
#include <cstring>
#include "../../common/plugin_guard.hpp"

using ounce::GuardNotice;
using ounce::guardedPluginStart;

namespace {
struct FakeMarker {
    bool exists = false;
    bool write_error = false;
    bool cleanup_error = false;
    int claims = 0;
    int clears = 0;

    unsigned claim(bool& pending) {
        ++claims;
        if (write_error) return 1;
        if (exists) {
            pending = true;
            return 2;
        }
        exists = true;
        return 0;
    }
    unsigned clear() {
        assert(exists);
        ++clears;
        if (cleanup_error) return 3;
        exists = false;
        return 0;
    }
};

void interrupted() {
    FakeMarker first, second;
    bool old = false;
    // The previous run ended after claim and never reached clear.
    assert(first.claim(old) == 0);
    GuardNotice notice{};
    int calls = 0;
    auto start = [&] { ++calls; return 0u; };
    for (int attempt = 0; attempt < 2; ++attempt) {
        assert(guardedPluginStart(true, first, notice, start) == 2);
        assert(notice == GuardNotice::Pending && first.exists && !first.clears && !calls);
    }
    assert(guardedPluginStart(true, second, notice, start) == 0);
    assert(notice == GuardNotice::None && calls == 1 && !second.exists);
    // An explicit start must not silently restore future automatic starts.
    assert(guardedPluginStart(false, first, notice, start) == 0);
    assert(first.exists && first.claims == 3 && !first.clears && calls == 2);
    first.exists = false; // User opts in again.
    assert(guardedPluginStart(true, first, notice, start) == 0);
    assert(!first.exists && calls == 3);
}

void handledReturns() {
    FakeMarker marker;
    GuardNotice notice{};
    // The launcher returns success even if a live plugin missed its ready
    // deadline. The readiness signal is not the lifetime of the guard.
    for (unsigned result : {0u, 42u}) {
        auto start = [&] { assert(marker.exists); return result; };
        assert(guardedPluginStart(true, marker, notice, start) == result);
        assert(notice == GuardNotice::None && !marker.exists);
    }
    assert(marker.claims == 2 && marker.clears == 2);
}

void storageErrors() {
    FakeMarker marker;
    marker.write_error = true;
    GuardNotice notice{};
    int calls = 0;
    auto start = [&] { ++calls; return 0u; };
    assert(guardedPluginStart(true, marker, notice, start) == 1);
    assert(notice == GuardNotice::CannotArm && !calls && !marker.clears);
    marker.write_error = false;
    marker.cleanup_error = true;
    assert(guardedPluginStart(true, marker, notice, start) == 0);
    assert(notice == GuardNotice::CannotClear && calls == 1 && marker.exists);
    assert(guardedPluginStart(true, marker, notice, start) == 2);
    assert(notice == GuardNotice::Pending && calls == 1);
    marker.exists = false;
    assert(guardedPluginStart(true, marker, notice, [] { return 7u; }) == 7);
    assert(notice == GuardNotice::CannotClear);
}
} // namespace

int main() {
    interrupted();
    handledReturns();
    storageErrors();
    // Boot status is parsed by looking for ": running". A skipped entry
    // must not be interpreted as a running service.
    for (auto note : {GuardNotice::Pending, GuardNotice::CannotArm}) {
        assert(std::strncmp(ounce::guardMessage(note), "not started:", 12) == 0);
        assert(!std::strstr(ounce::guardMessage(note), ": running"));
    }
}
