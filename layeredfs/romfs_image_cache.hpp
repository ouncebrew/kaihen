// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace LayeredFs {

// Stable, zero-initialized FS-owned state, outside the recyclable views.
// Only complete image files and image parts are cached, never loose files
// or the generated metadata file. The directory key is an immutable
// string in a view; it is compared by identity, not dereferenced on eviction.
constexpr size_t RomfsImageHandleCapacity = 4;

struct RomfsImageHandleSlot {
    const char* directory;
    void* file;
    uint32_t part;
};

struct RomfsImageHandleCache {
    uint64_t shutdown_requested;
    uint64_t drained;
    uint32_t busy;
    uint32_t next;
    RomfsImageHandleSlot slots[RomfsImageHandleCapacity];
};

// Nonblocking. Called by the resident at quiescence, before the view arena
// can be reused, and to acknowledge a permanent shutdown before uninstall.
bool clearRomfsImageCache(RomfsImageHandleCache* cache);

} // namespace LayeredFs
