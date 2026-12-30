// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "version_arena.hpp"

#include <limits>

namespace LayeredFs {

bool VersionArena::alignUp(std::size_t bytes, std::uint64_t* out_aligned) {
    if (!bytes || !out_aligned) return false;
    const std::uint64_t value = static_cast<std::uint64_t>(bytes);
    if (value > std::numeric_limits<std::uint64_t>::max() - (PageSize - 1))
        return false;
    *out_aligned = (value + (PageSize - 1)) & ~(PageSize - 1);
    return true;
}

bool VersionArena::reset(std::uint64_t base, std::uint64_t size) {
    base_ = 0;
    capacity_ = 0;
    free_bytes_ = 0;
    count_ = 0;
    if (!base || !size || (base & (PageSize - 1)) || (size & (PageSize - 1)) ||
        size > std::numeric_limits<std::uint64_t>::max() - base) {
        return false;
    }
    base_ = base;
    capacity_ = size;
    free_bytes_ = size;
    extents_[0] = {base, size};
    count_ = 1;
    return true;
}

bool VersionArena::allocateLow(std::size_t bytes, std::uint64_t min_free_after,
                               std::uint64_t* out_address,
                               std::uint64_t* out_aligned_size) {
    std::uint64_t needed = 0;
    if (!capacity_ || !out_address || !out_aligned_size ||
        !alignUp(bytes, &needed)) {
        return false;
    }
    if (needed > free_bytes_ || free_bytes_ - needed < min_free_after) {
        return false;
    }

    for (std::size_t index = 0; index < count_; index++) {
        if (extents_[index].size < needed) continue;
        *out_address = extents_[index].address;
        *out_aligned_size = needed;
        if (extents_[index].size == needed) {
            for (std::size_t shift = index + 1; shift < count_; shift++) {
                extents_[shift - 1] = extents_[shift];
            }
            count_--;
        } else {
            extents_[index].address += needed;
            extents_[index].size -= needed;
        }
        free_bytes_ -= needed;
        return true;
    }
    return false;
}

bool VersionArena::allocateHigh(std::size_t bytes,
                                std::uint64_t min_free_after,
                                std::uint64_t* out_address,
                                std::uint64_t* out_aligned_size) {
    std::uint64_t needed = 0;
    if (!capacity_ || !out_address || !out_aligned_size ||
        !alignUp(bytes, &needed)) {
        return false;
    }
    if (needed > free_bytes_ || free_bytes_ - needed < min_free_after) {
        return false;
    }

    for (std::size_t reverse = count_; reverse > 0; reverse--) {
        const std::size_t index = reverse - 1;
        if (extents_[index].size < needed) continue;
        const std::uint64_t start =
            extents_[index].address + (extents_[index].size - needed);
        *out_address = start;
        *out_aligned_size = needed;
        if (extents_[index].size == needed) {
            for (std::size_t shift = index + 1; shift < count_; shift++) {
                extents_[shift - 1] = extents_[shift];
            }
            count_--;
        } else {
            extents_[index].size -= needed;
        }
        free_bytes_ -= needed;
        return true;
    }
    return false;
}

bool VersionArena::free(std::uint64_t address, std::uint64_t aligned_size) {
    if (!capacity_ || !aligned_size ||
        (address & (PageSize - 1)) || (aligned_size & (PageSize - 1))) {
        return false;
    }
    const std::uint64_t arena_end = base_ + capacity_;
    if (address < base_ || address > arena_end ||
        aligned_size > arena_end - address) {
        return false;
    }
    const std::uint64_t end = address + aligned_size;

    // Find insertion index in address-sorted order and reject overlaps.
    std::size_t pos = 0;
    while (pos < count_ && extents_[pos].address < address) {
        pos++;
    }
    if (pos > 0) {
        const Extent& prev = extents_[pos - 1];
        if (prev.address + prev.size > address) return false;
    }
    if (pos < count_) {
        const Extent& next = extents_[pos];
        if (end > next.address) return false;
    }

    const bool merge_prev =
        pos > 0 && extents_[pos - 1].address + extents_[pos - 1].size == address;
    const bool merge_next =
        pos < count_ && end == extents_[pos].address;

    if (merge_prev && merge_next) {
        extents_[pos - 1].size += aligned_size + extents_[pos].size;
        for (std::size_t shift = pos + 1; shift < count_; shift++) {
            extents_[shift - 1] = extents_[shift];
        }
        count_--;
    } else if (merge_prev) {
        extents_[pos - 1].size += aligned_size;
    } else if (merge_next) {
        extents_[pos].address = address;
        extents_[pos].size += aligned_size;
    } else {
        if (count_ == MaxFreeExtents) return false;
        for (std::size_t shift = count_; shift > pos; shift--) {
            extents_[shift] = extents_[shift - 1];
        }
        extents_[pos] = {address, aligned_size};
        count_++;
    }
    free_bytes_ += aligned_size;
    return true;
}

std::uint64_t VersionArena::largestFreeExtent() const {
    std::uint64_t largest = 0;
    for (std::size_t index = 0; index < count_; index++) {
        if (extents_[index].size > largest) largest = extents_[index].size;
    }
    return largest;
}

} // namespace LayeredFs
