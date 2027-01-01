// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstddef>
#include <cstdint>

namespace LayeredFs {

/// Page-aligned extent allocator over the FS heap version region
/// [base, base + size).
///
/// Long-lived small extents (persistent system applet snapshots and 4 KiB
/// overlay tables) are allocated from the low end (allocateLow), while large
/// transient game snapshots are allocated from the high end (allocateHigh), so
/// live applet reloads mid-game cannot strand persistent blocks beneath a
/// departing game snapshot. Released extents coalesce immediately with
/// adjacent free neighbors in address order.
class VersionArena {
  public:
    static constexpr std::uint64_t PageSize = 0x1000;
    static constexpr std::size_t MaxFreeExtents = 128;

    struct Extent {
        std::uint64_t address = 0;
        std::uint64_t size = 0;
    };

    /// Resets the arena to one free extent covering [base, base + size).
    /// base and size must be page-aligned and not overflow.
    bool reset(std::uint64_t base, std::uint64_t size);

    /// Allocates a page-aligned span of at least bytes from the low end,
    /// leaving at least min_free_after bytes free across the arena.
    bool allocateLow(std::size_t bytes, std::uint64_t min_free_after,
                     std::uint64_t* out_address,
                     std::uint64_t* out_aligned_size);

    /// Allocates a page-aligned span of at least bytes from the high end,
    /// leaving at least min_free_after bytes free across the arena.
    bool allocateHigh(std::size_t bytes, std::uint64_t min_free_after,
                      std::uint64_t* out_address,
                      std::uint64_t* out_aligned_size);

    /// Returns a previously allocated extent to the free list and coalesces
    /// with adjacent free neighbors. Rejects out-of-range, unaligned, zero,
    /// overlapping, or double-freed extents.
    bool free(std::uint64_t address, std::uint64_t aligned_size);

    bool initialized() const { return capacity_ != 0; }
    std::uint64_t base() const { return base_; }
    std::uint64_t capacity() const { return capacity_; }
    std::uint64_t freeBytes() const { return free_bytes_; }
    std::uint64_t largestFreeExtent() const;
    std::size_t freeExtentCount() const { return count_; }

  private:
    static bool alignUp(std::size_t bytes, std::uint64_t* out_aligned);

    std::uint64_t base_ = 0;
    std::uint64_t capacity_ = 0;
    std::uint64_t free_bytes_ = 0;
    Extent extents_[MaxFreeExtents] = {};
    std::size_t count_ = 0;
};

} // namespace LayeredFs
