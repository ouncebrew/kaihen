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

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace ounce {

constexpr std::uint64_t ExeFsHeaderSize =
    16 + 2 * 24 + sizeof("main") + sizeof("main.npdm");
constexpr std::size_t ExeFsNsoHeaderSize = 0x100;
/// NSO0 header flags bits 3..5: .text, .rodata, and .data SHA-256 hashes present.
constexpr std::uint32_t NsoHashFlagsMask = 0x38u;
constexpr std::size_t NsoFlagsOffset = 0x0c;
constexpr std::size_t NsoHashOffsets[3] = {0xa0, 0xc0, 0xe0};
constexpr std::size_t NsoHashSize = 32;

constexpr std::uint64_t align32(std::uint64_t value) {
    return (value + 0x1f) & ~std::uint64_t(0x1f);
}

constexpr std::uint64_t exeFsPackageSize(std::uint64_t main_size, std::uint32_t policy_size) {
    return ExeFsHeaderSize + align32(main_size) + policy_size;
}

inline void buildExeFsPfs0Header(std::uint64_t main_size, std::uint32_t policy_size,
                                 std::uint8_t out[ExeFsHeaderSize]) {
    std::memset(out, 0, ExeFsHeaderSize);
    std::memcpy(out, "PFS0", 4);
    const std::uint32_t count = 2;
    const std::uint32_t names_size = sizeof("main") + sizeof("main.npdm");
    const std::uint32_t policy_name_offset = sizeof("main");
    const std::uint64_t policy_offset = align32(main_size);
    const std::uint64_t policy_size_64 = policy_size;
    std::memcpy(out + 4, &count, sizeof(count));
    std::memcpy(out + 8, &names_size, sizeof(names_size));
    std::memcpy(out + 16 + 8, &main_size, sizeof(main_size));
    std::memcpy(out + 40, &policy_offset, sizeof(policy_offset));
    std::memcpy(out + 48, &policy_size_64, sizeof(policy_size_64));
    std::memcpy(out + 56, &policy_name_offset, sizeof(policy_name_offset));
    std::memcpy(out + 64, "main\0main.npdm\0", names_size);
}

/// True when the NSO0 header carries full SHA-256 digests for all three
/// segments (.text, .rodata, .data), making a header comparison sufficient to
/// detect any rebuild of the executable. Fails closed otherwise.
inline bool isCacheableNsoHeader(const std::uint8_t header[ExeFsNsoHeaderSize]) {
    if (!header || std::memcmp(header, "NSO0", 4) != 0) {
        return false;
    }
    std::uint32_t flags = 0;
    std::memcpy(&flags, header + NsoFlagsOffset, sizeof(flags));
    if ((flags & NsoHashFlagsMask) != NsoHashFlagsMask) {
        return false;
    }
    // SHA-256 of any byte sequence (including empty) is never all zeros.
    for (std::size_t offset : NsoHashOffsets) {
        std::uint8_t any = 0;
        for (std::size_t i = 0; i < NsoHashSize; i++) {
            any |= header[offset + i];
        }
        if (any == 0) {
            return false;
        }
    }
    return true;
}

/// Stepped poll interval for LoaderGate::restorePoll(): catches fast Loader
/// resumes in 1-2 ms instead of waiting a flat 25 ms, then caps at 25 ms.
constexpr std::uint64_t restorePollSleepNs(std::uint32_t attempt) {
    constexpr std::uint64_t Schedule[4] = {
        1000000ULL,
        2000000ULL,
        5000000ULL,
        10000000ULL,
    };
    return attempt < 4 ? Schedule[attempt] : 25000000ULL;
}

} // namespace ounce
