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
#include <cstdio>
#include <cstring>

#include "../../common/policy_package_cache.hpp"

namespace {

void makeValidNsoHeader(std::uint8_t header[ounce::ExeFsNsoHeaderSize], std::uint8_t seed) {
    std::memset(header, 0, ounce::ExeFsNsoHeaderSize);
    std::memcpy(header, "NSO0", 4);
    const std::uint32_t flags = 0x3fu;
    std::memcpy(header + ounce::NsoFlagsOffset, &flags, sizeof(flags));
    for (std::size_t idx = 0; idx < 3; idx++) {
        for (std::size_t i = 0; i < ounce::NsoHashSize; i++) {
            header[ounce::NsoHashOffsets[idx] + i] =
                static_cast<std::uint8_t>(seed + idx * 37 + i + 1);
        }
    }
}

void testNsoHeaderCacheability() {
    std::uint8_t hdr[ounce::ExeFsNsoHeaderSize] = {};
    makeValidNsoHeader(hdr, 1);
    assert(ounce::isCacheableNsoHeader(hdr));

    // Exact NsoHashFlagsMask (without compression bits 0..2) is still cacheable.
    const std::uint32_t hash_only = ounce::NsoHashFlagsMask;
    std::memcpy(hdr + ounce::NsoFlagsOffset, &hash_only, sizeof(hash_only));
    assert(ounce::isCacheableNsoHeader(hdr));

    // Missing any of the three SHA-256 hash bits must fail closed.
    const std::uint32_t hash_bits[3] = {0x08u, 0x10u, 0x20u};
    for (std::uint32_t bit : hash_bits) {
        makeValidNsoHeader(hdr, 1);
        const std::uint32_t missing = 0x3fu & ~bit;
        std::memcpy(hdr + ounce::NsoFlagsOffset, &missing, sizeof(missing));
        assert(!ounce::isCacheableNsoHeader(hdr));
    }

    // Wrong magic fails closed.
    makeValidNsoHeader(hdr, 1);
    hdr[3] = '1';
    assert(!ounce::isCacheableNsoHeader(hdr));
    assert(!ounce::isCacheableNsoHeader(nullptr));

    // All-zero digest for any segment fails closed.
    for (std::size_t off : ounce::NsoHashOffsets) {
        makeValidNsoHeader(hdr, 1);
        std::memset(hdr + off, 0, ounce::NsoHashSize);
        assert(!ounce::isCacheableNsoHeader(hdr));
    }

    // Rebuilt NSO with a 1-bit hash difference does not compare equal.
    std::uint8_t hdr_a[ounce::ExeFsNsoHeaderSize] = {};
    std::uint8_t hdr_b[ounce::ExeFsNsoHeaderSize] = {};
    makeValidNsoHeader(hdr_a, 1);
    makeValidNsoHeader(hdr_b, 1);
    hdr_b[ounce::NsoHashOffsets[0] + 17] ^= 0x01u;
    assert(ounce::isCacheableNsoHeader(hdr_b));
    assert(std::memcmp(hdr_a, hdr_b, ounce::ExeFsNsoHeaderSize) != 0);
}

void testPfs0HeaderAndSizes() {
    assert(ounce::ExeFsHeaderSize == 79);
    assert(ounce::align32(0) == 0);
    assert(ounce::align32(1) == 32);
    assert(ounce::align32(32) == 32);
    assert(ounce::align32(33) == 64);

    const std::uint64_t main_size = 45437;
    const std::uint32_t policy_size = 1664;
    assert(ounce::exeFsPackageSize(main_size, policy_size) ==
           79 + 45440 + 1664);

    std::uint8_t pfs0[ounce::ExeFsHeaderSize] = {};
    ounce::buildExeFsPfs0Header(main_size, policy_size, pfs0);
    assert(std::memcmp(pfs0, "PFS0", 4) == 0);

    std::uint32_t count = 0;
    std::uint32_t names_size = 0;
    std::uint64_t entry0_offset = 0;
    std::uint64_t entry0_size = 0;
    std::uint32_t entry0_name = 0;
    std::uint64_t entry1_offset = 0;
    std::uint64_t entry1_size = 0;
    std::uint32_t entry1_name = 0;
    std::memcpy(&count, pfs0 + 4, 4);
    std::memcpy(&names_size, pfs0 + 8, 4);
    std::memcpy(&entry0_offset, pfs0 + 16, 8);
    std::memcpy(&entry0_size, pfs0 + 24, 8);
    std::memcpy(&entry0_name, pfs0 + 32, 4);
    std::memcpy(&entry1_offset, pfs0 + 40, 8);
    std::memcpy(&entry1_size, pfs0 + 48, 8);
    std::memcpy(&entry1_name, pfs0 + 56, 4);

    assert(count == 2);
    assert(names_size == 15);
    assert(entry0_offset == 0);
    assert(entry0_size == main_size);
    assert(entry0_name == 0);
    assert(entry1_offset == 45440);
    assert(entry1_size == policy_size);
    assert(entry1_name == 5);
    assert(std::memcmp(pfs0 + 64, "main\0main.npdm\0", 15) == 0);
}

void testRestorePollBackoff() {
    assert(ounce::restorePollSleepNs(0) == 1000000ULL);
    assert(ounce::restorePollSleepNs(1) == 2000000ULL);
    assert(ounce::restorePollSleepNs(2) == 5000000ULL);
    assert(ounce::restorePollSleepNs(3) == 10000000ULL);
    assert(ounce::restorePollSleepNs(4) == 25000000ULL);
    assert(ounce::restorePollSleepNs(29) == 25000000ULL);
    assert(ounce::restorePollSleepNs(100) == 25000000ULL);
}

} // namespace

int main() {
    testNsoHeaderCacheability();
    testPfs0HeaderAndSizes();
    testRestorePollBackoff();
    std::puts("policy package cache test: PASS");
    return 0;
}
