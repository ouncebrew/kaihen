// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "register_override_stage.hpp"

#include <cstring>

#include "npdm_fs_access.hpp"

namespace LayeredFs {
namespace {

constexpr std::uint64_t Aci0ContentOffsetAt = 0x0c;
constexpr std::uint64_t Aci0ContentSizeAt = 0x10;
constexpr std::uint64_t Aci0SaveOffsetAt = 0x14;
constexpr std::uint64_t Aci0SaveSizeAt = 0x18;
constexpr std::uint64_t AcidCount1At = 0x01;
constexpr std::uint64_t AcidCount2At = 0x02;
// ACID's header, which its ID lists follow.
constexpr std::uint64_t AcidHeaderSize = 0x2c;

std::uint64_t read32At(const std::uint8_t* block, std::uint64_t offset) {
    return std::uint64_t(block[offset]) |
           std::uint64_t(block[offset + 1]) << 8 |
           std::uint64_t(block[offset + 2]) << 16 |
           std::uint64_t(block[offset + 3]) << 24;
}

// A content owner list is a 32-bit count, then count 8-byte IDs. Size zero
// means there is no list.
bool contentListFits(const std::uint8_t* block, std::uint64_t block_size,
                     std::uint64_t offset, std::uint64_t size) {
    if (offset + size > block_size) return false;
    if (size == 0) return true;
    if (size < 4) return false;
    return size == 4 + 8 * read32At(block, offset);
}

// A save owner list is a 32-bit count, count kind bytes padded to a multiple
// of four, then count 8-byte IDs.
bool saveListFits(const std::uint8_t* block, std::uint64_t block_size,
                  std::uint64_t offset, std::uint64_t size) {
    if (offset + size > block_size) return false;
    if (size == 0) return true;
    if (size < 4) return false;
    const std::uint64_t count = read32At(block, offset);
    const std::uint64_t padded = (count + 3) & ~std::uint64_t(3);
    return size == 4 + padded + 8 * count;
}

} // namespace

OverrideRefusal fsAccessBlocksRefusal(const std::uint8_t* aci0,
                                      std::uint64_t aci0_size,
                                      const std::uint8_t* acid,
                                      std::uint64_t acid_size) {
    if (!aci0 || !acid || aci0_size < RegisterOverrideAci0Minimum ||
        acid_size < RegisterOverrideAcidMinimum)
        return OverrideRefusal::Layout;
    if (aci0[0] == 0 || aci0[0] != acid[0])
        return OverrideRefusal::Version;
    if (!contentListFits(aci0, aci0_size,
                         read32At(aci0, Aci0ContentOffsetAt),
                         read32At(aci0, Aci0ContentSizeAt)) ||
        !saveListFits(aci0, aci0_size, read32At(aci0, Aci0SaveOffsetAt),
                      read32At(aci0, Aci0SaveSizeAt)))
        return OverrideRefusal::Layout;
    const std::uint64_t count1 = acid[AcidCount1At];
    const std::uint64_t count2 = acid[AcidCount2At];
    if (acid_size < AcidHeaderSize + 8 * count1 + 8 * count2)
        return OverrideRefusal::Layout;
    return OverrideRefusal::None;
}

OverrideRefusal stageRegisterOverride(const std::uint8_t* npdm,
                                      std::size_t size,
                                      std::uint64_t folder_program_id,
                                      RegisterOverrideEntry* out) {
    NpdmFsAccess blobs = {};
    if (!out || !findNpdmFsAccess(npdm, size, &blobs))
        return OverrideRefusal::NotNpdm;
    if (blobs.aci0_program_id != folder_program_id)
        return OverrideRefusal::ProgramMismatch;
    if (folder_program_id < blobs.acid_program_min ||
        folder_program_id > blobs.acid_program_max)
        return OverrideRefusal::AcidRange;
    if (blobs.aci0_size > RegisterOverrideBlobCapacity ||
        blobs.acid_size > RegisterOverrideBlobCapacity)
        return OverrideRefusal::Oversized;
    const OverrideRefusal layout = fsAccessBlocksRefusal(
        blobs.aci0, blobs.aci0_size, blobs.acid, blobs.acid_size);
    if (layout != OverrideRefusal::None)
        return layout;

    // Byte loops rather than memcpy: the resident links without a C library.
    for (std::size_t index = 0; index < RegisterOverrideBlobCapacity; index++) {
        out->aci0[index] = index < blobs.aci0_size
                               ? blobs.aci0[index]
                               : static_cast<std::uint8_t>(0);
        out->acid[index] = index < blobs.acid_size
                               ? blobs.acid[index]
                               : static_cast<std::uint8_t>(0);
    }
    out->aci0_size = blobs.aci0_size;
    out->acid_size = blobs.acid_size;
    // Last: the hook matches on this, so an entry is in use only once it is
    // whole (register_override.hpp).
    out->program_id = folder_program_id;
    return OverrideRefusal::None;
}

} // namespace LayeredFs
