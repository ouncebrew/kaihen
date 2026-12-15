// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "npdm_fs_access.hpp"

namespace LayeredFs {
namespace {

// The layout below follows switchbrew.org/wiki/NPDM, and was measured on the
// 90 system programs in the firmware dump and 55 game main.npdm files, Switch
// 1 and Switch 2, all of which parse with it. META's +0x70 to +0x7f name the
// ACI0 and ACID blocks by offset and size (signed_policy.cpp).
constexpr std::uint64_t MetaSize = 0x80;
constexpr std::uint32_t MetaMagic = 0x4154454d; // "META"
constexpr std::uint32_t Aci0Magic = 0x30494341; // "ACI0"
constexpr std::uint32_t AcidMagic = 0x44494341; // "ACID"
// ACI0 names its FS access control by offset and size at +0x20 and +0x24.
// The offset counts from the start of ACI0.
constexpr std::uint32_t Aci0FsField = 0x20;
constexpr std::uint32_t Aci0FsMinimum = 0x1c;
// ACID opens with an RSA signature and a public key, and its body follows
// them. Their size is the console generation's key size - 2048-bit on Switch 1
// and 3072-bit on Switch 2 - so the body sits at +0x200 or at +0x300, and
// nothing in the file says which. Only those two positions are tried, so no
// file can point the parse elsewhere. Most game NPDMs use the first and the
// system programs the second.
constexpr std::uint32_t AcidBodyPositions[] = {0x300, 0x200};
// Named from ACID's body. The offsets stored there count from the start of
// ACID, not from the body.
constexpr std::uint32_t AcidFsField = 0x20;
constexpr std::uint32_t AcidFsMinimum = 0x2c;
// Every FS access control block measured begins with this version.
constexpr std::uint8_t FsAccessVersion = 1;
// Where the program IDs sit: ACI0's at +0x10 from the start of ACI0, and
// ACID's range at +0x10 and +0x18 from ACID's body.
constexpr std::uint32_t Aci0ProgramIdAt = 0x10;
constexpr std::uint32_t AcidProgramMinAt = 0x10;
constexpr std::uint32_t AcidProgramMaxAt = 0x18;

std::uint32_t read32(const std::uint8_t* bytes) {
    return std::uint32_t(bytes[0]) | std::uint32_t(bytes[1]) << 8 |
           std::uint32_t(bytes[2]) << 16 | std::uint32_t(bytes[3]) << 24;
}

std::uint64_t read64(const std::uint8_t* bytes) {
    return read32(bytes) | std::uint64_t(read32(bytes + 4)) << 32;
}

bool magicIs(const std::uint8_t* bytes, std::uint32_t magic) {
    return read32(bytes) == magic;
}

/// Where ACID's body begins, by its magic. Everything the body names must
/// fit, so a position whose fields fall outside ACID is not one.
bool findAcidBody(const std::uint8_t* acid, std::uint64_t acid_size,
                  std::uint32_t* out) {
    for (const std::uint32_t at : AcidBodyPositions) {
        if (acid_size < std::uint64_t(at) + AcidFsField + 8) continue;
        if (!magicIs(acid + at, AcidMagic)) continue;
        *out = at;
        return true;
    }
    return false;
}

/// Whether [offset, offset + size) lies inside a span of limit bytes.
bool within(std::uint64_t offset, std::uint64_t size, std::uint64_t limit) {
    return offset <= limit && size <= limit - offset;
}

/// Whether a block names an FS access control that lies inside the block, is
/// at least minimum bytes, and begins with the version this layout reads.
bool fsAccessIn(const std::uint8_t* block, std::uint64_t block_size,
                std::uint32_t offset, std::uint32_t size,
                std::uint32_t minimum) {
    return size >= minimum && within(offset, size, block_size) &&
           block[offset] == FsAccessVersion;
}

} // namespace

bool findNpdmFsAccess(const std::uint8_t* npdm, std::size_t size,
                      NpdmFsAccess* out) {
    if (!npdm || !out || size < MetaSize || !magicIs(npdm, MetaMagic))
        return false;
    const std::uint64_t file_size = size;
    const std::uint64_t aci_offset = read32(npdm + 0x70);
    const std::uint64_t aci_size = read32(npdm + 0x74);
    const std::uint64_t acid_offset = read32(npdm + 0x78);
    const std::uint64_t acid_size = read32(npdm + 0x7c);
    if (aci_offset < MetaSize || acid_offset < MetaSize ||
        !within(aci_offset, aci_size, file_size) ||
        !within(acid_offset, acid_size, file_size))
        return false;

    const std::uint8_t* aci = npdm + aci_offset;
    if (aci_size < Aci0FsField + 8 || !magicIs(aci, Aci0Magic))
        return false;
    const std::uint32_t aci_fs_offset = read32(aci + Aci0FsField);
    const std::uint32_t aci_fs_size = read32(aci + Aci0FsField + 4);
    if (!fsAccessIn(aci, aci_size, aci_fs_offset, aci_fs_size,
                    Aci0FsMinimum))
        return false;

    const std::uint8_t* acid = npdm + acid_offset;
    std::uint32_t acid_body = 0;
    if (!findAcidBody(acid, acid_size, &acid_body))
        return false;
    const std::uint32_t acid_fs_offset =
        read32(acid + acid_body + AcidFsField);
    const std::uint32_t acid_fs_size =
        read32(acid + acid_body + AcidFsField + 4);
    if (!fsAccessIn(acid, acid_size, acid_fs_offset, acid_fs_size,
                    AcidFsMinimum))
        return false;

    out->aci0 = aci + aci_fs_offset;
    out->aci0_size = aci_fs_size;
    out->acid = acid + acid_fs_offset;
    out->acid_size = acid_fs_size;
    out->aci0_program_id = read64(aci + Aci0ProgramIdAt);
    out->acid_program_min = read64(acid + acid_body + AcidProgramMinAt);
    out->acid_program_max = read64(acid + acid_body + AcidProgramMaxAt);
    return true;
}

} // namespace LayeredFs
