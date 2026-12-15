// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstddef>
#include <cstdint>

#include "register_override.hpp"

namespace LayeredFs {

/// Why a main.npdm's FS access is not staged. None means it was.
enum class OverrideRefusal : std::uint8_t {
    None,
    /// Not a main.npdm with the layout this code reads.
    NotNpdm,
    /// ACI0 names a different program than the title's folder.
    ProgramMismatch,
    /// ACID's program range does not include the title's program.
    AcidRange,
    /// A block is larger than an entry holds.
    Oversized,
    /// The FS access version is zero, or the two blocks disagree on it.
    Version,
    /// An owner list or count does not fit its block. FS's constructor would
    /// panic on such a block.
    Layout,
};

/// The checks FS's AccessControl constructor applies to the two blocks, as
/// its decompile states them. None where the constructor accepts the blocks
/// without panicking; Version or Layout where it would not.
OverrideRefusal fsAccessBlocksRefusal(const std::uint8_t* aci0,
                                      std::uint64_t aci0_size,
                                      const std::uint8_t* acid,
                                      std::uint64_t acid_size);

/// Reads the FS access of a main.npdm for the title in folder_program_id.
/// Writes out only on success.
OverrideRefusal stageRegisterOverride(const std::uint8_t* npdm,
                                      std::size_t size,
                                      std::uint64_t folder_program_id,
                                      RegisterOverrideEntry* out);

} // namespace LayeredFs
