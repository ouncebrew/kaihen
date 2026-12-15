// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstddef>
#include <cstdint>

namespace LayeredFs {

/// The FS access control of a main.npdm's ACI0 and ACID: the two blobs that
/// fsp-pr RegisterProgram is given.
struct NpdmFsAccess {
    const std::uint8_t* aci0;
    std::uint32_t aci0_size;
    const std::uint8_t* acid;
    std::uint32_t acid_size;
    /// The program ID ACI0 declares, and the range ACID allows.
    std::uint64_t aci0_program_id;
    std::uint64_t acid_program_min;
    std::uint64_t acid_program_max;
};

/// Finds the FS access control of ACI0 and ACID in a main.npdm of size bytes.
/// Both signature sizes are read, so a Switch 1 title's file (whose ACID body
/// sits at +0x200) is found as well as a Switch 2 one (+0x300). Anything else
/// is refused rather than guessed at.
bool findNpdmFsAccess(const std::uint8_t* npdm, std::size_t size,
                      NpdmFsAccess* out);

} // namespace LayeredFs
