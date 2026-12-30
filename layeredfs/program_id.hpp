// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstdint>

namespace LayeredFs {

/// Whether a program ID is a game's: the Switch 2 analogue of Atmosphère's
/// ncm::IsApplicationId. Switch 2 games and Switch 2 Editions run with 04
/// program IDs, and Switch 1 games with their 01 application IDs. System
/// programs of either namespace have zeros above their low 16 bits.
inline constexpr bool isApplicationProgramId(std::uint64_t program_id) {
    const std::uint64_t space = program_id >> 56;
    const std::uint64_t id = program_id & 0x00ffffffffffffffull;
    return (space == 0x01 || space == 0x04) && id >= 0x10000;
}

/// Whether a program ID is a Switch 2 system applet (04000000000010xx).
/// Core sysmodules (00xx), system data archives (08xx), and factory
/// programs (b240) are excluded.
inline constexpr bool isSystemAppletProgramId(std::uint64_t program_id) {
    return (program_id & 0xffffffffffffff00ull) == 0x0400000000001000ull;
}

/// Whether LayeredFS may serve a program's RomFS from the SD card:
/// Switch 1/2 games and Switch 2 system applets.
inline constexpr bool isRomfsProgramId(std::uint64_t program_id) {
    return isApplicationProgramId(program_id) ||
           isSystemAppletProgramId(program_id);
}

/// Whether LayeredFS may serve a program's code from the SD card. That is
/// every program in the 01 and 04 namespaces: games, system programs and
/// applets. The programs in package2 (FS, Loader, NCM, PM, SM and boot)
/// have IDs there as well, but Loader never mounts their code.
inline constexpr bool isCodeFsProgramId(std::uint64_t program_id) {
    const std::uint64_t space = program_id >> 56;
    return space == 0x01 || space == 0x04;
}

static_assert(isApplicationProgramId(0x0400486024dec000));
static_assert(isApplicationProgramId(0x0100b8e016f76000));
static_assert(!isApplicationProgramId(0x0400000000000000)); // FS
static_assert(!isApplicationProgramId(0x040000000000100e)); // Settings
static_assert(!isApplicationProgramId(0x010000000000100d)); // a system applet
static_assert(!isApplicationProgramId(0x0200000000010000));
static_assert(isSystemAppletProgramId(0x0400000000001000)); // qlaunch
static_assert(isSystemAppletProgramId(0x040000000000100d)); // photoViewer
static_assert(isSystemAppletProgramId(0x040000000000100e)); // set
static_assert(isSystemAppletProgramId(0x0400000000001013)); // myPage
static_assert(isSystemAppletProgramId(0x0400000000001045)); // news
static_assert(!isSystemAppletProgramId(0x0400000000000000)); // FS
static_assert(!isSystemAppletProgramId(0x0400000000000036)); // creport
static_assert(!isSystemAppletProgramId(0x040000000000083a)); // system data
static_assert(!isSystemAppletProgramId(0x040000000000b240)); // factory
static_assert(!isSystemAppletProgramId(0x010000000000100d)); // Switch 1 applet
static_assert(isRomfsProgramId(0x0400486024dec000));
static_assert(isRomfsProgramId(0x0100b8e016f76000));
static_assert(isRomfsProgramId(0x040000000000100e));
static_assert(!isRomfsProgramId(0x0400000000000000));
static_assert(!isRomfsProgramId(0x0400000000000036));
static_assert(!isRomfsProgramId(0x040000000000083a));
static_assert(isCodeFsProgramId(0x0400486024dec000));
static_assert(isCodeFsProgramId(0x0400000000000036)); // creport
static_assert(!isCodeFsProgramId(0x0200000000010000));

} // namespace LayeredFs
