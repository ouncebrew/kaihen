// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstddef>
#include <cstdint>

namespace LayeredFs {

/// The most each of a title's two FS access blocks may hold. The largest block
/// measured in the firmware's system programs is 80 bytes. A larger block is
/// refused rather than cut short.
constexpr std::size_t RegisterOverrideBlobCapacity = 0x200;
/// Titles whose FS access is remembered at once. An entry is written when a
/// title's code is mounted and read when that title registers, which is the
/// next thing that happens to it, so only launches in flight need a slot.
constexpr std::size_t RegisterOverrideSlots = 8;
/// Where a main.npdm is read before it is parsed, so an FS worker needs no
/// large stack frame and the resident parses the same bytes HEN's tests do.
constexpr std::size_t RegisterOverrideScratch = 0x4000;
/// The table's ready mark, which HEN writes once the page behind it is zeroed.
/// Nothing is read from or written to a table that lacks it. Reads "KOVR".
constexpr std::uint32_t RegisterOverrideReady = 0x52564f4bu;

/// The sizes below which FS's AccessControl constructor panics, from its
/// decompile (fs-memory.elf, FUN_4d98dee60).
constexpr std::uint32_t RegisterOverrideAci0Minimum = 0x1c;
constexpr std::uint32_t RegisterOverrideAcidMinimum = 0x2c;

struct RegisterOverrideEntry {
    /// Written last and cleared first. The hook matches on this, so an entry
    /// still being filled is never read: it reads as belonging to no title.
    std::uint64_t program_id;
    std::uint32_t aci0_size;
    std::uint32_t acid_size;
    std::uint8_t aci0[RegisterOverrideBlobCapacity];
    std::uint8_t acid[RegisterOverrideBlobCapacity];
};
static_assert(sizeof(RegisterOverrideEntry) ==
              16 + 2 * RegisterOverrideBlobCapacity);

/// The table in FS's heap. HEN zeroes the page and writes the header; the
/// resident fills the entries itself, when a title's code is mounted. Nothing
/// is staged from outside FS and nothing is rescanned: a title's FS access is
/// read from the card at the moment its code is, which is during the same
/// CreateProcess that registers it.
struct RegisterOverrideTable {
    /// Set to RegisterOverrideReady once the page is zeroed.
    std::uint32_t ready;
    /// sizeof(RegisterOverrideEntry). Any other value is left alone, so a
    /// resident built against another layout cannot misread the table.
    std::uint32_t entry_size;
    /// The next slot to take for a title with no entry yet.
    std::uint32_t next;
    /// Nonzero while a mount holds the scratch below. One title's blocks are
    /// read and parsed at a time, so two mounts at once cannot mix their
    /// files in it or pick the same slot.
    std::uint32_t busy;
    RegisterOverrideEntry entries[RegisterOverrideSlots];
    std::uint8_t scratch[RegisterOverrideScratch];
};
static_assert(sizeof(RegisterOverrideTable) ==
              16 + RegisterOverrideSlots * sizeof(RegisterOverrideEntry) +
              RegisterOverrideScratch);

/// The registers fsp-pr RegisterProgram was entered with, as the resident
/// saved them: x0 to x8, then the flag, which the caller passes on the stack.
/// The entry restores its registers from this frame after the dispatch, so
/// the dispatch may replace x4 to x7 and FS receives the replacement.
struct RegisterProgramFrame {
    std::uint64_t registry;
    std::uint64_t process_id;
    std::uint64_t program_id;
    std::uint64_t storage_id;
    std::uint64_t aci0;
    std::uint64_t aci0_size;
    std::uint64_t acid;
    std::uint64_t acid_size;
    std::uint64_t indirect;
    std::int64_t flag;
};
static_assert(sizeof(RegisterProgramFrame) == 80);

/// Takes the slot for a program so its blocks can be read straight into it.
/// The slot is cleared first, which takes it out of use until the entry is
/// finished. Null when the table is not ready.
RegisterOverrideEntry* beginRegisterOverride(RegisterOverrideTable* table,
                                             std::uint64_t program_id);

/// Puts a claimed slot into use. Called only for a file whose blocks passed,
/// so a refused file leaves its slot out of use and its title on Loader's FS
/// access.
void finishRegisterOverride(RegisterOverrideEntry* entry,
                            std::uint64_t program_id);

/// Drops anything remembered for a program, without taking a slot for it.
/// This is what makes deleting a main.npdm take effect: the title goes back to
/// Loader's FS access at its next launch.
void forgetRegisterOverride(RegisterOverrideTable* table,
                            std::uint64_t program_id);

/// Replaces the FS access blocks in a RegisterProgram call with the blocks
/// read from that title's main.npdm, when there are some. Returns whether it
/// did. Nothing else in the frame changes.
bool applyRegisterOverride(RegisterProgramFrame* frame,
                           const RegisterOverrideTable* table);

} // namespace LayeredFs
