// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "register_override.hpp"

namespace LayeredFs {
namespace {

bool tableUsable(const RegisterOverrideTable* table) {
    return table && table->ready == RegisterOverrideReady &&
           table->entry_size == sizeof(RegisterOverrideEntry);
}

} // namespace

RegisterOverrideEntry* beginRegisterOverride(RegisterOverrideTable* table,
                                             std::uint64_t program_id) {
    if (!tableUsable(table) || !program_id) return nullptr;
    RegisterOverrideEntry* chosen = nullptr;
    // A title that launches again reuses its own entry, so repeated launches
    // cannot crowd the others out.
    for (std::size_t index = 0; index < RegisterOverrideSlots && !chosen;
         index++) {
        if (table->entries[index].program_id == program_id)
            chosen = &table->entries[index];
    }
    if (!chosen) {
        const std::uint32_t slot =
            table->next % static_cast<std::uint32_t>(RegisterOverrideSlots);
        table->next = slot + 1;
        chosen = &table->entries[slot];
    }
    chosen->program_id = 0;
    chosen->aci0_size = 0;
    chosen->acid_size = 0;
    return chosen;
}

void finishRegisterOverride(RegisterOverrideEntry* entry,
                            std::uint64_t program_id) {
    if (!entry || !program_id) return;
    // Last, so the hook sees a finished entry or no entry.
    entry->program_id = program_id;
}

void forgetRegisterOverride(RegisterOverrideTable* table,
                            std::uint64_t program_id) {
    if (!tableUsable(table) || !program_id) return;
    for (std::size_t index = 0; index < RegisterOverrideSlots; index++) {
        if (table->entries[index].program_id == program_id)
            table->entries[index].program_id = 0;
    }
}

bool applyRegisterOverride(RegisterProgramFrame* frame,
                           const RegisterOverrideTable* table) {
    if (!frame || !tableUsable(table)) return false;
    for (std::size_t index = 0; index < RegisterOverrideSlots; index++) {
        const RegisterOverrideEntry& entry = table->entries[index];
        if (!entry.program_id || entry.program_id != frame->program_id)
            continue;
        // The capture checks each file before it fills an entry. These bounds
        // stop the resident from giving FS a block it would panic on, even if
        // the table were damaged afterwards.
        if (entry.aci0_size < RegisterOverrideAci0Minimum ||
            entry.aci0_size > RegisterOverrideBlobCapacity ||
            entry.acid_size < RegisterOverrideAcidMinimum ||
            entry.acid_size > RegisterOverrideBlobCapacity)
            return false;
        frame->aci0 = static_cast<std::uint64_t>(
            reinterpret_cast<std::uintptr_t>(entry.aci0));
        frame->aci0_size = entry.aci0_size;
        frame->acid = static_cast<std::uint64_t>(
            reinterpret_cast<std::uintptr_t>(entry.acid));
        frame->acid_size = entry.acid_size;
        return true;
    }
    return false;
}

} // namespace LayeredFs
