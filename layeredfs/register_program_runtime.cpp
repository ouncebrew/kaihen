// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "register_override.hpp"
#include "resident_entry.hpp"

// The override table's page, staged by HEN before the hook is armed and never
// moved, so the hook reaches it without pinning a published context.
extern LayeredFs::RegisterOverrideTable* layeredfsRegisterOverrideTable
    __attribute__((visibility("hidden")));

// Called with the registers fsp-pr RegisterProgram was entered with. A staged
// title gets its FS access blocks replaced; anything else goes on as Loader
// made it. A table that is not ready applies nothing.
extern "C" void layeredfsRegisterProgramDispatch(
    LayeredFs::RegisterProgramFrame* frame) {
    LayeredFs::applyRegisterOverride(frame, layeredfsRegisterOverrideTable);
}
