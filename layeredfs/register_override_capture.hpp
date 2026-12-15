// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstdint>

#include "codefs_identity.hpp"
#include "codefs_mount.hpp"
#include "register_override.hpp"
#include "register_override_stage.hpp"

namespace LayeredFs {

/// Reads <exefs_path>/main.npdm from the card and remembers the FS access it
/// names for program_id. Called from the resident when a title's code is
/// mounted, which Loader does inside the same CreateProcess that goes on to
/// register the title, so the entry is in place before the registration.
///
/// Returns the verdict the file was given. A title with no file, or one whose
/// file is refused, keeps Loader's FS access.
OverrideRefusal captureRegisterOverride(RegisterOverrideTable* table,
                                        std::uint64_t program_id,
                                        void* sd_filesystem,
                                        const char* exefs_path,
                                        const CodeFsFileMethods& methods);

} // namespace LayeredFs
