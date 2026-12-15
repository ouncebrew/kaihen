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

#pragma once

#include "codefs_identity.hpp"

namespace LayeredFs {

/// True when the file at other_path has the ACID and the ACI0 of this
/// CodeFS object's main.npdm. Loader's checks of such a file come out as
/// they do for the native one, and the program gets the same access. Only
/// the fields before them can differ, such as the main thread's stack size.
/// This gates the exefs view only. The FS access in a main.npdm is read
/// separately (register_override_capture.hpp) and is not decided by this
/// check.
bool sameSignedCodeFsPolicy(void* filesystem, void* other_filesystem,
                            const char* other_path,
                            const CodeFsFileMethods& methods);

} // namespace LayeredFs
