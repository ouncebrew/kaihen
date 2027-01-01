// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "plugin_folder.hpp"
#include "result.hpp"

namespace ounce {

// One marker per plugin on the SD card. Close the marker's own session
// before the launch. The user's manual.flag is independent.
struct PluginStartMarker {
    Handle root;
    const char* name;
    char path[sizeof("/kaihen/plugins//.kaihen-pending") + 2 * PluginNameSize] = {};

    Result claim(bool& pending) {
        pending = false;
        if (!name || !name[0] || strnlen(name, PluginNameSize) == PluginNameSize ||
            isHiddenPluginEntry(name) || std::strpbrk(name, "/\\:") ||
            !pluginFilePath(path, sizeof(path), "", name, ".kaihen-pending"))
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        FsFileSystem sd = {};
        R_TRY(openPluginSdCard(root, &sd));
        Result rc = fsFsCreateFile(&sd, path, 0, 0);
        if (R_SUCCEEDED(rc)) {
            rc = fsFsCommit(&sd);
        } else {
            // Exclusive creation failed. Distinguish stale files from I/O
            // errors for the report. Never delete an entry we did not create.
            FsDirEntryType type = FsDirEntryType_Dir;
            pending = R_SUCCEEDED(fsFsGetEntryType(&sd, path, &type)) &&
                      type == FsDirEntryType_File;
        }
        fsFsClose(&sd);
        return rc;
    }

    Result clear() {
        FsFileSystem sd = {};
        R_TRY(openPluginSdCard(root, &sd));
        Result rc = fsFsDeleteFile(&sd, path);
        if (R_SUCCEEDED(rc)) rc = fsFsCommit(&sd);
        fsFsClose(&sd);
        return rc;
    }
};

} // namespace ounce
