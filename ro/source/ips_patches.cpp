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

#include "ips_patches.hpp"

#include <switch.h>
#include "../../common/ips_catalog.hpp"
#include "ro_lock.hpp"

namespace {

constexpr size_t NroHeaderSize = 0x80;
// Leaf lock synchronizing write-once adoption on the ro:dmnt thread against
// reads on the ldr:ro main thread (roApplyNroPatches). Never held across IPC.
ro::Lock g_patch_fs_lock;
FsFileSystem g_patch_sd = {};
Handle g_patch_root = INVALID_HANDLE;

} // namespace

Result roAdoptPatchFilesystem(Handle root) {
    if (root == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    {
        ro::ScopedLock guard(g_patch_fs_lock);
        if (g_patch_root != INVALID_HANDLE)
            return MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized);
    }

    // Open into a local FsFileSystem outside g_patch_fs_lock so ldr:ro never
    // observes a half-initialized object and no lock is held across fsp-srv IPC.
    FsFileSystem sd = {};
    Service borrowed = {};
    serviceCreate(&borrowed, root);
    borrowed.own_handle = false;
    const Result result = serviceDispatch(&borrowed, 18,
        .out_num_objects = 1,
        .out_objects = &sd.s);
    if (R_FAILED(result)) {
        if (serviceIsActive(&sd.s))
            fsFsClose(&sd);
        return result;
    }

    bool already_initialized = false;
    {
        ro::ScopedLock guard(g_patch_fs_lock);
        if (g_patch_root != INVALID_HANDLE) {
            already_initialized = true;
        } else {
            g_patch_sd = sd;
            g_patch_root = root;
        }
    }
    if (already_initialized) {
        fsFsClose(&sd);
        return MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized);
    }
    return 0;
}

void roClosePatchFilesystem() {
    FsFileSystem sd = {};
    Handle root = INVALID_HANDLE;
    {
        ro::ScopedLock guard(g_patch_fs_lock);
        sd = g_patch_sd;
        g_patch_sd = {};
        root = g_patch_root;
        g_patch_root = INVALID_HANDLE;
    }
    if (serviceIsActive(&sd.s)) fsFsClose(&sd);
    if (root != INVALID_HANDLE) svcCloseHandle(root);
}

Result roApplyNroPatches(const u8 build_id[32], u8* image, size_t size) {
    FsFileSystem sd = {};
    {
        ro::ScopedLock guard(g_patch_fs_lock);
        if (!serviceIsActive(&g_patch_sd.s)) return 0;
        sd = g_patch_sd;
    }

    return Kaihen::applyIpsCatalog(
        &sd, "/kaihen/nro_patches", build_id,
        image, size, NroHeaderSize, 0);
}
