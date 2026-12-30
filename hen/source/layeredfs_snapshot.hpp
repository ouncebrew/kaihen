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

#include <switch.h>

#include "layeredfs_service_catalog.hpp"
#include "layeredfs_view_prep.hpp"
#include "../../layeredfs/resident_package.hpp"
#include "../../layeredfs/romfs_image.hpp"

class LayeredFsInstallation;

/// Where HEN keeps each view's metadata: its RomFS header, new table entries
/// and link patches, read by the FS resident like a loose file. A file lives
/// until its view retires; the folder is emptied at each boot.
constexpr char LayeredFsMetadataCacheDirectory[] = "/kaihen/layeredfs/cache";

/// One immutable FS-owned view. Its ranges name the SD files they read by
/// path: the title's loose files, its romfs.bin or that image's parts, and
/// its metadata cache. Do not destroy it while a resident binding can still
/// use it.
struct LayeredFsSnapshot {
    LayeredFsSnapshot() = default;
    ~LayeredFsSnapshot();
    LayeredFsSnapshot(const LayeredFsSnapshot&) = delete;
    LayeredFsSnapshot& operator=(const LayeredFsSnapshot&) = delete;

    /// The metadata cache file's SD path, or empty.
    char cache_path[FS_MAX_PATH] = {};
    u8* bytes = nullptr;
    size_t byte_count = 0;
    u64 remote_address = 0;
    u64 remote_size = 0;
    LayeredFs::MountedView mount = {};
    u64 program_id = 0;
    /// The files laid over the game's RomFS: loose files and image files.
    /// Only the loose files when the image replaces the game's RomFS.
    size_t input_count = 0;
    LayeredFsSnapshot* next = nullptr;
};

/// Composes the title's mod files over its RomFS, writes the metadata cache,
/// allocates its FS heap extent from installation (leaving at least
/// min_heap_reserve bytes free), and builds the view for that address. The
/// mod files are the loose files in catalog and the files of the title's
/// romfs.bin, if it has one (image is null otherwise); a loose file shadows
/// an image file at the same path. With image_replaces the image stands in
/// for the title's RomFS instead: the loose files are composed over the
/// image, and the view reads nothing of the title's own. Publication is
/// separate.
Result buildLayeredFsSnapshot(LayeredFsInstallation& installation,
                              u64 program_id,
                              const LayeredFsLooseCatalog& catalog,
                              const LayeredFs::RomfsImageLayout* image,
                              bool image_replaces,
                              const LayeredFsPreparedRomfs& prepared,
                              FsStorage* base,
                              u64 min_heap_reserve,
                              LayeredFsSnapshot** output);
