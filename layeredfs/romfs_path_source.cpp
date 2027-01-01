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

// The resident's reader for loose RomFS files that a view names by path.
// It runs on FS workers inside a Read of the game's RomFS storage, and uses
// only the FS-internal calls that ExeFS overrides already make there.
#include <stdint.h>

#include "codefs_identity.hpp"
#include "resident_adapter.hpp"
#include "romfs_mount_bindings.hpp"

extern "C" {
extern void* layeredfsSdFilesystem __attribute__((visibility("hidden")));
// FS's file Read and Release, from HEN's profile of the FS image.
extern uintptr_t layeredfsFsFileRead __attribute__((visibility("hidden")));
extern uintptr_t layeredfsFsFileRelease __attribute__((visibility("hidden")));
extern uintptr_t layeredfsCodeFsOpenFileOriginal
    __attribute__((visibility("hidden")));
}

namespace {

constexpr uint32_t OpenModeRead = 1;
constexpr uint32_t InvalidSource = 0xd401;

using namespace LayeredFs;
using ReleaseFile = decltype(CodeFsFileMethods::release);

// A busy cache never makes an FS worker wait. The caller instead performs
// the original independent open/read/release sequence.
struct CacheLock {
    RomfsImageHandleCache* cache;

    explicit CacheLock(RomfsImageHandleCache* value) : cache(value) {
        uint32_t idle = 0;
        if (cache && !__atomic_compare_exchange_n(&cache->busy, &idle, 1u,
                false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            cache = nullptr;
    }

    ~CacheLock() {
        if (cache) __atomic_store_n(&cache->busy, 0u, __ATOMIC_RELEASE);
    }
};

void closeSlot(RomfsImageHandleSlot& slot, ReleaseFile release) {
    if (slot.file) release(slot.file);
    slot = {};
}

bool evictAll(RomfsImageHandleCache& cache, ReleaseFile release) {
    bool freed = false;
    for (auto& slot : cache.slots) {
        if (!slot.file) continue;
        closeSlot(slot, release);
        freed = true;
    }
    cache.next = 0;
    return freed;
}

RomfsImageHandleCache* imageCache() {
    const auto* root = reinterpret_cast<const ResidentRoot*>(layeredfsContext);
    return root && root->fallback && root->fallback->romfs_mounts
        ? &root->fallback->romfs_mounts->image_cache : nullptr;
}

// The existing image naming code emits a full /romfs.bin path, or that
// directory with a two-digit /NN part suffix. Directory identity separates
// newly published views even when they name the same file.
bool imagePart(const char* path, size_t directory_length, size_t path_length,
               uint32_t* part) {
    constexpr char suffix[] = "/romfs.bin";
    constexpr size_t length = sizeof(suffix) - 1;
    if (directory_length < length) return false;
    for (size_t i = 0; i < length; ++i)
        if (path[directory_length - length + i] != suffix[i]) return false;
    if (path_length == directory_length) {
        *part = 0;
        return true;
    }
    if (path_length - directory_length != 3) return false;
    const char* name = path + directory_length;
    if (name[0] != '/' || name[1] < '0' || name[1] > '9' ||
        name[2] < '0' || name[2] > '9') return false;
    *part = 1u + 10u * (name[1] - '0') + (name[2] - '0');
    return true;
}

uint32_t openReadFile(const char* path, void** file) {
    const auto open = reinterpret_cast<decltype(CodeFsFileMethods::open)>(
        layeredfsCodeFsOpenFileOriginal);
    CodeFsFileOutput output = {file};
    const uint32_t rc = open(layeredfsSdFilesystem, &output, path, OpenModeRead);
    if (rc) return rc;
    return *file ? 0u : InvalidSource;
}

uint32_t readOpenedFile(void* file, const PathSource& source, uint64_t offset,
                        void* destination, uint64_t size) {
    FileSource opened = {file,
        reinterpret_cast<FileReadFunction>(layeredfsFsFileRead),
        source.base_offset, source.size};
    return readFileSource(&opened, offset, destination, size);
}

uint32_t readCachedFile(RomfsImageHandleCache& cache, const PathSource& source,
                        uint32_t part, const char* path, uint64_t offset,
                        void* destination, uint64_t size, ReleaseFile release) {
    RomfsImageHandleSlot* slot = nullptr;
    RomfsImageHandleSlot* empty = nullptr;
    for (auto& entry : cache.slots) {
        if (entry.file && entry.directory == source.directory &&
            entry.part == part) {
            slot = &entry;
            break;
        }
        if (!entry.file && !empty) empty = &entry;
    }
    if (!slot) {
        slot = empty;
        if (!slot) {
            slot = &cache.slots[cache.next];
            cache.next = (cache.next + 1) % RomfsImageHandleCapacity;
            closeSlot(*slot, release);
        }
        void* file = nullptr;
        uint32_t rc = openReadFile(path, &file);
        if (rc) {
            // An optional cache should not keep native resources pinned
            // when an open fails. Retry once without retaining anything
            // if we actually freed a cached object.
            if (!evictAll(cache, release)) return rc;
            file = nullptr;
            rc = openReadFile(path, &file);
            if (rc) return rc;
            rc = readOpenedFile(file, source, offset, destination, size);
            release(file);
            return rc;
        }
        *slot = {source.directory, file, part};
    }

    const uint32_t rc = readOpenedFile(slot->file, source, offset,
                                       destination, size);
    // Do not retain a failed reader across the next access.
    if (rc) closeSlot(*slot, release);
    return rc;
}

/// Appends text at position, keeping room for the terminating zero.
bool appendPath(char (&path)[LayeredFs::PathSourceCapacity], size_t* position,
                const char* text) {
    for (; *text; text++) {
        if (*position == sizeof(path) - 1) return false;
        path[(*position)++] = *text;
    }
    path[*position] = '\0';
    return true;
}

} // namespace

bool LayeredFs::clearRomfsImageCache(RomfsImageHandleCache* cache) {
    if (!cache) return true;
    CacheLock lock(cache);
    if (!lock.cache) return false;
    const auto release = reinterpret_cast<ReleaseFile>(layeredfsFsFileRelease);
    if (!release)
        for (const auto& slot : cache->slots)
            if (slot.file) return false;
    evictAll(*cache, release);
    if (__atomic_load_n(&cache->shutdown_requested, __ATOMIC_ACQUIRE))
        __atomic_store_n(&cache->drained, uint64_t{1}, __ATOMIC_RELEASE);
    return true;
}

extern "C" uint32_t layeredfsReadPathSource(void* source, uint64_t offset,
                                            void* destination, uint64_t size) {
    using namespace LayeredFs;
    const auto* path_source = static_cast<const PathSource*>(source);
    if (!path_source || !path_source->directory || (!destination && size) ||
        offset > path_source->size || size > path_source->size - offset ||
        !layeredfsSdFilesystem || !layeredfsFsFileRead ||
        !layeredfsFsFileRelease ||
        !layeredfsCodeFsOpenFileOriginal)
        return InvalidSource;

    char path[PathSourceCapacity];
    size_t path_length = 0;
    if (!appendPath(path, &path_length, path_source->directory))
        return InvalidSource;
    const size_t directory_length = path_length;
    if (path_source->name &&
        !appendPath(path, &path_length, path_source->name))
        return InvalidSource;

    const auto release = reinterpret_cast<ReleaseFile>(layeredfsFsFileRelease);
    uint32_t part = 0;
    if (size && imagePart(path, directory_length, path_length, &part)) {
        auto* cache = imageCache();
        if (cache && !__atomic_load_n(&cache->shutdown_requested, __ATOMIC_ACQUIRE)) {
            CacheLock lock(cache);
            // Shutdown may have been requested before this worker got the
            // lock. It must not publish a file after the drain.
            if (lock.cache &&
                !__atomic_load_n(&cache->shutdown_requested, __ATOMIC_ACQUIRE))
                return readCachedFile(*cache, *path_source, part, path,
                                      offset, destination, size, release);
        }
    }

    void* file = nullptr;
    uint32_t result = openReadFile(path, &file);
    if (result) {
        // Loose files and metadata must not be starved by retained image
        // objects. Do not wait for a busy cache or retry without freeing one.
        {
            CacheLock lock(imageCache());
            if (!lock.cache || !evictAll(*lock.cache, release)) return result;
        }
        file = nullptr;
        result = openReadFile(path, &file);
        if (result) return result;
    }
    result = readOpenedFile(file, *path_source, offset, destination, size);
    release(file);
    return result;
}
