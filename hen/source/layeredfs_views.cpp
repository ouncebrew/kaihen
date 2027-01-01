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

// The view half of LayeredFsInstallation: scanning a title's loose files,
// caching view metadata on SD, and publishing and retiring views in the FS
// resident. layeredfs_install_plan.cpp installs the resident itself.
#include "layeredfs_install_plan.hpp"

#include <new>

#include "layeredfs_heap_channel.hpp"
#include "layeredfs_heap_layout.hpp"
#include "layeredfs_snapshot.hpp"
#include "../../layeredfs/program_id.hpp"
#include "../../layeredfs/resident_package.hpp"
#include "../../layeredfs/storage_bindings.hpp"

using namespace LayeredFsHeapLayout;

namespace {

constexpr Result FsPathNotFound = MAKERESULT(2, 1);

/// Formats the SD path of a part of the title's RomFS image: the image's
/// file, or the part's file in the image's folder.
bool formatRomfsImagePartPath(
    u64 program_id, bool in_parts, size_t part,
    char (&path)[LayeredFs::SdTreePathCapacity]) {
    if (!formatLayeredFsRomfsImagePath(program_id, path)) return false;
    if (!in_parts) return part == 0;
    char name[LayeredFs::RomfsImagePartNameSize] = {};
    const size_t length = __builtin_strlen(path);
    if (!LayeredFs::formatRomfsImagePartName(part, name) ||
        length + sizeof(name) > sizeof(path))
        return false;
    __builtin_memcpy(path + length, name, sizeof(name));
    return true;
}

u64 nextPublicationRequest(u64 completed) {
    const u64 sequence =
        (completed & LayeredFs::ResidentRequestSequenceMask) + 1;
    return sequence <= LayeredFs::ResidentRequestSequenceMask
        ? sequence | LayeredFs::ResidentRequestPublish : 0;
}

Result stageVersionBytes(LayeredFsHeapChannel& writer,
                         u64 address, const u8* bytes, size_t size) {
    u8 observed[0x1000] = {};
    for (size_t offset = 0; offset < size; offset += sizeof(observed)) {
        const size_t count = size - offset < sizeof(observed)
            ? size - offset : sizeof(observed);
        Result result = writer.write(address + offset,
                                     bytes + offset, count);
        if (R_SUCCEEDED(result))
            result = writer.read(address + offset, observed, count);
        if (R_FAILED(result)) return result;
        if (__builtin_memcmp(bytes + offset, observed, count))
            return InvalidState;
    }
    return 0;
}

} // namespace

LayeredFs::SdTreeScanResult LayeredFsInstallation::scanLooseFiles(
    u64 program_id, LayeredFsLooseCatalog* catalog) {
    if (!forwarding_active_ || !serviceIsActive(&sd_.s))
        return {LayeredFs::SdTreeScanStatus::InvalidInput, 0, 0, 0};
    return scanLayeredFsLooseFiles(&sd_, program_id, catalog);
}

bool LayeredFsInstallation::describeRomfsImage(
    u64 program_id, LayeredFs::RomfsImageLayout* layout) {
    char path[LayeredFs::SdTreePathCapacity] = {};
    FsDirEntryType type = FsDirEntryType_Dir;
    if (!layout || !forwarding_active_ || !serviceIsActive(&sd_.s) ||
        !formatLayeredFsRomfsImagePath(program_id, path) ||
        R_FAILED(fsFsGetEntryType(&sd_, path, &type)))
        return false;

    *layout = {};
    const bool in_parts = type == FsDirEntryType_Dir;
    // A folder's parts end at the first name that is not there.
    const size_t limit = in_parts ? LayeredFs::MaxRomfsImageParts : 1;
    for (size_t part = 0; part < limit; part++) {
        FsFile file = {};
        if (!formatRomfsImagePartPath(program_id, in_parts, part, path) ||
            R_FAILED(fsFsOpenFile(&sd_, path, FsOpenMode_Read, &file)))
            break;
        s64 size = 0;
        const Result result = fsFileGetSize(&file, &size);
        fsFileClose(&file);
        if (R_FAILED(result) || size <= 0) return false;
        const bool added = in_parts
            ? LayeredFs::addRomfsImagePart(layout, static_cast<u64>(size))
            : LayeredFs::setRomfsImageFile(layout, static_cast<u64>(size));
        if (!added) return false;
    }
    return layout->size != 0;
}

Result LayeredFsInstallation::openRomfsImagePart(
    u64 program_id, const LayeredFs::RomfsImageLayout& layout, size_t part,
    FsFile* file) {
    char path[LayeredFs::SdTreePathCapacity] = {};
    const bool in_parts = layout.part_count != 0;
    if (!forwarding_active_ || !serviceIsActive(&sd_.s) || !file ||
        part >= (in_parts ? layout.part_count : 1) ||
        !formatRomfsImagePartPath(program_id, in_parts, part, path))
        return InvalidState;
    return fsFsOpenFile(&sd_, path, FsOpenMode_Read, file);
}

bool LayeredFsInstallation::romfsImageReplaces(u64 program_id) {
    char path[LayeredFs::SdTreePathCapacity] = {};
    FsDirEntryType type = FsDirEntryType_Dir;
    return forwarding_active_ && serviceIsActive(&sd_.s) &&
           formatLayeredFsRomfsReplacePath(program_id, path) &&
           R_SUCCEEDED(fsFsGetEntryType(&sd_, path, &type)) &&
           type == FsDirEntryType_File;
}

Result LayeredFsInstallation::writeMetadataCache(const char* sd_path,
                                                 const u8* bytes,
                                                 size_t size) {
    if (!serviceIsActive(&sd_.s) || !sd_path || !bytes || !size)
        return InvalidState;
    // The directory exists after the first view; an error here is reported
    // by the file creation below.
    fsFsCreateDirectory(&sd_, LayeredFsMetadataCacheDirectory);
    fsFsDeleteFile(&sd_, sd_path);
    Result result = fsFsCreateFile(&sd_, sd_path, static_cast<s64>(size), 0);
    if (R_FAILED(result)) return result;

    FsFile file = {};
    result = fsFsOpenFile(&sd_, sd_path, FsOpenMode_Write, &file);
    if (R_FAILED(result)) {
        fsFsDeleteFile(&sd_, sd_path);
        return result;
    }
    result = fsFileWrite(&file, 0, bytes, size, FsWriteOption_Flush);
    fsFileClose(&file);
    if (R_FAILED(result)) fsFsDeleteFile(&sd_, sd_path);
    return result;
}

void LayeredFsInstallation::deleteCacheFile(const char* sd_path) {
    if (sd_path && sd_path[0] && serviceIsActive(&sd_.s))
        fsFsDeleteFile(&sd_, sd_path);
}

void LayeredFsInstallation::discardSnapshot(LayeredFsSnapshot* snapshot) {
    if (!snapshot) return;
    if (snapshot->remote_address && snapshot->remote_size)
        arena_.free(snapshot->remote_address, snapshot->remote_size);
    deleteCacheFile(snapshot->cache_path);
    delete snapshot;
}

bool LayeredFsInstallation::allocateSnapshotExtent(
    size_t bytes, bool persistent, u64 min_free_after,
    u64* out_address, u64* out_aligned_size) {
    if (!forwarding_active_ || publication_disabled_) return false;
    return persistent
        ? arena_.allocateLow(bytes, min_free_after,
                             out_address, out_aligned_size)
        : arena_.allocateHigh(bytes, min_free_after,
                              out_address, out_aligned_size);
}

u64 LayeredFsInstallation::remainingVersionBytes() const {
    return forwarding_active_ && !publication_disabled_
        ? arena_.freeBytes() : 0;
}

size_t LayeredFsInstallation::persistentViewCount() const {
    size_t count = 0;
    for (const LayeredFsSnapshot* p = persistent_versions_; p; p = p->next) {
        count++;
    }
    return count;
}

bool LayeredFsInstallation::hasPersistentView(u64 program_id) const {
    for (const LayeredFsSnapshot* p = persistent_versions_; p; p = p->next) {
        if (p->program_id == program_id) return true;
    }
    return false;
}

Result LayeredFsInstallation::listSystemModFolders(
    u64* out_ids, size_t capacity, size_t* out_count) {
    if (!out_ids || !out_count) return InvalidState;
    *out_count = 0;
    if (!forwarding_active_ || !serviceIsActive(&sd_.s) || !capacity)
        return 0;

    auto* entries = new (std::nothrow) FsDirectoryEntry[16];
    if (!entries) return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    FsDir dir = {};
    const Result open_rc = fsFsOpenDirectory(
        &sd_, "/kaihen/contents", FsDirOpenMode_ReadDirs, &dir);
    if (open_rc == FsPathNotFound) {
        delete[] entries;
        return 0;
    }
    if (R_FAILED(open_rc)) {
        delete[] entries;
        return open_rc;
    }

    Result read_rc = 0;
    while (*out_count < capacity) {
        s64 count = 0;
        read_rc = fsDirRead(&dir, &count, 16, entries);
        if (R_FAILED(read_rc) || count <= 0) break;
        for (s64 i = 0; i < count && *out_count < capacity; i++) {
            const char* name = entries[i].name;
            if (__builtin_strlen(name) != 16) continue;
            u64 id = 0;
            bool ok = true;
            for (size_t j = 0; j < 16; j++) {
                const char c = name[j];
                u64 digit = 0;
                if (c >= '0' && c <= '9') digit = static_cast<u64>(c - '0');
                else if (c >= 'a' && c <= 'f') digit = static_cast<u64>(10 + c - 'a');
                else if (c >= 'A' && c <= 'F') digit = static_cast<u64>(10 + c - 'A');
                else { ok = false; break; }
                id = (id << 4) | digit;
            }
            if (!ok || !LayeredFs::isSystemAppletProgramId(id)) continue;
            bool dup = false;
            for (size_t k = 0; k < *out_count; k++) {
                if (out_ids[k] == id) { dup = true; break; }
            }
            if (!dup) out_ids[(*out_count)++] = id;
        }
    }
    fsDirClose(&dir);
    delete[] entries;
    return read_rc;
}

void LayeredFsInstallation::recordRetiredTable(u64 address, u64 size) {
    if (!address || !size) return;
    auto* node = new (std::nothrow) RetiredExtent;
    if (!node) return;
    node->address = address;
    node->size = size;
    node->next = retired_extents_;
    retired_extents_ = node;
}

bool LayeredFsInstallation::collectActiveMounts(
    const LayeredFsSnapshot* incoming, u64 skip_persistent_pid,
    bool include_games, LayeredFs::MountedView* mounts,
    size_t* out_count) const {
    size_t mount_count = 0;
    bool ok = true;
    auto addUnique = [&](const LayeredFs::MountedView& m) {
        for (size_t index = 0; index < mount_count; index++) {
            if (mounts[index].program_id == m.program_id) return;
        }
        if (mount_count < LayeredFs::MaxMountedViews) {
            mounts[mount_count++] = m;
        } else {
            ok = false;
        }
    };
    if (incoming) addUnique(incoming->mount);
    for (const LayeredFsSnapshot* p = persistent_versions_; p; p = p->next) {
        if (skip_persistent_pid && p->program_id == skip_persistent_pid)
            continue;
        addUnique(p->mount);
    }
    if (include_games) {
        for (const LayeredFsSnapshot* g = versions_; g; g = g->next) {
            addUnique(g->mount);
        }
    }
    *out_count = mount_count;
    return ok;
}

Result LayeredFsInstallation::publishLooseSnapshot(
    Handle storage, s64 pointer_offset, s64 data_offset,
    FsStorage* base, LayeredFsSnapshot* snapshot) {
    return publishSnapshotInternal(storage, pointer_offset, data_offset,
                                   base, snapshot, false);
}

Result LayeredFsInstallation::publishPersistentSnapshot(
    Handle storage, s64 pointer_offset, s64 data_offset,
    FsStorage* base, LayeredFsSnapshot* snapshot) {
    return publishSnapshotInternal(storage, pointer_offset, data_offset,
                                   base, snapshot, true);
}

Result LayeredFsInstallation::publishSnapshotInternal(
    Handle storage, s64 pointer_offset, s64 data_offset,
    FsStorage* base, LayeredFsSnapshot* snapshot, bool persistent) {
    if (!snapshot) return InvalidState;
    if (!forwarding_active_ || publication_disabled_ ||
        !memory_channel_safe_ || !serviceIsActive(&base->s) ||
        storage == INVALID_HANDLE ||
        !snapshot->remote_address || !snapshot->remote_size ||
        !snapshot->bytes || !snapshot->byte_count ||
        snapshot->byte_count > snapshot->remote_size) {
        discardSnapshot(snapshot);
        return InvalidState;
    }

    LayeredFs::MountedView mounts[LayeredFs::MaxMountedViews] = {};
    size_t mount_count = 0;
    if (!collectActiveMounts(snapshot, persistent ? snapshot->program_id : 0,
                             true, mounts, &mount_count) ||
        !mount_count) {
        discardSnapshot(snapshot);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    const size_t table_size = LayeredFs::overlayTableSize(mount_count);
    u64 table_address = 0;
    u64 table_aligned_size = 0;
    if (!table_size ||
        !arena_.allocateLow(table_size, 0, &table_address,
                            &table_aligned_size)) {
        discardSnapshot(snapshot);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    auto* table = static_cast<u8*>(__builtin_malloc(table_size));
    if (!table) {
        arena_.free(table_address, table_aligned_size);
        discardSnapshot(snapshot);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }
    const u64 text_base = plan_.image.text_base;
    const LayeredFs::FsPlan& fs = *plan_.image.plan;
    bool built = LayeredFs::buildOverlayTable(
        table, table_size, table_address,
        text_base + fs.callable_original_read.entry,
        text_base + fs.callable_original_size.entry,
        mounts, mount_count);
    if (built) {
        const auto bindings = reinterpret_cast<LayeredFs::StorageBindingTable*>(
            static_cast<uintptr_t>(plan_.heap_source + StorageBindingsOffset));
        const auto romfs_mounts =
            reinterpret_cast<LayeredFs::RomfsMountBindingTable*>(
                static_cast<uintptr_t>(plan_.romfs_binding_table));
        __builtin_memcpy(
            table + offsetof(LayeredFs::ResidentContext, bindings),
            &bindings, sizeof(bindings));
        __builtin_memcpy(
            table + offsetof(LayeredFs::ResidentContext, romfs_mounts),
            &romfs_mounts, sizeof(romfs_mounts));
    }
    if (!built) {
        __builtin_free(table);
        arena_.free(table_address, table_aligned_size);
        discardSnapshot(snapshot);
        return InvalidState;
    }

    Result result = 0;
    LayeredFsHeapChannel writer(storage, pointer_offset, data_offset);
    result = writer.begin();
    const bool writer_started = R_SUCCEEDED(result);
    const u64 root_address = plan_.heap_source + DataOffset +
                             VersionRootOffset;
    LayeredFs::ResidentRoot before = {};
    if (R_SUCCEEDED(result))
        result = writer.read(root_address, &before, sizeof(before));
    if (R_SUCCEEDED(result) &&
        (before.request != before.completed || before.processing ||
         reinterpret_cast<u64>(before.active) !=
             current_context_address_))
        result = InvalidState;
    if (R_SUCCEEDED(result))
        result = stageVersionBytes(writer, snapshot->remote_address,
                                   snapshot->bytes, snapshot->byte_count);
    if (R_SUCCEEDED(result))
        result = stageVersionBytes(writer, table_address, table, table_size);
    __builtin_free(table);

    struct PublicationTargets {
        const LayeredFs::ResidentContext* expected;
        const LayeredFs::ResidentContext* desired;
    };
    const PublicationTargets targets = {
        before.active,
        reinterpret_cast<const LayeredFs::ResidentContext*>(
            static_cast<uintptr_t>(table_address)),
    };
    if (R_SUCCEEDED(result)) {
        result = writer.write(
            root_address + offsetof(LayeredFs::ResidentRoot, expected),
            &targets, sizeof(targets));
    }
    PublicationTargets observed_targets = {};
    if (R_SUCCEEDED(result)) {
        result = writer.read(
            root_address + offsetof(LayeredFs::ResidentRoot, expected),
            &observed_targets, sizeof(observed_targets));
        if (R_SUCCEEDED(result) &&
            __builtin_memcmp(&targets, &observed_targets, sizeof(targets)))
            result = InvalidState;
    }

    const u64 request = nextPublicationRequest(before.completed);
    bool request_may_be_visible = false;
    if (R_SUCCEEDED(result) && request) {
        request_may_be_visible = true;
        result = writer.write(
            root_address + offsetof(LayeredFs::ResidentRoot, request),
            &request, sizeof(request));
    } else if (R_SUCCEEDED(result)) {
        result = InvalidState;
    }
    const Result restore = writer_started ? writer.restore() : 0;
    if (R_FAILED(restore)) {
        memory_channel_safe_ = false;
        if (R_SUCCEEDED(result)) result = restore;
    }

    if (!request_may_be_visible) {
        arena_.free(table_address, table_aligned_size);
        discardSnapshot(snapshot);
        return result;
    }

    s64 ignored_size = 0;
    const Result trigger_result = fsStorageGetSize(base, &ignored_size);
    LayeredFsHeapChannel observer(storage, pointer_offset, data_offset);
    Result observation = observer.begin();
    const bool observer_started = R_SUCCEEDED(observation);
    LayeredFs::ResidentRoot after = {};
    if (R_SUCCEEDED(observation))
        observation = observer.read(root_address, &after, sizeof(after));
    const Result observer_restore = observer_started ? observer.restore() : 0;
    if (R_FAILED(observer_restore)) {
        memory_channel_safe_ = false;
        if (R_SUCCEEDED(observation)) observation = observer_restore;
    }

    // A request can finish after its triggering call failed. Keep all file
    // references and arena extents pinned on uncertainty.
    if (R_FAILED(result) || R_FAILED(observation) ||
        after.completed != request || after.result ||
        after.active != targets.desired) {
        publication_disabled_ = true;
        recordRetiredTable(table_address, table_aligned_size);
        __builtin_free(snapshot->bytes);
        snapshot->bytes = nullptr;
        snapshot->byte_count = 0;
        snapshot->next = retired_versions_;
        retired_versions_ = snapshot;
        return R_FAILED(result) ? result :
            R_FAILED(observation) ? observation :
            R_FAILED(trigger_result) ? trigger_result : InvalidState;
    }
    recordRetiredTable(active_table_address_, active_table_size_);
    active_table_address_ = table_address;
    active_table_size_ = table_aligned_size;
    current_context_address_ = table_address;
    if (persistent) {
        LayeredFsSnapshot** cursor = &persistent_versions_;
        while (*cursor) {
            if ((*cursor)->program_id == snapshot->program_id) {
                LayeredFsSnapshot* old = *cursor;
                *cursor = old->next;
                old->next = retired_versions_;
                retired_versions_ = old;
                break;
            }
            cursor = &(*cursor)->next;
        }
        snapshot->next = persistent_versions_;
        persistent_versions_ = snapshot;
    } else {
        snapshot->next = versions_;
        versions_ = snapshot;
    }
    __builtin_free(snapshot->bytes);
    snapshot->bytes = nullptr;
    snapshot->byte_count = 0;
    return 0;
}

Result LayeredFsInstallation::publishMountTableOnly(
    Handle storage, s64 pointer_offset, s64 data_offset,
    const LayeredFs::MountedView* mounts, size_t mount_count) {
    if (!forwarding_active_ || publication_disabled_ ||
        !memory_channel_safe_ || !trigger_ || storage == INVALID_HANDLE)
        return InvalidState;

    if (!mount_count) {
        const auto* fallback = reinterpret_cast<const LayeredFs::ResidentContext*>(
            static_cast<uintptr_t>(plan_.heap_source + DataOffset));
        const Result rc = requestResidentOperation(
            storage, pointer_offset, data_offset,
            LayeredFs::ResidentRequestPublish, fallback);
        if (R_SUCCEEDED(rc)) {
            recordRetiredTable(active_table_address_, active_table_size_);
            active_table_address_ = 0;
            active_table_size_ = 0;
        }
        return rc;
    }

    const size_t table_size = LayeredFs::overlayTableSize(mount_count);
    u64 table_address = 0;
    u64 table_aligned_size = 0;
    if (!table_size ||
        !arena_.allocateLow(table_size, 0, &table_address,
                            &table_aligned_size)) {
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    auto* table = static_cast<u8*>(__builtin_malloc(table_size));
    if (!table) {
        arena_.free(table_address, table_aligned_size);
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    const u64 text_base = plan_.image.text_base;
    const LayeredFs::FsPlan& fs = *plan_.image.plan;
    const bool built = LayeredFs::buildOverlayTable(
        table, table_size, table_address,
        text_base + fs.callable_original_read.entry,
        text_base + fs.callable_original_size.entry,
        mounts, mount_count);
    if (built) {
        const auto bindings = reinterpret_cast<LayeredFs::StorageBindingTable*>(
            static_cast<uintptr_t>(plan_.heap_source + StorageBindingsOffset));
        const auto romfs_mounts =
            reinterpret_cast<LayeredFs::RomfsMountBindingTable*>(
                static_cast<uintptr_t>(plan_.romfs_binding_table));
        __builtin_memcpy(
            table + offsetof(LayeredFs::ResidentContext, bindings),
            &bindings, sizeof(bindings));
        __builtin_memcpy(
            table + offsetof(LayeredFs::ResidentContext, romfs_mounts),
            &romfs_mounts, sizeof(romfs_mounts));
    }
    if (!built) {
        __builtin_free(table);
        arena_.free(table_address, table_aligned_size);
        return InvalidState;
    }

    LayeredFsHeapChannel writer(storage, pointer_offset, data_offset);
    Result result = writer.begin();
    const bool started = R_SUCCEEDED(result);
    if (R_SUCCEEDED(result))
        result = stageVersionBytes(writer, table_address, table, table_size);
    __builtin_free(table);
    const Result restore = started ? writer.restore() : 0;
    if (R_FAILED(restore)) {
        memory_channel_safe_ = false;
        if (R_SUCCEEDED(result)) result = restore;
    }
    if (R_FAILED(result)) {
        arena_.free(table_address, table_aligned_size);
        return result;
    }

    const auto* desired = reinterpret_cast<const LayeredFs::ResidentContext*>(
        static_cast<uintptr_t>(table_address));
    result = requestResidentOperation(storage, pointer_offset, data_offset,
                                      LayeredFs::ResidentRequestPublish,
                                      desired);
    if (R_SUCCEEDED(result)) {
        recordRetiredTable(active_table_address_, active_table_size_);
        active_table_address_ = table_address;
        active_table_size_ = table_aligned_size;
    } else {
        recordRetiredTable(table_address, table_aligned_size);
    }
    return result;
}

Result LayeredFsInstallation::removePersistentView(
    Handle storage, s64 pointer_offset, s64 data_offset, u64 program_id) {
    LayeredFsSnapshot** found = nullptr;
    for (LayeredFsSnapshot** cursor = &persistent_versions_; *cursor;
         cursor = &(*cursor)->next) {
        if ((*cursor)->program_id == program_id) {
            found = cursor;
            break;
        }
    }
    if (!found) return 0;

    LayeredFs::MountedView mounts[LayeredFs::MaxMountedViews] = {};
    size_t mount_count = 0;
    collectActiveMounts(nullptr, program_id, true, mounts, &mount_count);
    const Result rc = publishMountTableOnly(
        storage, pointer_offset, data_offset, mounts, mount_count);
    if (R_SUCCEEDED(rc)) {
        LayeredFsSnapshot* removed = *found;
        *found = removed->next;
        removed->next = retired_versions_;
        retired_versions_ = removed;
    }
    return rc;
}

Result LayeredFsInstallation::retireGameSnapshots(
    Handle storage, s64 pointer_offset, s64 data_offset) {
    // Preserve the full Freeze/Quiesce/reset fast path when no persistent
    // applet views or pending retired extents exist. If a previously unmounted
    // system applet still holds a live StorageBinding, Freeze returns busy;
    // fall through to the non-freezing publish + reclaim path.
    if (!persistent_versions_ && !retired_versions_ && !retired_extents_) {
        const Result fast_rc = retireLooseSnapshots(
            storage, pointer_offset, data_offset);
        if (R_SUCCEEDED(fast_rc) || publication_disabled_) return fast_rc;
    }
    if (!versions_) {
        return reclaimRetiredVersions(storage, pointer_offset, data_offset);
    }

    LayeredFs::MountedView mounts[LayeredFs::MaxMountedViews] = {};
    size_t mount_count = 0;
    collectActiveMounts(nullptr, 0, false, mounts, &mount_count);
    const Result rc = publishMountTableOnly(
        storage, pointer_offset, data_offset, mounts, mount_count);
    if (R_SUCCEEDED(rc)) {
        while (versions_) {
            LayeredFsSnapshot* next = versions_->next;
            versions_->next = retired_versions_;
            retired_versions_ = versions_;
            versions_ = next;
        }
        (void)reclaimRetiredVersions(storage, pointer_offset, data_offset);
    }
    return rc;
}

Result LayeredFsInstallation::reclaimRetiredVersions(
    Handle storage, s64 pointer_offset, s64 data_offset) {
    if (!retired_versions_ && !retired_extents_) return 0;
    if (!forwarding_active_ || publication_disabled_ ||
        !memory_channel_safe_ || storage == INVALID_HANDLE)
        return 0;

    auto* bindings = new (std::nothrow) LayeredFs::StorageBindingTable;
    if (!bindings) return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    const u64 in_flight_address = plan_.heap_source + DataOffset +
        VersionRootOffset + offsetof(LayeredFs::ResidentRoot, in_flight);
    const u64 bindings_address = plan_.heap_source + StorageBindingsOffset;

    bool quiescent = false;
    Result result = 0;
    for (unsigned attempt = 0; attempt < 5; attempt++) {
        if (attempt) svcSleepThread(1000000);
        u64 in_flight = 1;
        LayeredFsHeapChannel reader(storage, pointer_offset, data_offset);
        result = reader.begin();
        const bool started = R_SUCCEEDED(result);
        if (R_SUCCEEDED(result))
            result = reader.read(in_flight_address, &in_flight,
                                 sizeof(in_flight));
        if (R_SUCCEEDED(result) && in_flight == 0) {
            result = reader.read(bindings_address, bindings, sizeof(*bindings));
            if (R_SUCCEEDED(result)) quiescent = true;
        }
        const Result restore = started ? reader.restore() : 0;
        if (R_FAILED(restore)) {
            memory_channel_safe_ = false;
            if (R_SUCCEEDED(result)) result = restore;
        }
        if (R_FAILED(result) || quiescent) break;
    }

    if (R_FAILED(result) || !quiescent) {
        delete bindings;
        return result;
    }

    const u32 slot_count = bindings->next_slot < LayeredFs::MaxStorageBindings
        ? bindings->next_slot
        : static_cast<u32>(LayeredFs::MaxStorageBindings);
    const void* claimed = reinterpret_cast<const void*>(
        static_cast<uintptr_t>(1));
    for (u32 i = 0; i < slot_count; i++) {
        if (bindings->entries[i].storage == claimed) {
            // A slot is mid-bind or mid-retire; retry on the next pass.
            delete bindings;
            return 0;
        }
    }

    auto tableExtentInUse = [&](u64 address, u64 size) -> bool {
        const u64 end = address + size;
        for (u32 i = 0; i < slot_count; i++) {
            const LayeredFs::StorageBinding& entry = bindings->entries[i];
            if (!entry.storage) continue;
            // System applets resolve from root->active via original_size and
            // never dereference entry.mount after Publish + in_flight == 0.
            if (LayeredFs::isSystemAppletProgramId(entry.program_id)) continue;
            const u64 mount_addr = reinterpret_cast<u64>(entry.mount);
            if (mount_addr >= address && mount_addr < end) return true;
        }
        return false;
    };

    auto snapshotInUse = [&](const LayeredFsSnapshot* snap) -> bool {
        if (LayeredFs::isSystemAppletProgramId(snap->program_id)) return false;
        for (u32 i = 0; i < slot_count; i++) {
            const LayeredFs::StorageBinding& entry = bindings->entries[i];
            if (!entry.storage) continue;
            if (LayeredFs::isSystemAppletProgramId(entry.program_id)) continue;
            if (entry.program_id == snap->program_id ||
                LayeredFs::baseApplicationId(entry.program_id) ==
                    snap->program_id) {
                return true;
            }
        }
        return false;
    };

    RetiredExtent** ext_cursor = &retired_extents_;
    while (*ext_cursor) {
        RetiredExtent* ext = *ext_cursor;
        if (!tableExtentInUse(ext->address, ext->size)) {
            *ext_cursor = ext->next;
            arena_.free(ext->address, ext->size);
            delete ext;
        } else {
            ext_cursor = &ext->next;
        }
    }

    LayeredFsSnapshot** snap_cursor = &retired_versions_;
    while (*snap_cursor) {
        LayeredFsSnapshot* snap = *snap_cursor;
        if (!snapshotInUse(snap)) {
            *snap_cursor = snap->next;
            if (snap->remote_address && snap->remote_size)
                arena_.free(snap->remote_address, snap->remote_size);
            deleteCacheFile(snap->cache_path);
            delete snap;
        } else {
            snap_cursor = &snap->next;
        }
    }

    delete bindings;
    return 0;
}

Result LayeredFsInstallation::requestResidentOperation(
    Handle storage, s64 pointer_offset, s64 data_offset, u64 kind,
    const LayeredFs::ResidentContext* desired) {
    if (!trigger_ || storage == INVALID_HANDLE || !forwarding_active_ ||
        (kind != LayeredFs::ResidentRequestFreeze &&
         kind != LayeredFs::ResidentRequestQuiesce &&
         kind != LayeredFs::ResidentRequestPublish &&
         kind != LayeredFs::ResidentRequestThaw))
        return InvalidState;

    const u64 root_address = plan_.heap_source + DataOffset +
                             VersionRootOffset;
    LayeredFsHeapChannel writer(storage, pointer_offset, data_offset);
    Result result = writer.begin();
    if (R_FAILED(result)) return result;

    LayeredFs::ResidentRoot before = {};
    result = writer.read(root_address, &before, sizeof(before));
    if (R_SUCCEEDED(result) &&
        (before.request != before.completed || before.processing ||
         reinterpret_cast<u64>(before.active) != current_context_address_))
        result = InvalidState;

    if (R_SUCCEEDED(result) && kind == LayeredFs::ResidentRequestPublish) {
        if (!desired) {
            result = InvalidState;
        } else {
            const u64 targets[] = {
                reinterpret_cast<u64>(before.active),
                reinterpret_cast<u64>(desired),
            };
            result = writer.write(
                root_address + offsetof(LayeredFs::ResidentRoot, expected),
                targets, sizeof(targets));
        }
    }

    const u64 sequence =
        (before.completed & LayeredFs::ResidentRequestSequenceMask) + 1;
    const u64 request = sequence <= LayeredFs::ResidentRequestSequenceMask
        ? sequence | kind : 0;
    bool submitted = false;
    if (R_SUCCEEDED(result) && request) {
        submitted = true;
        result = writer.write(
            root_address + offsetof(LayeredFs::ResidentRoot, request),
            &request, sizeof(request));
    } else if (R_SUCCEEDED(result)) {
        result = InvalidState;
    }
    const Result restore = writer.restore();
    if (R_FAILED(restore)) {
        memory_channel_safe_ = false;
        if (R_SUCCEEDED(result)) result = restore;
    }
    if (R_FAILED(result)) {
        if (submitted) publication_disabled_ = true;
        return result;
    }

    const Result trigger_result = trigger_->pulse();
    LayeredFsHeapChannel observer(storage, pointer_offset, data_offset);
    result = observer.begin();
    const bool observing = R_SUCCEEDED(result);
    LayeredFs::ResidentRoot after = {};
    if (R_SUCCEEDED(result))
        result = observer.read(root_address, &after, sizeof(after));
    const Result observer_restore = observing ? observer.restore() : 0;
    if (R_FAILED(observer_restore)) {
        memory_channel_safe_ = false;
        if (R_SUCCEEDED(result)) result = observer_restore;
    }
    if (R_FAILED(result) || after.completed != request || after.processing) {
        publication_disabled_ = true;
        return R_FAILED(result) ? result :
            R_FAILED(trigger_result) ? trigger_result : InvalidState;
    }
    if (after.result)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    if (kind == LayeredFs::ResidentRequestPublish) {
        if (after.active != desired) {
            publication_disabled_ = true;
            return InvalidState;
        }
        current_context_address_ = reinterpret_cast<u64>(desired);
    }
    return 0;
}

Result LayeredFsInstallation::retireLooseSnapshots(
    Handle storage, s64 pointer_offset, s64 data_offset) {
    if (!versions_) return 0;
    if (publication_disabled_ || !memory_channel_safe_)
        return InvalidState;

    const Result busy = MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    Result result = requestResidentOperation(
        storage, pointer_offset, data_offset,
        LayeredFs::ResidentRequestFreeze, nullptr);
    if (R_FAILED(result)) {
        if (result != busy) publication_disabled_ = true;
        return result;
    }

    for (unsigned attempt = 0; attempt < 10; attempt++) {
        result = requestResidentOperation(
            storage, pointer_offset, data_offset,
            LayeredFs::ResidentRequestQuiesce, nullptr);
        if (result != busy) break;
        svcSleepThread(1000000);
    }
    if (R_FAILED(result)) {
        const Result thaw = requestResidentOperation(
            storage, pointer_offset, data_offset,
            LayeredFs::ResidentRequestThaw, nullptr);
        if (R_FAILED(thaw)) publication_disabled_ = true;
        if (result != busy) publication_disabled_ = true;
        return R_FAILED(thaw) ? thaw : result;
    }

    const auto* fallback = reinterpret_cast<const LayeredFs::ResidentContext*>(
        static_cast<uintptr_t>(plan_.heap_source + DataOffset));
    result = requestResidentOperation(
        storage, pointer_offset, data_offset,
        LayeredFs::ResidentRequestPublish, fallback);
    if (R_FAILED(result)) publication_disabled_ = true;
    if (R_SUCCEEDED(result)) {
        // No FS worker can reach a view any more: its cache file can go.
        while (versions_) {
            LayeredFsSnapshot* next = versions_->next;
            deleteCacheFile(versions_->cache_path);
            delete versions_;
            versions_ = next;
        }
        while (retired_versions_) {
            LayeredFsSnapshot* next = retired_versions_->next;
            deleteCacheFile(retired_versions_->cache_path);
            delete retired_versions_;
            retired_versions_ = next;
        }
        while (retired_extents_) {
            RetiredExtent* next = retired_extents_->next;
            delete retired_extents_;
            retired_extents_ = next;
        }
        arena_.reset(plan_.heap_source + VersionStartOffset,
                     HeapExpansion - VersionStartOffset);
        active_table_address_ = 0;
        active_table_size_ = 0;
    }

    const Result thaw = requestResidentOperation(
        storage, pointer_offset, data_offset,
        LayeredFs::ResidentRequestThaw, nullptr);
    if (R_FAILED(thaw)) publication_disabled_ = true;
    return R_FAILED(result) ? result : thaw;
}
