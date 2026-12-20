/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms and conditions of the GNU General Public License,
 * version 2 of the License.
 */
#include "launch_targets.hpp"

#include <cstring>
#include "../../common/sd_writer.hpp"

namespace {

constexpr Result PathNotFound = MAKERESULT(2, 1);

bool cache_valid;
bool cached_exists;
u64 cached_button;
size_t cached_size;
u64 cached_modified;
bool cached_timestamp_valid;
char cached_text[LaunchTargetsMaxSize];
LaunchTargets cached_targets;
LaunchTargetProblems cached_problems;

void removeFile(Handle root, const char* path) {
    FsFileSystem filesystem = {};
    if (R_FAILED(openSdCardFileSystem(root, &filesystem))) return;
    fsFsDeleteFile(&filesystem, path);
    fsFsClose(&filesystem);
}
} // namespace

Result loadLaunchTargets(Handle filesystem_root, u64 hbloader_button,
                         LaunchTargets* targets,
                         LaunchTargetProblems* problems,
                         bool* changed, bool* exists) {
    if (!targets || !problems)
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (changed) *changed = false;
    if (exists) *exists = false;

    static char text[LaunchTargetsMaxSize];
    FsFileSystem filesystem = {};
    Result result = openSdCardFileSystem(filesystem_root, &filesystem);
    if (R_FAILED(result)) return result;
    FsDirEntryType type = FsDirEntryType_File;
    result = fsFsGetEntryType(&filesystem, LaunchTargetsPath, &type);
    if (result == PathNotFound) {
        fsFsClose(&filesystem);
        const bool update = !cache_valid || cached_exists ||
                            cached_button != hbloader_button;
        if (update) {
            cached_targets = {};
            cached_problems = {};
            cached_exists = false;
            cached_button = hbloader_button;
            cached_size = 0;
            cached_timestamp_valid = false;
            cache_valid = true;
        }
        *targets = cached_targets;
        *problems = cached_problems;
        if (changed) *changed = update;
        return 0;
    }
    if (R_FAILED(result) || type != FsDirEntryType_File) {
        fsFsClose(&filesystem);
        return R_FAILED(result) ? result :
            MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    FsTimeStampRaw timestamp = {};
    const Result timestamp_result =
        fsFsGetFileTimeStampRaw(&filesystem, LaunchTargetsPath, &timestamp);
    FsFile file = {};
    result = fsFsOpenFile(&filesystem, LaunchTargetsPath, FsOpenMode_Read,
                          &file);
    const bool file_open = R_SUCCEEDED(result);
    s64 signed_size = 0;
    if (R_SUCCEEDED(result)) result = fsFileGetSize(&file, &signed_size);
    if (R_FAILED(result)) {
        if (file_open) fsFileClose(&file);
        fsFsClose(&filesystem);
        return result;
    }
    if (signed_size < 0 || static_cast<u64>(signed_size) > sizeof(text)) {
        fsFileClose(&file);
        fsFsClose(&filesystem);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    const bool timestamp_valid = R_SUCCEEDED(timestamp_result) &&
                                 timestamp.is_valid;
    const bool timestamp_unchanged = cache_valid && cached_exists &&
        cached_button == hbloader_button &&
        cached_size == static_cast<size_t>(signed_size) &&
        timestamp_valid && cached_timestamp_valid &&
        cached_modified == timestamp.modified;
    if (timestamp_unchanged) {
        fsFileClose(&file);
        fsFsClose(&filesystem);
        *targets = cached_targets;
        *problems = cached_problems;
        if (changed) *changed = false;
        if (exists) *exists = true;
        return 0;
    }

    u64 read_size = 0;
    result = fsFileRead(&file, 0, text, static_cast<u64>(signed_size), 0,
                        &read_size);
    fsFileClose(&file);
    fsFsClose(&filesystem);
    if (R_FAILED(result)) return result;
    if (read_size != static_cast<u64>(signed_size))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const bool same = cache_valid && cached_exists &&
        cached_button == hbloader_button && cached_size == read_size &&
        !std::memcmp(cached_text, text, static_cast<size_t>(read_size));
    const bool should_parse = !same || (timestamp_valid &&
        (!cached_timestamp_valid || cached_modified != timestamp.modified));
    if (should_parse) {
        parseLaunchTargets(text, static_cast<size_t>(read_size),
                           hbloader_button, &cached_targets,
                           &cached_problems);
    }
    std::memcpy(cached_text, text, static_cast<size_t>(read_size));
    cached_size = static_cast<size_t>(read_size);
    cached_button = hbloader_button;
    cached_exists = true;
    cached_timestamp_valid = timestamp_valid;
    cached_modified = timestamp_valid ? timestamp.modified : 0;
    cache_valid = true;
    *targets = cached_targets;
    *problems = cached_problems;
    if (changed) *changed = should_parse;
    if (exists) *exists = true;
    return 0;
}

void writeLaunchTargetsLog(Handle filesystem_root,
                           const LaunchTargets& targets,
                           const LaunchTargetProblems& problems,
                           bool has_hbloader_override_key, bool exists) {
    if (!exists) {
        removeFile(filesystem_root, LaunchTargetsLogPath);
        return;
    }
    char* text = launchTargetsManager().logBuffer();
    const size_t size = serializeLaunchTargetLog(
        targets, problems, text, LaunchTargetsLogCapacity,
        has_hbloader_override_key);
    if (!size) return;
    SdWriter writer;
    if (R_SUCCEEDED(writer.begin(filesystem_root, LaunchTargetsLogPath, size)) &&
        R_SUCCEEDED(writer.write(text, size)))
        writer.finish();
}
