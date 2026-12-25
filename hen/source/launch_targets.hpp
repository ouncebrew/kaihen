/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 of the License.
 */
#pragma once

#include "config.hpp"
#include "../../layeredfs/codefs_bindings.hpp"

constexpr char LaunchTargetsPath[] = "/kaihen/config/targets.ini";
constexpr char LaunchTargetsLogPath[] = "/kaihen/targets.log";
constexpr size_t MaxLaunchTargets = 4;
constexpr size_t MaxLaunchTargetFolders =
    LayeredFs::CodeFsLaunchTargetFolderCapacity;
constexpr size_t MaxDroppedLaunchTargets = 16;
constexpr size_t LaunchTargetRootCapacity = 246;
constexpr size_t LaunchTargetsMaxSize = MaxLaunchTargets * 1024;
constexpr size_t LaunchTargetsLogCapacity = MaxLaunchTargets * 1024;

struct LaunchTarget {
    char name[33];
    u64 folder_ids[MaxLaunchTargetFolders]; // Unused entries are zero.
    u64 button;                             // One bit, unique among targets.
    char root[LaunchTargetRootCapacity];    // {folder_id} not yet expanded.
};

struct LaunchTargets {
    LaunchTarget targets[MaxLaunchTargets];
    size_t count;
};

enum class LaunchTargetIssue : u8 {
    MissingKey,
    InvalidValue,
    SameAsHbloader,
    Conflict,
    TooMany,
};

struct DroppedLaunchTarget {
    char name[33];
    LaunchTargetIssue issue;
    u8 conflicts_with;
    u64 button;
};

struct LaunchTargetProblems {
    u32 malformed_lines;
    DroppedLaunchTarget dropped[MaxDroppedLaunchTargets];
    size_t dropped_count;
    u32 dropped_total;
};

class LaunchTargetsManager {
  public:
    LaunchTargets& targets() { return targets_; }
    const LaunchTargets& targets() const { return targets_; }
    LaunchTargetProblems& problems() { return problems_; }
    void setTargets(const LaunchTargets& targets) { targets_ = targets; }
    LayeredFs::CodeFsLaunchTarget& readbackBuffer() { return readback_; }
    char* logBuffer() { return log_buffer_; }
    /// The entry to publish for the held buttons, or null. It remains valid
    /// until the next match().
    const LayeredFs::CodeFsLaunchTarget* match(u64 held);

  private:
    LaunchTargets targets_ = {};
    LaunchTargetProblems problems_ = {};
    LayeredFs::CodeFsLaunchTarget readback_ = {};
    LayeredFs::CodeFsLaunchTarget match_ = {};
    char log_buffer_[LaunchTargetsLogCapacity] = {};
};

static_assert(LaunchTargetRootCapacity ==
              LayeredFs::CodeFsLaunchTargetRootCapacity);

LaunchTargetsManager& launchTargetsManager();
void parseLaunchTargets(const char* text, size_t size, u64 hbloader_button,
                        LaunchTargets* targets,
                        LaunchTargetProblems* problems);
Result loadLaunchTargets(Handle filesystem_root, u64 hbloader_button,
                         LaunchTargets* targets,
                         LaunchTargetProblems* problems,
                         bool* changed = nullptr, bool* exists = nullptr);
void writeLaunchTargetsLog(Handle filesystem_root,
                           const LaunchTargets& targets,
                           const LaunchTargetProblems& problems,
                           bool has_hbloader_override_key, bool exists);
/// The first target in the file whose button is held, or null.
const LaunchTarget* matchLaunchTargets(const LaunchTargets& targets, u64 held);
size_t serializeLaunchTargetLog(const LaunchTargets& targets,
                                const LaunchTargetProblems& problems,
                                char* output, size_t capacity,
                                bool has_hbloader_override_key = true);
