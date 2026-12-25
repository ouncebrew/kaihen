/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms and conditions of the GNU General Public License,
 * version 2 of the License.
 */
#include "launch_targets.hpp"

#include <cstdio>
#include <cstdarg>
#include <cstring>
#include "ini_text.hpp"
#include "../../layeredfs/program_id.hpp"
#include "../../layeredfs/storage_bindings.hpp"

namespace {

using IniText::Text;
using IniText::trim;
using IniText::withoutComment;

struct Section {
    char name[33];
    u64 folder_ids[MaxLaunchTargetFolders];
    u64 button;
    char root[LaunchTargetRootCapacity];
    bool has_root;
    bool invalid;
    bool active;
};

bool validNameChar(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
}

void copyText(char* output, size_t capacity, Text text) {
    if (!capacity) return;
    const size_t count = text.size < capacity - 1 ? text.size : capacity - 1;
    std::memcpy(output, text.data, count);
    output[count] = '\0';
}

/// Parses a comma-separated list of folder IDs or program IDs into distinct
/// folder IDs.
bool parseFolderIds(Text value, u64 (&folder_ids)[MaxLaunchTargetFolders]) {
    u64 parsed[MaxLaunchTargetFolders] = {};
    size_t count = 0;
    size_t start = 0;
    while (true) {
        size_t end = start;
        while (end < value.size && value.data[end] != ',') end++;
        u64 program_id = 0;
        if (!IniText::parseProgramId(
                trim({value.data + start, end - start}), &program_id) ||
            !LayeredFs::isApplicationProgramId(program_id))
            return false;
        const u64 folder_id = LayeredFs::contentsFolderId(program_id);
        size_t index = 0;
        while (index < count && parsed[index] != folder_id) index++;
        if (index == count) {
            if (count == MaxLaunchTargetFolders) return false;
            parsed[count++] = folder_id;
        }
        if (end == value.size) break;
        start = end + 1;
    }
    std::memcpy(folder_ids, parsed, sizeof(parsed));
    return true;
}

bool normalizeRoot(Text value, char (&output)[LaunchTargetRootCapacity]) {
    // Only the SD card is supported, so the stored root has no device prefix.
    constexpr char Device[] = "sdmc:";
    constexpr size_t DeviceLength = sizeof(Device) - 1;
    if (value.size >= DeviceLength &&
        std::memcmp(value.data, Device, DeviceLength) == 0)
        value = {value.data + DeviceLength, value.size - DeviceLength};
    if (!value.size || value.data[0] != '/') return false;
    if (value.size > LaunchTargetRootCapacity) return false;
    for (size_t index = 0; index < value.size; index++) {
        const char ch = value.data[index];
        if (ch == ':' || ch == '\\' || ch < 0x20) return false;
        if (ch == '/' && index + 1 < value.size &&
            value.data[index + 1] == '/') return false;
        if (ch == '.' &&
            (index == 0 || value.data[index - 1] == '/') &&
            index + 1 < value.size && value.data[index + 1] == '.' &&
            (index + 2 == value.size || value.data[index + 2] == '/'))
            return false;
    }
    size_t length = value.size;
    while (length > 1 && value.data[length - 1] == '/') length--;
    if (length >= LaunchTargetRootCapacity || length == 1) return false;
    std::memcpy(output, value.data, length);
    output[length] = '\0';
    // The expanded path must fit too; every folder ID has the same length.
    char expanded[LaunchTargetRootCapacity];
    return LayeredFs::expandCodeFsLaunchRoot(output, 0, expanded);
}

void drop(LaunchTargetProblems* problems, Text name, LaunchTargetIssue issue,
          u64 button = 0, u8 conflict = 0xff) {
    problems->dropped_total++;
    if (problems->dropped_count == MaxDroppedLaunchTargets) return;
    DroppedLaunchTarget& dropped = problems->dropped[problems->dropped_count++];
    copyText(dropped.name, sizeof(dropped.name), name);
    dropped.issue = issue;
    dropped.conflicts_with = conflict;
    dropped.button = button;
}

struct Writer {
    char* output;
    size_t capacity;
    size_t used = 0;
    bool failed = false;

    void append(const char* text, size_t size) {
        if (failed || size > capacity - used) {
            failed = true;
            return;
        }
        std::memcpy(output + used, text, size);
        used += size;
    }
    void append(const char* text) { append(text, std::strlen(text)); }
    void format(const char* format, ...) {
        if (failed) return;
        va_list args;
        va_start(args, format);
        const int length = std::vsnprintf(output + used, capacity - used,
                                          format, args);
        va_end(args);
        if (length < 0 || static_cast<size_t>(length) >= capacity - used) {
            failed = true;
            return;
        }
        used += static_cast<size_t>(length);
    }
    size_t finish() {
        if (failed || used >= capacity) {
            if (capacity) output[0] = '\0';
            return 0;
        }
        output[used] = '\0';
        return used;
    }
};

void writeButton(Writer& writer, u64 button) {
    const char* name = IniText::buttonName(button);
    if (!name) {
        writer.failed = true;
        return;
    }
    writer.append(name);
}

} // namespace

LaunchTargetsManager& launchTargetsManager() {
    static LaunchTargetsManager manager;
    return manager;
}

void parseLaunchTargets(const char* text, size_t size, u64 hbloader_button,
                        LaunchTargets* targets,
                        LaunchTargetProblems* problems) {
    if (!targets || !problems) return;
    *targets = {};
    *problems = {};
    Section current = {};
    Text current_name = {"", 0};
    auto finishSection = [&]() {
        if (!current.active) return;
        if (current.invalid) {
            drop(problems, current_name, LaunchTargetIssue::InvalidValue,
                 current.button);
            return;
        }
        if (!current.folder_ids[0] || !current.button || !current.has_root) {
            drop(problems, current_name, LaunchTargetIssue::MissingKey,
                 current.button);
            return;
        }
        if (current.button == hbloader_button) {
            drop(problems, current_name, LaunchTargetIssue::SameAsHbloader,
                 current.button);
            return;
        }
        for (size_t index = 0; index < targets->count; index++) {
            if (targets->targets[index].button == current.button) {
                drop(problems, current_name, LaunchTargetIssue::Conflict,
                     current.button, static_cast<u8>(index));
                return;
            }
        }
        if (targets->count == MaxLaunchTargets) {
            drop(problems, current_name, LaunchTargetIssue::TooMany,
                 current.button);
            return;
        }
        LaunchTarget& target = targets->targets[targets->count++];
        std::memcpy(target.name, current.name, sizeof(target.name));
        std::memcpy(target.folder_ids, current.folder_ids,
                    sizeof(target.folder_ids));
        target.button = current.button;
        std::memcpy(target.root, current.root, sizeof(target.root));
    };

    size_t position = 0;
    while (position < size) {
        size_t end = position;
        while (end < size && text[end] != '\n') end++;
        const Text line = trim(withoutComment({text + position, end - position}));
        position = end + 1;
        if (!line.size || line.data[0] == '#') continue;
        if (line.data[0] == '[') {
            finishSection();
            current = {};
            current_name = {"", 0};
            if (line.size < 2 || line.data[line.size - 1] != ']') {
                problems->malformed_lines++;
                continue;
            }
            const Text section = trim({line.data + 1, line.size - 2});
            constexpr char Prefix[] = "target.";
            if (section.size <= sizeof(Prefix) - 1 ||
                std::memcmp(section.data, Prefix, sizeof(Prefix) - 1) != 0)
                continue;
            current_name = {section.data + sizeof(Prefix) - 1,
                            section.size - (sizeof(Prefix) - 1)};
            current.active = true;
            bool valid_name = current_name.size > 0 &&
                current_name.size <= 32;
            for (size_t index = 0; index < current_name.size; index++)
                valid_name = valid_name && validNameChar(current_name.data[index]);
            copyText(current.name, sizeof(current.name), current_name);
            current.invalid = !valid_name;
            continue;
        }
        const char* equals = static_cast<const char*>(
            std::memchr(line.data, '=', line.size));
        if (!equals) {
            problems->malformed_lines++;
            continue;
        }
        if (!current.active) continue;
        const Text key = trim({line.data,
                               static_cast<size_t>(equals - line.data)});
        const Text value = trim({equals + 1,
                                 static_cast<size_t>(line.data + line.size -
                                                     equals - 1)});
        if (key.equals("folder_id")) {
            if (!parseFolderIds(value, current.folder_ids))
                current.invalid = true;
        } else if (key.equals("key")) {
            if (!IniText::parseButton(value, &current.button))
                current.invalid = true;
        } else if (key.equals("root_path")) {
            if (!normalizeRoot(value, current.root)) {
                current.invalid = true;
            } else {
                current.has_root = true;
            }
        }
    }
    finishSection();
}

const LaunchTarget* matchLaunchTargets(const LaunchTargets& targets,
                                       u64 held) {
    const size_t bounded = targets.count < MaxLaunchTargets
        ? targets.count : MaxLaunchTargets;
    for (size_t index = 0; index < bounded; index++) {
        if (held & targets.targets[index].button)
            return &targets.targets[index];
    }
    return nullptr;
}

const LayeredFs::CodeFsLaunchTarget* LaunchTargetsManager::match(u64 held) {
    const LaunchTarget* target = matchLaunchTargets(targets_, held);
    if (!target) return nullptr;
    match_ = {};
    std::memcpy(match_.folder_ids, target->folder_ids,
                sizeof(match_.folder_ids));
    std::memcpy(match_.root, target->root, sizeof(match_.root));
    return &match_;
}

size_t serializeLaunchTargetLog(const LaunchTargets& targets,
                                const LaunchTargetProblems& problems,
                                char* output, size_t capacity,
                                bool has_hbloader_override_key) {
    if (!output || !capacity) return 0;
    Writer writer{output, capacity};
    writer.format("targets.ini: %zu targets loaded, %u dropped\n",
                  targets.count, problems.dropped_total);
    for (size_t index = 0; index < targets.count &&
                            index < MaxLaunchTargets; index++) {
        const LaunchTarget& target = targets.targets[index];
        writer.format("loaded %s: ", target.name);
        for (size_t id = 0; id < MaxLaunchTargetFolders &&
                            target.folder_ids[id]; id++) {
            writer.format("%s%016llx", id ? "," : "",
                static_cast<unsigned long long>(target.folder_ids[id]));
        }
        writer.append(" ");
        writeButton(writer, target.button);
        writer.format(" -> sdmc:%s\n", target.root);
    }
    const size_t dropped_count =
        problems.dropped_count < MaxDroppedLaunchTargets
            ? problems.dropped_count : MaxDroppedLaunchTargets;
    for (size_t index = 0; index < dropped_count; index++) {
        const DroppedLaunchTarget& dropped = problems.dropped[index];
        writer.format("dropped %s: ", dropped.name);
        switch (dropped.issue) {
        case LaunchTargetIssue::MissingKey:
            writer.append("section is missing a required key\n");
            break;
        case LaunchTargetIssue::InvalidValue:
            writer.append("a value is invalid\n");
            break;
        case LaunchTargetIssue::SameAsHbloader:
            writer.append("key ");
            writeButton(writer, dropped.button);
            writer.append(" is the hbmenu button (");
            writer.append(has_hbloader_override_key
                ? "[hbloader] override_key)\n"
                : "built-in default; set [hbloader] override_key in kaihen.ini to change it)\n");
            break;
        case LaunchTargetIssue::Conflict: {
            writer.append("key ");
            writeButton(writer, dropped.button);
            writer.append(" is already used by ");
            const size_t prior = dropped.conflicts_with;
            writer.format("%s\n", prior < targets.count &&
                          prior < MaxLaunchTargets
                              ? targets.targets[prior].name : "an earlier target");
            break;
        }
        case LaunchTargetIssue::TooMany:
            writer.format("limit of %zu targets reached\n", MaxLaunchTargets);
            break;
        }
    }
    return writer.finish();
}
