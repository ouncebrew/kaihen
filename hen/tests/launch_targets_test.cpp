// Launch target INI parsing, matching and logging.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>

#include "../source/launch_targets.hpp"

namespace {

LaunchTargets targets;
LaunchTargetProblems problems;

void parse(const char* text) {
    parseLaunchTargets(text, std::strlen(text), KaihenButton_R,
                       &targets, &problems);
}

void testTitleLists() {
    parse("[target.one]\nfolder_id = 0400486024dec001\nkey = L\n"
          "root_path = /switch/one/\n"
          "[target.two]\nfolder_id = 0400486024dec000 , 0100b8e016f76000\n"
          "key = X\nroot_path = /switch/two\n"
          "[target.four]\n"
          "folder_id = 0400486024dec000,0400486024decfff,0400486024ded000,"
          "0400486024dee000,0400486024def000\n"
          "key = Y\nroot_path = /switch/four\n");
    assert(targets.count == 3 && !problems.dropped_total);
    assert(targets.targets[0].folder_ids[0] == 0x0400486024dec000ull);
    assert(!targets.targets[0].folder_ids[1]);
    assert(std::strcmp(targets.targets[0].root, "/switch/one") == 0);
    assert(targets.targets[1].folder_ids[1] == 0x0100b8e016f76000ull);
    assert(targets.targets[2].folder_ids[3] == 0x0400486024def000ull);
}

void testInvalidAndMissingFields() {
#define TARGET(name, ids, key, root) \
    "[target." name "]\nfolder_id = " ids "\nkey = " key \
    "\nroot_path = " root "\n"
#define ID "0400486024dec000"
    parse(TARGET("combo", ID, "L+ZL", "/switch/mod")
          TARGET("unknown", ID, "BAD", "/switch/mod")
          TARGET("empty_item", ID ",", "L", "/switch/mod")
          TARGET("bad_id", ID ",123", "L", "/switch/mod")
          TARGET("five",
                 "0400486024da0000,0400486024db0000,0400486024dc0000,"
                 "0400486024dd0000,0400486024de0000",
                 "L", "/switch/mod")
          TARGET("relative", ID, "L", "switch/mod")
          TARGET("parent", ID, "L", "/switch/../mod")
          "[target.old_key]\nfolder_id = " ID "\nkeys = L\n"
          "root_path = /switch/mod\n");
#undef ID
#undef TARGET
    assert(!targets.count);
    assert(problems.dropped_total == 8);
    assert(problems.dropped_count == 8);
    for (size_t index = 0; index < 7; index++)
        assert(problems.dropped[index].issue ==
               LaunchTargetIssue::InvalidValue);
    assert(problems.dropped[7].issue == LaunchTargetIssue::MissingKey);
}

void testMaxSizedTargets() {
    const char* keys[] = {"L", "DLEFT", "DDOWN", "MINUS"};
    std::string text;
    for (size_t index = 0; index < MaxLaunchTargets; index++) {
        text += "[target." + std::string(31, 'n') +
                static_cast<char>('0' + index) + "]\r\n";
        text += "folder_id = 0400486024da0000, 0400486024db0000, "
                "0400486024dc0000, 0400486024dd0000\r\n";
        text += std::string("key = ") + keys[index] + "\r\n";
        text += "root_path = sdmc:/" +
                std::string(LaunchTargetRootCapacity - 2, 'x') + "\r\n";
    }
    assert(text.size() <= LaunchTargetsMaxSize);
    parse(text.c_str());
    assert(targets.count == MaxLaunchTargets);
    assert(!problems.dropped_total);

    for (size_t index = 0; index < MaxDroppedLaunchTargets; index++) {
        text += "[target." + std::string(30, 'd') +
                std::to_string(index) + "]\n";
        text += "folder_id = 0400486024da0000\nkey = DRIGHT\n"
                "root_path = /switch/mod\n";
    }
    assert(text.size() <= LaunchTargetsMaxSize);
    parseLaunchTargets(text.c_str(), text.size(), KaihenButton_Right,
                       &targets, &problems);
    assert(targets.count == MaxLaunchTargets);
    assert(problems.dropped_count == MaxDroppedLaunchTargets);
    char log[LaunchTargetsLogCapacity];
    assert(serializeLaunchTargetLog(targets, problems, log, sizeof(log), false));
    const std::string last = "dropped " + std::string(30, 'd') +
        std::to_string(MaxDroppedLaunchTargets - 1) + ":";
    assert(std::strstr(log, last.c_str()));
}

void testDroppedLimit() {
    std::string text;
    for (size_t index = 0; index < MaxDroppedLaunchTargets + 2; index++)
        text += "[target.bad" + std::to_string(index) + "]\n";
    parse(text.c_str());
    assert(!targets.count);
    assert(problems.dropped_count == MaxDroppedLaunchTargets);
    assert(problems.dropped_total == MaxDroppedLaunchTargets + 2);
    char log[LaunchTargetsLogCapacity];
    assert(serializeLaunchTargetLog(targets, problems, log, sizeof(log)));
    const std::string summary = "0 targets loaded, " +
        std::to_string(MaxDroppedLaunchTargets + 2) + " dropped\n";
    const std::string last = "dropped bad" +
        std::to_string(MaxDroppedLaunchTargets - 1) + ":";
    const std::string omitted = "dropped bad" +
        std::to_string(MaxDroppedLaunchTargets) + ":";
    assert(std::strstr(log, summary.c_str()));
    assert(std::strstr(log, last.c_str()));
    assert(!std::strstr(log, omitted.c_str()));
}

void testRootDevice() {
#define TARGET(name, key, root) \
    "[target." name "]\nfolder_id = 0400486024dec000\nkey = " key \
    "\nroot_path = " root "\n"
    parse(TARGET("prefixed", "L", "sdmc:/switch/mod/")
          TARGET("other", "X", "save:/switch/mod")
          TARGET("relative", "Y", "sdmc:switch/mod")
          TARGET("bare", "ZL", "sdmc:")
          TARGET("twice", "ZR", "sdmc:sdmc:/switch/mod"));
#undef TARGET
    assert(targets.count == 1 && problems.dropped_total == 4);
    assert(std::strcmp(targets.targets[0].root, "/switch/mod") == 0);
}

void testExpandedRootLimit() {
    // 229 characters and the 16 that {folder_id} expands to make 245.
    char path[230] = {};
    std::memset(path, 'x', 229);
    path[0] = '/';
    char text[1024];
    std::snprintf(text, sizeof(text),
        "[target.fits]\nfolder_id = 0400486024dec000\nkey = L\n"
        "root_path = %s{folder_id}\n"
        "[target.long]\nfolder_id = 0400486024dec000\nkey = X\n"
        "root_path = %sx{folder_id}\n", path, path);
    parse(text);
    assert(targets.count == 1 && problems.dropped_total == 1);
    assert(std::strstr(targets.targets[0].root, "{folder_id}"));
    assert(problems.dropped[0].issue == LaunchTargetIssue::InvalidValue);
}

void testConflictLimitAndLog() {
    parse("[target.a]\nfolder_id = 0400486024dec000\nkey = L\n"
          "root_path = /switch/a\n"
          "[target.again]\nfolder_id = 0100b8e016f76000\nkey = L\n"
          "root_path = /switch/again\n"
          "[target.hb]\nfolder_id = 0400486024dec000\nkey = R\n"
          "root_path = /switch/hb\n"
          "[target.b]\nfolder_id = 0400486024dec000,0100b8e016f76000\n"
          "key = X\nroot_path = /switch/b\n"
          "[target.c]\nfolder_id = 0400486024dec000\nkey = Y\n"
          "root_path = /switch/c\n"
          "[target.d]\nfolder_id = 0400486024dec000\nkey = ZL\n"
          "root_path = /switch/d\n"
          "[target.e]\nfolder_id = 0400486024dec000\nkey = ZR\n"
          "root_path = /switch/e\n");
    assert(targets.count == MaxLaunchTargets);
    assert(problems.dropped_total == 3);
    assert(problems.dropped[0].issue == LaunchTargetIssue::Conflict);
    assert(problems.dropped[0].conflicts_with == 0);
    assert(problems.dropped[1].issue == LaunchTargetIssue::SameAsHbloader);
    assert(problems.dropped[2].issue == LaunchTargetIssue::TooMany);

    char log[LaunchTargetsLogCapacity];
    assert(serializeLaunchTargetLog(targets, problems, log, sizeof(log)));
    assert(std::strstr(log,
        "loaded b: 0400486024dec000,0100b8e016f76000 X -> sdmc:/switch/b\n"));
    assert(std::strstr(log, "dropped again: key L is already used by a\n"));
    assert(std::strstr(log, "dropped hb: key R is the hbmenu button"));
}

void testMatching() {
    parse("[target.first]\nfolder_id = 0400486024dec000\nkey = X\n"
          "root_path = /switch/first\n"
          "[target.second]\nfolder_id = 0400486024ded000\nkey = L\n"
          "root_path = /switch/second\n");
    assert(!matchLaunchTargets(targets, 0));
    assert(!matchLaunchTargets(targets, KaihenButton_ZL));
    assert(matchLaunchTargets(targets, KaihenButton_L) ==
           &targets.targets[1]);
    assert(matchLaunchTargets(targets, KaihenButton_L | KaihenButton_X) ==
           &targets.targets[0]);

    LaunchTargetsManager& manager = launchTargetsManager();
    manager.setTargets(targets);
    assert(!manager.match(0));
    const LayeredFs::CodeFsLaunchTarget* match =
        manager.match(KaihenButton_L);
    assert(match && match->folder_ids[0] == 0x0400486024ded000ull);
    assert(std::strcmp(match->root, "/switch/second") == 0);
}

} // namespace

int main() {
    testTitleLists();
    testInvalidAndMissingFields();
    testMaxSizedTargets();
    testDroppedLimit();
    testRootDevice();
    testExpandedRootLimit();
    testConflictLimitAndLog();
    testMatching();
}
