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

// The checks of plugin files: incomplete NSOs and plugin-status.txt.
#include <assert.h>
#include <string.h>

#include "../source/plugin_image.hpp"

namespace {

void testNso() {
    u8 header[ounce::NsoHeaderSize] = {};
    assert(!ounce::isCompleteNso(header, 0x1000));
    memcpy(header, "NSO0", 4);
    const u32 offsets[3] = {0x100, 0x400, 0x800};
    const u32 sizes[3] = {0x300, 0x400, 0x123};
    for (u32 segment = 0; segment < 3; segment++) {
        memcpy(header + 0x10 + segment * 0x10, &offsets[segment], 4);
        memcpy(header + 0x60 + segment * 4, &sizes[segment], 4);
    }
    assert(ounce::isCompleteNso(header, 0x923));
    assert(!ounce::isCompleteNso(header, 0x922));
    assert(!ounce::isCompleteNso(header, 0x80));
    // The sum does not wrap.
    const u32 large = 0xFFFFFFFF;
    memcpy(header + 0x60, &large, 4);
    assert(!ounce::isCompleteNso(header, 0x923));
}

void testStatusFile() {
    const char text[] =
        "first: running\n"
        "broken: not started (stage 2, result 00000202)\n"
        "second: running; HEN lists its service\n"
        "a-name-too-long-for-the-buffer: running\n"
        "third: running, but not ready after 5 seconds; its service is not listed";
    const char* cursor = text;
    const char* end = text + sizeof(text) - 1;
    char name[16];
    assert(ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)) && !strcmp(name, "first"));
    assert(ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)) && !strcmp(name, "second"));
    assert(ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)) && !strcmp(name, "third"));
    assert(!ounce::nextStartedPlugin(&cursor, end, name, sizeof(name)));
}

void testNames() {
    assert(ounce::samePluginName("Foo-1", "foo-1"));
    assert(ounce::samePluginName("", ""));
    assert(!ounce::samePluginName("foo", "foo2"));
    assert(!ounce::samePluginName("foo2", "foo"));
    assert(!ounce::samePluginName("foo[", "foo{"));
}

void testStatusLimits() {
    static char text[ounce::MaxStatusSize + 1];
    memset(text, 'a', sizeof(text));
    assert(ounce::isCompletePluginStatus(text, 0));
    assert(ounce::isCompletePluginStatus(text, ounce::MaxStatusSize - 1));
    assert(!ounce::isCompletePluginStatus(text, ounce::MaxStatusSize));
    memset(text, '\n', ounce::MaxStatusPlugins);
    assert(ounce::isCompletePluginStatus(text, ounce::MaxStatusPlugins - 1));
    assert(!ounce::isCompletePluginStatus(text, ounce::MaxStatusPlugins));
}

void testToolboxMulticore() {
    ounce::PluginToolbox toolbox;
    const char empty[] = "{}";
    assert(ounce::parsePluginToolbox(empty, sizeof(empty) - 1, &toolbox));
    assert(!toolbox.requires_reboot && toolbox.load_priority == 50 && !toolbox.multicore);

    const char enabled[] = R"({"load_priority": 10, "multicore": true, "requires_reboot": false})";
    assert(ounce::parsePluginToolbox(enabled, sizeof(enabled) - 1, &toolbox));
    assert(!toolbox.requires_reboot && toolbox.load_priority == 10 && toolbox.multicore);

    const char disabled[] = R"({"multicore": false})";
    assert(ounce::parsePluginToolbox(disabled, sizeof(disabled) - 1, &toolbox));
    assert(!toolbox.multicore);

    // Wrong types keep defaults.
    const char wrong_type[] = R"({"multicore": 1, "load_priority": 25})";
    assert(ounce::parsePluginToolbox(wrong_type, sizeof(wrong_type) - 1, &toolbox));
    assert(!toolbox.multicore && toolbox.load_priority == 25);

    const char wrong_string[] = R"({"multicore": "true"})";
    assert(ounce::parsePluginToolbox(wrong_string, sizeof(wrong_string) - 1, &toolbox));
    assert(!toolbox.multicore);

    // Malformed JSON resets everything to defaults.
    const char malformed[] = R"({"multicore": true)";
    assert(!ounce::parsePluginToolbox(malformed, sizeof(malformed) - 1, &toolbox));
    assert(!toolbox.multicore && toolbox.load_priority == 50);
}

} // namespace

int main() {
    testNso();
    testStatusFile();
    testNames();
    testStatusLimits();
    testToolboxMulticore();
    return 0;
}
