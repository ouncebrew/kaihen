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

// The parser of kaiHEN's configuration file. See config.hpp.
#include "config.hpp"
#include "ini_text.hpp"

#include <string.h>

namespace {

using IniText::Text;
using IniText::trim;
using IniText::withoutComment;

bool parseBool(Text value, bool* out) {
    if (value.equals("1") || value.equals("true")) {
        *out = true;
        return true;
    }
    if (value.equals("0") || value.equals("false")) {
        *out = false;
        return true;
    }
    return false;
}

constexpr char GameSectionPrefix[] = "game.";
constexpr size_t GameSectionPrefixLength = sizeof(GameSectionPrefix) - 1;

bool isGameSection(Text section) {
    return section.size >= GameSectionPrefixLength &&
           memcmp(section.data, GameSectionPrefix, GameSectionPrefixLength) == 0;
}

/// The settings of a [game.<program ID>] section, added on its first
/// appearance. Null when the ID does not parse or no entry is free.
KaihenGameSettings* openGameSection(Text section, KaihenConfig* config) {
    u64 program_id = 0;
    if (!IniText::parseProgramId({section.data + GameSectionPrefixLength,
                                  section.size - GameSectionPrefixLength},
                                 &program_id))
        return nullptr;
    for (size_t index = 0; index < config->game_count; index++) {
        if (config->games[index].program_id == program_id)
            return &config->games[index];
    }
    if (config->game_count == KaihenMaxGameSections)
        return nullptr;
    KaihenGameSettings* game = &config->games[config->game_count++];
    *game = KaihenGameSettings{program_id, false, false};
    return game;
}

/// Applies one key of a game's section.
bool applyGameSetting(Text key, Text value, KaihenGameSettings* game) {
    if (key.equals("attach")) {
        const bool parsed = parseBool(value, &game->attach);
        game->has_attach = game->has_attach || parsed;
        return parsed;
    }
    return true;
}

/// Applies one key of a known global section. Returns false for a value
/// that does not parse; an unknown key is not a problem.
bool applySetting(Text section, Text key, Text value, KaihenConfig* config) {
    if (section.equals("layeredfs") && key.equals("enabled"))
        return parseBool(value, &config->layeredfs_enabled);
    if (section.equals("modules") && key.equals("attach"))
        return parseBool(value, &config->modules_attach);
    if (section.equals("modules") && key.equals("creport"))
        return parseBool(value, &config->modules_creport);
    if (section.equals("hbloader") && key.equals("override_key"))
    {
        const bool parsed = IniText::parseButton(
            value, &config->hbloader_override_button);
        config->has_hbloader_override_key =
            config->has_hbloader_override_key || parsed;
        return parsed;
    }
    if (section.equals("log") && key.equals("sd"))
        return parseBool(value, &config->log_sd);
    return true;
}

} // namespace

void parseKaihenConfig(const char* text, size_t size, KaihenConfig* config,
                       KaihenConfigProblems* problems) {
    Text section = {"", 0};
    // The current section's game settings, when it is a usable game section.
    KaihenGameSettings* game = nullptr;
    bool game_section = false;
    size_t position = 0;
    while (position < size) {
        size_t end = position;
        while (end < size && text[end] != '\n') {
            end++;
        }
        const Text line = trim(withoutComment({text + position, end - position}));
        position = end + 1;

        if (!line.size || line.data[0] == '#') {
            continue;
        }
        if (line.data[0] == '[') {
            if (line.data[line.size - 1] == ']') {
                section = trim({line.data + 1, line.size - 2});
                game_section = isGameSection(section);
                game = game_section ? openGameSection(section, config) : nullptr;
                if (game_section && !game)
                    problems->ignored_game_sections++;
            } else {
                problems->malformed_lines++;
            }
            continue;
        }
        const char* equals = static_cast<const char*>(memchr(line.data, '=', line.size));
        if (!equals) {
            problems->malformed_lines++;
            continue;
        }
        const Text key = trim({line.data, static_cast<size_t>(equals - line.data)});
        const Text value = trim({equals + 1, static_cast<size_t>(line.data + line.size - equals - 1)});
        const bool applied = game_section
            ? (!game || applyGameSetting(key, value, game))
            : applySetting(section, key, value, config);
        if (!applied) {
            problems->invalid_values++;
        }
    }
}
