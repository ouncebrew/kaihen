/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 of the License.
 */
#pragma once

#include "config.hpp"

#include <cstring>

namespace IniText {

struct Text {
    const char* data;
    size_t size;

    bool equals(const char* other) const {
        return std::strlen(other) == size &&
               std::memcmp(data, other, size) == 0;
    }
};

inline bool isSpace(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r';
}

inline Text trim(Text text) {
    while (text.size && isSpace(text.data[0])) {
        text.data++;
        text.size--;
    }
    while (text.size && isSpace(text.data[text.size - 1]))
        text.size--;
    return text;
}

inline Text withoutComment(Text line) {
    for (size_t index = 0; index < line.size; index++) {
        if (line.data[index] == ';' &&
            (index == 0 || isSpace(line.data[index - 1]))) {
            line.size = index;
            break;
        }
    }
    return line;
}

inline bool parseButton(Text value, u64* out) {
    struct Button {
        const char* name;
        u64 mask;
    };
    static constexpr Button Buttons[] = {
        {"A", KaihenButton_A}, {"B", KaihenButton_B},
        {"X", KaihenButton_X}, {"Y", KaihenButton_Y},
        {"LS", KaihenButton_StickL}, {"RS", KaihenButton_StickR},
        {"L", KaihenButton_L}, {"R", KaihenButton_R},
        {"ZL", KaihenButton_ZL}, {"ZR", KaihenButton_ZR},
        {"PLUS", KaihenButton_Plus}, {"MINUS", KaihenButton_Minus},
        {"DLEFT", KaihenButton_Left}, {"DUP", KaihenButton_Up},
        {"DRIGHT", KaihenButton_Right}, {"DDOWN", KaihenButton_Down},
    };
    for (const Button& button : Buttons) {
        if (value.equals(button.name)) {
            *out = button.mask;
            return true;
        }
    }
    return false;
}

inline bool parseProgramId(Text text, u64* out) {
    if (text.size != 16) return false;
    u64 value = 0;
    for (size_t index = 0; index < text.size; index++) {
        const char ch = text.data[index];
        u64 digit;
        if (ch >= '0' && ch <= '9')
            digit = static_cast<u64>(ch - '0');
        else if (ch >= 'a' && ch <= 'f')
            digit = static_cast<u64>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F')
            digit = static_cast<u64>(ch - 'A' + 10);
        else
            return false;
        value = (value << 4) | digit;
    }
    *out = value;
    return true;
}

inline const char* buttonName(u64 mask) {
    static constexpr struct {
        const char* name;
        u64 mask;
    } Buttons[] = {
        {"A", KaihenButton_A}, {"B", KaihenButton_B},
        {"X", KaihenButton_X}, {"Y", KaihenButton_Y},
        {"LS", KaihenButton_StickL}, {"RS", KaihenButton_StickR},
        {"L", KaihenButton_L}, {"R", KaihenButton_R},
        {"ZL", KaihenButton_ZL}, {"ZR", KaihenButton_ZR},
        {"PLUS", KaihenButton_Plus}, {"MINUS", KaihenButton_Minus},
        {"DLEFT", KaihenButton_Left}, {"DUP", KaihenButton_Up},
        {"DRIGHT", KaihenButton_Right}, {"DDOWN", KaihenButton_Down},
    };
    for (const auto& button : Buttons)
        if (button.mask == mask) return button.name;
    return nullptr;
}

} // namespace IniText
