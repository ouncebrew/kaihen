// SPDX-License-Identifier: GPL-2.0-only
#include "../source/log_buffer.hpp"

#include <cassert>
#include <string>
#include <string_view>

namespace {

template <std::size_t N>
std::size_t format(char (&output)[N], const char* fmt, ...) {
    std::va_list args;
    va_start(args, fmt);
    const auto length = hen::detail::formatLogMessage(output, fmt, args);
    va_end(args);
    return length;
}

} // namespace

int main() {
    char line[256]{};
    assert(format(line, "%s", "ready") == 5);
    assert(std::string_view(line) == "ready");
    assert(format(line, "%s", "") == 0);
    const std::string exact(255, 'x');
    assert(format(line, "%s", exact.c_str()) == exact.size());
    assert(std::string_view(line) == exact);
    const std::string long_message(50000, 'z');
    assert(format(line, "%s", long_message.c_str()) == 255);
    assert(std::strlen(line) == 255);
    assert(std::string_view(line).ends_with("..."));

    using hen::detail::enqueueLogRecord;
    char pending[18]{};
    std::size_t used = 0;
    assert(enqueueLogRecord(pending, used, "[1]", 3, "one", 3));
    assert(enqueueLogRecord(pending, used, "[2]", 3, "two", 3));
    assert(used == 14);
    assert(enqueueLogRecord(pending, used, "[3]", 3, "three", 5));
    assert(std::string_view(pending, used) == "[2]two\n[3]three\n");
    assert(!enqueueLogRecord(pending, used, "[4]", 3, line, 255));
    assert(std::string_view(pending, used) == "[2]two\n[3]three\n");
    assert(enqueueLogRecord(pending, used, "", 0, "12345678901234567", 17));
    assert(used == sizeof(pending));
    assert(std::string_view(pending, used) == "12345678901234567\n");
    assert(enqueueLogRecord(pending, used, "[5]", 3, "ok", 2));
    assert(std::string_view(pending, used) == "[5]ok\n");

    // Repeated overflow must always leave well-formed recent records.
    for (int i = 0; i < 1000; ++i) {
        assert(enqueueLogRecord(pending, used, "[6]", 3, "ok", 2));
        assert(used <= sizeof(pending));
        const std::string_view contents(pending, used);
        assert(contents.front() == '[' && contents.back() == '\n');
    }
}
