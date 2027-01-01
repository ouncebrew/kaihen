// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstring>

namespace hen::detail {

// vsnprintf returns the number of characters it would have written, not
// the number stored. Keep the queue's length bounded by the actual message.
template <std::size_t Capacity>
std::size_t formatLogMessage(char (&output)[Capacity], const char* format,
                             std::va_list args) {
    static_assert(Capacity >= 4);
    const int wanted = std::vsnprintf(output, Capacity, format, args);
    if (wanted <= 0) return 0;
    if (static_cast<std::size_t>(wanted) < Capacity)
        return static_cast<std::size_t>(wanted);
    std::memcpy(output + Capacity - 4, "...", 3);
    return Capacity - 1;
}

// Queue complete records together (prefix, message, newline). When full,
// discard only complete old lines rather than splitting a timestamp or a
// message. A single record too large for the buffer is rejected.
template <std::size_t Capacity>
bool enqueueLogRecord(char (&pending)[Capacity], std::size_t& used,
                      const char* timestamp, std::size_t timestamp_length,
                      const char* message, std::size_t message_length) {
    if (used > Capacity || timestamp_length >= Capacity ||
        message_length >= Capacity - timestamp_length ||
        !message_length)
        return false;
    const auto needed = timestamp_length + message_length + 1;
    if (needed > Capacity - used) {
        const auto minimum = needed - (Capacity - used);
        const auto* newline = static_cast<const char*>(
            std::memchr(pending + minimum - 1, '\n', used - minimum + 1));
        const auto discard = newline
            ? static_cast<std::size_t>(newline - pending) + 1 : used;
        std::memmove(pending, pending + discard, used - discard);
        used -= discard;
    }
    if (timestamp_length)
        std::memcpy(pending + used, timestamp, timestamp_length);
    used += timestamp_length;
    std::memcpy(pending + used, message, message_length);
    used += message_length;
    pending[used++] = '\n';
    return true;
}

} // namespace hen::detail
