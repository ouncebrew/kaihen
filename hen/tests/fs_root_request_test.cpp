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

// Host test of the lazy FS root proxy's CMIF request decoder and reply
// encoders (source/fs_root_request.hpp): every control/request form that
// libounce/libnx fsInitialize() sends, malformed requests, and random messages.

#include <cstdio>
#include <cstring>
#include <random>
#include "../source/fs_root_request.hpp"

using namespace ounce::fs_root;

namespace {

int g_failures = 0;

void expect(bool condition, const char* what) {
    if (!condition) {
        std::printf("FAIL: %s\n", what);
        g_failures++;
    }
}

void cmifRequest(u8* message, u32 type, u32 command, const void* arguments, size_t size,
                 bool send_pid = false, u32 num_copy_handles = 0, u32 num_send_buffers = 0) {
    std::memset(message, 0, MessageSize);
    const u32 num_data_words = static_cast<u32>((0x10 + sizeof(CmifInHeader) + size + 3) / 4);
    HipcRequest hipc = hipcMakeRequestInline(message,
        .type = type,
        .num_send_buffers = num_send_buffers,
        .num_data_words = num_data_words,
        .send_pid = send_pid,
        .num_copy_handles = num_copy_handles,
    );
    auto* header = static_cast<CmifInHeader*>(cmifGetAlignedDataStart(hipc.data_words, message));
    header->magic = CMIF_IN_HEADER_MAGIC;
    header->command_id = command;
    if (size)
        std::memcpy(header + 1, arguments, size);
}

void testControlCommands() {
    alignas(16) u8 message[MessageSize];

    cmifRequest(message, CmifCommandType_Control, CmifControl_QueryPointerBufferSize, nullptr, 0);
    expect(decodeRequest(message) == RequestKind::QueryPointerBufferSize,
           "Control QueryPointerBufferSize");

    cmifRequest(message, CmifCommandType_Control, CmifControl_CloneCurrentObject, nullptr, 0);
    expect(decodeRequest(message) == RequestKind::CloneCurrentObject,
           "Control CloneCurrentObject");

    const u32 tag = 0;
    cmifRequest(message, CmifCommandType_Control, CmifControl_CloneCurrentObjectEx, &tag,
                sizeof(tag));
    expect(decodeRequest(message) == RequestKind::CloneCurrentObject,
           "Control CloneCurrentObjectEx");

    cmifRequest(message, CmifCommandType_ControlWithContext, CmifControl_CloneCurrentObjectEx,
                &tag, sizeof(tag));
    expect(decodeRequest(message) == RequestKind::CloneCurrentObject,
           "ControlWithContext CloneCurrentObjectEx");

    cmifRequest(message, CmifCommandType_Control, 0, nullptr, 0);
    expect(decodeRequest(message) == RequestKind::UnsupportedCommand,
           "Control ConvertCurrentObjectToDomain unsupported");
}

void testRequestCommands() {
    alignas(16) u8 message[MessageSize];

    const u64 pid_placeholder = 0;
    cmifRequest(message, CmifCommandType_Request, FsProxyCommand_SetCurrentProcess,
                &pid_placeholder, sizeof(pid_placeholder), true);
    expect(decodeRequest(message) == RequestKind::SetCurrentProcess,
           "Request SetCurrentProcess with PID");

    cmifRequest(message, CmifCommandType_Request, FsProxyCommand_OpenSdCardFileSystem, nullptr, 0);
    expect(decodeRequest(message) == RequestKind::OpenSdCardFileSystem,
           "Request OpenSdCardFileSystem");

    cmifRequest(message, CmifCommandType_RequestWithContext, FsProxyCommand_OpenSdCardFileSystem,
                nullptr, 0);
    expect(decodeRequest(message) == RequestKind::OpenSdCardFileSystem,
           "RequestWithContext OpenSdCardFileSystem");

    cmifRequest(message, CmifCommandType_Request, 100, nullptr, 0);
    expect(decodeRequest(message) == RequestKind::UnsupportedCommand,
           "Other fsp-srv command unsupported");

    // LayeredFS private handoff broker commands must never be forwarded by the proxy.
    const u64 target_pid = 123;
    cmifRequest(message, CmifCommandType_Request, 0x4b480001u, &target_pid, sizeof(target_pid),
                true, 1);
    expect(decodeRequest(message) == RequestKind::Invalid,
           "Broker Put command carrying a handle rejected");

    cmifRequest(message, CmifCommandType_Request, 0x4b480002u, nullptr, 0, true);
    expect(decodeRequest(message) == RequestKind::UnsupportedCommand,
           "Broker Take command unsupported");
}

void testInvalidAndClose() {
    alignas(16) u8 message[MessageSize];

    cmifRequest(message, CmifCommandType_Close, 0, nullptr, 0);
    expect(decodeRequest(message) == RequestKind::Close, "CMIF Close");

    cmifRequest(message, CmifCommandType_Control, CmifControl_CloneCurrentObject, nullptr, 0,
                false, 1);
    expect(decodeRequest(message) == RequestKind::Invalid, "request carrying a handle");

    cmifRequest(message, CmifCommandType_Request, FsProxyCommand_OpenSdCardFileSystem, nullptr, 0,
                false, 0, 1);
    expect(decodeRequest(message) == RequestKind::Invalid, "request carrying a buffer");

    cmifRequest(message, CmifCommandType_Control, CmifControl_CloneCurrentObject, nullptr, 0);
    auto* header = static_cast<CmifInHeader*>(cmifGetAlignedDataStart(
        hipcParseRequest(message).data.data_words, message));
    header->magic = CMIF_OUT_HEADER_MAGIC;
    expect(decodeRequest(message) == RequestKind::Invalid, "wrong CMIF magic");

    std::memset(message, 0, sizeof(message));
    hipcMakeRequestInline(message, .type = CmifCommandType_Request, .num_data_words = 1023);
    expect(decodeRequest(message) == RequestKind::Invalid, "data past message buffer");
}

void testReplies() {
    alignas(16) u8 message[MessageSize];

    // CloneCurrentObjectEx reply: libounce fsInitialize reads move_handles[0].
    writeReply(message, 0, 0x12345);
    HipcParsedRequest parsed = hipcParseRequest(message);
    const auto* header = static_cast<const CmifOutHeader*>(
        cmifGetAlignedDataStart(parsed.data.data_words, message));
    expect(parsed.meta.num_move_handles == 1 && parsed.meta.num_copy_handles == 0 &&
           parsed.data.move_handles[0] == 0x12345 &&
           header->magic == CMIF_OUT_HEADER_MAGIC && header->result == 0,
           "CMIF reply with moved handle");

    writeReply(message, 0x2a01);
    parsed = hipcParseRequest(message);
    header = static_cast<const CmifOutHeader*>(
        cmifGetAlignedDataStart(parsed.data.data_words, message));
    expect(parsed.meta.num_move_handles == 0 && parsed.meta.num_copy_handles == 0 &&
           header->magic == CMIF_OUT_HEADER_MAGIC && header->result == 0x2a01,
           "CMIF error reply without handle");

    writePointerBufferSizeReply(message);
    parsed = hipcParseRequest(message);
    header = static_cast<const CmifOutHeader*>(
        cmifGetAlignedDataStart(parsed.data.data_words, message));
    u16 size = 1;
    std::memcpy(&size, header + 1, sizeof(size));
    expect(header->magic == CMIF_OUT_HEADER_MAGIC && header->result == 0 && size == 0,
           "QueryPointerBufferSize default reply");

    writePointerBufferSizeReply(message, 0x400);
    parsed = hipcParseRequest(message);
    header = static_cast<const CmifOutHeader*>(
        cmifGetAlignedDataStart(parsed.data.data_words, message));
    size = 0;
    std::memcpy(&size, header + 1, sizeof(size));
    expect(header->magic == CMIF_OUT_HEADER_MAGIC && header->result == 0 && size == 0x400,
           "QueryPointerBufferSize non-zero reply");
}

void testRandomMessages() {
    std::mt19937 random(67890);
    alignas(16) u8 message[MessageSize];
    unsigned decoded = 0;
    for (int round = 0; round < 200000; round++) {
        for (u8& byte : message)
            byte = static_cast<u8>(random());
        if (round % 2) {
            auto* words = reinterpret_cast<u32*>(message);
            const u32 type = (round % 4 == 1) ? CmifCommandType_Control : CmifCommandType_Request;
            words[0] = type;
            words[1] = 8 + (random() % 4);
            auto* header = static_cast<CmifInHeader*>(cmifGetAlignedDataStart(
                hipcParseRequest(message).data.data_words, message));
            header->magic = CMIF_IN_HEADER_MAGIC;
            header->version = 0;
            header->command_id = random() % 24;
        }
        const RequestKind kind = decodeRequest(message);
        decoded += (kind != RequestKind::Invalid);
        expect(kind >= RequestKind::QueryPointerBufferSize && kind <= RequestKind::Invalid,
               "known kind");
    }
    std::printf("random fs_root messages: %u valid\n", decoded);
}

} // namespace

int main() {
    testControlCommands();
    testRequestCommands();
    testInvalidAndClose();
    testReplies();
    testRandomMessages();
    if (g_failures) {
        std::printf("fs_root request test: FAIL (%d)\n", g_failures);
        return 1;
    }
    std::printf("fs_root request test: PASS\n");
    return 0;
}
