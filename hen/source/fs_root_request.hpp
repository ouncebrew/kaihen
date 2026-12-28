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

#pragma once
// Request decoder and reply encoders for HEN's lazy FS root proxy
// (fs_root_proxy.cpp). Uses only libnx types, HIPC and CMIF headers so it
// builds directly in host unit tests.
//
// Each plugin receives a proxy handle as its "fsp-srv" override instead of an
// eagerly cloned fsp-srv ServerSession. When the plugin calls fsInitialize(),
// libounce/libnx sees the non-zero override (skipping SetCurrentProcess) and
// sends QueryPointerBufferSize (control 3) followed by CloneCurrentObjectEx
// (control 4), receiving a real cloned fsp-srv session on demand. Plugins that
// never initialize FS (or after fsExit()) consume zero fsp-srv ServerSessions.
extern "C" {
#include <switch/types.h>
#include <switch/result.h>
#include <switch/sf/hipc.h>
#include <switch/sf/cmif.h>
}

#include <cstring>

namespace ounce::fs_root {

/// Size of the IPC message buffer at the start of the thread's TLS.
constexpr size_t MessageSize = 0x100;

constexpr u32 CmifControl_CloneCurrentObject = 2;
constexpr u32 CmifControl_QueryPointerBufferSize = 3;
constexpr u32 CmifControl_CloneCurrentObjectEx = 4;

constexpr u32 FsProxyCommand_SetCurrentProcess = 1;
constexpr u32 FsProxyCommand_OpenSdCardFileSystem = 18;

enum class RequestKind {
    QueryPointerBufferSize, ///< Control 3: reply with the FS root's pointer buffer size.
    CloneCurrentObject,     ///< Control 2 or 4: clone HEN's FS root on demand.
    SetCurrentProcess,      ///< Request 1: safe no-op (never mutate HEN's root).
    OpenSdCardFileSystem,   ///< Request 18: forward SD card open through HEN's root.
    UnsupportedCommand,     ///< Well-formed CMIF command not served by the proxy.
    Close,                  ///< Client closes the proxy session.
    Invalid,                ///< Malformed request: close the proxy session.
};

namespace detail {

inline bool carriesBuffersOrHandles(const HipcMetadata& meta) {
    return meta.num_send_statics || meta.num_recv_statics || meta.num_send_buffers ||
        meta.num_recv_buffers || meta.num_exch_buffers || meta.num_copy_handles ||
        meta.num_move_handles;
}

} // namespace detail

/// Decodes one CMIF request in a MessageSize-byte buffer.
inline RequestKind decodeRequest(const void* message) {
    const HipcParsedRequest hipc = hipcParseRequest(const_cast<void*>(message));
    const auto* begin = static_cast<const u8*>(message);
    const auto* end = reinterpret_cast<const u8*>(hipc.data.data_words + hipc.meta.num_data_words);
    if (end > begin + MessageSize)
        return RequestKind::Invalid;

    const u32 type = hipc.meta.type;
    if (type == CmifCommandType_Close)
        return RequestKind::Close;
    if (detail::carriesBuffersOrHandles(hipc.meta))
        return RequestKind::Invalid;

    const bool is_control =
        type == CmifCommandType_Control || type == CmifCommandType_ControlWithContext;
    const bool is_request =
        type == CmifCommandType_Request || type == CmifCommandType_RequestWithContext;
    if (!is_control && !is_request)
        return RequestKind::Invalid;

    const auto* header = static_cast<const CmifInHeader*>(
        cmifGetAlignedDataStart(hipc.data.data_words, const_cast<void*>(message)));
    const auto* data = reinterpret_cast<const u8*>(header + 1);
    if (data > end || header->magic != CMIF_IN_HEADER_MAGIC || header->version > 1)
        return RequestKind::Invalid;

    if (is_control) {
        switch (header->command_id) {
        case CmifControl_QueryPointerBufferSize:
            return RequestKind::QueryPointerBufferSize;
        case CmifControl_CloneCurrentObject:
        case CmifControl_CloneCurrentObjectEx:
            return RequestKind::CloneCurrentObject;
        default:
            return RequestKind::UnsupportedCommand;
        }
    }

    switch (header->command_id) {
    case FsProxyCommand_SetCurrentProcess:
        return RequestKind::SetCurrentProcess;
    case FsProxyCommand_OpenSdCardFileSystem:
        return RequestKind::OpenSdCardFileSystem;
    default:
        return RequestKind::UnsupportedCommand;
    }
}

/// Writes a CMIF reply with an optional moved handle (CloneCurrentObject /
/// OpenSdCardFileSystem).
inline void writeReply(void* message, Result result, Handle move_handle = INVALID_HANDLE) {
    std::memset(message, 0, MessageSize);
    const u32 num_move_handles = move_handle != INVALID_HANDLE ? 1 : 0;
    const u32 num_data_words = static_cast<u32>((0x10 + sizeof(CmifOutHeader) + 3) / 4);
    HipcRequest reply = hipcMakeRequestInline(message,
        .num_data_words = num_data_words,
        .num_move_handles = num_move_handles,
    );
    if (num_move_handles)
        reply.move_handles[0] = move_handle;
    auto* header = static_cast<CmifOutHeader*>(cmifGetAlignedDataStart(reply.data_words, message));
    header->magic = CMIF_OUT_HEADER_MAGIC;
    header->result = result;
}

/// Replies to QueryPointerBufferSize with the underlying FS root's pointer
/// buffer size (0 if unavailable).
inline void writePointerBufferSizeReply(void* message, u16 size = 0) {
    std::memset(message, 0, MessageSize);
    const u32 num_data_words =
        static_cast<u32>((0x10 + sizeof(CmifOutHeader) + sizeof(size) + 3) / 4);
    HipcRequest reply = hipcMakeRequestInline(message, .num_data_words = num_data_words);
    auto* header = static_cast<CmifOutHeader*>(cmifGetAlignedDataStart(reply.data_words, message));
    header->magic = CMIF_OUT_HEADER_MAGIC;
    header->result = 0;
    std::memcpy(header + 1, &size, sizeof(size));
}

} // namespace ounce::fs_root
