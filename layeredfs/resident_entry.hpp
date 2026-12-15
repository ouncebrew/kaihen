// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#pragma once

#include <cstdint>

#include "register_override.hpp"

namespace LayeredFs {

struct Buffer {
    void* data;
    std::uint64_t capacity;
};

} // namespace LayeredFs

extern "C" {

std::uint32_t layeredfsReadEntry(void* storage, std::int64_t offset,
                                 const LayeredFs::Buffer* buffer,
                                 std::int64_t size);
std::uint32_t layeredfsSizeEntry(void* storage, std::uint64_t* out_size);

std::uint32_t layeredfsReadDispatch(void* storage, std::int64_t offset,
                                    const LayeredFs::Buffer* buffer,
                                    std::int64_t size);
std::uint32_t layeredfsSizeDispatch(void* storage, std::uint64_t* out_size);
void layeredfsBindOpenResult(std::uint32_t result, void** output_slot);
void layeredfsRetireStorage(void* storage);

/// What the fsp-pr RegisterProgram hook does: applies any staged FS access
/// override to the frame. The entry restores its registers from the frame
/// after this returns.
void layeredfsRegisterProgramDispatch(LayeredFs::RegisterProgramFrame* frame);

}
