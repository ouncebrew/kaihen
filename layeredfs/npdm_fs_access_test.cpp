// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "npdm_fs_access.hpp"

#include <cassert>
#include <cstring>
#include <utility>
#include <vector>

using namespace LayeredFs;

namespace {

constexpr std::size_t FileSize = 0x800;
constexpr std::uint32_t AcidOffset = 0x80;
constexpr std::uint32_t AcidSize = 0x400;
constexpr std::uint32_t AciOffset = 0x500;
constexpr std::uint32_t AciSize = 0x100;
// Where each FS access control sits in its block, as the layout reads it.
// ACID's body sits past its signature and key: at +0x300 with Switch 2's
// 3072-bit key, and at +0x200 with Switch 1's 2048-bit key.
constexpr std::uint32_t AcidBodyOunce = 0x300;
constexpr std::uint32_t AcidBodyNx = 0x200;
constexpr std::uint32_t AcidFsAt = 0x340;
constexpr std::uint32_t AcidFsLen = 0x2c;
constexpr std::uint32_t AciFsAt = 0x40;
constexpr std::uint32_t AciFsLen = 0x1c;
constexpr std::uint64_t ProgramId = 0x0400c3f00006e000ull;

void put32(std::vector<std::uint8_t>& b, std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; i++)
        b[at + i] = static_cast<std::uint8_t>(v >> (8 * i));
}

void put64(std::vector<std::uint8_t>& b, std::size_t at, std::uint64_t v) {
    for (int i = 0; i < 8; i++)
        b[at + i] = static_cast<std::uint8_t>(v >> (8 * i));
}

void putText(std::vector<std::uint8_t>& b, std::size_t at, const char* text) {
    std::memcpy(&b[at], text, 4);
}

// A main.npdm laid out the way findNpdmFsAccess reads one, with ACID's body
// at the position the given key size puts it.
std::vector<std::uint8_t> makeNpdmWithBody(std::uint32_t body,
                                           std::uint32_t acid_fs_at) {
    std::vector<std::uint8_t> b(FileSize, 0);
    putText(b, 0, "META");
    put32(b, 0x70, AciOffset);
    put32(b, 0x74, AciSize);
    put32(b, 0x78, AcidOffset);
    put32(b, 0x7c, AcidSize);
    // ACID: its magic, program range, and the FS access control it names.
    putText(b, AcidOffset + body, "ACID");
    put64(b, AcidOffset + body + 0x10, ProgramId - 1);
    put64(b, AcidOffset + body + 0x18, ProgramId + 1);
    put32(b, AcidOffset + body + 0x20, acid_fs_at);
    put32(b, AcidOffset + body + 0x24, AcidFsLen);
    const std::uint32_t AcidFsAt = acid_fs_at;
    b[AcidOffset + AcidFsAt] = 1;
    put64(b, AcidOffset + AcidFsAt + 4, 0x4000000000000000ull);
    // ACI0: its magic, program ID, and FS access control at +0x40.
    putText(b, AciOffset, "ACI0");
    put64(b, AciOffset + 0x10, ProgramId);
    put32(b, AciOffset + 0x20, AciFsAt);
    put32(b, AciOffset + 0x24, AciFsLen);
    b[AciOffset + AciFsAt] = 1;
    put64(b, AciOffset + AciFsAt + 4, 0x4000000000000000ull);
    put32(b, AciOffset + AciFsAt + 12, 0x1c);
    put32(b, AciOffset + AciFsAt + 20, 0x1c);
    return b;
}

std::vector<std::uint8_t> makeNpdm() {
    return makeNpdmWithBody(AcidBodyOunce, AcidFsAt);
}

void testFindsBothBlobs() {
    const std::vector<std::uint8_t> npdm = makeNpdm();
    NpdmFsAccess blobs = {};
    assert(findNpdmFsAccess(npdm.data(), npdm.size(), &blobs));
    assert(blobs.aci0 == npdm.data() + AciOffset + AciFsAt);
    assert(blobs.aci0_size == AciFsLen);
    assert(blobs.acid == npdm.data() + AcidOffset + AcidFsAt);
    assert(blobs.acid_size == AcidFsLen);
}

// Each malformed file is refused, not read at a guessed position.
void testRefusesMalformed() {
    const auto refused = [](void (*edit)(std::vector<std::uint8_t>&)) {
        std::vector<std::uint8_t> npdm = makeNpdm();
        edit(npdm);
        NpdmFsAccess blobs = {};
        return !findNpdmFsAccess(npdm.data(), npdm.size(), &blobs);
    };
    assert(refused([](std::vector<std::uint8_t>& b) { putText(b, 0, "NOPE"); }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        put32(b, 0x70, 0x10000);
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        putText(b, AciOffset, "XXXX");
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        b[AciOffset + AciFsAt] = 2;
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        put32(b, AciOffset + 0x24, 0x1b);
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        put32(b, AciOffset + 0x24, 0xff);
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        putText(b, AcidOffset + 0x300, "XXXX");
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        put32(b, AcidOffset + 0x324, 0x3ff);
    }));
    assert(refused([](std::vector<std::uint8_t>& b) {
        put32(b, 0x7c, 0x200);
    }));
    NpdmFsAccess blobs = {};
    assert(!findNpdmFsAccess(nullptr, 0, &blobs));
    const std::vector<std::uint8_t> small(0x40, 0);
    assert(!findNpdmFsAccess(small.data(), small.size(), &blobs));
}

// Both key sizes parse: the body is found by its magic, and everything it
// names is read relative to the right base. A Switch 1 game puts it at +0x200
// and a Switch 2 system program at +0x300.
void testBothKeySizes() {
    for (const auto& layout : {std::pair<std::uint32_t, std::uint32_t>{
                                   AcidBodyOunce, AcidBodyOunce + 0x40},
                               std::pair<std::uint32_t, std::uint32_t>{
                                   AcidBodyNx, AcidBodyNx + 0x40}}) {
        const std::vector<std::uint8_t> npdm =
            makeNpdmWithBody(layout.first, layout.second);
        NpdmFsAccess access = {};
        assert(findNpdmFsAccess(npdm.data(), npdm.size(), &access));
        assert(access.acid == npdm.data() + AcidOffset + layout.second);
        assert(access.acid_size == AcidFsLen);
        assert(access.acid[0] == 1);
        assert(access.aci0 == npdm.data() + AciOffset + AciFsAt);
        assert(access.aci0_program_id == ProgramId);
        assert(access.acid_program_min == ProgramId - 1);
        assert(access.acid_program_max == ProgramId + 1);
    }

    // A body at neither position is not a layout this reads.
    std::vector<std::uint8_t> moved = makeNpdmWithBody(AcidBodyNx, 0x240);
    moved[AcidOffset + AcidBodyNx] ^= 0xff;
    NpdmFsAccess access = {};
    assert(!findNpdmFsAccess(moved.data(), moved.size(), &access));
}

} // namespace

int main() {
    testFindsBothBlobs();
    testRefusesMalformed();
    testBothKeySizes();
    return 0;
}
