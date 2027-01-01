// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "register_override.hpp"
#include "register_override_stage.hpp"
#include "register_override_capture.hpp"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <random>
#include <vector>

using namespace LayeredFs;

namespace {

constexpr std::uint64_t ProgramId = 0x0400c3f00006e000ull;
constexpr std::uint64_t OtherProgramId = 0x0100b8e016f76000ull;
constexpr std::size_t AcidHeader = 0x2c;

void put32(std::vector<std::uint8_t>& bytes, std::size_t at,
           std::uint32_t value) {
    for (int i = 0; i < 4; i++)
        bytes[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

void put64(std::vector<std::uint8_t>& bytes, std::size_t at,
           std::uint64_t value) {
    for (int i = 0; i < 8; i++)
        bytes[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

void putText(std::vector<std::uint8_t>& bytes, std::size_t at,
             const char* text) {
    std::memcpy(&bytes[at], text, 4);
}

std::uint32_t get32(const std::vector<std::uint8_t>& bytes, std::size_t at) {
    return std::uint32_t(bytes[at]) | std::uint32_t(bytes[at + 1]) << 8 |
           std::uint32_t(bytes[at + 2]) << 16 |
           std::uint32_t(bytes[at + 3]) << 24;
}

void append32(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
    for (int i = 0; i < 4; i++)
        bytes.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

void append64(std::vector<std::uint8_t>& bytes, std::uint64_t value) {
    for (int i = 0; i < 8; i++)
        bytes.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

std::size_t align4(std::size_t value) { return (value + 3) & ~std::size_t(3); }

std::uint64_t addressOf(const void* pointer) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

// An ACI0 FS block laid out as the firmware's are: header, content list,
// then save list. The offsets in the header name the lists.
std::vector<std::uint8_t> aciBlock(std::uint32_t content_count,
                                   std::uint32_t save_count,
                                   std::size_t pad_to = 0) {
    std::vector<std::uint8_t> block(0x1c, 0);
    block[0] = 1;
    put64(block, 4, 0x4000000000000000ull);
    const std::uint32_t content_offset = 0x1c;
    const std::uint32_t content_size = content_count ? 4 + 8 * content_count : 0;
    if (content_count) {
        append32(block, content_count);
        for (std::uint32_t index = 0; index < content_count; index++)
            append64(block, 0x0100000000000000ull | (index + 1));
    }
    const std::uint32_t save_offset = content_offset + content_size;
    const std::uint32_t save_size =
        save_count ? static_cast<std::uint32_t>(4 + align4(save_count) +
                                                8 * save_count)
                   : 0;
    if (save_count) {
        append32(block, save_count);
        for (std::size_t index = 0; index < align4(save_count); index++)
            block.push_back(index < save_count ? 1 : 0);
        for (std::uint32_t index = 0; index < save_count; index++)
            append64(block, 0x0100000000000000ull | (index + 1));
    }
    put32(block, 0x0c, content_offset);
    put32(block, 0x10, content_size);
    put32(block, 0x14, save_offset);
    put32(block, 0x18, save_size);
    if (block.size() < pad_to)
        block.resize(pad_to, 0);
    return block;
}

// An ACID FS block: header, then count1 and then count2 8-byte IDs.
std::vector<std::uint8_t> acidBlock(std::uint32_t count1,
                                    std::uint32_t count2) {
    std::vector<std::uint8_t> block(AcidHeader + 8 * (count1 + count2), 0);
    block[0] = 1;
    block[1] = static_cast<std::uint8_t>(count1);
    block[2] = static_cast<std::uint8_t>(count2);
    put64(block, 4, 0x4000000000000000ull);
    return block;
}

// A main.npdm with its two FS blocks where findNpdmFsAccess reads them. The
// body position is the one the title's key size puts ACID's body at: +0x300
// for Switch 2, +0x200 for Switch 1.
std::vector<std::uint8_t> makeNpdm(std::uint64_t program_id,
                                   std::uint64_t acid_min,
                                   std::uint64_t acid_max,
                                   const std::vector<std::uint8_t>& aci_block,
                                   const std::vector<std::uint8_t>& acid_block,
                                   std::size_t acid_body = 0x300) {
    constexpr std::size_t AcidAt = 0x80;
    constexpr std::size_t AciAt = 0x1100;
    const std::size_t AcidBlockAt = acid_body + 0x40;
    constexpr std::size_t AciBlockAt = 0x40;
    const std::size_t acid_size = AcidBlockAt + acid_block.size();
    const std::size_t aci_size = AciBlockAt + aci_block.size();
    std::vector<std::uint8_t> npdm(AciAt + aci_size + 0x40, 0);
    putText(npdm, 0, "META");
    put32(npdm, 0x70, AciAt);
    put32(npdm, 0x74, static_cast<std::uint32_t>(aci_size));
    put32(npdm, 0x78, AcidAt);
    put32(npdm, 0x7c, static_cast<std::uint32_t>(acid_size));
    putText(npdm, AcidAt + acid_body, "ACID");
    put64(npdm, AcidAt + acid_body + 0x10, acid_min);
    put64(npdm, AcidAt + acid_body + 0x18, acid_max);
    put32(npdm, AcidAt + acid_body + 0x20,
          static_cast<std::uint32_t>(AcidBlockAt));
    put32(npdm, AcidAt + acid_body + 0x24,
          static_cast<std::uint32_t>(acid_block.size()));
    std::memcpy(&npdm[AcidAt + AcidBlockAt], acid_block.data(),
                acid_block.size());
    putText(npdm, AciAt, "ACI0");
    put64(npdm, AciAt + 0x10, program_id);
    put32(npdm, AciAt + 0x20, AciBlockAt);
    put32(npdm, AciAt + 0x24, static_cast<std::uint32_t>(aci_block.size()));
    std::memcpy(&npdm[AciAt + AciBlockAt], aci_block.data(), aci_block.size());
    return npdm;
}

// Stages into a static entry, which must be untouched when the title is
// refused.
OverrideRefusal stageOf(const std::vector<std::uint8_t>& npdm,
                        std::uint64_t folder) {
    static RegisterOverrideEntry entry;
    std::memset(&entry, 0xee, sizeof(entry));
    const OverrideRefusal refusal = stageRegisterOverride(
        npdm.data(), npdm.size(), folder, &entry);
    if (refusal != OverrideRefusal::None) {
        const std::uint8_t* bytes = reinterpret_cast<const std::uint8_t*>(&entry);
        for (std::size_t index = 0; index < sizeof(entry); index++)
            assert(bytes[index] == 0xee);
    }
    return refusal;
}

void testStagesAValidTitle() {
    const std::vector<std::uint8_t> aci = aciBlock(2, 3);
    const std::vector<std::uint8_t> acid = acidBlock(1, 1);
    const std::vector<std::uint8_t> npdm =
        makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid);
    static RegisterOverrideEntry entry;
    std::memset(&entry, 0, sizeof(entry));
    assert(stageRegisterOverride(npdm.data(), npdm.size(), ProgramId,
                                 &entry) == OverrideRefusal::None);
    assert(entry.program_id == ProgramId);
    assert(entry.aci0_size == aci.size());
    assert(entry.acid_size == acid.size());
    assert(std::memcmp(entry.aci0, aci.data(), aci.size()) == 0);
    assert(std::memcmp(entry.acid, acid.data(), acid.size()) == 0);
    for (std::size_t index = aci.size(); index < sizeof(entry.aci0); index++)
        assert(entry.aci0[index] == 0);
    for (std::size_t index = acid.size(); index < sizeof(entry.acid); index++)
        assert(entry.acid[index] == 0);
}

// A Switch 1 title stages too: its ACID body sits at +0x200, since its key is
// 2048-bit rather than Switch 2's 3072-bit. Most game main.npdm files are
// this shape, so refusing them would leave games on Loader's FS access.
void testStagesBothKeySizes() {
    const std::vector<std::uint8_t> aci = aciBlock(2, 3, 0);
    const std::vector<std::uint8_t> acid = acidBlock(1, 1);
    RegisterOverrideEntry nx = {};
    RegisterOverrideEntry ounce = {};
    assert(stageRegisterOverride(
               makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid, 0x200)
                   .data(),
               makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid, 0x200)
                   .size(),
               ProgramId, &nx) == OverrideRefusal::None);
    assert(stageRegisterOverride(
               makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid, 0x300)
                   .data(),
               makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid, 0x300)
                   .size(),
               ProgramId, &ounce) == OverrideRefusal::None);
    // The same blocks either way: only where the body sat differed.
    assert(nx.aci0_size == ounce.aci0_size && nx.acid_size == ounce.acid_size);
    assert(std::memcmp(nx.aci0, ounce.aci0, nx.aci0_size) == 0);
    assert(std::memcmp(nx.acid, ounce.acid, nx.acid_size) == 0);
    assert(nx.program_id == ProgramId);
    assert(nx.aci0_size == aci.size() && nx.acid_size == acid.size());
}

void testRefusesEachBadTitle() {
    const std::vector<std::uint8_t> aci = aciBlock(2, 3);
    const std::vector<std::uint8_t> acid = acidBlock(1, 1);

    std::vector<std::uint8_t> not_npdm = makeNpdm(ProgramId, ProgramId,
                                                  ProgramId, aci, acid);
    not_npdm[0] = 'X';
    assert(stageOf(not_npdm, ProgramId) == OverrideRefusal::NotNpdm);

    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid),
                   OtherProgramId) == OverrideRefusal::ProgramMismatch);
    assert(stageOf(makeNpdm(ProgramId, OtherProgramId, OtherProgramId, aci,
                            acid),
                   ProgramId) == OverrideRefusal::AcidRange);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId,
                            aciBlock(0, 0, 0x240), acid),
                   ProgramId) == OverrideRefusal::Oversized);
    std::vector<std::uint8_t> big_acid = acidBlock(0, 0);
    big_acid.resize(0x240, 0);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, aci, big_acid),
                   ProgramId) == OverrideRefusal::Oversized);

    // Owner lists and counts that the constructor's checks reject.
    std::vector<std::uint8_t> block = aciBlock(2, 0);
    put32(block, 0x10, get32(block, 0x10) + 1);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, block, acid),
                   ProgramId) == OverrideRefusal::Layout);
    block = aciBlock(2, 0);
    put32(block, 0x10, get32(block, 0x10) - 8);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, block, acid),
                   ProgramId) == OverrideRefusal::Layout);
    block = aciBlock(0, 3);
    put32(block, 0x18, get32(block, 0x18) + 8);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, block, acid),
                   ProgramId) == OverrideRefusal::Layout);
    block = aciBlock(0, 2);
    put32(block, 0x14, 0x1000);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, block, acid),
                   ProgramId) == OverrideRefusal::Layout);
    std::vector<std::uint8_t> short_acid = acidBlock(3, 0);
    short_acid.resize(0x3c);
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, aci, short_acid),
                   ProgramId) == OverrideRefusal::Layout);

    // A version other than one is not an FS block this layout reads.
    block = aciBlock(0, 0);
    block[0] = 2;
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, block, acid),
                   ProgramId) == OverrideRefusal::NotNpdm);
    std::vector<std::uint8_t> other_version = acidBlock(0, 0);
    other_version[0] = 2;
    assert(stageOf(makeNpdm(ProgramId, ProgramId, ProgramId, aci,
                            other_version),
                   ProgramId) == OverrideRefusal::NotNpdm);
}

void testBlockChecksOnRawBlocks() {
    std::vector<std::uint8_t> aci = aciBlock(1, 1);
    std::vector<std::uint8_t> acid = acidBlock(0, 0);
    assert(fsAccessBlocksRefusal(aci.data(), aci.size(), acid.data(),
                                 acid.size()) == OverrideRefusal::None);
    aci[0] = 0;
    acid[0] = 0;
    assert(fsAccessBlocksRefusal(aci.data(), aci.size(), acid.data(),
                                 acid.size()) == OverrideRefusal::Version);
    aci[0] = 1;
    assert(fsAccessBlocksRefusal(aci.data(), aci.size(), acid.data(),
                                 acid.size()) == OverrideRefusal::Version);
    acid[0] = 1;
    acid[1] = 2;  // two IDs that the eight-byte-short ACID cannot hold
    assert(fsAccessBlocksRefusal(aci.data(), aci.size(), acid.data(),
                                 acid.size()) == OverrideRefusal::Layout);
}

// The constructor's checks as its decompile states them: unsigned 32-bit
// sums, the same comparisons, and a read past a block counted as a fault.
// True where the constructor would panic or fault.
bool constructorFaults(const std::uint8_t* aci, std::uint64_t aci_size,
                       const std::uint8_t* acid, std::uint64_t acid_size) {
    const auto u32at = [](const std::uint8_t* bytes, std::uint64_t at) {
        return std::uint64_t(bytes[at]) | std::uint64_t(bytes[at + 1]) << 8 |
               std::uint64_t(bytes[at + 2]) << 16 |
               std::uint64_t(bytes[at + 3]) << 24;
    };
    if (aci_size < 0x1c || acid_size < 0x2c) return true;
    if (aci[0] == 0 || aci[0] != acid[0]) return false;
    const std::uint32_t content_offset = std::uint32_t(u32at(aci, 0x0c));
    const std::uint32_t content_size = std::uint32_t(u32at(aci, 0x10));
    const std::uint32_t save_offset = std::uint32_t(u32at(aci, 0x14));
    const std::uint32_t save_size = std::uint32_t(u32at(aci, 0x18));
    if (aci_size < std::uint32_t(content_offset + content_size)) return true;
    if (content_size != 0) {
        if (std::uint64_t(content_offset) + 4 > aci_size) return true;
        if (4 + 8 * u32at(aci, content_offset) != content_size) return true;
    }
    const std::uint64_t count1 = acid[1];
    const std::uint64_t count2 = acid[2];
    if (acid_size < 0x2c + 8 * count1 + 8 * count2) return true;
    if (aci_size < std::uint32_t(save_offset + save_size)) return true;
    if (save_size != 0) {
        if (std::uint64_t(save_offset) + 4 > aci_size) return true;
        const std::uint64_t count = u32at(aci, save_offset);
        const std::uint64_t padded = (count + 3) & 0x1fffffffcull;
        if (8 * count + padded + 4 != save_size) return true;
    }
    return false;
}

// Random blocks, some built as the firmware builds them and then perturbed,
// some noise with offsets and counts drawn from interesting values. Whatever
// the validator accepts must never fault the constructor, and where no
// 32-bit sum wraps, the two must agree exactly.
void testRandomBlocksAgreeWithTheConstructor() {
    std::mt19937 random(0x4b41490u);
    const std::uint32_t edges[] = {0,          1,          3,          4,
                                   8,          0x1c,       0x1d,       0x20,
                                   0x24,       0x28,       0x2c,       0x30,
                                   0x40,       0x7ffffffc, 0xfffffff8, 0xfffffffc};
    std::size_t accepted = 0;
    std::size_t compared = 0;
    for (int iteration = 0; iteration < 200000; iteration++) {
        std::vector<std::uint8_t> aci;
        std::vector<std::uint8_t> acid;
        if (random() % 3 == 0) {
            aci = aciBlock(random() % 4, random() % 4);
            acid = acidBlock(random() % 4, random() % 4);
            if (random() % 2)
                aci[random() % aci.size()] = static_cast<std::uint8_t>(random());
            if (random() % 2)
                acid[random() % acid.size()] = static_cast<std::uint8_t>(random());
        } else {
            aci.resize(0x1c + random() % 0x60);
            acid.resize(0x2c + random() % 0x60);
            for (auto& byte : aci)
                byte = static_cast<std::uint8_t>(random() % 6);
            for (auto& byte : acid)
                byte = static_cast<std::uint8_t>(random() % 6);
            aci[0] = 1;
            acid[0] = (random() % 4) ? 1 : static_cast<std::uint8_t>(random() % 3);
            put32(aci, 0x0c, edges[random() % 16]);
            put32(aci, 0x10, edges[random() % 16]);
            put32(aci, 0x14, edges[random() % 16]);
            put32(aci, 0x18, edges[random() % 16]);
        }

        const OverrideRefusal refusal = fsAccessBlocksRefusal(
            aci.data(), aci.size(), acid.data(), acid.size());
        if (aci[0] == 0 || aci[0] != acid[0]) {
            assert(refusal == OverrideRefusal::Version);
            continue;
        }
        const bool faults = constructorFaults(aci.data(), aci.size(),
                                              acid.data(), acid.size());
        if (refusal == OverrideRefusal::None) {
            assert(!faults);
            accepted++;
        }
        const bool wraps =
            std::uint64_t(get32(aci, 0x0c)) + get32(aci, 0x10) > 0xffffffffull ||
            std::uint64_t(get32(aci, 0x14)) + get32(aci, 0x18) > 0xffffffffull;
        if (!wraps) {
            compared++;
            assert((refusal == OverrideRefusal::None) == !faults);
        }
    }
    assert(accepted > 10000);
    assert(compared > 100000);
}

void testApplyReplacesOnlyTheBlocks() {
    static RegisterOverrideTable table;
    std::memset(&table, 0, sizeof(table));
    table.entry_size = sizeof(RegisterOverrideEntry);
    RegisterOverrideEntry& entry = table.entries[RegisterOverrideSlots - 1];
    entry.program_id = ProgramId;
    entry.aci0_size = 0x1c;
    entry.acid_size = AcidHeader;
    std::memset(entry.aci0, 0xa1, 0x1c);
    std::memset(entry.acid, 0xb2, AcidHeader);
    table.ready = RegisterOverrideReady;

    RegisterProgramFrame frame = {0x11, 0x22, ProgramId, 3,
                                  0x44, 0x1c,  0x66,      AcidHeader,
                                  0x88, -1};
    assert(applyRegisterOverride(&frame, &table));
    assert(frame.aci0 == addressOf(entry.aci0));
    assert(frame.aci0_size == 0x1c);
    assert(frame.acid == addressOf(entry.acid));
    assert(frame.acid_size == AcidHeader);
    assert(frame.registry == 0x11 && frame.process_id == 0x22);
    assert(frame.program_id == ProgramId && frame.storage_id == 3);
    assert(frame.indirect == 0x88 && frame.flag == -1);

    RegisterProgramFrame other = {0x11, 0x22, OtherProgramId, 3,
                                  0x44, 0x1c,  0x66,          AcidHeader,
                                  0x88, -1};
    const RegisterProgramFrame before = other;
    assert(!applyRegisterOverride(&other, &table));
    assert(std::memcmp(&other, &before, sizeof(other)) == 0);

    RegisterProgramFrame again = {0x11, 0x22, ProgramId, 3,
                                  0x44, 0x1c,  0x66,      AcidHeader,
                                  0x88, -1};
    table.ready = 0;
    assert(!applyRegisterOverride(&again, &table));
    table.ready = RegisterOverrideReady;
    table.entry_size = sizeof(RegisterOverrideEntry) - 8;
    assert(!applyRegisterOverride(&again, &table));
    table.entry_size = sizeof(RegisterOverrideEntry);
    entry.aci0_size = 0x1b;
    assert(!applyRegisterOverride(&again, &table));
    entry.aci0_size = 0x1c;
    assert(!applyRegisterOverride(nullptr, &table));
    assert(!applyRegisterOverride(&again, nullptr));
    assert(applyRegisterOverride(&again, &table));

    // An entry still being written names no title, so it is never read.
    RegisterOverrideEntry* claimed = beginRegisterOverride(&table, ProgramId);
    assert(claimed == &entry);
    assert(!applyRegisterOverride(&again, &table));
    finishRegisterOverride(claimed, ProgramId);
    claimed->aci0_size = 0x1c;
    claimed->acid_size = AcidHeader;
    assert(applyRegisterOverride(&again, &table));
    forgetRegisterOverride(&table, ProgramId);
    assert(!applyRegisterOverride(&again, &table));
}

// Fake FS file methods over one in-memory main.npdm, standing in for the card
// the resident reads when a title's code is mounted.
std::vector<std::uint8_t> g_card_file;
const char* g_expected_path = nullptr;
bool g_open_fails = false;

std::uint32_t fakeOpen(void* filesystem, CodeFsFileOutput* out,
                       const char* path, std::uint32_t mode) {
    (void)filesystem;
    if (g_open_fails || mode != 1) return 0x202;
    if (g_expected_path && std::strcmp(path, g_expected_path)) return 0x202;
    *out->value = &g_card_file;
    return 0;
}

std::uint32_t fakeRead(void* file, std::uint64_t* count, std::int64_t offset,
                       const CodeFsFileBuffer* buffer, std::int64_t size,
                       std::uint32_t) {
    const auto* bytes = static_cast<const std::vector<std::uint8_t>*>(file);
    if (offset < 0 || static_cast<std::size_t>(offset) > bytes->size())
        return 0x202;
    const std::size_t available =
        bytes->size() - static_cast<std::size_t>(offset);
    std::size_t want = static_cast<std::size_t>(size);
    if (want > available) want = available;
    if (want > buffer->capacity) want = buffer->capacity;
    // Short reads, so the capture's loop has to come back for the rest.
    if (want > 64) want = 64;
    std::memcpy(buffer->data, bytes->data() + offset, want);
    *count = want;
    return 0;
}

std::uint32_t fakeSize(void* file, std::int64_t* out) {
    *out = static_cast<std::int64_t>(
        static_cast<const std::vector<std::uint8_t>*>(file)->size());
    return 0;
}

void fakeRelease(void*) {}

const CodeFsFileMethods CardMethods = {fakeOpen, fakeRead, fakeSize,
                                       fakeRelease};
constexpr char ExefsPath[] = "/kaihen/contents/0400c3f00006e000/exefs";
constexpr char NpdmPath[] =
    "/kaihen/contents/0400c3f00006e000/exefs/main.npdm";

// What the resident does at a code mount: read the title's main.npdm off the
// card and remember the FS access it names, for the registration that follows.
void testCaptureReadsTheFileFromTheCard() {
    static RegisterOverrideTable table;
    std::memset(&table, 0, sizeof(table));
    table.entry_size = sizeof(RegisterOverrideEntry);
    table.ready = RegisterOverrideReady;

    const std::vector<std::uint8_t> aci = aciBlock(2, 3);
    const std::vector<std::uint8_t> acid = acidBlock(1, 1);
    g_card_file = makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid);
    g_expected_path = NpdmPath;
    g_open_fails = false;
    int sd = 0;

    assert(captureRegisterOverride(&table, ProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::None);
    RegisterProgramFrame frame = {0, 0, ProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(applyRegisterOverride(&frame, &table));
    assert(frame.aci0_size == aci.size());
    assert(frame.acid_size == acid.size());
    assert(std::memcmp(reinterpret_cast<const void*>(
                           static_cast<std::uintptr_t>(frame.aci0)),
                       aci.data(), aci.size()) == 0);
    assert(std::memcmp(reinterpret_cast<const void*>(
                           static_cast<std::uintptr_t>(frame.acid)),
                       acid.data(), acid.size()) == 0);

    // The same file read for another title names the wrong program, so it is
    // refused and that title keeps Loader's FS access.
    assert(captureRegisterOverride(&table, OtherProgramId, &sd, ExefsPath,
                                   CardMethods) ==
           OverrideRefusal::ProgramMismatch);
    RegisterProgramFrame other = {0, 0, OtherProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(!applyRegisterOverride(&other, &table));
    // A refused file leaves no entry behind at all, not a disabled one.
    for (std::size_t index = 0; index < RegisterOverrideSlots; index++)
        assert(table.entries[index].program_id != OtherProgramId);
    RegisterProgramFrame again = {0, 0, ProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(applyRegisterOverride(&again, &table));

    // A title whose file stops passing loses the entry it had.
    g_card_file = makeNpdm(OtherProgramId, OtherProgramId, OtherProgramId,
                           aci, acid);
    assert(captureRegisterOverride(&table, ProgramId, &sd, ExefsPath,
                                   CardMethods) ==
           OverrideRefusal::ProgramMismatch);
    RegisterProgramFrame lost = {0, 0, ProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(!applyRegisterOverride(&lost, &table));
    g_card_file = makeNpdm(ProgramId, ProgramId, ProgramId, aci, acid);
    assert(captureRegisterOverride(&table, ProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::None);

    // A relaunch reuses the title's own entry rather than taking another slot.
    for (int pass = 0; pass < 3; pass++) {
        assert(captureRegisterOverride(&table, ProgramId, &sd, ExefsPath,
                                       CardMethods) == OverrideRefusal::None);
    }
    unsigned used = 0;
    for (std::size_t index = 0; index < RegisterOverrideSlots; index++)
        if (table.entries[index].program_id == ProgramId) used++;
    assert(used == 1);

    // The file deleted from the card: the title goes back to Loader's access.
    g_open_fails = true;
    assert(captureRegisterOverride(&table, ProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::NotNpdm);
    RegisterProgramFrame gone = {0, 0, ProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(!applyRegisterOverride(&gone, &table));
    g_open_fails = false;

    // A mount that arrives while another holds the scratch leaves the table
    // exactly as it was, rather than mixing two files in the one buffer.
    assert(captureRegisterOverride(&table, ProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::None);
    RegisterProgramFrame held = {0, 0, ProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(applyRegisterOverride(&held, &table));
    const std::uint32_t next_before = table.next;
    table.busy = 1;
    assert(captureRegisterOverride(&table, OtherProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::NotNpdm);
    assert(table.next == next_before);
    // The entry the holder already published is untouched.
    RegisterProgramFrame during = {0, 0, ProgramId, 0, 0, 0, 0, 0, 0, 0};
    assert(applyRegisterOverride(&during, &table));
    table.busy = 0;

    // A table HEN has not marked ready is left alone entirely.
    RegisterOverrideTable unready = {};
    assert(captureRegisterOverride(&unready, ProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::NotNpdm);
    assert(unready.entries[0].program_id == 0 && unready.next == 0);
    assert(captureRegisterOverride(nullptr, ProgramId, &sd, ExefsPath,
                                   CardMethods) == OverrideRefusal::NotNpdm);
}

} // namespace

int main() {
    testStagesAValidTitle();
    testStagesBothKeySizes();
    testRefusesEachBadTitle();
    testBlockChecksOnRawBlocks();
    testApplyReplacesOnlyTheBlocks();
    testCaptureReadsTheFileFromTheCard();
    testRandomBlocksAgreeWithTheConstructor();
    return 0;
}
