// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "register_override_capture.hpp"

namespace LayeredFs {
namespace {

constexpr char MainNpdm[] = "/main.npdm";
/// A main.npdm shorter than its header is not one.
constexpr std::int64_t MetaSize = 0x80;

/// Reads the whole file into the table's scratch. False when it is not a
/// plausible main.npdm or could not be read in full.
bool readWholeFile(void* file, const CodeFsFileMethods& methods,
                   std::uint8_t* scratch, std::size_t capacity,
                   std::size_t* out_size) {
    std::int64_t size = 0;
    if (methods.get_size(file, &size) || size < MetaSize ||
        size > static_cast<std::int64_t>(capacity))
        return false;
    const std::size_t total = static_cast<std::size_t>(size);
    std::size_t done = 0;
    while (done < total) {
        const std::size_t remaining = total - done;
        const CodeFsFileBuffer buffer = {scratch + done, remaining};
        std::uint64_t actual = 0;
        if (methods.read(file, &actual, static_cast<std::int64_t>(done),
                         &buffer, static_cast<std::int64_t>(remaining), 0))
            return false;
        if (!actual || actual > remaining) return false;
        done += static_cast<std::size_t>(actual);
    }
    *out_size = total;
    return true;
}

/// One capture, with the table's scratch already held.
OverrideRefusal captureHoldingScratch(RegisterOverrideTable* table,
                                      std::uint64_t program_id,
                                      void* sd_filesystem, const char* path,
                                      const CodeFsFileMethods& methods) {
    void* file = nullptr;
    CodeFsFileOutput output = {&file};
    if (methods.open(sd_filesystem, &output, path, 1) || !file) {
        // No file there any more. Forget what this title had, so deleting a
        // main.npdm puts it back on Loader's FS access at its next launch.
        forgetRegisterOverride(table, program_id);
        return OverrideRefusal::NotNpdm;
    }

    OverrideRefusal refusal = OverrideRefusal::NotNpdm;
    std::size_t size = 0;
    if (!readWholeFile(file, methods, table->scratch, sizeof(table->scratch),
                       &size)) {
        forgetRegisterOverride(table, program_id);
    } else {
        // The same parse and the same checks HEN's host tests cover, over the
        // same flat bytes.
        RegisterOverrideEntry* entry = beginRegisterOverride(table, program_id);
        if (entry) {
            refusal = stageRegisterOverride(table->scratch, size, program_id,
                                            entry);
            // Only a file whose blocks passed goes into use. A refused one
            // leaves the slot cleared, so the title keeps Loader's FS access
            // even if it had an entry before.
            if (refusal == OverrideRefusal::None)
                finishRegisterOverride(entry, program_id);
        }
    }
    methods.release(file);
    return refusal;
}

} // namespace

OverrideRefusal captureRegisterOverride(RegisterOverrideTable* table,
                                        std::uint64_t program_id,
                                        void* sd_filesystem,
                                        const char* exefs_path,
                                        const CodeFsFileMethods& methods) {
    if (!table || table->ready != RegisterOverrideReady ||
        table->entry_size != sizeof(RegisterOverrideEntry) || !program_id ||
        !sd_filesystem || !exefs_path || !exefs_path[0] || !methods.open ||
        !methods.read || !methods.get_size || !methods.release)
        return OverrideRefusal::NotNpdm;

    char path[CodeFsModPathCapacity + sizeof(MainNpdm)];
    std::size_t used = 0;
    while (exefs_path[used]) {
        if (used + sizeof(MainNpdm) >= sizeof(path))
            return OverrideRefusal::NotNpdm;
        path[used] = exefs_path[used];
        used++;
    }
    for (std::size_t index = 0; index < sizeof(MainNpdm); index++)
        path[used + index] = MainNpdm[index];

    // One mount at a time reads a file into the scratch and takes a slot. A
    // second mount arriving meanwhile leaves the title on Loader's FS access
    // for this launch rather than mixing two files in the one buffer, and the
    // next launch reads it again. Code mounts look to be serialised anyway;
    // this makes the table safe whether they are or not.
    if (__atomic_exchange_n(&table->busy, 1u, __ATOMIC_ACQ_REL))
        return OverrideRefusal::NotNpdm;
    const OverrideRefusal refusal = captureHoldingScratch(
        table, program_id, sd_filesystem, path, methods);
    __atomic_store_n(&table->busy, 0u, __ATOMIC_RELEASE);
    return refusal;
}

} // namespace LayeredFs
