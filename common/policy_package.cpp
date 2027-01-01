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

#include <cstring>

#include "policy_package.hpp"
#include "policy_package_cache.hpp"
#include "sd_writer.hpp"

namespace {

constexpr Result InvalidPackage = MAKERESULT(Module_Libnx, LibnxError_BadInput);
constexpr size_t CopyChunk = 0x1000;

struct ScopedFsFile {
    FsFile file = {};
    bool open = false;
    ~ScopedFsFile() { close(); }
    void close() {
        if (open) {
            fsFileClose(&file);
            open = false;
        }
    }
};

struct ScopedFs {
    FsFileSystem fs = {};
    bool open = false;
    ~ScopedFs() {
        if (open) fsFsClose(&fs);
    }
};

bool readExact(FsFile* file, u64 offset, void* out, size_t size) {
    u64 read = 0;
    const Result rc = fsFileRead(file, static_cast<s64>(offset), out, size,
                                 FsReadOption_None, &read);
    return R_SUCCEEDED(rc) && read == size;
}

bool matchesExistingPackage(FsFileSystem* sd, FsFile* exec_file, u64 main_size,
                            const char* package_path,
                            const u8 expected_header[ounce::ExeFsHeaderSize],
                            u64 policy_offset, u64 package_size,
                            const SignedPolicy& policy, u8 scratch[CopyChunk]) {
    if (main_size < ounce::ExeFsNsoHeaderSize) {
        return false;
    }

    u8 exec_nso[ounce::ExeFsNsoHeaderSize] = {};
    if (!readExact(exec_file, 0, exec_nso, sizeof(exec_nso)) ||
        !ounce::isCacheableNsoHeader(exec_nso)) {
        return false;
    }

    ScopedFsFile existing;
    if (R_FAILED(fsFsOpenFile(sd, package_path, FsOpenMode_Read, &existing.file))) {
        return false;
    }
    existing.open = true;

    s64 existing_size = 0;
    if (R_FAILED(fsFileGetSize(&existing.file, &existing_size)) ||
        existing_size < 0 || static_cast<u64>(existing_size) != package_size) {
        return false;
    }

    u8 existing_header[ounce::ExeFsHeaderSize] = {};
    if (!readExact(&existing.file, 0, existing_header, sizeof(existing_header)) ||
        std::memcmp(existing_header, expected_header, sizeof(existing_header)) != 0) {
        return false;
    }

    u8 existing_nso[ounce::ExeFsNsoHeaderSize] = {};
    if (!readExact(&existing.file, ounce::ExeFsHeaderSize, existing_nso, sizeof(existing_nso)) ||
        std::memcmp(existing_nso, exec_nso, sizeof(existing_nso)) != 0) {
        return false;
    }

    const u64 tail_offset = ounce::ExeFsHeaderSize + policy_offset;
    u32 checked = 0;
    while (checked < policy.size) {
        const size_t wanted = (policy.size - checked) < CopyChunk
                                  ? static_cast<size_t>(policy.size - checked)
                                  : CopyChunk;
        if (!readExact(&existing.file, tail_offset + checked, scratch, wanted) ||
            std::memcmp(scratch, policy.bytes + checked, wanted) != 0) {
            return false;
        }
        checked += static_cast<u32>(wanted);
    }
    return true;
}

Result readPolicyFile(FsFileSystem* filesystem, SignedPolicy* out) {
    FsFile file = {};
    Result rc = fsFsOpenFile(filesystem, "/main.npdm", FsOpenMode_Read, &file);
    if (R_FAILED(rc)) return rc;

    s64 size = 0;
    rc = fsFileGetSize(&file, &size);
    if (R_SUCCEEDED(rc) && (size <= 0 || size > static_cast<s64>(SignedPolicy::Capacity))) {
        rc = InvalidPackage;
    }
    if (R_SUCCEEDED(rc)) {
        u64 read = 0;
        rc = fsFileRead(&file, 0, out->bytes, size, FsReadOption_None, &read);
        if (R_SUCCEEDED(rc) && read != static_cast<u64>(size)) rc = InvalidPackage;
        if (R_SUCCEEDED(rc)) out->size = static_cast<u32>(size);
    }
    fsFileClose(&file);
    return rc;
}

} // namespace

Result readSignedPolicy(Handle loader_root, u64 program_id, u8 storage_id,
                        u8 attributes, SignedPolicy* out) {
    if (!out || loader_root == INVALID_HANDLE) return InvalidPackage;
    *out = {};

    Service loader = {};
    serviceCreate(&loader, loader_root);
    loader.own_handle = false;
    const struct {
        u8 attributes;
        u8 storage_id;
        u64 program_id;
    } request = {attributes, storage_id, program_id};
    u8 code_info[0x1a4] = {};
    FsFileSystem filesystem = {};
    Result rc = serviceDispatchIn(&loader, 0, request,
        .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
        .buffers = {{code_info, sizeof(code_info)}},
        .out_num_objects = 1,
        .out_objects = &filesystem.s,
    );
    if (R_FAILED(rc)) return rc;
    rc = readPolicyFile(&filesystem, out);
    fsFsClose(&filesystem);
    return rc;
}

Result readSavedPolicy(Handle fs_root, const char* path, SignedPolicy* out) {
    if (!out) return InvalidPackage;
    *out = {};
    SdReader reader;
    u64 size = 0;
    Result rc = reader.begin(fs_root, path, &size);
    if (R_FAILED(rc)) return rc;
    if (!size || size > SignedPolicy::Capacity) return InvalidPackage;

    u64 read = 0;
    rc = reader.read(out->bytes, static_cast<size_t>(size), &read);
    if (R_SUCCEEDED(rc) && read != size) rc = InvalidPackage;
    if (R_SUCCEEDED(rc)) out->size = static_cast<u32>(size);
    return rc;
}

Result saveSignedPolicy(Handle fs_root, const char* path, const SignedPolicy& policy) {
    if (!policy.size || policy.size > SignedPolicy::Capacity) return InvalidPackage;
    SdWriter writer;
    Result rc = writer.begin(fs_root, path, policy.size);
    if (R_SUCCEEDED(rc)) rc = writer.write(policy.bytes, policy.size);
    if (R_SUCCEEDED(rc)) rc = writer.finish();
    return rc;
}

Result writeExeFsPackage(Handle fs_root, const char* executable_path,
                         const char* package_path, const SignedPolicy& policy) {
    if (fs_root == INVALID_HANDLE || !executable_path || !package_path ||
        !policy.size || policy.size > SignedPolicy::Capacity) {
        return InvalidPackage;
    }

    ScopedFs sd;
    Result rc = openSdCardFileSystem(fs_root, &sd.fs);
    if (R_FAILED(rc)) return rc;
    sd.open = true;

    ScopedFsFile exec_file;
    rc = fsFsOpenFile(&sd.fs, executable_path, FsOpenMode_Read, &exec_file.file);
    if (R_FAILED(rc)) return rc;
    exec_file.open = true;

    s64 signed_main_size = 0;
    rc = fsFileGetSize(&exec_file.file, &signed_main_size);
    if (R_FAILED(rc) || signed_main_size < 0) {
        return R_FAILED(rc) ? rc : InvalidPackage;
    }
    const u64 main_size = static_cast<u64>(signed_main_size);
    const u64 policy_offset = ounce::align32(main_size);
    const u64 package_size = ounce::exeFsPackageSize(main_size, policy.size);

    u8 header[ounce::ExeFsHeaderSize] = {};
    ounce::buildExeFsPfs0Header(main_size, policy.size, header);

    u8 buffer[CopyChunk];
    if (matchesExistingPackage(&sd.fs, &exec_file.file, main_size, package_path,
                               header, policy_offset, package_size, policy, buffer)) {
        return 0;
    }

    SdWriter writer;
    rc = writer.beginOn(&sd.fs, package_path, package_size);
    if (R_FAILED(rc)) return rc;

    rc = writer.write(header, sizeof(header));

    u64 offset = 0;
    while (R_SUCCEEDED(rc) && offset < main_size) {
        const u64 left = main_size - offset;
        const size_t wanted = left < sizeof(buffer) ? static_cast<size_t>(left) : sizeof(buffer);
        u64 received = 0;
        rc = fsFileRead(&exec_file.file, static_cast<s64>(offset), buffer, wanted,
                        FsReadOption_None, &received);
        if (R_SUCCEEDED(rc) && received != wanted) rc = InvalidPackage;
        if (R_SUCCEEDED(rc)) rc = writer.write(buffer, wanted);
        offset += received;
    }
    exec_file.close();

    if (R_SUCCEEDED(rc) && policy_offset > main_size) {
        const u8 padding[0x20] = {};
        rc = writer.write(padding, policy_offset - main_size);
    }
    if (R_SUCCEEDED(rc)) rc = writer.write(policy.bytes, policy.size);
    if (R_SUCCEEDED(rc)) rc = writer.finish();
    return rc;
}
