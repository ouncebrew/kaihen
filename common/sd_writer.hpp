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

#include <switch.h>

// Open the SD card on the caller's initialized FS root, which stays open.
Result openSdCardFileSystem(Handle root, FsFileSystem* out);

// Create every missing directory above an absolute path on the SD card.
Result createSdParents(FsFileSystem* filesystem, const char* path);

// One SD file replacement owned by the PC upload connection. The caller
// supplies an already-initialized FS root; the writer never reinitializes it.
class SdWriter {
  public:
    ~SdWriter();

    Result begin(Handle root, const char* path, u64 size);
    /// Replaces path on a caller-owned SD filesystem without opening a second
    /// FS session. The caller keeps filesystem open until after finish/close.
    Result beginOn(FsFileSystem* filesystem, const char* path, u64 size);
    Result write(const void* bytes, size_t size);
    Result finish();
    void close();

  private:
    FsFileSystem filesystem_ = {};
    FsFileSystem* active_fs_ = nullptr;
    FsFile file_ = {};
    u64 offset_ = 0;
    u64 expected_size_ = 0;
    bool filesystem_open_ = false;
    bool file_open_ = false;
};

/// A file opened once and appended to. Unlike SdWriter, which replaces a
/// whole file, this keeps the file handle and the write offset, so a log can
/// grow across flushes without rewriting its earlier lines.
class SdAppendFile {
  public:
    ~SdAppendFile();

    /// Opens path for writing at its current end. With truncate, an existing
    /// file is replaced with an empty one first. Creates the file if missing.
    Result open(Handle root, const char* path, bool truncate);
    Result write(const void* bytes, size_t size);
    Result flush();
    void close();
    bool isOpen() const { return file_open_; }
    u64 size() const { return offset_; }

  private:
    FsFileSystem filesystem_ = {};
    FsFile file_ = {};
    u64 offset_ = 0;
    u64 file_size_ = 0;
    bool filesystem_open_ = false;
    bool file_open_ = false;
};

class SdReader {
  public:
    ~SdReader();

    Result begin(Handle root, const char* path, u64* size);
    Result read(void* bytes, size_t capacity, u64* count);
    void close();

  private:
    FsFileSystem filesystem_ = {};
    FsFile file_ = {};
    u64 offset_ = 0;
    bool filesystem_open_ = false;
    bool file_open_ = false;
};
