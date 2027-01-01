// SPDX-License-Identifier: GPL-2.0-only
#include "codefs_identity.hpp"
#include "romfs_mount_bindings.hpp"

#include <cassert>
#include <condition_variable>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>

using namespace LayeredFs;
static_assert(sizeof(RomfsMountBindingTable) <= 0x1000);

extern "C" uint32_t layeredfsReadPathSource(void*, uint64_t, void*, uint64_t);
extern "C" {
const ResidentContext* layeredfsContext = nullptr;
void* layeredfsSdFilesystem = nullptr;
uintptr_t layeredfsFsFileRead = 0;
uintptr_t layeredfsFsFileRelease = 0;
uintptr_t layeredfsCodeFsOpenFileOriginal = 0;
}

namespace {

constexpr uint32_t IoError = 0x1234;

struct FakeFs;
struct File {
    FakeFs* fs;
    std::string bytes;
    bool reading = false;
};

struct FakeFs {
    std::mutex mutex;
    std::condition_variable cv;
    std::map<std::string, std::string> files;
    unsigned opens = 0, releases = 0, live = 0;
    bool fail_open = false, fail_read = false;
    bool hold_next = false, blocked = false, resume = false;
};

uint32_t openFile(void* object, CodeFsFileOutput* output,
                  const char* path, uint32_t mode) {
    auto& fs = *static_cast<FakeFs*>(object);
    std::lock_guard lock(fs.mutex);
    assert(mode == 1 && output && output->value);
    ++fs.opens;
    const auto found = fs.files.find(path);
    if (fs.fail_open || found == fs.files.end()) {
        fs.fail_open = false;
        return IoError;
    }
    *output->value = new File{&fs, found->second};
    ++fs.live;
    return 0;
}

uint32_t readFile(void* object, uint64_t* out, int64_t offset,
                  const FileBuffer* buffer, int64_t length, uint32_t option) {
    auto& file = *static_cast<File*>(object);
    auto& fs = *file.fs;
    std::unique_lock lock(fs.mutex);
    assert(!file.reading && offset >= 0 && length >= 0 && option == 0);
    file.reading = true;
    if (fs.hold_next) {
        fs.hold_next = false;
        fs.blocked = true;
        fs.cv.notify_all();
        fs.cv.wait(lock, [&] { return fs.resume; });
    }
    file.reading = false;
    if (fs.fail_read) {
        fs.fail_read = false;
        return IoError;
    }
    assert(uint64_t(offset) <= file.bytes.size());
    assert(uint64_t(length) <= file.bytes.size() - offset);
    assert(uint64_t(length) <= buffer->capacity);
    // Exercise the existing short-read loop too.
    *out = length > 3 ? 3 : length;
    std::memcpy(buffer->data, file.bytes.data() + offset, *out);
    return 0;
}

void releaseFile(void* object) {
    auto* file = static_cast<File*>(object);
    auto& fs = *file->fs;
    std::lock_guard lock(fs.mutex);
    assert(!file->reading && fs.live);
    --fs.live;
    ++fs.releases;
    delete file;
}

struct Fixture {
    FakeFs fs;
    RomfsMountBindingTable table{};
    ResidentContext context{};
    ResidentRoot root{};

    Fixture() {
        context.romfs_mounts = &table;
        root.active = root.fallback = &context;
        layeredfsContext = reinterpret_cast<const ResidentContext*>(&root);
        layeredfsSdFilesystem = &fs;
        layeredfsFsFileRead = reinterpret_cast<uintptr_t>(readFile);
        layeredfsFsFileRelease = reinterpret_cast<uintptr_t>(releaseFile);
        layeredfsCodeFsOpenFileOriginal = reinterpret_cast<uintptr_t>(openFile);
    }
    ~Fixture() {
        assert(clearRomfsImageCache(&table.image_cache));
        assert(fs.live == 0);
        layeredfsContext = nullptr;
    }
};

void expectRead(PathSource& source, uint64_t offset, const std::string& expected) {
    std::string output(expected.size(), '?');
    assert(layeredfsReadPathSource(&source, offset, output.data(),
                                   output.size()) == 0);
    assert(output == expected);
}

void reuseAndBounds() {
    Fixture f;
    char image[] = "/assets/romfs.bin";
    f.fs.files[image] = "0123456789abcdef";
    PathSource first{image, nullptr, 0, 8};
    PathSource second{image, nullptr, 8, 8};
    for (unsigned i = 0; i < 250; ++i) {
        expectRead(first, 1, "1234567");
        expectRead(second, 0, "89abcdef");
    }
    assert(f.fs.opens == 1 && f.fs.releases == 0 && f.fs.live == 1);
    char output;
    assert(layeredfsReadPathSource(&first, 8, &output, 1) != 0);
    assert(layeredfsReadPathSource(&first, 0, nullptr, 1) != 0);
    assert(f.fs.opens == 1);

    f.fs.files["/assets/romfs/test.bin"] = "file";
    f.fs.files["/kaihen/layeredfs/cache/a.bin"] = "meta";
    PathSource loose{"/assets/romfs", "/test.bin", 0, 4};
    PathSource metadata{"/kaihen/layeredfs/cache/a.bin", nullptr, 0, 4};
    for (int i = 0; i < 2; ++i) {
        expectRead(loose, 0, "file");
        expectRead(metadata, 0, "meta");
    }
    assert(f.fs.opens == 5 && f.fs.releases == 4 && f.fs.live == 1);
}

void partsAndEviction() {
    Fixture f;
    char image[] = "/assets/romfs.bin";
    char names[][4] = {"/00", "/01", "/02", "/03", "/04"};
    for (size_t i = 0; i < 5; ++i) {
        const std::string bytes(4, char('a' + i));
        f.fs.files[std::string(image) + names[i]] = bytes;
        PathSource source{image, names[i], 0, 4};
        expectRead(source, 0, bytes);
        assert(f.fs.live <= RomfsImageHandleCapacity);
    }
    assert(f.fs.opens == 5 && f.fs.releases == 1);
    // Separate name strings in different ranges share the same part.
    char other_name[] = "/04";
    PathSource same_part{image, other_name, 0, 4};
    expectRead(same_part, 0, "eeee");
    assert(f.fs.opens == 5);
    PathSource evicted{image, names[0], 0, 4};
    expectRead(evicted, 0, "aaaa");
    assert(f.fs.opens == 6 && f.fs.releases == 2);
}

void newViewAndQuiescence() {
    Fixture f;
    char old_image[] = "/assets/romfs.bin";
    char new_image[] = "/assets/romfs.bin";
    f.fs.files[old_image] = "old";
    PathSource old_source{old_image, nullptr, 0, 3};
    PathSource new_source{new_image, nullptr, 0, 3};
    expectRead(old_source, 0, "old");
    f.fs.files[new_image] = "new";
    expectRead(new_source, 0, "new");
    assert(f.fs.opens == 2 && f.fs.live == 2);
    f.root.binding_state = ResidentBindingsFrozen;
    f.root.in_flight = 2;
    f.root.request = nextResidentRequest(0, ResidentRequestQuiesce);
    currentResidentContext();
    assert(!f.root.completed && f.fs.live == 2);
    currentResidentContext(true);
    assert(f.root.completed == f.root.request && f.root.result);
    assert(f.fs.live == 2); // a previous hook still holds a view
    f.root.in_flight = 1;
    f.root.request = nextResidentRequest(f.root.completed, ResidentRequestQuiesce);
    currentResidentContext(true);
    assert(f.root.completed == f.root.request && !f.root.result);
    assert(f.fs.live == 0 && f.fs.releases == 2);
    f.root.binding_state = f.root.in_flight = 0;
    // Even when a later view reuses the same address, the file is reopened.
    expectRead(old_source, 0, "new");
    assert(f.fs.opens == 3);
}

void errors() {
    Fixture f;
    char image[] = "/assets/romfs.bin";
    f.fs.files[image] = "data";
    PathSource source{image, nullptr, 0, 4};
    char output[4];
    f.fs.fail_open = true;
    assert(layeredfsReadPathSource(&source, 0, output, 4) == IoError);
    assert(f.fs.live == 0);
    expectRead(source, 0, "data");
    f.fs.fail_read = true;
    assert(layeredfsReadPathSource(&source, 0, output, 4) == IoError);
    assert(f.fs.releases == 1 && f.fs.live == 0);
    expectRead(source, 0, "data");
    assert(f.fs.opens == 3 && f.fs.live == 1);
    // Pressure on a second image releases retained objects, then uses a
    // one-off read. The failure must not leave the original file pinned.
    char another[] = "/other/romfs.bin";
    f.fs.files[another] = "next";
    PathSource next{another, nullptr, 0, 4};
    f.fs.fail_open = true;
    expectRead(next, 0, "next");
    assert(f.fs.opens == 5 && f.fs.live == 0 && f.fs.releases == 3);
    expectRead(source, 0, "data");
    f.fs.files["/assets/romfs/loose"] = "file";
    PathSource loose{"/assets/romfs", "/loose", 0, 4};
    f.fs.fail_open = true;
    expectRead(loose, 0, "file");
    assert(f.fs.opens == 8 && f.fs.live == 0 && f.fs.releases == 5);
}

void contentionAndShutdown() {
    Fixture f;
    char image[] = "/assets/romfs.bin";
    f.fs.files[image] = "data";
    PathSource source{image, nullptr, 0, 4};
    expectRead(source, 0, "data");
    f.fs.hold_next = true;
    std::thread reader([&] { expectRead(source, 0, "data"); });
    {
        std::unique_lock lock(f.fs.mutex);
        f.fs.cv.wait(lock, [&] { return f.fs.blocked; });
    }
    expectRead(source, 0, "data"); // cold fallback, never waits for cache
    assert(f.fs.opens == 2 && f.fs.releases == 1 && f.fs.live == 1);
    assert(!clearRomfsImageCache(&f.table.image_cache));
    __atomic_store_n(&f.table.image_cache.shutdown_requested, uint64_t{1},
                     __ATOMIC_RELEASE);
    currentResidentContext(true);
    assert(!__atomic_load_n(&f.table.image_cache.drained, __ATOMIC_ACQUIRE));
    {
        std::lock_guard lock(f.fs.mutex);
        f.fs.resume = true;
        f.fs.cv.notify_all();
    }
    reader.join();
    currentResidentContext();
    assert(!__atomic_load_n(&f.table.image_cache.drained, __ATOMIC_ACQUIRE));
    // The safe size entry services the drain; the open continuation above
    // must not release native files, even when no reader holds the cache.
    layeredfsSizeDispatch(nullptr, nullptr);
    assert(__atomic_load_n(&f.table.image_cache.drained, __ATOMIC_ACQUIRE) == 1);
    assert(f.fs.live == 0);
    expectRead(source, 0, "data");
    expectRead(source, 0, "data");
    assert(f.fs.opens == 4 && f.fs.releases == 4 && f.fs.live == 0);
}

} // namespace

int main() {
    reuseAndBounds();
    partsAndEviction();
    newViewAndQuiescence();
    errors();
    contentionAndShutdown();
}
