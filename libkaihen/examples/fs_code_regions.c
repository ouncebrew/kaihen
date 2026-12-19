/* SPDX-License-Identifier: ISC
 * Read-only example for RO-admitted FS code regions.
 */
#include <stdint.h>
#include <stdlib.h>
#include <switch.h>
#include <kaihen/patch.h>

typedef Result (*FsCodeChunk)(u64 address, const void* bytes, size_t size,
                              void* context);

/* The caller supplies a borrowed FS process handle and an open ro:dmnt
 * session. A failed read is returned to the caller, never treated as an
 * empty or zero-filled region. This function does not write to FS.
 */
Result visitFsCodeRegions(Service* ro, Handle fs_process, u64 first, u64 end,
                          FsCodeChunk on_chunk, void* context,
                          u64* bytes_read, u64* regions_skipped) {
    if (!ro || !on_chunk || !bytes_read || !regions_skipped ||
        first >= end || (first & 0xfff) || (end & 0xfff))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    *bytes_read = 0;
    *regions_skipped = 0;
    u8* buffer = malloc(0x10000);
    if (!buffer)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    Result rc = 0;
    for (u64 at = first; at < end;) {
        MemoryInfo info = {0};
        rc = ouncehenQueryFsMemory(ro, fs_process, at, &info);
        if (R_FAILED(rc))
            break;
        if (info.addr > at || !info.size || info.addr > UINT64_MAX - info.size ||
            info.addr + info.size <= at) {
            rc = MAKERESULT(Module_Libnx, LibnxError_BadInput);
            break;
        }

        u64 next = info.addr + info.size;
        if (next > end)
            next = end;
        if ((info.type == MemType_CodeStatic || info.type == MemType_CodeMutable) &&
            info.attr == 0) {
            for (u64 address = at; address < next;) {
                size_t size = (size_t)(next - address);
                if (size > 0x10000)
                    size = 0x10000;
                rc = ouncehenReadFsCode(ro, fs_process, address, buffer, size);
                if (R_FAILED(rc))
                    goto done;
                rc = on_chunk(address, buffer, size, context);
                if (R_FAILED(rc))
                    goto done;
                *bytes_read += size;
                address += size;
            }
        } else {
            ++*regions_skipped;
        }
        at = next;
    }

done:
    free(buffer);
    return rc;
}
