// SPDX-License-Identifier: ISC
// mmio: a kaiHEN plugin that reads and writes the MMIO its donor is granted.
// Clients reach it through the plugin's IPC service (libkaihen PLUGINS.md),
// with the protocol in include/mmio_protocol.h.
#include <stdbool.h>
#include <string.h>
#include <switch.h>
#include <kaihen/plugin.h>
#include "mmio_protocol.h"
#include "ranges.h"

u32 __nx_applet_type = AppletType_None;
size_t __nx_heap_size = 0x200000;
void __appInit(void) {}
void __appExit(void) {}

#ifndef MMIO_DONOR_NAME
#error "define MMIO_DONOR_NAME, e.g. -DMMIO_DONOR_NAME=\"vi2.autogen\""
#endif

#define BadInput MAKERESULT(Module_Libnx, LibnxError_BadInput)

// This donor's ranges, in table order.
static u32 g_entry[RangeCount];  // index into Ranges
static u64 g_va[RangeCount];     // mapped address, 0 if not mapped
static u32 g_count;              // entries for this donor
static u32 g_mapped;             // entries that mapped

static int donorIndex(void)
{
    for (u32 i = 0; i < DonorCount; i++) {
        if (strcmp(DonorNames[i], MMIO_DONOR_NAME) == 0)
            return (int)i;
    }
    return -1;
}

// Maps every range in the table for this donor. The table holds only NPDM
// grants. A range the kernel refuses stays in the list, unmapped, so LIST
// shows it.
static void mapRanges(void)
{
    const int donor = donorIndex();

    g_count = 0;
    g_mapped = 0;
    for (u32 i = 0; i < RangeCount; i++) {
        const MmioRange* r = &Ranges[i];
        u64 va = 0;
        u64 size = 0;

        if (donor < 0 || r->donor != (u8)donor)
            continue;

        g_entry[g_count] = i;
        g_va[g_count] = 0;
        if (R_SUCCEEDED(svcQueryMemoryMapping(&va, &size, r->pa, r->size))
            && va != 0 && size >= r->size) {
            g_va[g_count] = va;
            g_mapped++;
        }
        g_count++;
    }
}

// Index into the donor's entries of the mapped range that holds
// [pa, pa + len), or -1.
static int findEntry(u64 pa, u64 len)
{
    for (u32 k = 0; k < g_count; k++) {
        const MmioRange* r = &Ranges[g_entry[k]];

        if (g_va[k] == 0)
            continue;
        if (pa >= r->pa && len <= r->size && pa - r->pa <= r->size - len)
            return (int)k;
    }
    return -1;
}

// The 32-bit register at pa, or NULL if it is not a mapped, aligned register
// (or, for a write, not a writable range).
static volatile u32* regAt(u64 pa, bool writing)
{
    int k;

    if (pa & 3)
        return NULL;
    k = findEntry(pa, sizeof(u32));
    if (k < 0)
        return NULL;
    if (writing && !Ranges[g_entry[k]].writable)
        return NULL;
    return (volatile u32*)(g_va[k] + (pa - Ranges[g_entry[k]].pa));
}

static u32 entryFlags(u32 k)
{
    u32 flags = 0;

    if (g_va[k] != 0)
        flags |= MmioFlag_Mapped;
    if (Ranges[g_entry[k]].writable)
        flags |= MmioFlag_Writable;
    return flags;
}

// Takes no input: the request's bytes are ignored.
static Result cmdInfo(void* out, size_t* out_size)
{
    const u32 mapped = g_mapped;

    memcpy(out, &mapped, sizeof(mapped));
    *out_size = sizeof(mapped);
    return 0;
}

static Result cmdList(const void* in, size_t in_size, void* out, size_t* out_size)
{
    u32 index = 0;
    MmioListReply reply;
    const MmioRange* r;

    if (in_size < sizeof(index))
        return BadInput;
    memcpy(&index, in, sizeof(index));
    if (index >= g_count)
        return BadInput;

    r = &Ranges[g_entry[index]];
    memset(&reply, 0, sizeof(reply));
    reply.pa = r->pa;
    reply.size = r->size;
    reply.flags = entryFlags(index);
    memcpy(out, &reply, sizeof(reply));
    *out_size = sizeof(reply);
    return 0;
}

static Result cmdRead32(const void* in, size_t in_size, void* out, size_t* out_size)
{
    u64 pa = 0;
    u32 value;
    const volatile u32* reg;

    if (in_size < sizeof(pa))
        return BadInput;
    memcpy(&pa, in, sizeof(pa));
    reg = regAt(pa, false);
    if (reg == NULL)
        return BadInput;

    value = *reg;
    memcpy(out, &value, sizeof(value));
    *out_size = sizeof(value);
    return 0;
}

static Result cmdWrite32(const void* in, size_t in_size, void* out, size_t* out_size)
{
    MmioWriteRequest request;
    volatile u32* reg;

    (void)out;
    if (in_size < sizeof(request))
        return BadInput;
    memcpy(&request, in, sizeof(request));
    reg = regAt(request.pa, true);
    if (reg == NULL)
        return BadInput;

    *reg = request.value;
    *out_size = 0;
    return 0;
}

static Result handle(u32 command_id, const void* in, size_t in_size,
                     void* out, size_t* out_size, void* context)
{
    (void)context;
    switch (command_id) {
    case MmioCmd_Info:
        return cmdInfo(out, out_size);
    case MmioCmd_List:
        return cmdList(in, in_size, out, out_size);
    case MmioCmd_Read32:
        return cmdRead32(in, in_size, out, out_size);
    case MmioCmd_Write32:
        return cmdWrite32(in, in_size, out, out_size);
    default:
        return BadInput;
    }
}

int main(void)
{
    Handle ready = INVALID_HANDLE;
    Handle control = INVALID_HANDLE;
    Handle exit_event = INVALID_HANDLE;
    PluginService service;
    Result rc;

    rc = pluginRuntimeInitializeWithService(&ready, &control);
    if (R_FAILED(rc))
        return rc;

    mapRanges();

    memset(&service, 0, sizeof(service));
    rc = pluginServiceStart(&service, control, handle, NULL);
    if (R_FAILED(rc)) {
        pluginRuntimeExit();
        return rc;
    }

    // Setup is done; HEN lists the plugin from here.
    svcSignalEvent(ready);

    rc = pluginServiceAcceptExit(&service, &exit_event);
    if (R_SUCCEEDED(rc))
        svcWaitSynchronizationSingle(exit_event, UINT64_MAX);
    pluginServiceStop(&service);
    pluginRuntimeExit();
    return R_SUCCEEDED(rc) ? 0 : (int)rc;
}
