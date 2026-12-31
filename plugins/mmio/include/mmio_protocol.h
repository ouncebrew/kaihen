/* SPDX-License-Identifier: ISC
 * Wire protocol of the mmio plugin's IPC service, shared by the plugin and
 * homebrew clients. Each command takes at most 64 bytes in and out.
 */
#pragma once

#include <switch.h>

enum MmioCommand {
    MmioCmd_Info = 1,    /* out: u32 mapped ranges            */
    MmioCmd_List,        /* in:  u32 index                    */
                         /* out: MmioListReply                */
    MmioCmd_Read32,      /* in:  u64 pa   out: u32 value      */
    MmioCmd_Write32,     /* in:  MmioWriteRequest             */
};

enum MmioFlag {
    MmioFlag_Mapped   = 1u << 0,  /* the range is mapped into the plugin */
    MmioFlag_Writable = 1u << 1,  /* RW and not a security block         */
};

typedef struct {
    u64 pa;
    u64 size;
    u32 flags;     /* MmioFlag_* */
    u32 reserved;
} MmioListReply;

typedef struct {
    u64 pa;
    u32 value;
    u32 reserved;
} MmioWriteRequest;
