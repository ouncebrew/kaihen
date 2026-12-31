/* MMIO regions granted to each donor by its NPDM map and map_page entries.
 * Every entry must lie inside a grant, or the kernel refuses to map it.
 * Conflicting blocks (buses, security, MIPI_CAL) are left out.
 * The fuse page is read only: writes to it are refused.
 * Edit by hand. */
#pragma once
#include <switch.h>

typedef struct {
    u64 pa;
    u64 size;
    u8 donor;
    u8 writable;
} MmioRange;

static const char* const DonorNames[] = {
    "vi2.autogen",
};
#define DonorCount 1

static const MmioRange Ranges[] = {
    /* vi2.autogen */
    {0x03810000ULL, 0x1000ULL, 0, 0},    /* fuse page, read only */
    {0x0c3e0000ULL, 0x1000ULL, 0, 1},
    {0x13800000ULL, 0xf0000ULL, 0, 1},
    {0x13e90000ULL, 0xb000ULL, 0, 1},
    {0x155c0000ULL, 0x10000ULL, 0, 1},
    {0x60000000ULL, 0x1c00000ULL, 0, 1},
};
#define RangeCount 6
