/* SPDX-License-Identifier: ISC
 * Homebrew client for the mmio plugins. Opens a plugin through HEN's session
 * (kaihenOpenHomebrewSession) and calls its MMIO service.
 */
#pragma once

#include <switch.h>
#include "mmio_protocol.h"

typedef struct {
    Service service;
} MmioSession;

/* Opens the plugin in /kaihen/plugins/<folder>/, e.g. "mmio-vi2". hen is
 * the session from kaihenOpenHomebrewSession. */
Result mmioOpen(Service* hen, const char* folder, MmioSession* out);

void mmioClose(MmioSession* session);

/* Number of ranges the plugin mapped. */
Result mmioInfo(MmioSession* session, u32* mapped);

/* Describes the range at index, in the plugin's table order. */
Result mmioList(MmioSession* session, u32 index, MmioListReply* out);

Result mmioRead32(MmioSession* session, u64 pa, u32* value);

Result mmioWrite32(MmioSession* session, u64 pa, u32 value);
