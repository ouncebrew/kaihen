// SPDX-License-Identifier: ISC
// Reads the speedo and IDDQ fuse words through the mmio-vi2 plugin and
// prints each one on screen. Press + to exit.
#include <stdarg.h>
#include <stdio.h>
#include <switch.h>
#include <kaihen.h>
#include "mmio.h"

#define PluginFolder "mmio-vi2"

typedef struct {
    u64 pa;
    const char* name;
} Word;

static const Word Words[] = {
    {0x03810114ULL, "CpuSpeedo0"},
    {0x03810134ULL, "SocSpeedo0"},
    {0x03810140ULL, "SocIddq"},
    {0x03810478ULL, "CpuIddq"},
    {0x03810228ULL, "GpuCandidate"},
};

// Prints to the screen, then redraws it.
static void say(const char* fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    consoleUpdate(NULL);
}

// Keeps the results on screen until the user presses +.
static void waitForPlus(void)
{
    PadState pad;

    padInitializeDefault(&pad);
    say("\nPress + to exit.\n");
    while (appletMainLoop()) {
        padUpdate(&pad);
        if (padGetButtonsDown(&pad) & HidNpadButton_Plus)
            break;
        consoleUpdate(NULL);
    }
}

// Reads every word and reports each one. Returns the number of failed reads.
static int readWords(MmioSession* mm)
{
    int failures = 0;

    for (u32 i = 0; i < sizeof(Words) / sizeof(Words[0]); i++) {
        u32 value = 0;
        const Result rc = mmioRead32(mm, Words[i].pa, &value);

        if (R_SUCCEEDED(rc)) {
            say("%08lx: %08x (%u) %s\n",
                (unsigned long)Words[i].pa, value, value, Words[i].name);
        } else {
            say("%08lx: read failed rc=%08x %s\n",
                (unsigned long)Words[i].pa, rc, Words[i].name);
            failures++;
        }
    }
    return failures;
}

// Runs the whole test. Returns the exit status.
static int runTest(void)
{
    Service ro;
    Service hen;
    MmioSession mm;
    Result rc;
    int failures;

    rc = kaihenGetRoSession(&ro);
    if (R_SUCCEEDED(rc))
        rc = kaihenOpenHomebrewSession(&ro, &hen);
    if (R_FAILED(rc)) {
        say("hen session failed rc=%08x\n", rc);
        return 1;
    }

    rc = mmioOpen(&hen, PluginFolder, &mm);
    if (R_FAILED(rc)) {
        say("open %s failed rc=%08x\n", PluginFolder, rc);
        serviceClose(&hen);
        return 1;
    }

    failures = readWords(&mm);

    mmioClose(&mm);
    serviceClose(&hen);
    say("\ndone, failures=%d\n", failures);
    return failures ? 1 : 0;
}

int main(void)
{
    int status;

    consoleInit(NULL);
    status = runTest();
    waitForPlus();
    consoleExit(NULL);
    return status;
}
