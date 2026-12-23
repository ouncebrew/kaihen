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

// The frame rate's block that the attach module publishes for Status Monitor,
// at the start of its read-write data (attach.ld). Status Monitor reads it
// through ro:dmnt.
#pragma once
#include <switch/types.h>

#define KAIHEN_FPS_MAGIC   0x3130305350464B48ull   /* "HKFPS001" */
#define KAIHEN_FPS_VERSION 2u
#define KAIHEN_FPS_TICKS   10

/// status bits
#define KAIHEN_FPS_LINKED     0x1u   ///< links to nvnBootstrapLoader were pointed here
#define KAIHEN_FPS_ASKED      0x2u   ///< the game asked for NVN through them
#define KAIHEN_FPS_PRESENTING 0x4u   ///< a picture was shown through a watched present
#define KAIHEN_FPS_NO_LOADER  0x8u   ///< no module defines nvnBootstrapLoader: nothing changed
#define KAIHEN_FPS_VARIABLE   0x10u  ///< an SDK function-pointer variable now points at the watcher
#define KAIHEN_FPS_WINDOW     0x20u  ///< links to the SDK's window present (nn::gs / nn::vi) point at the watcher

/// Read by Status Monitor (keep the layout: version 2).
typedef struct {
    u64 magic;                       ///< KAIHEN_FPS_MAGIC
    u32 version;                     ///< KAIHEN_FPS_VERSION
    u32 status;                      ///< KAIHEN_FPS_* bits
    u32 seq;                         ///< odd while being written
    u32 modules;                     ///< the game's modules read
    u32 links;                       ///< links pointed at the watcher
    u32 fps;                         ///< pictures shown in the last whole second
    u64 frames;                      ///< pictures shown since the start
    u64 last_tick;                   ///< system tick of the last one
    u32 ticks[KAIHEN_FPS_TICKS];     ///< the last ten frame times, system ticks (a ring)
    u32 ticks_pos;                   ///< the next slot of ticks
    u32 windows;                     ///< windows seen presenting (at most 4 tracked)
    u32 window_fps[4];               ///< each one's pictures in the last whole second (fps: the most)
    u32 reserved;                    ///< 0
} KaihenFps;

_Static_assert(__builtin_offsetof(KaihenFps, reserved) == 0x70, "KaihenFps version 2");

/// Points the game's links to the SDK's window present at the frame counter, else the fallbacks (fps.c).
void kaihenFpsInit(void);
