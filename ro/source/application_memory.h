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

// RO's commands for the running application's memory on ro:dmnt
// (KaihenRoMemoryCommand in libkaihen/include/kaihen/protocol.h): a cheat
// or mod program's view of the game, as Atmosphère's dmnt:cht gives one.
#pragma once

#include <switch/types.h>
#include "session.h"

/// Whether @p message is a GetApplicationProcess request (the only ro:dmnt
/// command that reads RO's ldr:ro client table and returns a borrowed process
/// handle). Does not modify @p message.
bool roIsGetApplicationProcessRequest(void* message);

/**
 * @brief Answers a KaihenRoMemoryCommand request on an ro:dmnt session and
 *        closes the handles that it copied.
 * @param clients RO's ldr:ro client contexts, where GetApplicationProcess
 *        finds the application's process handle.
 * @return false, with the message untouched, for any other command.
 */
bool roServeApplicationMemory(void* message, const RoSession* clients, u32 num_clients);
