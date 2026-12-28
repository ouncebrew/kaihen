// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "fs_plan.hpp"

#include "plans/fs-exfat.h"
#include "plans/fs-nonexfat.h"
#include "tail_image.hpp"

namespace LayeredFs {
namespace {

/// The installers place the spans in this order (install_hooks.cpp,
/// tail_image.cpp): the mapped gateways directly precede the tail resident,
/// which ends where the open gateways begin, and the last open continuation
/// ends the text. RO makes only the text's last page readable for staging,
/// so the first span, the CodeFS gateways, must start in that page.
constexpr u32 word(const u8* bytes) {
    return u32(bytes[0]) | (u32(bytes[1]) << 8) | (u32(bytes[2]) << 16) |
        (u32(bytes[3]) << 24);
}

/// Whether the word is a B from one text offset to another.
constexpr bool branches(const u8* bytes, u64 from, u64 to) {
    return word(bytes) == (0x14000000u | (u32((to - from) >> 2) & 0x3ffffffu));
}

/// A free 16 bytes: a CodeFS continuation is 16 bytes in a 32-byte slot.
constexpr bool isSpareSpan(const FsPlan& plan, u64 span) {
    for (const FsContinuationHook& hook : plan.codefs_hooks) {
        if (span == hook.continuation + sizeof(hook.continuationImage))
            return true;
    }
    return false;
}

/// The handoff hook's spans are free, and its code reaches them: the entry
/// branch, the gateway's literal load and the continuation's branch back.
constexpr bool hasHandoffLayout(const FsPlan& plan) {
    const FsContinuationHook& hook = plan.handoff_hook.hook;
    if (!hook.target) return true;
    const u64 tail = plan.handoff_hook.gatewayTail();
    const bool placed = plan.handoff_hook.gateway_tail ?
        isSpareSpan(plan, hook.gateway) && isSpareSpan(plan, tail) &&
            isSpareSpan(plan, hook.continuation) && hook.gateway != tail &&
            hook.gateway != hook.continuation && tail != hook.continuation :
        hook.gateway + sizeof(hook.gatewayImage) == hook.continuation &&
            hook.continuation + sizeof(hook.continuationImage) <=
                plan.codefs_hooks[0].gateway;
    // LDR X16, <the address, first in the second span>
    const u32 load = 0x58000010u |
        (u32((tail - (hook.gateway + 4)) >> 2) << 5);
    return placed && hook.gateway >= plan.text_size - 0x1000 &&
        hook.gatewayTargetOffset == 16 &&
        word(hook.gatewayImage + 4) == load &&
        branches(hook.entryPatch, hook.target, hook.gateway) &&
        branches(hook.continuationImage + 8, hook.continuation + 8,
                 hook.target + 4);
}

constexpr bool hasTailLayout(const FsPlan& plan) {
    const FsTailLayout& tail = plan.tail;
    const FsContinuationHook& last_open = plan.open_hooks[FsOpenHookCount - 1];
    return hasHandoffLayout(plan) &&
           tail.end == plan.text_size &&
           plan.codefs_hooks[0].gateway >= plan.text_size - 0x1000 &&
           tail.mapped_gateways[1] + 32 == tail.resident_start &&
           tail.end - tail.resident_start == TailImageSize &&
           tail.open_start == tail.end - TailOpenGatewaySize &&
           plan.open_hooks[0].gateway == tail.open_start &&
           last_open.continuation + 32 == tail.end;
}

constexpr u32 leWord(const u8* bytes) {
    return u32(bytes[0]) | u32(bytes[1]) << 8 | u32(bytes[2]) << 16 |
           u32(bytes[3]) << 24;
}

/// Where an unconditional B at `from` lands, or zero when the word is not a
/// B. imm26 is a signed count of instructions.
constexpr u64 branchTarget(u64 from, u32 word) {
    if ((word >> 26) != 0x05) return 0;
    const s64 offset = s64(s32(word << 6) >> 6) * 4;
    return from + u64(offset);
}

/// The hook's hand-written branches, against the addresses they are
/// built from. A wrong entry branch would send FS somewhere other than its
/// gateway, and a wrong return branch would never come back; neither is
/// caught by the displaced word that RO verifies before patching.
constexpr bool hasRegisterProgramBranches(const FsPlan& plan) {
    const FsRegisterHook& signature_hook = plan.register_program_hook;
    const FsContinuationHook& hook = signature_hook.hook;
    // An image whose RegisterProgram is unknown carries no signature_hook
    // at all.
    if (!hook.target)
        return !hook.gateway && !hook.continuation &&
               !signature_hook.signature_size;
    if (signature_hook.signature_size > sizeof(signature_hook.signature) ||
        signature_hook.patch_offset + sizeof(hook.original) >
            signature_hook.signature_size)
        return false;
    // The signature must agree with the word the hook displaces.
    for (size_t index = 0; index < sizeof(hook.original); index++) {
        if (signature_hook.signature[signature_hook.patch_offset + index] !=
            hook.original[index])
            return false;
    }
    if (branchTarget(hook.target, leWord(hook.entryPatch)) != hook.gateway)
        return false;
    // The continuation is BTI JC, the displaced word, then the way back to
    // the instruction after the hook.
    if (leWord(hook.continuationImage) != 0xd50324df)
        return false;
    for (size_t index = 0; index < sizeof(hook.original); index++) {
        if (hook.continuationImage[4 + index] != hook.original[index])
            return false;
    }
    if (branchTarget(hook.continuation + 8,
                     leWord(hook.continuationImage + 8)) != hook.target + 4)
        return false;
    return hook.gatewayTargetOffset + 8 <= sizeof(hook.gatewayImage);
}

/// That the signature_hook's gateway and continuation sit in free text,
/// sharing no byte with another hook's spans or with the tail resident.
constexpr bool registerProgramSpansAreFree(const FsPlan& plan) {
    const FsContinuationHook& hook = plan.register_program_hook.hook;
    if (!hook.target) return true;
    struct Span { u64 start; u64 size; };
    const Span mine[] = {{hook.gateway, 32}, {hook.continuation, 16}};
    const auto hits = [&](u64 start, u64 size) {
        for (const Span& span : mine) {
            if (span.start < start + size && start < span.start + span.size)
                return true;
        }
        return false;
    };
    for (const FsRomFsHook& hook : plan.romfs_hooks) {
        if (hits(hook.gateway, 32) || hits(hook.trampoline, 16)) return false;
    }
    for (const FsContinuationHook& hook : plan.codefs_hooks) {
        if (hits(hook.gateway, 32) || hits(hook.continuation, 16))
            return false;
    }
    for (const FsContinuationHook& hook : plan.open_hooks) {
        if (hits(hook.gateway, 32) || hits(hook.continuation, 16))
            return false;
    }
    if (hits(plan.callable_original_read.entry, 16) ||
        hits(plan.callable_original_size.entry, 16))
        return false;
    const FsTailLayout& tail = plan.tail;
    return !hits(tail.mapped_gateways[0], 32) &&
           !hits(tail.mapped_gateways[1], 32) &&
           !hits(tail.resident_start, tail.end - tail.resident_start) &&
           // And inside the text, below the staged spans it must not touch.
           hook.gateway >= plan.text_size - 0x1000 &&
           hook.continuation + 16 <= tail.resident_start;
}

static_assert(hasRegisterProgramBranches(FsPlans::Exfat));
static_assert(hasRegisterProgramBranches(FsPlans::NonExfat));
static_assert(registerProgramSpansAreFree(FsPlans::Exfat));
static_assert(registerProgramSpansAreFree(FsPlans::NonExfat));

static_assert(hasTailLayout(FsPlans::Exfat));
static_assert(hasTailLayout(FsPlans::NonExfat));
static_assert(FsPlans::Exfat.text_size != FsPlans::NonExfat.text_size,
              "findFsPlan tells the images apart by their text size");

constexpr const FsPlan* KnownPlans[] = {&FsPlans::Exfat, &FsPlans::NonExfat};

} // namespace

const FsPlan* findFsPlan(u64 text_size) {
    for (const FsPlan* plan : KnownPlans) {
        if (plan->text_size == text_size) return plan;
    }
    return nullptr;
}

} // namespace LayeredFs
