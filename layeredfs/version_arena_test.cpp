// SPDX-License-Identifier: ISC
// Copyright 2026 OunceHEN contributors
#include "version_arena.hpp"

#include <cassert>
#include <cstdint>
#include <vector>

int main() {
    constexpr std::uint64_t Base = 0x10000000ull;
    constexpr std::uint64_t ArenaSize = 0x5d0000ull; // ~5.8 MiB like FS version region

    LayeredFs::VersionArena arena;
    assert(!arena.initialized());
    assert(!arena.reset(0, ArenaSize));
    assert(!arena.reset(Base + 1, ArenaSize));
    assert(!arena.reset(Base, 0));
    assert(!arena.reset(Base, ArenaSize + 1));
    assert(!arena.reset(UINT64_MAX - 0xfff, 0x2000));

    assert(arena.reset(Base, ArenaSize));
    assert(arena.initialized());
    assert(arena.base() == Base);
    assert(arena.capacity() == ArenaSize);
    assert(arena.freeBytes() == ArenaSize);
    assert(arena.largestFreeExtent() == ArenaSize);
    assert(arena.freeExtentCount() == 1);

    // Low allocations grow from base; high allocations grow down from base + size.
    std::uint64_t low1 = 0, low1_sz = 0;
    std::uint64_t high1 = 0, high1_sz = 0;
    assert(arena.allocateLow(123, 0, &low1, &low1_sz));
    assert(low1 == Base && low1_sz == 0x1000);
    assert(arena.allocateHigh(512, 0, &high1, &high1_sz));
    assert(high1 == Base + ArenaSize - 0x1000 && high1_sz == 0x1000);
    assert(arena.freeExtentCount() == 1);
    assert(arena.freeBytes() == ArenaSize - 0x2000);

    // Reserve enforcement: refuse allocateLow / allocateHigh if it would breach
    // min_free_after.
    std::uint64_t tmp = 0, tmp_sz = 0;
    assert(!arena.allocateLow(0x1000, ArenaSize - 0x2000, &tmp, &tmp_sz));
    assert(!arena.allocateHigh(0x1000, ArenaSize - 0x2000, &tmp, &tmp_sz));
    assert(arena.allocateLow(0x1000, ArenaSize - 0x3000, &tmp, &tmp_sz));
    assert(tmp == Base + 0x1000 && tmp_sz == 0x1000);

    // Invalid frees must be rejected cleanly without corrupting state.
    const std::uint64_t saved_free = arena.freeBytes();
    assert(!arena.free(Base - 0x1000, 0x1000));
    assert(!arena.free(Base + ArenaSize, 0x1000));
    assert(!arena.free(Base, 0));
    assert(!arena.free(Base + 0x800, 0x1000));
    assert(!arena.free(Base, 0x800));
    assert(!arena.free(Base + 0x2000, 0x1000)); // already free!
    assert(!arena.free(low1, 0x3000));          // overlaps free region!
    assert(arena.freeBytes() == saved_free);

    // Coalescing: allocate 3 adjacent low blocks, free middle -> 2 extents,
    // free left -> merges left, free right -> merges both sides back to 1.
    std::uint64_t a = 0, asz = 0, b = 0, bsz = 0, c = 0, csz = 0;
    assert(arena.allocateLow(0x4000, 0, &a, &asz));
    assert(arena.allocateLow(0x8000, 0, &b, &bsz));
    assert(arena.allocateLow(0x4000, 0, &c, &csz));
    assert(arena.free(b, bsz));
    assert(!arena.free(b, bsz)); // double-free rejected
    assert(arena.freeExtentCount() == 2);
    assert(arena.free(a, asz));
    assert(arena.freeExtentCount() == 2);
    assert(arena.free(c, csz));
    assert(arena.freeExtentCount() == 1);

    // Free remaining initial allocations and verify full coalescing.
    assert(arena.free(tmp, tmp_sz));
    assert(arena.free(low1, low1_sz));
    assert(arena.free(high1, high1_sz));
    assert(arena.freeExtentCount() == 1);
    assert(arena.freeBytes() == ArenaSize);
    assert(arena.largestFreeExtent() == ArenaSize);

    // Simulate long-running session: 4 persistent applet views + 4 KiB overlay
    // tables on the low end, and 250 transient game snapshots on the high end
    // with mid-game live applet reloads.
    struct Alloc { std::uint64_t addr; std::uint64_t sz; };
    std::vector<Alloc> applets(4);
    for (std::size_t i = 0; i < applets.size(); i++) {
        assert(arena.allocateLow(0x6000 + i * 0x2000, 0x200000,
                                 &applets[i].addr, &applets[i].sz));
    }
    Alloc active_table = {};
    assert(arena.allocateLow(0x400, 0, &active_table.addr, &active_table.sz));

    for (unsigned round = 0; round < 250; round++) {
        // Launch a modded game (large transient snapshot at the high end + new
        // 4 KiB overlay table at the low end).
        Alloc game = {};
        assert(arena.allocateHigh(0x40000 + (round % 5) * 0x10000, 0x2000,
                                  &game.addr, &game.sz));
        Alloc tbl_game = {};
        assert(arena.allocateLow(0x400, 0, &tbl_game.addr, &tbl_game.sz));
        // Old table retired while game runs, reclaimed once quiescent.
        assert(arena.free(active_table.addr, active_table.sz));
        active_table = tbl_game;

        // Live-reload one applet while the game is still running!
        const std::size_t idx = round % applets.size();
        Alloc next_applet = {};
        assert(arena.allocateLow(0x5000 + ((round + idx) % 4) * 0x3000,
                                 0x100000, &next_applet.addr, &next_applet.sz));
        Alloc tbl_reload = {};
        assert(arena.allocateLow(0x400, 0, &tbl_reload.addr, &tbl_reload.sz));
        // Game still pins active_table until exit; old applet is reclaimed now!
        assert(arena.free(applets[idx].addr, applets[idx].sz));
        applets[idx] = next_applet;
        const Alloc pinned_game_table = active_table;
        active_table = tbl_reload;

        // Game exits -> publish table without game -> reclaim game + pinned table.
        Alloc tbl_after = {};
        assert(arena.allocateLow(0x400, 0, &tbl_after.addr, &tbl_after.sz));
        assert(arena.free(active_table.addr, active_table.sz));
        assert(arena.free(pinned_game_table.addr, pinned_game_table.sz));
        assert(arena.free(game.addr, game.sz));
        active_table = tbl_after;
    }

    // Even after 250 game launches + 250 live applet reloads, total used bytes
    // must equal ONLY the 4 live applets + 1 active overlay table!
    std::uint64_t expected_used = active_table.sz;
    for (const Alloc& a_live : applets) expected_used += a_live.sz;
    assert(arena.freeBytes() == ArenaSize - expected_used);
    // Separating transient game snapshots (high end) from persistent applets +
    // overlay tables (low end) must leave nearly the entire free space in one
    // contiguous span.
    assert(arena.largestFreeExtent() >= ArenaSize - expected_used - 0x40000);

    // Unmount everything -> 100% coalesced back to 1 extent!
    for (const Alloc& a_live : applets) {
        assert(arena.free(a_live.addr, a_live.sz));
    }
    assert(arena.free(active_table.addr, active_table.sz));
    assert(arena.freeExtentCount() == 1);
    assert(arena.freeBytes() == ArenaSize);
    assert(arena.largestFreeExtent() == ArenaSize);
    return 0;
}
