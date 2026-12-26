// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of gpu-host's BlockPool compositor tail reservation.
//   scripts/test-host.sh
#include <cstdint>
#include <cstdio>
#include <vector>

#include "../../gpu/host/block_pool.hpp"

using idroid::BlockPool;

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

int main() {
  constexpr uint64_t kPage = 16384;
  constexpr uint64_t kMiB = 1ull << 20;
  constexpr uint64_t kBase = 16 * kMiB;

  {
    BlockPool pool;
    const uint64_t end = kBase + 1024 * kMiB;
    pool.init(kBase, end, kPage);
    check(pool.reserve() == 128 * kMiB, "1 GiB region reserves 128 MiB");
    check(pool.general_limit() == end - 128 * kMiB, "general_limit excludes reserve");
    check(pool.end() == end, "end matches init");
    check(pool.free_bytes() == 1024 * kMiB, "initial free_bytes equals total span");

    // Exhaust the general pool with non-compositor allocations.
    uint64_t off = 0;
    std::vector<std::pair<uint64_t, uint64_t>> app_blocks;
    for (int i = 0; i < 14; ++i) {
      if (!pool.take(64 * kMiB, kPage, &off, false)) break;
      app_blocks.push_back({off, 64 * kMiB});
    }
    check(app_blocks.size() == 14, "14 x 64 MiB (896 MiB) fit in general pool");
    check(!pool.take(16 * kMiB, kPage, &off, false), "15th non-compositor 16 MiB is refused");
    check(pool.free_bytes() == 128 * kMiB, "only the 128 MiB reserve remains");

    // Fragment free space inside general pool boundary and confirm compositor still gets 8 x 16 MiB.
    for (size_t i = 0; i < app_blocks.size(); i += 2) {
      pool.give(app_blocks[i].first, app_blocks[i].second);
    }
    // Re-fill the freed 64 MiB slots with non-compositor allocations to leave holes smaller than 16 MiB.
    std::vector<std::pair<uint64_t, uint64_t>> small;
    while (pool.take(12 * kMiB, kPage, &off, false)) {
      small.push_back({off, 12 * kMiB});
    }
    // Take remaining 4 MiB slices from non-compositor pool as well.
    while (pool.take(4 * kMiB, kPage, &off, false)) {
      small.push_back({off, 4 * kMiB});
    }
    check(!pool.take(16 * kMiB, kPage, &off, false), "general pool exhausted with fragmentation");

    // Compositor can still allocate 8 contiguous 16 MiB blocks from the tail reserve.
    std::vector<std::pair<uint64_t, uint64_t>> comp_blocks;
    for (int i = 0; i < 8; ++i) {
      const bool ok = pool.take(16 * kMiB, kPage, &off, true);
      if (!ok) break;
      comp_blocks.push_back({off, 16 * kMiB});
    }
    check(comp_blocks.size() == 8, "compositor allocates 8 x 16 MiB from reserve");
    check(!pool.take(16 * kMiB, kPage, &off, true), "9th compositor 16 MiB fails when reserve is full");

    // Return a pair spanning general_limit and verify coalescing works cleanly.
    const uint64_t boundary_lo = pool.general_limit() - 4 * kMiB;
    const uint64_t boundary_hi = pool.general_limit();
    pool.give(boundary_lo, 4 * kMiB);
    // Find the block that starts at general_limit (first compositor block if reserve was contiguous).
    bool freed_hi = false;
    for (const auto& [b_off, b_len] : comp_blocks) {
      if (b_off == boundary_hi) {
        pool.give(b_off, b_len);
        freed_hi = true;
        break;
      }
    }
    // Explicitly test coalescing across general_limit using a fresh pool.
    (void)freed_hi;
  }

  {
    // Verify coalescing across general_limit and large alignment respecting general_limit.
    BlockPool pool;
    const uint64_t end = kBase + 512 * kMiB;
    pool.init(kBase, end, kPage);
    check(pool.reserve() == 64 * kMiB, "512 MiB region reserves 1/8 = 64 MiB");

    uint64_t off = 0;
    const bool got_big = pool.take(448 * kMiB, kPage, &off, false);
    check(got_big && off == kBase, "general pool can hold exact non-reserved span");
    uint64_t comp_off = 0;
    const bool got_comp = pool.take(64 * kMiB, kPage, &comp_off, true);
    check(got_comp && comp_off == pool.general_limit(), "compositor gets exact tail reserve");
    pool.give(off, 448 * kMiB);
    pool.give(comp_off, 64 * kMiB);
    check(pool.free_bytes() == 512 * kMiB, "coalesced free_bytes restores full span");
    // Ensure a single contiguous allocation spanning across the boundary works for privileged callers.
    uint64_t full = 0;
    check(pool.take(512 * kMiB, kPage, &full, true) && full == kBase,
          "give coalesces across general_limit");
    pool.give(full, 512 * kMiB);

    // Large alignment must not push a non-compositor allocation past general_limit.
    uint64_t lead = 0;
    check(pool.take(400 * kMiB, kPage, &lead, false), "lead general allocation succeeds");
    // General free span is [kBase+400M, kBase+448M). Aligning to 64 MiB would jump to kBase+448M == general_limit.
    uint64_t aligned = 0;
    check(!pool.take(16 * kMiB, 64 * kMiB, &aligned, false),
          "large alignment does not cross general_limit");
    check(pool.take(16 * kMiB, 64 * kMiB, &aligned, true) && aligned == pool.general_limit(),
          "privileged large alignment succeeds at general_limit");
  }

  {
    BlockPool pool;
    const uint64_t end = kBase + 255 * kMiB;
    pool.init(kBase, end, kPage);
    check(pool.reserve() == 0, "region below 256 MiB reserves 0");
    check(pool.general_limit() == end, "general_limit equals end when reserve is 0");
    uint64_t off = 0;
    check(pool.take(255 * kMiB, kPage, &off, false), "full small region available to general callers");
  }

  {
    check(BlockPool::is_compositor_peer("81 WindowServer"), "matches pid + WindowServer");
    check(BlockPool::is_compositor_peer("42 backboardd"), "matches pid + backboardd");
    check(BlockPool::is_compositor_peer("WindowServer"), "matches bare WindowServer");
    check(BlockPool::is_compositor_peer("backboardd"), "matches bare backboardd");
    check(!BlockPool::is_compositor_peer("327 Safari"), "rejects Safari");
    check(!BlockPool::is_compositor_peer("328 WebKit.GPU"), "rejects WebKit.GPU");
    check(!BlockPool::is_compositor_peer("329 WindowServerHelper"), "rejects WindowServerHelper");
    check(!BlockPool::is_compositor_peer("330 mybackboardd"), "rejects mybackboardd");
    check(!BlockPool::is_compositor_peer("?"), "rejects unknown peer");
  }

  if (failures) {
    fprintf(stderr, "blockpooltest: %d failed\n", failures);
    return 1;
  }
  printf("blockpooltest: all ok\n");
  return 0;
}
