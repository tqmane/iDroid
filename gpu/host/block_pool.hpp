// SPDX-License-Identifier: GPL-3.0-or-later

// Region block allocator for gpu-host with a tail reserve kept for the display
// compositor (WindowServer / backboardd) and internal display queue rings so
// heavy client apps cannot exhaust the shared PCI BAR region and force a
// compositor abort / fast logout.
#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <string_view>

namespace idroid {

class BlockPool {
 public:
  static constexpr uint64_t kMinReservedRegion = 256ull << 20;
  static constexpr uint64_t kMaxReserveBytes = 128ull << 20;

  void init(uint64_t base, uint64_t end, uint64_t page_size) {
    free_.clear();
    end_ = end;
    reserve_ = 0;
    general_limit_ = end;
    if (end <= base) return;
    free_[base] = end - base;
    const uint64_t total = end - base;
    if (total >= kMinReservedRegion) {
      const uint64_t raw = std::min<uint64_t>(total / 8, kMaxReserveBytes);
      reserve_ = page_size ? (raw & ~(page_size - 1)) : raw;
      general_limit_ = end - reserve_;
    }
  }

  // Allocates `bytes` aligned to `align`. Non-privileged requests are bounded
  // by `general_limit_` so the tail reserve stays contiguous for compositors.
  bool take(uint64_t bytes, uint64_t align, uint64_t* offset, bool privileged) {
    if (bytes == 0 || align == 0 || (align & (align - 1)) != 0 || !offset) return false;
    const uint64_t limit = privileged ? end_ : general_limit_;
    for (auto it = free_.begin(); it != free_.end(); ++it) {
      if (it->first >= limit) break;
      const uint64_t lo = it->first;
      const uint64_t len = it->second;
      const uint64_t avail_end = std::min(lo + len, limit);
      const uint64_t at = (lo + align - 1) & ~(align - 1);
      if (at < lo || at >= avail_end || avail_end - at < bytes) continue;
      free_.erase(it);
      if (at > lo) free_[lo] = at - lo;
      if (lo + len > at + bytes) free_[at + bytes] = lo + len - (at + bytes);
      *offset = at;
      return true;
    }
    return false;
  }

  // Returns an already-zeroed block to the free list, coalescing adjacent runs.
  void give(uint64_t offset, uint64_t bytes) {
    if (bytes == 0) return;
    auto next = free_.lower_bound(offset);
    if (next != free_.end() && next->first == offset + bytes) {
      bytes += next->second;
      next = free_.erase(next);
    }
    if (next != free_.begin()) {
      auto prev = std::prev(next);
      if (prev->first + prev->second == offset) {
        prev->second += bytes;
        return;
      }
    }
    free_[offset] = bytes;
  }

  // Matches peer_name() output ("<pid> <comm>") or a bare comm name.
  static bool is_compositor_peer(std::string_view name) {
    const size_t sp = name.find(' ');
    const std::string_view comm = (sp == std::string_view::npos) ? name : name.substr(sp + 1);
    return comm == "WindowServer" || comm == "backboardd";
  }

  uint64_t general_limit() const { return general_limit_; }
  uint64_t end() const { return end_; }
  uint64_t reserve() const { return reserve_; }
  const std::map<uint64_t, uint64_t>& free_map() const { return free_; }
  uint64_t free_bytes() const {
    uint64_t sum = 0;
    for (const auto& [offset, len] : free_) {
      (void)offset;
      sum += len;
    }
    return sum;
  }

 private:
  uint64_t end_ = 0;
  uint64_t reserve_ = 0;
  uint64_t general_limit_ = 0;
  std::map<uint64_t, uint64_t> free_;  // region offset -> bytes, no two adjacent
};

}  // namespace idroid
