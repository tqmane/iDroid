// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace idroid::trap {

// NetworkLink writes packed 20-byte IPv6 records to network-v6:
//   [0..15]  IPv6 address (network byte order)
//   [16]     prefix length (1..128)
//   [17..19] reserved (zero)
struct PublishedIpv6 {
  uint8_t addr[16]{};
  uint8_t mask[16]{};
  uint8_t prefix = 0;
};

inline void ipv6_prefix_mask(uint8_t prefix, uint8_t out[16]) {
  memset(out, 0, 16);
  const uint8_t clamped = prefix > 128 ? 128 : prefix;
  for (uint8_t i = 0; i < 16; ++i) {
    if (clamped >= (i + 1) * 8) {
      out[i] = 0xff;
    } else if (clamped > i * 8) {
      const uint8_t bits = static_cast<uint8_t>(clamped - i * 8);
      out[i] = static_cast<uint8_t>(0xffu << (8 - bits));
    }
  }
}

inline bool ipv6_is_usable_published(const uint8_t addr[16]) {
  in6_addr a6{};
  memcpy(&a6, addr, 16);
  if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6)) return false;
  if (addr[0] == 0xff) return false;  // multicast ff00::/8
  if (IN6_IS_ADDR_V4MAPPED(&a6)) return false;
  return true;
}

inline std::vector<PublishedIpv6> parse_published_ipv6(const uint8_t* data, size_t len) {
  constexpr size_t kRecordLen = 20;
  constexpr size_t kMaxRecords = 32;
  std::vector<PublishedIpv6> out;
  if (!data || len < kRecordLen) return out;
  const size_t count = len / kRecordLen;
  out.reserve(count < kMaxRecords ? count : kMaxRecords);
  for (size_t i = 0; i < count && out.size() < kMaxRecords; ++i) {
    const uint8_t* rec = data + i * kRecordLen;
    const uint8_t prefix = rec[16];
    if (prefix == 0 || prefix > 128) continue;
    if (!ipv6_is_usable_published(rec)) continue;
    bool dup = false;
    for (const auto& prev : out) {
      if (memcmp(prev.addr, rec, 16) == 0) {
        dup = true;
        break;
      }
    }
    if (dup) continue;
    PublishedIpv6 entry{};
    memcpy(entry.addr, rec, 16);
    entry.prefix = prefix;
    ipv6_prefix_mask(prefix, entry.mask);
    out.push_back(entry);
  }
  return out;
}

inline std::vector<PublishedIpv6> read_published_ipv6(const char* root_path) {
  if (!root_path || !root_path[0]) return {};
  char file[4096];
  int flen = snprintf(file, sizeof file, "%s/../network-v6", root_path);
  if (flen <= 0 || static_cast<size_t>(flen) >= sizeof file) return {};
  int fd = open(file, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  uint8_t buf[4096];
  size_t total = 0;
  while (total < sizeof buf) {
    ssize_t n = read(fd, buf + total, sizeof buf - total);
    if (n > 0) {
      total += static_cast<size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    break;
  }
  close(fd);
  return parse_published_ipv6(buf, total);
}

inline bool ipv6_matches_published_prefix(const uint8_t peer[16],
                                          const std::vector<PublishedIpv6>& addrs) {
  if (!peer) return false;
  for (const auto& entry : addrs) {
    if (entry.prefix < 16) continue;
    // Link-local addresses (fe80::/10) are handled directly by the caller.
    if (entry.addr[0] == 0xfe && (entry.addr[1] & 0xc0) == 0x80) continue;
    bool match = true;
    for (size_t i = 0; i < 16; ++i) {
      if ((peer[i] & entry.mask[i]) != (entry.addr[i] & entry.mask[i])) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

}  // namespace idroid::trap
