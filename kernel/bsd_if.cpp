// SPDX-License-Identifier: GPL-3.0-or-later

// Interface and routing queries for configd and getifaddrs. Layouts and numbers are
// Darwin arm64's, from XNU bsd/net/{if,if_var,if_mib,if_media,if_dl,route}.h and
// bsd/sys/sockio.h. The single Ethernet interface has the index NECP reports.
#include <arpa/inet.h>
#include <cerrno>
#include <ifaddrs.h>
#include <linux/futex.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <vector>

#include "darwin.h"
#include "device_id.h"
#include "path.h"
#include "network_route.h"
#include "network_v6.h"
#include "proc.h"
#include "trap.h"
#include "utun.h"
#include "wifi.h"

namespace idroid {
extern char g_exe_path[1024] __attribute__((weak));
void logf(const char* fmt, ...) __attribute__((weak, format(printf, 1, 2)));
namespace shm {
void* alloc(size_t size) __attribute__((weak));
}
}  // namespace idroid

namespace idroid::trap {
bool net_utun_socket_info(int fd, uint32_t* ifindex, sockaddr_in6* local, sockaddr_in6* peer)
    __attribute__((weak));
void put_sdl(uint8_t* dst, uint16_t index);
void net_neighbors_init();
void net_note_peer(const sockaddr_storage& ss, uint32_t guest_ifindex = 0);
namespace {
namespace d = idroid::darwin;

constexpr size_t kMaxNeighbors = 64;
constexpr int64_t kNeighborTtlSec = 300;
constexpr int32_t kLlinfoFlags = 0x1 | 0x4 | 0x40 | 0x400 | 0x20000;  // UP|HOST|DONE|LLINFO|WASCLONED

// Darwin arm64 extended routing message header and reachability info (XNU bsd/net/route.h).
struct RtReachInfo {
  uint32_t ri_refcnt;
  uint32_t ri_probes;
  uint64_t ri_snd_expire;
  uint64_t ri_rcv_expire;
  int32_t ri_rssi;
  int32_t ri_lqm;
  int32_t ri_npm;
};
static_assert(sizeof(RtReachInfo) == 40);

struct RtMsghdrExt {
  uint16_t rtm_msglen;
  uint8_t rtm_version;
  uint8_t rtm_type;
  uint32_t rtm_index;
  uint32_t rtm_flags;
  uint32_t rtm_reserved;
  uint32_t rtm_addrs;
  int32_t rtm_pid;
  int32_t rtm_seq;
  int32_t rtm_errno;
  uint32_t rtm_use;
  uint32_t rtm_inits;
  uint32_t rtm_rmx[14];
  RtReachInfo rtm_ri;
};
static_assert(sizeof(RtMsghdrExt) == 136);
static_assert(offsetof(RtMsghdrExt, rtm_addrs) == 16);
static_assert(offsetof(RtMsghdrExt, rtm_rmx) == 40);
static_assert(offsetof(RtMsghdrExt, rtm_ri) == 96);

struct NeighborEntry {
  uint8_t family;
  uint32_t ifindex;
  uint8_t addr[16];
  uint8_t mac[6];
  int64_t last_seen_s;
};

struct NeighborTable {
  std::atomic<uint32_t> lock{0};
  NeighborEntry entries[kMaxNeighbors]{};
};

NeighborTable* g_neighbors = nullptr;

NeighborTable* neighbor_table() {
  if (g_neighbors) return g_neighbors;
  static NeighborTable local{};
  return &local;
}

struct NeighborLock {
  explicit NeighborLock(NeighborTable* t) : t_(t) {
    for (int spin = 0; spin < 64; ++spin) {
      uint32_t expected = 0;
      if (t_->lock.compare_exchange_weak(expected, 1, std::memory_order_acquire)) return;
#if defined(__aarch64__)
      asm volatile("yield");
#elif defined(__x86_64__)
      asm volatile("pause");
#endif
    }
    int attempts = 0;
    while (true) {
      uint32_t expected = 0;
      if (t_->lock.compare_exchange_strong(expected, 2, std::memory_order_acquire)) return;
      if (expected == 1) {
        if (!t_->lock.compare_exchange_strong(expected, 2, std::memory_order_acquire)) continue;
      }
      timespec ts{0, 10'000'000L};
      syscall(SYS_futex, &t_->lock, FUTEX_WAIT, 2, &ts, nullptr, 0);
      if (++attempts >= 100) {
        t_->lock.store(2, std::memory_order_release);
        return;
      }
    }
  }
  ~NeighborLock() {
    if (t_->lock.exchange(0, std::memory_order_release) == 2) {
      syscall(SYS_futex, &t_->lock, FUTEX_WAKE, 1, nullptr, nullptr, 0);
    }
  }
  NeighborLock(const NeighborLock&) = delete;
  NeighborLock& operator=(const NeighborLock&) = delete;
  NeighborTable* t_;
};

int64_t monotonic_sec() {
  timespec now{};
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
  return static_cast<int64_t>(now.tv_sec);
}

bool is_remote_pairing_proc() {
  const char* exe = reinterpret_cast<uintptr_t>(idroid::g_exe_path) ? idroid::g_exe_path : nullptr;
  return exe && strstr(exe, "remotepairingd") != nullptr;
}

void put_sdl_lladdr(uint8_t* dst, uint16_t index, const uint8_t mac[6]) {
  memset(dst, 0, 20);
  dst[0] = 20;
  dst[1] = 18;  // AF_LINK
  memcpy(dst + 2, &index, 2);
  dst[4] = 6;   // IFT_ETHER
  dst[5] = 3;   // sdl_nlen ("en0")
  dst[6] = 6;   // sdl_alen
  memcpy(dst + 8, "en0", 3);
  memcpy(dst + 11, mac, 6);
}

void synth_neighbor_mac(uint8_t family, const uint8_t addr[16], uint8_t mac[6]) {
  uint32_t h = 2166136261u;
  auto mix = [&](uint8_t b) { h ^= b; h *= 16777619u; };
  mix(family);
  for (size_t i = 0; i < 16; ++i) mix(addr[i]);
  mac[0] = 0x02;
  mac[1] = 0x69;
  mac[2] = static_cast<uint8_t>(h >> 24);
  mac[3] = static_cast<uint8_t>(h >> 16);
  mac[4] = static_cast<uint8_t>(h >> 8);
  mac[5] = static_cast<uint8_t>(h);
}

bool lookup_neighbor(uint8_t family, const uint8_t addr[16], NeighborEntry* out, int64_t* rem_ttl) {
  const int64_t now = monotonic_sec();
  NeighborTable* t = neighbor_table();
  NeighborLock hold(t);
  for (const auto& e : t->entries) {
    if (e.family != family || now - e.last_seen_s > kNeighborTtlSec) continue;
    if (memcmp(e.addr, addr, 16) != 0) continue;
    if (out) *out = e;
    if (rem_ttl) *rem_ttl = std::max<int64_t>(1, kNeighborTtlSec - (now - e.last_seen_s));
    return true;
  }
  return false;
}

struct NetIfInfo {
  uint32_t addr = 0, mask = 0, gateway = 0;  // network byte order
  bool has_default = false;
  bool has_ipv6 = false;
};

int en0_flags(const NetIfInfo& info) {
  bool up = info.addr != 0;
  if (!up && wifi::enabled()) up = wifi::powered();
  return up ? 0x8863 : 0x8822;
}

int64_t netlink_monotonic_us() {
  timespec now{};
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
  return static_cast<int64_t>(now.tv_sec) * 1'000'000LL + now.tv_nsec / 1'000LL;
}

bool netlink_set_remaining_timeout(int fd, int opt, int64_t deadline) {
  const int64_t now = netlink_monotonic_us();
  if (now < 0 || now >= deadline) {
    errno = EAGAIN;
    return false;
  }
  const int64_t left = deadline - now;
  const timeval tv{
      static_cast<time_t>(left / 1'000'000LL),
      static_cast<suseconds_t>(left % 1'000'000LL),
  };
  return setsockopt(fd, SOL_SOCKET, opt, &tv, sizeof tv) == 0;
}

// Without a panel (shell and local targets), ask Linux for this route's gateway. A
// direct route, e.g. a cellular or CLAT link, need not have a gateway. Never guess one.
uint32_t gateway_to(uint32_t dest, uint32_t src) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) return 0;
  struct Request {
    nlmsghdr hdr;
    rtmsg rt;
    struct { rtattr attr; uint32_t addr; } dst, from;
  } req{};
  req.hdr.nlmsg_len = sizeof req;
  req.hdr.nlmsg_type = RTM_GETROUTE;
  req.hdr.nlmsg_flags = NLM_F_REQUEST;
  req.rt.rtm_family = AF_INET;
  req.rt.rtm_src_len = req.rt.rtm_dst_len = 32;
  req.dst = {{sizeof req.dst, RTA_DST}, dest};
  req.from = {{sizeof req.from, RTA_SRC}, src};
  sockaddr_nl kernel{};
  kernel.nl_family = AF_NETLINK;
  constexpr int64_t kBudgetUs = 50'000LL;
  const int64_t start = netlink_monotonic_us();
  alignas(nlmsghdr) uint8_t buf[4096];
  ssize_t n = -1;
  if (start >= 0) {
    const int64_t deadline = start + kBudgetUs;
    bool sent = false;
    while (netlink_set_remaining_timeout(fd, SO_SNDTIMEO, deadline)) {
      ssize_t w = sendto(fd, &req, sizeof req, 0, reinterpret_cast<sockaddr*>(&kernel), sizeof kernel);
      if (w < 0 && errno == EINTR) continue;
      sent = w == static_cast<ssize_t>(sizeof req);
      break;
    }
    if (sent) {
      while (netlink_set_remaining_timeout(fd, SO_RCVTIMEO, deadline)) {
        n = recv(fd, buf, sizeof buf, 0);
        if (n < 0 && errno == EINTR) continue;
        break;
      }
    }
  }
  close(fd);
  auto* h = reinterpret_cast<nlmsghdr*>(buf);
  if (n < static_cast<ssize_t>(NLMSG_LENGTH(sizeof(rtmsg))) || h->nlmsg_type != RTM_NEWROUTE ||
      h->nlmsg_len > n || h->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) return 0;
  if (reinterpret_cast<rtmsg*>(NLMSG_DATA(h))->rtm_type != RTN_UNICAST) return 0;
  int len = static_cast<int>(RTM_PAYLOAD(h));
  for (auto* a = RTM_RTA(NLMSG_DATA(h)); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
    if (a->rta_type == RTA_GATEWAY && RTA_PAYLOAD(a) == 4) {
      uint32_t gw;
      memcpy(&gw, RTA_DATA(a), sizeof gw);
      return gw;
    }
  }
  return 0;
}

// The same effective route as Network.framework's NECP path, including CLAT
// and VPNs. The UDP connect sends no packet.
uint32_t ipv4_source(uint32_t destination) {
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  sockaddr_in dest{}, src{};
  dest.sin_family = AF_INET;
  dest.sin_port = htons(80);
  dest.sin_addr.s_addr = destination;
  socklen_t len = sizeof src;
  bool ok = !connect(fd, reinterpret_cast<sockaddr*>(&dest), sizeof dest) &&
            !getsockname(fd, reinterpret_cast<sockaddr*>(&src), &len);
  close(fd);
  return ok ? src.sin_addr.s_addr : 0;
}

bool ipv6_routed() {
  int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  sockaddr_in6 dest{}, src{};
  dest.sin6_family = AF_INET6;
  dest.sin6_port = htons(80);
  if (inet_pton(AF_INET6, "2001:4860:4860::8888", &dest.sin6_addr) != 1) {
    close(fd);
    return false;
  }
  socklen_t len = sizeof src;
  bool ok = !connect(fd, reinterpret_cast<sockaddr*>(&dest), sizeof dest) &&
            !getsockname(fd, reinterpret_cast<sockaddr*>(&src), &len);
  close(fd);
  if (!ok || src.sin6_family != AF_INET6) return false;
  const in6_addr& a6 = src.sin6_addr;
  return !IN6_IS_ADDR_UNSPECIFIED(&a6) && !IN6_IS_ADDR_LOOPBACK(&a6) &&
         !IN6_IS_ADDR_LINKLOCAL(&a6) && !IN6_IS_ADDR_V4MAPPED(&a6);
}

NetIfInfo net_if_info() {
  const auto route = network_route();
  if (!route.addr || route.published)
    return {route.addr, route.mask, route.gateway, (route.flags & 1) != 0, route.has_ipv6};
  NetIfInfo info{route.addr};
  info.has_ipv6 = route.has_ipv6;
  const uint32_t dest = htonl(0xc0000201);

  // A stacked CLAT link can supply IPv4 while LinkProperties lists only
  // the parent IPv6 link. Match the actual source on Linux in that case
  // and during handover. Never borrow a different interface's prefix.
  bool found = false;
  ifaddrs* list = nullptr;
  if (!getifaddrs(&list)) {
    for (auto* i = list; i; i = i->ifa_next) {
      if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask ||
          reinterpret_cast<sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr != info.addr) continue;
      found = true;
      info.mask = reinterpret_cast<sockaddr_in*>(i->ifa_netmask)->sin_addr.s_addr;
      break;
    }
    freeifaddrs(list);
  }
  if (!found) return {};
  // route.addr came from ipv4_source(192.0.2.1), so Linux already routes Internet
  // traffic on this interface even when Android SELinux or netd fwmark policy
  // routing prevents RTM_GETROUTE from returning a route.
  info.has_default = true;
  info.gateway = gateway_to(dest, info.addr);
  return info;
}

Sys read_blob(const void* data, uint64_t len, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint64_t cap = 0;
  if (oldp && !copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  if (oldp && cap < len) return Sys::fail(d::ENOMEM_);
  if (oldp && len && !copy_out(oldp, data, len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

void put_sin(uint8_t* dst, uint32_t ip) {
  memset(dst, 0, 16);
  dst[0] = 16;
  dst[1] = 2;  // Darwin AF_INET
  memcpy(dst + 4, &ip, 4);
}

constexpr uint16_t kEn0Index = 4;

struct In6Addr {
  uint8_t addr[16], mask[16];
};

// The IPv6 addresses of the host interface behind en0. When Android SELinux
// blocks AF_NETLINK getifaddrs() inside the app sandbox, fall back to the
// records NetworkLink publishes to network-v6.
std::vector<In6Addr> en0_ipv6() {
  std::vector<In6Addr> found;
  const uint32_t host = net_guest_ifindex_to_host(kEn0Index);
  char name[IF_NAMESIZE];
  if (host > 1 && if_indextoname(host, name)) {
    ifaddrs* list = nullptr;
    if (!getifaddrs(&list)) {
      for (auto* i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET6 || !i->ifa_netmask || strcmp(i->ifa_name, name))
          continue;
        In6Addr a;
        memcpy(a.addr, &reinterpret_cast<sockaddr_in6*>(i->ifa_addr)->sin6_addr, 16);
        memcpy(a.mask, &reinterpret_cast<sockaddr_in6*>(i->ifa_netmask)->sin6_addr, 16);
        found.push_back(a);
      }
      freeifaddrs(list);
    }
  }
  if (found.empty()) {
    for (const auto& pub : read_published_ipv6(path::root())) {
      In6Addr a;
      memcpy(a.addr, pub.addr, 16);
      memcpy(a.mask, pub.mask, 16);
      found.push_back(a);
    }
  }
  return found;
}

// Darwin sockaddr_in6 (28 bytes).
void put_sin6(uint8_t* dst, const uint8_t* addr, uint32_t scope) {
  memset(dst, 0, 28);
  dst[0] = 28;
  dst[1] = 30;  // Darwin AF_INET6
  memcpy(dst + 8, addr, 16);
  memcpy(dst + 24, &scope, 4);
}

// NET_RT_IFLIST (op == 3) and NET_RT_IFLIST2 (op == 6): Darwin arm64 interface
// enumeration for getifaddrs(), if_nameindex(), mDNSResponder, and configd.
void interface_stats(uint8_t* data, bool wide, bool loopback) {
  auto& io = proc::transfers();
  uint64_t ipkts = (loopback ? io.lo_packets_in : io.packets_in).load(std::memory_order_relaxed);
  uint64_t opkts = (loopback ? io.lo_packets_out : io.packets_out).load(std::memory_order_relaxed);
  uint64_t ibytes = (loopback ? io.lo_received : io.received).load(std::memory_order_relaxed);
  uint64_t obytes = (loopback ? io.lo_sent : io.sent).load(std::memory_order_relaxed);
  if (wide) {
    memcpy(data + 24, &ipkts, 8);
    memcpy(data + 40, &opkts, 8);
    memcpy(data + 64, &ibytes, 8);
    memcpy(data + 72, &obytes, 8);
  } else {
    uint32_t ip32 = static_cast<uint32_t>(ipkts);
    uint32_t op32 = static_cast<uint32_t>(opkts);
    uint32_t ib32 = static_cast<uint32_t>(ibytes);
    uint32_t ob32 = static_cast<uint32_t>(obytes);
    memcpy(data + 20, &ip32, 4);
    memcpy(data + 28, &op32, 4);
    memcpy(data + 40, &ib32, 4);
    memcpy(data + 44, &ob32, 4);
  }
}

Sys net_rt_iflist(int af, int op, int idx_filter, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  const NetIfInfo info = net_if_info();
  const auto link = wifi::carplay_link();
  const uint8_t* en0_mac = device_id::mac_wifi();
  const std::vector<In6Addr> en0_v6 = (af == 0 || af == 30) ? en0_ipv6() : std::vector<In6Addr>{};

  std::vector<uint8_t> out;
  out.reserve(512);
  auto append_ipv4_addr = [&](uint16_t index, uint32_t ip_be, uint32_t mask_be, bool has_brd) {
    // RTM_NEWADDR: ifa_msghdr then its sockaddrs in RTA bit order.
    // configd reads the destination on loopback as well as the broadcast
    // address on Ethernet. Both occupy the RTA_BRD slot in RTM_NEWADDR.
    constexpr size_t amsg_len = 20 + 3 * 16;
    size_t abase = out.size();
    out.resize(abase + amsg_len, 0);
    uint8_t* a = out.data() + abase;
    uint16_t alen16 = static_cast<uint16_t>(amsg_len);
    memcpy(a + 0, &alen16, 2);
    a[2] = 5;     // RTM_VERSION
    a[3] = 0x0c;  // RTM_NEWADDR
    int32_t aaddrs = 0x04 | 0x20 | 0x80;  // RTA_NETMASK | RTA_IFA | RTA_BRD
    memcpy(a + 4, &aaddrs, 4);
    int32_t aflags = 0;
    memcpy(a + 8, &aflags, 4);
    memcpy(a + 12, &index, 2);
    put_sin(a + 20, mask_be);
    put_sin(a + 36, ip_be);
    put_sin(a + 52, has_brd ? ip_be | ~mask_be : ip_be);
  };
  auto append_if = [&](uint16_t index, const char* ifname, uint8_t iftype, int32_t flags,
                       uint32_t mtu, const uint8_t* mac, uint8_t mac_len, bool has_ipv4,
                       uint32_t ip_be, uint32_t mask_be, bool has_brd) {
    if (idx_filter && idx_filter != index) return;
    // Darwin arm64 ABI: if_msghdr (112B) or if_msghdr2 (160B) followed by 24B sockaddr_dl.
    const bool v2 = (op == 6);
    const size_t hdr_len = v2 ? 160 : 112;
    const size_t sdl_len = 24;
    const size_t msg_len = hdr_len + sdl_len;
    size_t base = out.size();
    out.resize(base + msg_len, 0);
    uint8_t* m = out.data() + base;
    uint16_t msglen16 = static_cast<uint16_t>(msg_len);
    memcpy(m + 0, &msglen16, 2);
    m[2] = 5;                       // RTM_VERSION
    m[3] = v2 ? 0x12 : 0x0e;        // RTM_IFINFO2 / RTM_IFINFO
    int32_t addrs = 0x10;           // RTA_IFP
    memcpy(m + 4, &addrs, 4);
    memcpy(m + 8, &flags, 4);
    memcpy(m + 12, &index, 2);
    // if_data sits at offset 16 (RTM_IFINFO) or offset 32 (RTM_IFINFO2).
    uint8_t* id = m + (v2 ? 32 : 16);
    id[0] = iftype;                 // ifi_type
    id[3] = mac_len;                // ifi_addrlen
    id[4] = mac_len ? 14 : 0;       // ifi_hdrlen
    memcpy(id + 8, &mtu, 4);        // ifi_mtu
    if (index == 1 || index == 4) interface_stats(id, v2, index == 1);
    // sockaddr_dl (AF_LINK = 18), padded to 24 bytes (divisible by both 4 and 8).
    uint8_t* sdl = m + hdr_len;
    size_t nlen = strlen(ifname);
    sdl[0] = static_cast<uint8_t>(sdl_len);
    sdl[1] = 18;  // AF_LINK
    memcpy(sdl + 2, &index, 2);
    sdl[4] = iftype;
    sdl[5] = static_cast<uint8_t>(nlen);
    sdl[6] = mac_len;
    sdl[7] = 0;
    memcpy(sdl + 8, ifname, nlen);
    if (mac && mac_len) memcpy(sdl + 8 + nlen, mac, mac_len);

    if (af == 0 || af == 2) {  // AF_UNSPEC or AF_INET
      // When a scoped Wireless CarPlay Wi-Fi link is active beside cellular, expose its
      // IPv4 address on en0 first so CoreUtils SocketGetInterfaceInfo matches sockets bound
      // to wlan0, while preserving the default route's address for cellular sockets.
      if (index == kEn0Index && link) {
        append_ipv4_addr(index, link.local, link.mask, link.mask != UINT32_MAX);
        // Keep mDNSResponder advertising only the CarPlay Wi-Fi address on en0 so
        // head units resolving _carplay-ctrl._tcp never receive a cellular IP.
        if (has_ipv4 && ip_be != link.local && !link.mdns_responder)
          append_ipv4_addr(index, ip_be, mask_be, has_brd);
      } else if (has_ipv4) {
        append_ipv4_addr(index, ip_be, mask_be, has_brd);
      }
    }
    // en0's IPv6 addresses are the host interface's: guest sockets use them as their
    // source, and callers look a socket's local address up here (CoreUtils'
    // SocketGetInterfaceInfo, for AirPlay). Link-local ones carry en0's scope, as
    // getsockname reports them.
    if (index == kEn0Index && (af == 0 || af == 30)) {
      for (const auto& v6 : en0_v6) {
        constexpr size_t amsg_len = 20 + 2 * 28;
        size_t abase = out.size();
        out.resize(abase + amsg_len, 0);
        uint8_t* a = out.data() + abase;
        uint16_t alen16 = static_cast<uint16_t>(amsg_len);
        memcpy(a + 0, &alen16, 2);
        a[2] = 5;     // RTM_VERSION
        a[3] = 0x0c;  // RTM_NEWADDR
        int32_t aaddrs = 0x04 | 0x20;  // RTA_NETMASK | RTA_IFA
        memcpy(a + 4, &aaddrs, 4);
        memcpy(a + 12, &index, 2);
        put_sin6(a + 20, v6.mask, 0);
        put_sin6(a + 48, v6.addr, v6.addr[0] == 0xfe && (v6.addr[1] & 0xc0) == 0x80 ? kEn0Index : 0);
      }
    }
  };

  append_if(1, "lo0", 0x18 /* IFT_LOOP */, 0x8049, 16384, nullptr, 0, true,
            htonl(0x7f000001u), htonl(0xff000000u), false);
  append_if(4, "en0", 0x06 /* IFT_ETHER */, en0_flags(info), 1500, en0_mac, 6,
            info.addr != 0, info.addr, info.mask, info.mask != UINT32_MAX);

  for (const auto& u : utun::list()) {
    if (idx_filter && idx_filter != static_cast<int>(u.ifindex)) continue;
    const bool v2 = (op == 6);
    const size_t hdr_len = v2 ? 160 : 112;
    const size_t sdl_len = 24;
    const size_t msg_len = hdr_len + sdl_len;
    size_t base = out.size();
    out.resize(base + msg_len, 0);
    uint8_t* m = out.data() + base;
    uint16_t msglen16 = static_cast<uint16_t>(msg_len);
    memcpy(m + 0, &msglen16, 2);
    m[2] = 5;
    m[3] = v2 ? 0x12 : 0x0e;
    int32_t addrs = 0x10;
    memcpy(m + 4, &addrs, 4);
    int32_t uflags = static_cast<int32_t>(u.flags);
    memcpy(m + 8, &uflags, 4);
    uint16_t uidx = static_cast<uint16_t>(u.ifindex);
    memcpy(m + 12, &uidx, 2);
    uint8_t* id = m + (v2 ? 32 : 16);
    id[0] = 0x01;  // IFT_OTHER
    id[3] = 0;
    id[4] = 0;
    memcpy(id + 8, &u.mtu, 4);
    if (v2) {
      memcpy(id + 24, &u.rx_packets, 8);
      memcpy(id + 40, &u.tx_packets, 8);
      memcpy(id + 64, &u.rx_bytes, 8);
      memcpy(id + 72, &u.tx_bytes, 8);
    } else {
      uint32_t ip32 = static_cast<uint32_t>(u.rx_packets);
      uint32_t op32 = static_cast<uint32_t>(u.tx_packets);
      uint32_t ib32 = static_cast<uint32_t>(u.rx_bytes);
      uint32_t ob32 = static_cast<uint32_t>(u.tx_bytes);
      memcpy(id + 20, &ip32, 4);
      memcpy(id + 28, &op32, 4);
      memcpy(id + 40, &ib32, 4);
      memcpy(id + 44, &ob32, 4);
    }
    uint8_t* sdl = m + hdr_len;
    size_t nlen = std::min<size_t>(strlen(u.name), 15u);
    sdl[0] = static_cast<uint8_t>(sdl_len);
    sdl[1] = 18;
    memcpy(sdl + 2, &uidx, 2);
    sdl[4] = 0x01;
    sdl[5] = static_cast<uint8_t>(nlen);
    memcpy(sdl + 8, u.name, nlen);

    if (af == 0 || af == 30) {
      for (const auto& a : u.addrs) {
        if (!a.valid) continue;
        const size_t amsg_len = 20 + (a.has_dst ? 3 : 2) * 28;
        size_t abase = out.size();
        out.resize(abase + amsg_len, 0);
        uint8_t* am = out.data() + abase;
        uint16_t alen16 = static_cast<uint16_t>(amsg_len);
        memcpy(am + 0, &alen16, 2);
        am[2] = 5;
        am[3] = 0x0c;  // RTM_NEWADDR
        int32_t aaddrs = 0x04 | 0x20 | (a.has_dst ? 0x80 : 0);
        memcpy(am + 4, &aaddrs, 4);
        memcpy(am + 12, &uidx, 2);
        put_sin6(am + 20, a.mask, 0);
        const uint32_t scope =
            (a.addr[0] == 0xfe && (a.addr[1] & 0xc0) == 0x80) ? u.ifindex : 0;
        put_sin6(am + 48, a.addr, scope);
        if (a.has_dst) {
          const uint32_t dscope =
              (a.dst[0] == 0xfe && (a.dst[1] & 0xc0) == 0x80) ? u.ifindex : 0;
          put_sin6(am + 76, a.dst, dscope);
        }
      }
    }
  }

  return read_blob(out.data(), out.size(), oldp, oldlenp);
}

// NET_RT_DUMP (1), NET_RT_FLAGS (2), NET_RT_DUMP2 (7), NET_RT_DUMPX (8),
// NET_RT_DUMPX_FLAGS (9), and NET_RT_FLAGS_PRIV (10): Darwin arm64 routing table dump
// (XNU bsd/net/route.h rt_msghdr / rt_msghdr2 = 92 B, rt_msghdr_ext = 136 B).
// Emits a default IPv4 route via en0 (index 4) when online so SCNetworkReachability and
// configd see a default path.
Sys net_rt_dump(int af, int op, int flags_arg, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  const NetIfInfo info = net_if_info();
  std::vector<uint8_t> out;
  const bool filtered = (op == 2 || op == 9 || op == 10);
  const bool v2 = (op == 7);
  const bool ext = (op == 8 || op == 9);
  const size_t kHdrLen = ext ? sizeof(RtMsghdrExt) : 92u;
  auto write_rt_hdr = [&](uint8_t* m, uint16_t msglen, uint16_t idx, int32_t rflags,
                          int32_t addrs, uint32_t mtu, int32_t expire,
                          bool has_ri, uint64_t ri_expire) {
    if (ext) {
      RtMsghdrExt hdr{};
      hdr.rtm_msglen = msglen;
      hdr.rtm_version = 5;
      hdr.rtm_type = 0x15;  // RTM_GET_EXT
      hdr.rtm_index = idx;
      hdr.rtm_flags = static_cast<uint32_t>(rflags);
      hdr.rtm_addrs = static_cast<uint32_t>(addrs);
      hdr.rtm_rmx[1] = mtu;
      hdr.rtm_rmx[3] = static_cast<uint32_t>(expire);
      hdr.rtm_ri.ri_refcnt = 1;
      hdr.rtm_ri.ri_probes = 0;
      hdr.rtm_ri.ri_snd_expire = has_ri ? ri_expire : 0;
      hdr.rtm_ri.ri_rcv_expire = has_ri ? ri_expire : 0;
      hdr.rtm_ri.ri_rssi = INT32_MIN;         // IFNET_RSSI_UNKNOWN
      hdr.rtm_ri.ri_lqm = has_ri ? 100 : -2;  // IFNET_LQM_THRESH_GOOD / OFF
      hdr.rtm_ri.ri_npm = -1;                 // IFNET_NPM_THRESH_UNKNOWN
      memcpy(m, &hdr, sizeof hdr);
      return;
    }
    memcpy(m + 0, &msglen, 2);
    m[2] = 5;                 // RTM_VERSION
    m[3] = v2 ? 0x14 : 0x04;  // RTM_GET2 / RTM_GET
    memcpy(m + 4, &idx, 2);
    memcpy(m + 8, &rflags, 4);
    memcpy(m + 12, &addrs, 4);
    if (v2) {
      int32_t refcnt = 1;
      memcpy(m + 16, &refcnt, 4);
    }
    if (mtu) memcpy(m + 40, &mtu, 4);
    if (expire) memcpy(m + 48, &expire, 4);
  };
  const int32_t flags = 0x1 | 0x40 | 0x800 | (info.gateway ? 0x2 : 0);  // UP, DONE, STATIC, [GATEWAY]
  const bool want_flags = !filtered || (flags & flags_arg) != 0;
  if (want_flags && info.addr && info.has_default && (af == 0 || af == 2)) {
    const size_t gwlen = info.gateway ? 16 : 20;  // sockaddr_in or sockaddr_dl
    out.resize(kHdrLen + 16 + gwlen + 16, 0);
    uint8_t* m = out.data();
    uint16_t idx = 4;  // en0
    write_rt_hdr(m, static_cast<uint16_t>(out.size()), idx, flags, 0x1 | 0x2 | 0x4, 0, 0, false, 0);
    put_sin(m + kHdrLen + 0, 0);          // DST: 0.0.0.0
    uint8_t* gw = m + kHdrLen + 16;
    if (info.gateway) {
      put_sin(gw, info.gateway);
    } else {
      // A direct route names the link in RTA_GATEWAY without RTF_GATEWAY.
      gw[0] = static_cast<uint8_t>(gwlen);
      gw[1] = 18;  // AF_LINK
      memcpy(gw + 2, &idx, 2);
      gw[4] = 6;   // IFT_ETHER
    }
    put_sin(gw + gwlen, 0);              // NETMASK: 0.0.0.0
  }
  const int32_t flags6 = 0x1 | 0x40 | 0x800;  // UP, DONE, STATIC
  const bool want_flags6 = !filtered || (flags6 & flags_arg) != 0;
  if (want_flags6 && info.has_ipv6 && (af == 0 || af == 30)) {
    constexpr size_t kGwLen = 20;  // sockaddr_dl
    const size_t msg_len = kHdrLen + 28 + kGwLen + 28;
    const size_t base = out.size();
    out.resize(base + msg_len, 0);
    uint8_t* m = out.data() + base;
    uint16_t idx = 4;  // en0
    write_rt_hdr(m, static_cast<uint16_t>(msg_len), idx, flags6, 0x1 | 0x2 | 0x4, 0, 0, false, 0);
    static constexpr uint8_t kZero6[16] = {};
    put_sin6(m + kHdrLen, kZero6, 0);  // DST: ::
    uint8_t* gw = m + kHdrLen + 28;
    gw[0] = static_cast<uint8_t>(kGwLen);
    gw[1] = 18;  // AF_LINK
    memcpy(gw + 2, &idx, 2);
    gw[4] = 6;  // IFT_ETHER
    put_sin6(gw + kGwLen, kZero6, 0);  // NETMASK: ::
  }
  if (want_flags6 && (af == 0 || af == 30)) {
    auto append_utun_route6 = [&](uint16_t idx, const uint8_t dst[16], const uint8_t mask[16]) {
      constexpr size_t kGwLen = 20;
      const size_t msg_len = kHdrLen + 28 + kGwLen + 28;
      const size_t base = out.size();
      out.resize(base + msg_len, 0);
      uint8_t* m = out.data() + base;
      write_rt_hdr(m, static_cast<uint16_t>(msg_len), idx, flags6, 0x1 | 0x2 | 0x4, 0, 0, false, 0);
      put_sin6(m + kHdrLen, dst, 0);
      put_sdl(m + kHdrLen + 28, idx);
      put_sin6(m + kHdrLen + 28 + kGwLen, mask, 0);
    };
    auto nonzero16 = [](const uint8_t a[16]) {
      uint8_t x = 0;
      for (int i = 0; i < 16; ++i) x |= a[i];
      return x != 0;
    };
    for (const auto& u : utun::list()) {
      for (const auto& a : u.addrs) {
        if (!a.valid || !nonzero16(a.mask)) continue;
        uint8_t net[16];
        for (int i = 0; i < 16; ++i) net[i] = a.addr[i] & a.mask[i];
        append_utun_route6(static_cast<uint16_t>(u.ifindex), net, a.mask);
      }
      for (const auto& r : u.routes) {
        if (!r.valid || !nonzero16(r.mask)) continue;
        append_utun_route6(static_cast<uint16_t>(u.ifindex), r.dst, r.mask);
      }
    }
  }
  const bool want_llinfo = !filtered || (kLlinfoFlags & flags_arg) != 0;
  size_t ll_count = 0;
  if (want_llinfo) {
    const int64_t now = monotonic_sec();
    const int64_t wall_now = static_cast<int64_t>(time(nullptr));
    std::vector<NeighborEntry> snap;
    {
      NeighborTable* t = neighbor_table();
      NeighborLock hold(t);
      for (const auto& e : t->entries) {
        if (e.family == 0 || now - e.last_seen_s > kNeighborTtlSec) continue;
        if (af != 0 && af != e.family) continue;
        snap.push_back(e);
      }
    }
    constexpr size_t kGwLen = 20;
    for (const auto& e : snap) {
      const size_t dst_len = (e.family == 2) ? 16 : 28;
      const size_t msg_len = kHdrLen + dst_len + kGwLen;
      const size_t base = out.size();
      out.resize(base + msg_len, 0);
      uint8_t* m = out.data() + base;
      uint16_t idx = kEn0Index;
      int64_t rem = std::max<int64_t>(1, kNeighborTtlSec - (now - e.last_seen_s));
      int32_t expire = static_cast<int32_t>(wall_now + rem);
      write_rt_hdr(m, static_cast<uint16_t>(msg_len), idx, kLlinfoFlags, 0x1 | 0x2,
                   1500, expire, true, static_cast<uint64_t>(wall_now + rem));
      if (e.family == 2) {
        uint32_t ip4 = 0;
        memcpy(&ip4, e.addr, 4);
        put_sin(m + kHdrLen, ip4);
      } else {
        uint8_t wire[16];
        memcpy(wire, e.addr, 16);
        if (wire[0] == 0xfe && (wire[1] & 0xc0) == 0x80) {
          wire[2] = 0;
          wire[3] = static_cast<uint8_t>(kEn0Index);
        }
        put_sin6(m + kHdrLen, wire, 0);
      }
      put_sdl_lladdr(m + kHdrLen + dst_len, idx, e.mac);
      ++ll_count;
    }
    if ((op == 2 || op == 9 || op == 10) && (flags_arg & 0x400) && is_remote_pairing_proc() && idroid::logf) {
      idroid::logf("net_rt_dump llinfo af=%d op=%d count=%zu", af, op, ll_count);
    }
  }
  return read_blob(out.data(), out.size(), oldp, oldlenp);
}

// CTL_NET (4) / PF_LINK (18) / NETLINK_GENERIC (0): Darwin arm64 IFMIB
// (XNU bsd/net/if_mib.h struct ifmibdata with #pragma pack(4) struct if_data64, 180 bytes).
Sys net_if_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  if (n < 5 || name[2] != 0) return Sys::fail(d::ENOENT_);
  // net.link.generic.system.ifcount (IFMIB_SYSTEM=1, IFMIB_IFCOUNT=1): highest if_index.
  if (n == 5 && name[3] == 1 && name[4] == 1) {
    int32_t ifcount = std::max<int32_t>(4, static_cast<int32_t>(utun::max_ifindex()));
    return read_blob(&ifcount, sizeof ifcount, oldp, oldlenp);
  }
  const NetIfInfo info = net_if_info();
  auto append_mib = [&](std::vector<uint8_t>& dst, int idx) {
    // ifmibdata: 52B header + 128B pack(4) if_data64 = 180B.
    constexpr size_t kSize = 180;
    size_t base = dst.size();
    dst.resize(base + kSize, 0);
    uint8_t* p = dst.data() + base;
    const char* ifn = (idx == 1) ? "lo0" : "en0";
    memcpy(p, ifn, strlen(ifn));
    uint32_t flags = (idx == 1) ? 0x8049u : static_cast<uint32_t>(en0_flags(info));
    memcpy(p + 20, &flags, 4);
    uint8_t* d = p + 52;
    d[0] = (idx == 1) ? 0x18 : 0x06;  // ifi_type (IFT_LOOP / IFT_ETHER)
    d[3] = (idx == 1) ? 0 : 6;        // ifi_addrlen
    d[4] = (idx == 1) ? 0 : 14;       // ifi_hdrlen
    uint32_t mtu = (idx == 1) ? 16384u : 1500u;
    memcpy(d + 8, &mtu, 4);
    if (idx == 1 || idx == 4) interface_stats(d, true, idx == 1);
  };
  auto append_utun_mib = [&](std::vector<uint8_t>& dst, const utun::IfInfo& u) {
    constexpr size_t kSize = 180;
    size_t base = dst.size();
    dst.resize(base + kSize, 0);
    uint8_t* p = dst.data() + base;
    memcpy(p, u.name, std::min<size_t>(strlen(u.name), 15u));
    memcpy(p + 20, &u.flags, 4);
    uint8_t* d = p + 52;
    d[0] = 0x01;  // IFT_OTHER
    memcpy(d + 8, &u.mtu, 4);
    memcpy(d + 24, &u.rx_packets, 8);
    memcpy(d + 40, &u.tx_packets, 8);
    memcpy(d + 64, &u.rx_bytes, 8);
    memcpy(d + 72, &u.tx_bytes, 8);
  };
  if (n == 6 && name[3] == 2 && name[5] == 1) {  // IFMIB_IFDATA, idx, IFDATA_GENERAL
    if (name[4] == 1 || name[4] == 4) {
      std::vector<uint8_t> out;
      append_mib(out, name[4]);
      return read_blob(out.data(), out.size(), oldp, oldlenp);
    }
    utun::IfInfo uinfo;
    if (name[4] > 0 && utun::find_by_ifindex(static_cast<uint32_t>(name[4]), &uinfo)) {
      std::vector<uint8_t> out;
      append_utun_mib(out, uinfo);
      return read_blob(out.data(), out.size(), oldp, oldlenp);
    }
    return Sys::fail(d::ENOENT_);
  }
  if (n == 6 && name[3] == 3 && name[4] == 0 && name[5] == 1) {  // IFMIB_IFALLDATA, 0, IFDATA_GENERAL
    std::vector<uint8_t> out;
    append_mib(out, 1);
    append_mib(out, 4);
    for (const auto& u : utun::list()) append_utun_mib(out, u);
    return read_blob(out.data(), out.size(), oldp, oldlenp);
  }
  return Sys::fail(d::ENOENT_);
}

}  // namespace

uint32_t net_ipv4_source() { return ipv4_source(htonl(0xc0000201)); }
bool net_ipv6_routed() { return ipv6_routed(); }

void net_neighbors_init() {
  if (!g_neighbors && idroid::shm::alloc) {
    g_neighbors = static_cast<NeighborTable*>(idroid::shm::alloc(sizeof(NeighborTable)));
  }
}

void net_note_peer(const sockaddr_storage& ss, uint32_t guest_ifindex) {
  if (guest_ifindex != 0 && guest_ifindex != kEn0Index) return;
  uint8_t family = 0;
  uint8_t addr[16] = {};
  if (ss.ss_family == AF_INET6) {
    const auto& s6 = reinterpret_cast<const sockaddr_in6&>(ss);
    memcpy(addr, &s6.sin6_addr, 16);
    if (IN6_IS_ADDR_UNSPECIFIED(&s6.sin6_addr) || IN6_IS_ADDR_LOOPBACK(&s6.sin6_addr) ||
        IN6_IS_ADDR_V4MAPPED(&s6.sin6_addr) || addr[0] == 0xff) {
      return;
    }
    const bool is_ll = (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80);
    if (is_ll) {
      addr[2] = 0;
      addr[3] = 0;
    }
    utun::IfInfo uinfo;
    if (utun::match_ipv6(addr, 0, &uinfo)) return;
    bool match = is_ll;
    if (!match) {
      for (const auto& v6 : en0_ipv6()) {
        if (memcmp(addr, v6.addr, 8) == 0) {
          match = true;
          break;
        }
      }
    }
    if (!match) return;
    family = 30;
  } else if (ss.ss_family == AF_INET) {
    const auto& s4 = reinterpret_cast<const sockaddr_in&>(ss);
    const uint32_t ip4 = s4.sin_addr.s_addr;
    const uint32_t h = ntohl(ip4);
    if (h == 0 || (h >> 24) == 127 || (h >> 24) >= 224) return;
    const NetIfInfo info = net_if_info();
    if (!info.addr || !info.mask || (ip4 & info.mask) != (info.addr & info.mask) ||
        ip4 == info.addr || ip4 == (info.addr | ~info.mask)) {
      return;
    }
    memcpy(addr, &ip4, 4);
    family = 2;
  } else {
    return;
  }

  const int64_t now = monotonic_sec();
  NeighborTable* t = neighbor_table();
  NeighborLock hold(t);
  size_t slot = 0;
  int64_t oldest = INT64_MAX;
  bool found_free = false;
  for (size_t i = 0; i < kMaxNeighbors; ++i) {
    auto& e = t->entries[i];
    if (e.family == family && memcmp(e.addr, addr, 16) == 0) {
      e.last_seen_s = now;
      return;
    }
    if (!found_free && (e.family == 0 || now - e.last_seen_s > kNeighborTtlSec)) {
      slot = i;
      found_free = true;
    } else if (!found_free && e.last_seen_s < oldest) {
      oldest = e.last_seen_s;
      slot = i;
    }
  }
  auto& dst = t->entries[slot];
  dst.family = family;
  dst.ifindex = kEn0Index;
  memcpy(dst.addr, addr, 16);
  synth_neighbor_mac(family, addr, dst.mac);
  dst.last_seen_s = now;
}

Sys net_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  if (n == 6 && name[1] == 17 && name[2] == 0) {  // PF_ROUTE
    int af = name[3], op = name[4], arg = name[5];
    if (op == 3 || op == 6) return net_rt_iflist(af, op, arg, oldp, oldlenp);
    if (op == 1 || op == 2 || op == 7 || op == 8 || op == 9 || op == 10)
      return net_rt_dump(af, op, arg, oldp, oldlenp);
  }
  if (n >= 5 && name[1] == 18) return net_if_mib(name, n, oldp, oldlenp);
  if (is_remote_pairing_proc() && idroid::logf) {
    idroid::logf("net_mib ENOENT: n=%u [%d,%d,%d,%d,%d,%d] for %s", n,
                 n > 0 ? name[0] : -1, n > 1 ? name[1] : -1, n > 2 ? name[2] : -1,
                 n > 3 ? name[3] : -1, n > 4 ? name[4] : -1, n > 5 ? name[5] : -1,
                 idroid::g_exe_path);
  }
  return Sys::fail(d::ENOENT_);
}

// Darwin sockaddr_dl (20 bytes, 4-byte aligned) for lo0, en0, or utunN.
void put_sdl(uint8_t* dst, uint16_t index) {
  memset(dst, 0, 20);
  utun::IfInfo uinfo;
  const bool is_utun = utun::find_by_ifindex(index, &uinfo);
  const char* name = is_utun ? uinfo.name : (index == 1 ? "lo0" : "en0");
  const size_t nlen = std::min<size_t>(strlen(name), 11u);
  dst[0] = 20;
  dst[1] = 18;  // AF_LINK
  memcpy(dst + 2, &index, 2);
  dst[4] = is_utun ? 0x01 : (index == 1 ? 0x18 : 0x06);  // IFT_OTHER / IFT_LOOP / IFT_ETHER
  dst[5] = static_cast<uint8_t>(nlen);
  memcpy(dst + 8, name, nlen);
}

// configd listens for its own route acknowledgements, while Simulator's Network.framework
// (nw_route_get_ifindex) sends RTM_GET_SILENT (0x11) and expects an RTM_GET (0x04) reply
// carrying RTA_IFP with sockaddr_dl.sdl_index.
Sys net_route_write_buf(int fd, const void* buf, size_t len) {
  if (!buf || len < 92 || len > UINT16_MAX) return Sys::fail(d::EINVAL_);
  const uint8_t* raw = static_cast<const uint8_t*>(buf);
  std::vector<uint8_t> packet(raw, raw + len);
  uint16_t size;
  memcpy(&size, packet.data(), 2);
  if (size != len || packet[2] != 5) return Sys::fail(d::EINVAL_);

  const uint8_t rtm_type = packet[3];
  if (rtm_type == 0x04 || rtm_type == 0x11) {  // RTM_GET / RTM_GET_SILENT
    uint16_t rtm_index = 0;
    int32_t rtm_flags = 0, rtm_addrs = 0, rtm_seq = 0;
    memcpy(&rtm_index, packet.data() + 4, 2);
    memcpy(&rtm_flags, packet.data() + 8, 4);
    memcpy(&rtm_addrs, packet.data() + 12, 4);
    memcpy(&rtm_seq, packet.data() + 20, 4);
    if ((rtm_addrs & 0x1) == 0 || len < 94) return Sys::fail(d::EINVAL_);

    const uint8_t sa_len = packet[92];
    const uint8_t sa_family = packet[93];
    const NetIfInfo info = net_if_info();
    const bool scoped = (rtm_flags & 0x01000000) != 0 && rtm_index != 0;  // RTF_IFSCOPE
    static constexpr uint8_t kLo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint16_t out_idx = 0;
    uint8_t chosen_v6[16] = {};

    if (sa_family == 2) {  // AF_INET
      if (sa_len < 8 || 92u + 8u > len) return Sys::fail(d::EINVAL_);
      uint32_t dst_ip = 0;
      memcpy(&dst_ip, packet.data() + 96, 4);
      const bool is_lo = (packet[96] == 127);
      if (rtm_type == 0x04 && !is_lo && (!scoped || rtm_index == kEn0Index)) {
        uint8_t key[16] = {};
        memcpy(key, &dst_ip, 4);
        NeighborEntry ne{};
        int64_t rem = 0;
        if (lookup_neighbor(2, key, &ne, &rem)) {
          const bool want_ifa = (rtm_addrs & 0x20) != 0;
          const size_t ifa_sz = want_ifa ? 16 : 0;
          std::vector<uint8_t> reply(92 + 16 + 20 + 20 + ifa_sz, 0);
          uint8_t* m = reply.data();
          const uint16_t msglen = static_cast<uint16_t>(reply.size());
          const uint16_t idx = kEn0Index;
          const int32_t out_flags = kLlinfoFlags | (scoped ? 0x01000000 : 0);
          const int32_t out_addrs = 0x1 | 0x2 | 0x10 | (want_ifa ? 0x20 : 0);
          const int32_t pid = proc::self_pid();
          const uint32_t mtu = 1500;
          const int32_t expire = static_cast<int32_t>(time(nullptr) + rem);
          memcpy(m + 0, &msglen, 2);
          m[2] = 5;
          m[3] = 0x04;
          memcpy(m + 4, &idx, 2);
          memcpy(m + 8, &out_flags, 4);
          memcpy(m + 12, &out_addrs, 4);
          memcpy(m + 16, &pid, 4);
          memcpy(m + 20, &rtm_seq, 4);
          memcpy(m + 40, &mtu, 4);
          memcpy(m + 48, &expire, 4);
          put_sin(m + 92, dst_ip);
          put_sdl_lladdr(m + 92 + 16, idx, ne.mac);
          put_sdl(m + 92 + 16 + 20, idx);
          if (want_ifa) put_sin(m + 92 + 16 + 20 + 20, info.addr);
          ssize_t n = send(fd, reply.data(), reply.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
          return n < 0 ? Sys::fail(d::err(errno)) : Sys::ok(len);
        }
      }
      if (scoped) {
        if (rtm_index == 1) out_idx = 1;
        else if (rtm_index == kEn0Index && info.addr != 0) out_idx = kEn0Index;
        else return Sys::fail(d::ESRCH_);
      } else {
        if (is_lo) out_idx = 1;
        else if (info.addr != 0 &&
                 (info.has_default ||
                  (info.mask != 0 && (dst_ip & info.mask) == (info.addr & info.mask))))
          out_idx = kEn0Index;
        else
          return Sys::fail(d::ESRCH_);
      }
    } else if (sa_family == 30) {  // AF_INET6
      if (sa_len < 24 || 92u + 24u > len) return Sys::fail(d::EINVAL_);
      uint8_t dst6[16];
      memcpy(dst6, packet.data() + 100, 16);
      if (dst6[0] == 0xfe && (dst6[1] & 0xc0) == 0x80) {
        dst6[2] = 0;
        dst6[3] = 0;
      }
      const bool is_lo6 = (memcmp(dst6, kLo6, 16) == 0);
      const bool is_ll6 = (dst6[0] == 0xfe && (dst6[1] & 0xc0) == 0x80);
      auto is_v6_ll = [](const uint8_t a[16]) { return a[0] == 0xfe && (a[1] & 0xc0) == 0x80; };
      if (rtm_type == 0x04 && !is_lo6 && (!scoped || rtm_index == kEn0Index)) {
        NeighborEntry ne{};
        int64_t rem = 0;
        if (lookup_neighbor(30, dst6, &ne, &rem)) {
          const bool want_ifa = (rtm_addrs & 0x20) != 0;
          const size_t ifa_sz = want_ifa ? 28 : 0;
          std::vector<uint8_t> reply(92 + 28 + 20 + 20 + ifa_sz, 0);
          uint8_t* m = reply.data();
          const uint16_t msglen = static_cast<uint16_t>(reply.size());
          const uint16_t idx = kEn0Index;
          const int32_t out_flags = kLlinfoFlags | (scoped ? 0x01000000 : 0);
          const int32_t out_addrs = 0x1 | 0x2 | 0x10 | (want_ifa ? 0x20 : 0);
          const int32_t pid = proc::self_pid();
          const uint32_t mtu = 1500;
          const int32_t expire = static_cast<int32_t>(time(nullptr) + rem);
          memcpy(m + 0, &msglen, 2);
          m[2] = 5;
          m[3] = 0x04;
          memcpy(m + 4, &idx, 2);
          memcpy(m + 8, &out_flags, 4);
          memcpy(m + 12, &out_addrs, 4);
          memcpy(m + 16, &pid, 4);
          memcpy(m + 20, &rtm_seq, 4);
          memcpy(m + 40, &mtu, 4);
          memcpy(m + 48, &expire, 4);
          uint8_t wire[16];
          memcpy(wire, dst6, 16);
          if (is_ll6) {
            wire[2] = 0;
            wire[3] = static_cast<uint8_t>(kEn0Index);
          }
          put_sin6(m + 92, wire, 0);
          put_sdl_lladdr(m + 92 + 28, idx, ne.mac);
          put_sdl(m + 92 + 28 + 20, idx);
          if (want_ifa) {
            uint8_t ifa_v6[16] = {};
            const auto v6s = en0_ipv6();
            const In6Addr* pick = nullptr;
            for (const auto& a : v6s) {
              if (is_ll6) {
                if (is_v6_ll(a.addr)) { pick = &a; break; }
                if (!pick) pick = &a;
              } else if (!is_v6_ll(a.addr)) {
                pick = &a;
                break;
              }
            }
            if (pick) memcpy(ifa_v6, pick->addr, 16);
            const uint32_t scope = (pick && is_v6_ll(ifa_v6)) ? kEn0Index : 0;
            put_sin6(m + 92 + 28 + 20 + 20, ifa_v6, scope);
          }
          ssize_t n = send(fd, reply.data(), reply.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
          return n < 0 ? Sys::fail(d::err(errno)) : Sys::ok(len);
        }
      }
      utun::IfInfo uinfo;
      if (scoped) {
        if (rtm_index == 1) {
          out_idx = 1;
        } else if (utun::match_ipv6(dst6, rtm_index, &uinfo, chosen_v6) &&
                   uinfo.ifindex == rtm_index) {
          out_idx = static_cast<uint16_t>(uinfo.ifindex);
        } else if (rtm_index == kEn0Index) {
          const auto v6s = en0_ipv6();
          if (v6s.empty()) return Sys::fail(d::ESRCH_);
          const In6Addr* pick = &v6s.front();
          for (const auto& a : v6s) {
            if (!is_v6_ll(a.addr)) { pick = &a; break; }
          }
          memcpy(chosen_v6, pick->addr, 16);
          out_idx = kEn0Index;
        } else {
          return Sys::fail(d::ESRCH_);
        }
      } else if (is_lo6) {
        out_idx = 1;
      } else if (utun::match_ipv6(dst6, 0, &uinfo, chosen_v6)) {
        out_idx = static_cast<uint16_t>(uinfo.ifindex);
      } else {
        const auto v6s = en0_ipv6();
        const In6Addr* pick = nullptr;
        for (const auto& a : v6s) {
          if (is_ll6) {
            if (is_v6_ll(a.addr)) { pick = &a; break; }
            if (!pick) pick = &a;
          } else if (!is_v6_ll(a.addr)) {
            pick = &a;
            break;
          }
        }
        if (!pick) return Sys::fail(d::ESRCH_);
        memcpy(chosen_v6, pick->addr, 16);
        out_idx = kEn0Index;
      }
    } else {
      return Sys::fail(d::ESRCH_);
    }

    const bool use_gw = (sa_family == 2 && out_idx == kEn0Index && info.gateway != 0);
    const int32_t out_flags =
        0x1 | 0x40 | 0x800 | (use_gw ? 0x2 : 0) | (scoped ? 0x01000000 : 0);
    const bool want_ifa = (rtm_addrs & 0x20) != 0;
    const int32_t out_addrs = 0x1 | 0x2 | 0x4 | 0x10 | (want_ifa ? 0x20 : 0);
    const int32_t pid = proc::self_pid();

    const size_t dst_sz = (sa_family == 2) ? 16 : 28;
    const size_t gw_sz = use_gw ? 16 : 20;
    const size_t mask_sz = (sa_family == 2) ? 16 : 28;
    const size_t ifp_sz = 20;
    const size_t ifa_sz = want_ifa ? ((sa_family == 2) ? 16 : 28) : 0;
    std::vector<uint8_t> reply(92 + dst_sz + gw_sz + mask_sz + ifp_sz + ifa_sz, 0);
    uint8_t* m = reply.data();
    const uint16_t msglen = static_cast<uint16_t>(reply.size());
    memcpy(m + 0, &msglen, 2);
    m[2] = 5;     // RTM_VERSION
    m[3] = 0x04;  // RTM_GET
    memcpy(m + 4, &out_idx, 2);
    memcpy(m + 8, &out_flags, 4);
    memcpy(m + 12, &out_addrs, 4);
    memcpy(m + 16, &pid, 4);
    memcpy(m + 20, &rtm_seq, 4);

    size_t cursor = 92;
    if (sa_family == 2) {
      put_sin(m + cursor, out_idx == 1 ? htonl(0x7f000000u) : 0u);
    } else {
      static constexpr uint8_t kZero6[16] = {};
      put_sin6(m + cursor, out_idx == 1 ? kLo6 : kZero6, 0);
    }
    cursor += dst_sz;

    if (use_gw) put_sin(m + cursor, info.gateway);
    else put_sdl(m + cursor, out_idx);
    cursor += gw_sz;

    if (sa_family == 2) {
      put_sin(m + cursor, out_idx == 1 ? htonl(0xff000000u) : 0u);
    } else {
      static constexpr uint8_t kZero6[16] = {};
      uint8_t all_ff[16];
      memset(all_ff, 0xff, sizeof all_ff);
      put_sin6(m + cursor, out_idx == 1 ? all_ff : kZero6, 0);
    }
    cursor += mask_sz;

    put_sdl(m + cursor, out_idx);
    cursor += ifp_sz;

    if (want_ifa) {
      if (sa_family == 2) {
        put_sin(m + cursor, out_idx == 1 ? htonl(0x7f000001u) : info.addr);
      } else {
        const uint32_t scope =
            (out_idx != 1 && chosen_v6[0] == 0xfe && (chosen_v6[1] & 0xc0) == 0x80)
                ? out_idx
                : 0;
        put_sin6(m + cursor, out_idx == 1 ? kLo6 : chosen_v6, scope);
      }
    }

    ssize_t n = send(fd, reply.data(), reply.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    return n < 0 ? Sys::fail(d::err(errno)) : Sys::ok(len);
  }

  if (rtm_type == 0x01 || rtm_type == 0x02) {  // RTM_ADD / RTM_DELETE
    uint16_t rtm_index = 0;
    int32_t rtm_addrs = 0;
    memcpy(&rtm_index, packet.data() + 4, 2);
    memcpy(&rtm_addrs, packet.data() + 12, 4);
    size_t cursor = 92;
    uint32_t target_idx = rtm_index;
    bool has_dst6 = false, has_mask6 = false;
    uint8_t dst6[16] = {}, mask6[16] = {};
    auto take_sa = [&](int bit) -> const uint8_t* {
      if (!(rtm_addrs & bit) || cursor + 2 > len) return nullptr;
      uint8_t slen = packet[cursor];
      size_t step = slen == 0 ? 4 : ((static_cast<size_t>(slen) + 3u) & ~3u);
      if (cursor + step > len) return nullptr;
      const uint8_t* p = packet.data() + cursor;
      cursor += step;
      return p;
    };
    if (const uint8_t* sa = take_sa(0x1)) {  // RTA_DST
      if (sa[1] == 30 && sa[0] >= 24) {
        memcpy(dst6, sa + 8, 16);
        if (dst6[0] == 0xfe && (dst6[1] & 0xc0) == 0x80) { dst6[2] = 0; dst6[3] = 0; }
        has_dst6 = true;
      }
    }
    auto dl_ifindex = [&](const uint8_t* sa) -> uint32_t {
      if (!sa || sa[1] != 18) return 0;
      if (sa[0] >= 4) {
        uint16_t idx = 0;
        memcpy(&idx, sa + 2, 2);
        if (idx != 0) return idx;
      }
      if (sa[0] >= 8 && sa[5] > 0 && sa[5] < 16 && 8 + sa[5] <= sa[0]) {
        char ifname[16] = {};
        memcpy(ifname, sa + 8, sa[5]);
        utun::IfInfo uinfo;
        if (utun::find_by_name(ifname, &uinfo)) return uinfo.ifindex;
      }
      return 0;
    };
    if (const uint8_t* gw = take_sa(0x2)) {  // RTA_GATEWAY
      if (gw[1] == 18) {
        if (uint32_t gw_idx = dl_ifindex(gw)) target_idx = gw_idx;
      } else if (gw[1] == 30 && gw[0] >= 24 && target_idx == 0) {
        uint8_t gw6[16];
        memcpy(gw6, gw + 8, 16);
        if (gw6[0] == 0xfe && (gw6[1] & 0xc0) == 0x80) { gw6[2] = 0; gw6[3] = 0; }
        uint32_t gw_scope = 0;
        if (gw[0] >= 28) memcpy(&gw_scope, gw + 24, 4);
        utun::IfInfo uinfo;
        if (utun::match_ipv6(gw6, gw_scope, &uinfo) || utun::is_local_ipv6(gw6, &uinfo)) {
          target_idx = uinfo.ifindex;
        }
      }
    }
    if (const uint8_t* nm = take_sa(0x4)) {  // RTA_NETMASK
      if (nm[1] == 30 && nm[0] >= 24) {
        memcpy(mask6, nm + 8, 16);
        has_mask6 = true;
      } else if (nm[0] >= 8) {
        size_t copy_n = std::min<size_t>(16u, nm[0] > 8 ? nm[0] - 8 : 0);
        if (copy_n) memcpy(mask6, nm + 8, copy_n);
        has_mask6 = true;
      }
    }
    (void)take_sa(0x8);  // RTA_GENMASK
    if (const uint8_t* ifp = take_sa(0x10)) {  // RTA_IFP
      if (target_idx == 0 && ifp[1] == 18) {
        if (uint32_t ifp_idx = dl_ifindex(ifp)) target_idx = ifp_idx;
      }
    }
    if (has_dst6 && utun::has_ifindex(target_idx)) {
      if (!has_mask6) memset(mask6, 0xff, 16);
      if (rtm_type == 0x01) {
        utun::add_route6(target_idx, dst6, mask6);
        if (idroid::logf) idroid::logf("utun: add_route6 ifindex=%u", target_idx);
      } else {
        utun::del_route6(target_idx, dst6, mask6);
      }
      necp_route_event();
    }
  }

  packet[8] |= 0x40;  // RTF_DONE
  int32_t pid = proc::self_pid();
  memcpy(packet.data() + 16, &pid, 4);
  memset(packet.data() + 24, 0, 4);
  ssize_t n = send(fd, packet.data(), len, MSG_DONTWAIT | MSG_NOSIGNAL);
  return n < 0 ? Sys::fail(d::err(errno)) : Sys::ok(n);
}

Sys net_route_write(int fd, uint64_t buf, size_t len) {
  if (len < 92 || len > UINT16_MAX) return Sys::fail(d::EINVAL_);
  std::vector<uint8_t> packet(len);
  if (!copy_in(packet.data(), buf, len)) return Sys::fail(d::EFAULT_);
  return net_route_write_buf(fd, packet.data(), len);
}

// SIOCGIFCONF on Darwin arm64 uses 4-byte packing, including the user pointer.
Sys interface_list(uint64_t arg) {
  struct __attribute__((packed)) IfConf { int32_t size; uint64_t buf; } conf;
  static_assert(sizeof conf == 12);
  if (!copy_in(&conf, arg, sizeof conf)) return Sys::fail(d::EFAULT_);
  if (conf.size < 0) return Sys::fail(d::EINVAL_);
  NetIfInfo en = net_if_info();
  const auto link = wifi::carplay_link();
  uint8_t entries[3][32] = {};
  int count = 0;
  memcpy(entries[count], "lo0", 3);
  put_sin(entries[count] + 16, htonl(0x7f000001));
  count++;
  if (link) {
    memcpy(entries[count], "en0", 3);
    put_sin(entries[count] + 16, link.local);
    count++;
  }
  if (en.addr && en.addr != link.local && !link.mdns_responder) {
    memcpy(entries[count], "en0", 3);
    put_sin(entries[count] + 16, en.addr);
    count++;
  }
  int32_t len = count * 32;
  if (conf.buf) {
    len = std::min(len, conf.size / 32 * 32);
    if (len && !copy_out(conf.buf, entries, len)) return Sys::fail(d::EFAULT_);
  }
  return copy_out(arg, &len, sizeof len) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

bool net_loopback(const sockaddr_storage& addr);
bool net_multipath(int fd);

// An AF_MULTIPATH socket's dual-stack host socket names an IPv4 peer in IPv6: as IPv4 again.
static void unmap_ipv4(sockaddr_storage& sa, socklen_t& len) {
  if (sa.ss_family != AF_INET6) return;
  sockaddr_in6 in6 = reinterpret_cast<const sockaddr_in6&>(sa);
  if (!IN6_IS_ADDR_V4MAPPED(&in6.sin6_addr)) return;
  sockaddr_in in{};
  in.sin_family = AF_INET;
  in.sin_port = in6.sin6_port;
  memcpy(&in.sin_addr, &in6.sin6_addr.s6_addr[12], 4);
  sa = {};
  memcpy(&sa, &in, sizeof in);
  len = sizeof in;
}

// SIOCGCONNINFO64 (XNU bsd/sys/socket_private.h, so_cinforeq64). Only
// describe established Internet peers. Linux exposes a pending error through
// SO_ERROR just once. Leave it to the guest, even on a failed async connect.
Sys connection_info(int fd, uint64_t arg) {
  struct Request {
    uint32_t cid, flags, index;
    int32_t error;
    uint64_t src;
    uint32_t src_len, pad;
    uint64_t dst;
    uint32_t dst_len, aux_type;
    uint64_t aux;
    uint32_t aux_len, pad2;
  } req;
  static_assert(sizeof req == 64);
  if (!copy_in(&req, arg, sizeof req)) return Sys::fail(d::EFAULT_);
  uint32_t u_idx = 0;
  sockaddr_in6 u_src{}, u_dst{};
  if (net_utun_socket_info && net_utun_socket_info(fd, &u_idx, &u_src, &u_dst)) {
    req.flags = 0x2 | 0x80;  // CIF_CONNECTED | CIF_PREFERRED
    req.index = u_idx;
    req.error = 0;
    req.aux_type = req.aux_len = 0;
    auto put_u6 = [](const sockaddr_in6& a, uint64_t ptr, uint32_t& len) {
      uint8_t raw[28] = {};
      raw[0] = 28;
      raw[1] = 30;  // Darwin AF_INET6
      memcpy(raw + 2, &a.sin6_port, 2);
      memcpy(raw + 4, &a.sin6_flowinfo, 4);
      memcpy(raw + 8, &a.sin6_addr, 16);
      memcpy(raw + 24, &a.sin6_scope_id, 4);
      if (ptr && len && !copy_out(ptr, raw, std::min<uint32_t>(28u, len))) return false;
      len = 28u;
      return true;
    };
    if (!put_u6(u_src, req.src, req.src_len) || !put_u6(u_dst, req.dst, req.dst_len) ||
        !copy_out(arg, &req, sizeof req)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  sockaddr_storage src{}, dst{};
  socklen_t slen = sizeof src, dlen = sizeof dst;
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&src), &slen)) return Sys::fail(d::err(errno));
  if (src.ss_family != AF_INET && src.ss_family != AF_INET6) return Sys::fail(d::ENOTSUP_);
  if (getpeername(fd, reinterpret_cast<sockaddr*>(&dst), &dlen)) return Sys::fail(d::err(errno));
  pollfd pending{fd, 0, 0};
  if (poll(&pending, 1, 0) < 0) return Sys::fail(d::err(errno));
  if (pending.revents & POLLERR) return Sys::fail(d::ENOTSUP_);
  if (net_multipath(fd)) {
    unmap_ipv4(src, slen);
    unmap_ipv4(dst, dlen);
  }
  req.flags = 0x2 | 0x80;  // CIF_CONNECTED | CIF_PREFERRED
  req.index = net_loopback(dst) ? 1 : 4;
  req.error = 0;
  req.aux_type = req.aux_len = 0;
  auto address = [](sockaddr_storage& sa, socklen_t size, uint64_t ptr, uint32_t& len) {
    auto* bytes = reinterpret_cast<uint8_t*>(&sa);
    uint8_t family = sa.ss_family == AF_INET ? 2 : 30;
    bytes[0] = static_cast<uint8_t>(size);
    bytes[1] = family;
    if (ptr && len && !copy_out(ptr, bytes, std::min(size, len))) return false;
    len = size;
    return true;
  };
  if (!address(src, slen, req.src, req.src_len) || !address(dst, dlen, req.dst, req.dst_len) ||
      !copy_out(arg, &req, sizeof req)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

bool net_en0_ipv4(uint32_t* addr, uint32_t* mask) {
  NetIfInfo info = net_if_info();
  if (addr) *addr = info.addr;
  if (mask) *mask = info.mask;
  return info.addr != 0;
}

bool net_ioctl(int fd, uint32_t cmd, uint64_t arg, Sys* out) {
  if (cmd == 0xc0407398u) {
    *out = connection_info(fd, arg);
    return true;
  }
  if ((cmd & 0xff00u) != ('i' << 8)) return false;
  int type;
  socklen_t size = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size)) {
    *out = Sys::fail(d::err(errno));
    return true;
  }
  if (cmd == 0xc00c6924u) {
    *out = interface_list(arg);
    return true;
  }
  // A single ifreq (or the same name prefix in the larger requests).
  char name[17] = {};
  if (!copy_in(name, arg, 16)) { *out = Sys::fail(d::EFAULT_); return true; }
  bool lo = !strcmp(name, "lo0");
  bool en = !strcmp(name, "en0");
  utun::IfInfo uinfo;
  bool is_utun = !lo && !en && utun::find_by_name(name, &uinfo);
  if (!lo && !en && !is_utun) { *out = Sys::fail(d::ENXIO_); return true; }
  auto answer = [&](const auto& v) {
    *out = copy_out(arg + 16, &v, sizeof v) ? Sys::ok() : Sys::fail(d::EFAULT_);
    return true;
  };
  if (is_utun) {
    int32_t umtu = static_cast<int32_t>(uinfo.mtu);
    auto first_addr = [&]() -> const utun::Addr6* {
      for (const auto& a : uinfo.addrs) {
        if (a.valid) return &a;
      }
      return nullptr;
    };
    switch (cmd) {
      case 0xc0206911u:  // SIOCGIFFLAGS
        return answer(static_cast<int16_t>(uinfo.flags));
      case 0x80206910u: {  // SIOCSIFFLAGS
        int16_t flags = 0;
        if (!copy_in(&flags, arg + 16, sizeof flags)) { *out = Sys::fail(d::EFAULT_); return true; }
        utun::set_flags(name, static_cast<uint16_t>(flags));
        *out = Sys::ok();
        return true;
      }
      case 0xc0206933u: return answer(umtu);  // SIOCGIFMTU
      case 0x80206934u: {  // SIOCSIFMTU
        int32_t new_mtu = 0;
        if (!copy_in(&new_mtu, arg + 16, sizeof new_mtu)) { *out = Sys::fail(d::EFAULT_); return true; }
        *out = (new_mtu >= 1280 && new_mtu <= 65535 &&
                utun::set_mtu(name, static_cast<uint32_t>(new_mtu)))
                   ? Sys::ok()
                   : Sys::fail(d::EINVAL_);
        return true;
      }
      case 0xc0206944u: {  // SIOCGIFDEVMTU
        int32_t devmtu[] = {umtu, 1280, umtu};
        return answer(devmtu);
      }
      case 0x8080691au: {  // SIOCAIFADDR_IN6 (struct in6_aliasreq, 128 bytes)
        uint8_t req[128] = {};
        if (!copy_in(req, arg, sizeof req)) { *out = Sys::fail(d::EFAULT_); return true; }
        if (req[17] != 30) {
          if (idroid::logf) {
            idroid::logf("utun: SIOCAIFADDR_IN6 bad family %u on %s", req[17], name);
          }
          *out = Sys::fail(d::EINVAL_);
          return true;
        }
        uint8_t addr[16], dst[16] = {}, mask[16] = {};
        memcpy(addr, req + 16 + 8, 16);
        if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80) { addr[2] = 0; addr[3] = 0; }
        bool has_dst = req[45] == 30;
        if (has_dst) {
          memcpy(dst, req + 44 + 8, 16);
          if (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80) { dst[2] = 0; dst[3] = 0; }
        }
        if (req[73] == 30) {
          memcpy(mask, req + 72 + 8, 16);
        } else if (req[72] >= 8) {
          size_t copy_n = std::min<size_t>(16u, req[72] > 8 ? req[72] - 8 : 0);
          if (copy_n) memcpy(mask, req + 72 + 8, copy_n);
        }
        *out = utun::add_addr6(name, addr, dst, has_dst, mask) ? Sys::ok() : Sys::fail(d::ENOMEM_);
        if (!out->err) {
          if (idroid::logf) {
            char addr_str[INET6_ADDRSTRLEN] = {};
            inet_ntop(AF_INET6, addr, addr_str, sizeof addr_str);
            idroid::logf("utun: add_addr6 %s addr=%s (has_dst=%d)", name, addr_str,
                         has_dst ? 1 : 0);
          }
          necp_route_event();
        }
        return true;
      }
      case 0x81206919u: {  // SIOCDIFADDR_IN6 (struct in6_ifreq)
        uint8_t sa[28] = {};
        if (!copy_in(sa, arg + 16, sizeof sa)) { *out = Sys::fail(d::EFAULT_); return true; }
        uint8_t addr[16];
        memcpy(addr, sa + 8, 16);
        if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80) { addr[2] = 0; addr[3] = 0; }
        utun::del_addr6(name, addr);
        necp_route_event();
        *out = Sys::ok();
        return true;
      }
      case 0xc1206921u: {  // SIOCGIFADDR_IN6
        const auto* a = first_addr();
        if (!a) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
        uint8_t sa[28];
        const uint32_t scope = (a->addr[0] == 0xfe && (a->addr[1] & 0xc0) == 0x80) ? uinfo.ifindex : 0;
        put_sin6(sa, a->addr, scope);
        return answer(sa);
      }
      case 0xc1206922u: {  // SIOCGIFDSTADDR_IN6
        const auto* a = first_addr();
        if (!a || !a->has_dst) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
        uint8_t sa[28];
        const uint32_t scope = (a->dst[0] == 0xfe && (a->dst[1] & 0xc0) == 0x80) ? uinfo.ifindex : 0;
        put_sin6(sa, a->dst, scope);
        return answer(sa);
      }
      case 0xc1206925u: {  // SIOCGIFNETMASK_IN6
        const auto* a = first_addr();
        if (!a) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
        uint8_t sa[28];
        put_sin6(sa, a->mask, 0);
        return answer(sa);
      }
      case 0xc1206949u: return answer(int32_t{0});  // SIOCGIFAFLAG_IN6
      case 0xc030694cu: {  // SIOCGIFINFO_IN6
        struct NdInfo {
          uint32_t link_mtu, max_mtu, base_reachable, reachable, retrans, flags;
          int32_t recalc;
          uint8_t hop_limit, received_ra, collisions, pad;
        };
        uint32_t link = static_cast<uint32_t>(umtu);
        return answer(NdInfo{link, link, 30000, 30000, 1000, 1, 0, 64, 0, 0, 0});
      }
      case 0xc0206950u:  // SIOCPROTOATTACH
      case 0xc0206926u:  // SIOCAUTOADDR
      case 0xc080696eu:  // SIOCPROTOATTACH_IN6_64
      case 0xc0806982u: {  // SIOCLL_START_64
        uint8_t request[128];
        *out = copy_in(request, arg, (cmd >> 16) & 0x1fff) ? Sys::ok() : Sys::fail(d::EFAULT_);
        return true;
      }
      case 0xc020695bu:  // SIOCGIFCAP
      case 0xc020695fu:  // SIOCGIFWAKEFLAGS (_IOWR('i', 95, struct ifreq))
      case 0xc020698eu: return answer(uint64_t{0});  // SIOCGIFEFLAGS
      case 0xc02069a0u:  // SIOCGIFEXPENSIVE
      case 0xc02069adu: return answer(uint32_t{0});  // SIOCGIFFUNCTIONALTYPE
      case 0xc020698au: return answer(int32_t{100});  // SIOCGIFLINKQUALITYMETRIC
      case 0xc02069d9u: return answer(static_cast<uint64_t>(uinfo.generation));  // SIOCGIFGENERATIONID
      case 0xc020699fu: {  // SIOCGIFTYPE: IFT_OTHER
        uint32_t kind[] = {1u, 0u, 0u};
        return answer(kind);
      }
      case 0xc02869aeu: {  // SIOCSIFNETSIGNATURE (_IOWR('i', 174, struct if_nsreq))
        uint8_t req[40];
        *out = copy_in(req, arg, sizeof req) ? Sys::ok() : Sys::fail(d::EFAULT_);
        return true;
      }
      case 0xc02869afu:  // SIOCGIFNETSIGNATURE (_IOWR('i', 175, struct if_nsreq))
        *out = Sys::fail(d::ENOENT_);
        return true;
      case 0xc02069dau:  // SIOCSIFDIRECTLINK (_IOWR('i', 218, struct ifreq))
      case 0xc02069ddu: {  // SIOCSIFDIRECTLINK on macOS 27 (_IOWR('i', 221, struct ifreq))
        int32_t val = 0;
        if (!copy_in(&val, arg + 16, sizeof val)) { *out = Sys::fail(d::EFAULT_); return true; }
        utun::set_directlink(name, val ? 1u : 0u);
        *out = Sys::ok();
        return true;
      }
      case 0xc02069dbu:  // SIOCGIFDIRECTLINK (_IOWR('i', 219, struct ifreq))
      case 0xc02069deu:  // SIOCGIFDIRECTLINK on macOS 27 (_IOWR('i', 222, struct ifreq))
        return answer(static_cast<int32_t>(uinfo.directlink));
      case 0xc020695cu:  // SIOCSIFMANAGEMENT
      case 0xc02069a1u:  // SIOCSIFEXPENSIVE
      case 0xc02069a2u:  // SIOCSIF2KCL
      case 0xc02069a9u:  // SIOCSIFINTERFACESTATE
      case 0xc02069bbu:  // SIOCSIFDISABLEOUTPUT
      case 0xc02069cdu:  // SIOCSIFCONSTRAINED
      case 0xc02069d0u:  // SIOCSIFNOACKPRIO
      case 0xc02069d3u: {  // SIOCSIFMARKWAKEPKT
        uint8_t req[16];
        *out = copy_in(req, arg + 16, sizeof req) ? Sys::ok() : Sys::fail(d::EFAULT_);
        return true;
      }
      case 0xc020699du:  // SIOCGIFDELEGATE
      case 0xc02069a3u:  // SIOCGIF2KCL
      case 0xc02069ccu:  // SIOCGIFCONSTRAINED
      case 0xc02069ceu:  // SIOCGIFXFLAGS
        return answer(uint32_t{0});
      case 0xc02c6938u:  // SIOCGIFMEDIA
      case 0xc02c6948u:  // SIOCGIFXMEDIA
      case 0xc0206921u:  // SIOCGIFADDR
      case 0xc0206923u:  // SIOCGIFBRDADDR
      case 0xc0206925u:  // SIOCGIFNETMASK
      case 0xc0206922u:  // SIOCGIFDSTADDR
        *out = Sys::fail(cmd == 0xc02c6938u || cmd == 0xc02c6948u ? d::ENXIO_ : d::EADDRNOTAVAIL_);
        return true;
      default:
        if (idroid::logf) {
          const char* exe = reinterpret_cast<uintptr_t>(idroid::g_exe_path) ? idroid::g_exe_path : "";
          idroid::logf("utun: unhandled ioctl 0x%x on %s for %s", cmd, name, exe);
        }
        return false;
    }
  }
  int32_t mtu = lo ? 16384 : 1500;
  switch (cmd) {
    case 0xc0206911u:  // SIOCGIFFLAGS
      return answer(static_cast<int16_t>(lo ? 0x8049 : en0_flags(net_if_info())));
    case 0xc0206922u: {  // SIOCGIFDSTADDR: Ethernet is not point-to-point
      if (!lo) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
      uint8_t sa[16];
      put_sin(sa, htonl(0x7f000001));
      return answer(sa);
    }
    case 0xc030694cu: {  // SIOCGIFINFO_IN6, in6_ondireq (bsd/netinet6/nd6.h)
      struct NdInfo {
        uint32_t link_mtu, max_mtu, base_reachable, reachable, retrans, flags;
        int32_t recalc;
        uint8_t hop_limit, received_ra, collisions, pad;
      };
      static_assert(sizeof(NdInfo) == 32);
      uint32_t link = static_cast<uint32_t>(mtu);
      return answer(NdInfo{link, link, 30000, 30000, 1000, 1, 0, 64, 0, 0, 0});
    }
    // SIOCGIFAFLAG_IN6 (in6_ifreq): the addresses listed for en0 are the host's usable
    // ones, none tentative, duplicated or detached.
    case 0xc1206949u: return answer(int32_t{0});
    case 0xc038694eu: {  // SIOCGNBRINFO_IN6 (struct in6_nbrinfo, 56 bytes on Darwin arm64)
      if (lo) return false;
      uint8_t nbr[56] = {};
      if (!copy_in(nbr, arg, sizeof nbr)) { *out = Sys::fail(d::EFAULT_); return true; }
      uint8_t addr[16];
      memcpy(addr, nbr + 16, 16);
      if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80) { addr[2] = 0; addr[3] = 0; }
      NeighborEntry ne{};
      int64_t rem = 0;
      if (!lookup_neighbor(30, addr, &ne, &rem)) {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      int64_t asked = 0;
      int32_t isrouter = 0;
      int32_t state = 2;  // ND6_LLINFO_REACHABLE
      int32_t expire = static_cast<int32_t>(time(nullptr) + rem);
      memcpy(nbr + 32, &asked, 8);
      memcpy(nbr + 40, &isrouter, 4);
      memcpy(nbr + 44, &state, 4);
      memcpy(nbr + 48, &expire, 4);
      *out = copy_out(arg, nbr, sizeof nbr) ? Sys::ok() : Sys::fail(d::EFAULT_);
      return true;
    }
    // The host already owns protocol attachment and autoconfiguration.
    // Acknowledge configd's setup requests only for these two interfaces.
    case 0xc0206950u:  // SIOCPROTOATTACH
    case 0xc0206926u:  // SIOCAUTOADDR
    case 0xc0206928u:  // SIOCARPIPLL
    case 0xc080696eu:  // SIOCPROTOATTACH_IN6_64
    case 0xc0806982u: {  // SIOCLL_START_64
      uint8_t request[128];
      *out = copy_in(request, arg, (cmd >> 16) & 0x1fff) ? Sys::ok() : Sys::fail(d::EFAULT_);
      return true;
    }
    case 0xc0206921u:  // SIOCGIFADDR
    case 0xc0206923u:  // SIOCGIFBRDADDR
    case 0xc0206925u: {  // SIOCGIFNETMASK
      NetIfInfo info = lo ? NetIfInfo{htonl(0x7f000001), htonl(0xff000000), 0} : net_if_info();
      if (auto link = wifi::carplay_link(); !lo && link) {
        info.addr = link.local;
        info.mask = link.mask;
      }
      if (!info.addr || (lo && cmd == 0xc0206923u)) {
        *out = Sys::fail(d::EADDRNOTAVAIL_);
        return true;
      }
      uint8_t sa[16];
      put_sin(sa, cmd == 0xc0206925u ? info.mask : cmd == 0xc0206923u ? info.addr | ~info.mask : info.addr);
      return answer(sa);
    }
    case 0xc0206933u: return answer(mtu);  // SIOCGIFMTU
    case 0xc0206944u: {  // SIOCGIFDEVMTU
      int32_t devmtu[] = {mtu, 68, mtu};
      return answer(devmtu);
    }
    case 0xc020695bu:  // SIOCGIFCAP
    case 0xc020698eu: return answer(uint64_t{0});  // SIOCGIFEFLAGS
    case 0xc020698au: return answer(lo || net_if_info().addr || wifi::carplay_link() ? 100 : -2);  // SIOCGIFLINKQUALITYMETRIC
    case 0xc02069d9u: return answer(uint64_t{1});  // SIOCGIFGENERATIONID
    case 0xc02069a0u: return answer(uint32_t{!lo && !wifi::carplay_link() && network_route().expensive()});  // SIOCGIFEXPENSIVE
    case 0xc02069dbu:  // SIOCGIFDIRECTLINK
    case 0xc02069deu: return answer(int32_t{0});  // SIOCGIFDIRECTLINK on macOS 27
    case 0xc020699fu: {  // SIOCGIFTYPE: IFT, family, subfamily (WIFI=3 when Wi-Fi bridge enabled)
      uint32_t sub = (!lo && wifi::enabled()) ? 3u : 0u;
      uint32_t kind[] = {lo ? 24u : 6u, lo ? 1u : 2u, sub};
      return answer(kind);
    }
    // The functional classification is the one Network.framework already gets
    // from NECP COPY_INTERFACE. It is independent of the Ethernet medium.
    case 0xc02069adu: {  // SIOCGIFFUNCTIONALTYPE
      if (lo) return answer(1u);
      if (wifi::carplay_link()) return answer(3u);  // IFRTYPE_FUNCTIONAL_WIFI_INFRA
      return answer(network_route().functional_type());
    }
    case 0xc02c6938u:  // SIOCGIFMEDIA
    case 0xc02c6948u: {  // SIOCGIFXMEDIA
      if (lo) { *out = Sys::fail(d::ENXIO_); return true; }
      int32_t count;
      uint64_t list;
      if (!copy_in(&count, arg + 32, 4) || !copy_in(&list, arg + 36, 8)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      const auto route = network_route();
      const auto link = wifi::carplay_link();
      const int32_t media = (link || wifi::control_plane()) ? 0x80 : route.media(wifi::enabled());
      if (count > 0 && list && !copy_out(list, &media, sizeof media)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      bool up = link || route.addr != 0 || (wifi::enabled() && wifi::associated());
      int32_t result[] = {media, 0, up ? 3 : 1, up ? media : 0, 1};
      return answer(result);
    }
    default: return false;
  }
}
}  // namespace idroid::trap
