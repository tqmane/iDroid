// SPDX-License-Identifier: GPL-3.0-or-later

// BSD networking: AF_UNIX, AF_INET, AF_INET6, AF_ROUTE and PF_SYSTEM sockets; sockaddr,
// msghdr/cmsghdr (SCM_RIGHTS, IP_RECVDSTADDR, IP_RECVIF, IP_RECVTTL, IP_PKTINFO,
// IPV6_PKTINFO, IPV6_HOPLIMIT) and sockopt translation between 64-bit Darwin and 64-bit
// Linux/Android; XNU non-blocking AF_UNIX SOCK_DGRAM send semantics (ENOBUFS on full peer
// receive queue); connectx/disconnectx/sendmsg_x/recvmsg_x; interface discovery via
// sysctl(CTL_NET, PF_ROUTE, 0, af, NET_RT_IFLIST/NET_RT_IFLIST2) and SIOCGIF* ioctls (with
// UDP route probing fallback when Android SELinux restricts NETLINK_ROUTE).
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <vector>

#include "darwin.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "trap.h"
#include "vm.h"
#include "gen/trap_names.inc"

namespace idroid::trap {
namespace {

using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }
Sys host(long r) { return r < 0 ? Sys::fail(d::err(errno)) : Sys::ok(static_cast<uint64_t>(r)); }

constexpr int kDarwinAfUnspec = 0;
constexpr int kDarwinAfUnix = 1;
constexpr int kDarwinAfInet = 2;
constexpr int kDarwinAfRoute = 17;
constexpr int kDarwinAfLink = 18;
constexpr int kDarwinAfInet6 = 30;
constexpr int kDarwinAfSystem = 32;

// Fork-safe spinlock (replaces std::mutex so multi-threaded processes calling fork() never
// leave a child with a permanently locked mutex).
struct SpinLock {
  std::atomic<int> v{0};
  void lock() {
    while (v.exchange(1, std::memory_order_acquire)) sched_yield();
  }
  void unlock() { v.store(0, std::memory_order_release); }
  void reset() { v.store(0, std::memory_order_relaxed); }
};

struct SpinHold {
  SpinLock& l;
  explicit SpinHold(SpinLock& l) : l(l) { l.lock(); }
  ~SpinHold() { l.unlock(); }
};

// Lock-free per-fd socket kind & Darwin control-message request flags.
//   g_fd_kind[fd]: 0 = unknown (probe lazily), 1 = non-AF_UNIX-SOCK_DGRAM, 2 = AF_UNIX SOCK_DGRAM.
//   g_fd_cmsg_flags[fd]: tracks Darwin IP_RECVDSTADDR (7), IP_RECVIF (20), IP_PKTINFO (26),
//     and RFC 2292 vs RFC 3542 IPv6 cmsg type numbering requested via setsockopt().
constexpr int kFdCap = 4096;
constexpr uint8_t kFdUnknown = 0;
constexpr uint8_t kFdOther = 1;
constexpr uint8_t kFdUnixDgram = 2;

constexpr uint8_t kCmsgIpRecvDstAddr = 0x01;   // Darwin IP_RECVDSTADDR (7)
constexpr uint8_t kCmsgIpRecvIf = 0x02;        // Darwin IP_RECVIF (20)
constexpr uint8_t kCmsgIpPktInfo = 0x04;       // Darwin IP_PKTINFO (26)
constexpr uint8_t kCmsgIpv6_2292Pkt = 0x08;    // Darwin IPV6_2292PKTINFO (19) vs IPV6_PKTINFO (46)
constexpr uint8_t kCmsgIpv6_2292Hop = 0x10;    // Darwin IPV6_2292HOPLIMIT (20) vs IPV6_HOPLIMIT (47)

std::atomic<uint8_t> g_fd_kind[kFdCap];
std::atomic<uint8_t> g_fd_cmsg_flags[kFdCap];

bool is_unix_dgram_fd(int fd) {
  if (fd < 0) return false;
  if (fd < kFdCap) {
    uint8_t k = g_fd_kind[fd].load(std::memory_order_relaxed);
    if (k == kFdOther) return false;
    if (k == kFdUnixDgram) return true;
  }
  struct stat st{};
  uint8_t k = kFdOther;
  if (fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
    int dom = 0, typ = 0;
    socklen_t dl = sizeof dom, tl = sizeof typ;
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &dl) == 0 && dom == AF_UNIX &&
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &typ, &tl) == 0 && typ == SOCK_DGRAM) {
      k = kFdUnixDgram;
    }
  }
  if (fd < kFdCap) g_fd_kind[fd].store(k, std::memory_order_relaxed);
  return k == kFdUnixDgram;
}

// On XNU (uipc_usrreq.c uipc_send), AF_UNIX SOCK_DGRAM sends never block when the peer's
// receive queue is full: they immediately fail with ENOBUFS (55), whereas Linux's default
// max_dgram_qlen=10 blocks forever in unix_dgram_sendmsg (freezing launchd during early boot
// before logd drains /private/var/run/syslog).
int unix_dgram_wouldblock_err(int fd, bool caller_dontwait) {
  if (caller_dontwait) return d::EAGAIN_;
  int fl = fcntl(fd, F_GETFL);
  if (fl >= 0 && (fl & O_NONBLOCK)) return d::EAGAIN_;
  return d::ENOBUFS_;
}

// Maps long host AF_UNIX paths (>= 108 bytes, e.g. deep iOS app-group container paths inside
// Android's /data/user/0/<pkg>/files/root/...) to a short deterministic path in shm_dir() and
// remembers the guest path so getsockname/getpeername can report it back.
struct UnixLongEntry {
  uint64_t hash;
  char short_host[108];
  char guest_path[256];
};
SpinLock g_unix_lock;
UnixLongEntry g_unix_map[64];
int g_unix_next = 0;

uint64_t fnv64(const char* s) {
  uint64_t h = 14695981039346656037ull;
  for (const auto* p = reinterpret_cast<const uint8_t*>(s); *p; ++p)
    h = (h ^ *p) * 1099511628211ull;
  return h;
}

void ensure_parent_dir(const char* host_path) {
  char dir[path::kMax];
  snprintf(dir, sizeof dir, "%s", host_path);
  if (char* slash = strrchr(dir, '/')) {
    *slash = 0;
    if (dir[0]) mkdir(dir, 0755);
  }
}

// ---- Host active address snapshot (getifaddrs + zero-packet UDP route probe) ---------------

struct HostNetSnapshot {
  uint64_t at_sec = 0;
  uint32_t host_lo_ifindex = 1;
  uint32_t host_en_ifindex = 0;
  bool has_v4 = false;
  in_addr v4_addr{};
  in_addr v4_mask{};
  in_addr v4_bcast{};
  bool has_v6 = false;
  in6_addr v6_addr{};
  in6_addr v6_mask{};
};
SpinLock g_snap_lock;
HostNetSnapshot g_snap;

HostNetSnapshot current_net_snapshot() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  uint64_t now = static_cast<uint64_t>(ts.tv_sec);
  {
    SpinHold lk(g_snap_lock);
    if (g_snap.at_sec && now - g_snap.at_sec < 2) return g_snap;
  }

  HostNetSnapshot s{};
  s.at_sec = now ? now : 1;
  if (unsigned lo_idx = if_nametoindex("lo"); lo_idx > 0) s.host_lo_ifindex = lo_idx;

  struct ifaddrs* list = nullptr;
  if (getifaddrs(&list) == 0 && list) {
    for (struct ifaddrs* ifa = list; ifa; ifa = ifa->ifa_next) {
      if (!ifa->ifa_addr || !(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
      bool preferred = ifa->ifa_name && (strncmp(ifa->ifa_name, "wlan", 4) == 0 ||
                                         strncmp(ifa->ifa_name, "eth", 3) == 0);
      if (ifa->ifa_addr->sa_family == AF_INET && (!s.has_v4 || preferred)) {
        s.has_v4 = true;
        s.v4_addr = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr)->sin_addr;
        if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET)
          s.v4_mask = reinterpret_cast<const sockaddr_in*>(ifa->ifa_netmask)->sin_addr;
        else
          s.v4_mask.s_addr = htonl(0xffffff00u);
        s.v4_bcast.s_addr = (s.v4_addr.s_addr & s.v4_mask.s_addr) | ~s.v4_mask.s_addr;
        if (ifa->ifa_name) {
          if (unsigned idx = if_nametoindex(ifa->ifa_name); idx > 0) s.host_en_ifindex = idx;
        }
      } else if (ifa->ifa_addr->sa_family == AF_INET6 && (!s.has_v6 || preferred)) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
        if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) continue;
        s.has_v6 = true;
        s.v6_addr = sin6->sin6_addr;
        if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET6)
          s.v6_mask = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_netmask)->sin6_addr;
        else
          memset(&s.v6_mask, 0xff, 8);
        if (!s.host_en_ifindex && ifa->ifa_name) {
          if (unsigned idx = if_nametoindex(ifa->ifa_name); idx > 0) s.host_en_ifindex = idx;
        }
      }
    }
    freeifaddrs(list);
  }

  // Fallback for Android 11+ untrusted_app SELinux where NETLINK_ROUTE RTM_GETLINK is blocked:
  // UDP connect() sends zero packets and lets the Linux routing table fill getsockname().
  if (!s.has_v4) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
      sockaddr_in dst{};
      dst.sin_family = AF_INET;
      dst.sin_port = htons(53);
      dst.sin_addr.s_addr = htonl(0x08080808u);  // 8.8.8.8
      sockaddr_in loc{};
      socklen_t llen = sizeof loc;
      if (connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0 &&
          getsockname(fd, reinterpret_cast<sockaddr*>(&loc), &llen) == 0 &&
          loc.sin_addr.s_addr != 0 && loc.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
        s.has_v4 = true;
        s.v4_addr = loc.sin_addr;
        s.v4_mask.s_addr = htonl(0xffffff00u);
        s.v4_bcast.s_addr = (s.v4_addr.s_addr & s.v4_mask.s_addr) | ~s.v4_mask.s_addr;
      }
      close(fd);
    }
  }
  if (!s.has_v6) {
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
      sockaddr_in6 dst{};
      dst.sin6_family = AF_INET6;
      dst.sin6_port = htons(53);
      inet_pton(AF_INET6, "2001:4860:4860::8888", &dst.sin6_addr);
      sockaddr_in6 loc{};
      socklen_t llen = sizeof loc;
      if (connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0 &&
          getsockname(fd, reinterpret_cast<sockaddr*>(&loc), &llen) == 0 &&
          !IN6_IS_ADDR_UNSPECIFIED(&loc.sin6_addr) && !IN6_IS_ADDR_LOOPBACK(&loc.sin6_addr) &&
          !IN6_IS_ADDR_LINKLOCAL(&loc.sin6_addr)) {
        s.has_v6 = true;
        s.v6_addr = loc.sin6_addr;
        memset(&s.v6_mask, 0xff, 8);
      }
      close(fd);
    }
  }
  if (!s.host_en_ifindex) {
    static const char* const kCommonIfs[] = {"wlan0", "eth0", "wlan1"};
    for (const char* name : kCommonIfs) {
      if (unsigned idx = if_nametoindex(name); idx > 0) {
        s.host_en_ifindex = idx;
        break;
      }
    }
  }

  SpinHold lk(g_snap_lock);
  g_snap = s;
  return s;
}

uint32_t guest_ifindex_to_host(uint32_t gidx, bool for_multicast_or_linklocal) {
  if (gidx == 0) return 0;
  HostNetSnapshot s = current_net_snapshot();
  if (gidx == 1) return s.host_lo_ifindex;
  if (gidx == 2) return for_multicast_or_linklocal ? s.host_en_ifindex : 0;
  return 0;
}

// Translates a guest Darwin sockaddr into a Linux sockaddr_storage. Returns 0 or a Darwin errno.
int sockaddr_to_linux(uint64_t gaddr, uint32_t glen, sockaddr_storage* out, socklen_t* out_len,
                      bool for_bind = false) {
  *out = {};
  *out_len = 0;
  if (!gaddr || glen < 2) return d::EINVAL_;
  if (glen > 256) glen = 256;
  if (!vm::range_in_guest(gaddr, glen)) return d::EFAULT_;
  uint8_t raw[256] = {};
  memcpy(raw, gp<void>(gaddr), glen);
  uint8_t family = raw[1];
  // Callers occasionally pass sin_family in the 16-bit LE slot with sa_len == family (0x02 0x00).
  if (family == 0 && raw[0] != 0) family = raw[0];

  switch (family) {
    case kDarwinAfUnspec: {
      out->ss_family = AF_UNSPEC;
      *out_len = sizeof(sa_family_t);
      return 0;
    }
    case kDarwinAfInet: {
      if (glen < 16) return d::EINVAL_;
      auto* sin = reinterpret_cast<sockaddr_in*>(out);
      sin->sin_family = AF_INET;
      memcpy(&sin->sin_port, raw + 2, 2);
      memcpy(&sin->sin_addr, raw + 4, 4);
      *out_len = sizeof(sockaddr_in);
      return 0;
    }
    case kDarwinAfInet6: {
      if (glen < 28) return d::EINVAL_;
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(out);
      sin6->sin6_family = AF_INET6;
      memcpy(&sin6->sin6_port, raw + 2, 2);
      memcpy(&sin6->sin6_flowinfo, raw + 4, 4);
      memcpy(&sin6->sin6_addr, raw + 8, 16);
      uint32_t scope = 0;
      memcpy(&scope, raw + 24, 4);
      if (scope != 0) {
        bool need_scope = IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) ||
                          IN6_IS_ADDR_MULTICAST(&sin6->sin6_addr);
        scope = guest_ifindex_to_host(scope, need_scope);
      }
      sin6->sin6_scope_id = scope;
      *out_len = sizeof(sockaddr_in6);
      return 0;
    }
    case kDarwinAfUnix: {
      uint8_t slen = raw[0];
      uint32_t limit = glen;
      if (slen >= 2 && slen < limit) limit = slen;
      char gpath_raw[256] = {};
      if (limit > 2) {
        size_t plen = limit - 2;
        if (plen >= sizeof gpath_raw) plen = sizeof gpath_raw - 1;
        memcpy(gpath_raw, raw + 2, plen);
        gpath_raw[plen] = 0;
      }
      auto* sun = reinterpret_cast<sockaddr_un*>(out);
      sun->sun_family = AF_UNIX;
      if (!gpath_raw[0]) {
        *out_len = sizeof(sa_family_t);
        return 0;
      }
      char hpath[path::kMax], gnorm[path::kMax];
      if (int e = path::resolve(gpath_raw, false, hpath, gnorm)) return e;
      if (strlen(hpath) < sizeof(sun->sun_path)) {
        if (for_bind) ensure_parent_dir(hpath);
        snprintf(sun->sun_path, sizeof sun->sun_path, "%s", hpath);
      } else {
        const char* sdir = path::shm_dir();
        mkdir(sdir, 0777);
        uint64_t h = fnv64(gnorm);
        snprintf(sun->sun_path, sizeof sun->sun_path, "%s/u-%016llx", sdir,
                 static_cast<unsigned long long>(h));
        SpinHold lk(g_unix_lock);
        int slot = -1;
        for (int i = 0; i < 64; ++i) {
          if (g_unix_map[i].hash == h) { slot = i; break; }
        }
        if (slot < 0) slot = g_unix_next++ % 64;
        g_unix_map[slot].hash = h;
        snprintf(g_unix_map[slot].short_host, sizeof g_unix_map[slot].short_host, "%s", sun->sun_path);
        snprintf(g_unix_map[slot].guest_path, sizeof g_unix_map[slot].guest_path, "%s", gnorm);
      }
      *out_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + strlen(sun->sun_path) + 1);
      return 0;
    }
    default:
      return d::EAFNOSUPPORT_;
  }
}

// Writes a Linux sockaddr into guest memory in Darwin format (`sa_len`, `sa_family`, ...).
void sockaddr_to_darwin(const sockaddr_storage& ss, socklen_t slen, uint64_t gaddr, uint64_t glen_ptr) {
  if (!glen_ptr || !vm::range_in_guest(glen_ptr, 4)) return;
  uint32_t cap = 0;
  memcpy(&cap, gp<void>(glen_ptr), 4);
  uint8_t out[128] = {};
  uint32_t dlen = 0;

  if (ss.ss_family == AF_INET && slen >= sizeof(sockaddr_in)) {
    const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
    dlen = 16;
    out[0] = 16;
    out[1] = kDarwinAfInet;
    memcpy(out + 2, &sin->sin_port, 2);
    memcpy(out + 4, &sin->sin_addr, 4);
  } else if (ss.ss_family == AF_INET6 && slen >= sizeof(sockaddr_in6)) {
    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
    dlen = 28;
    out[0] = 28;
    out[1] = kDarwinAfInet6;
    memcpy(out + 2, &sin6->sin6_port, 2);
    memcpy(out + 4, &sin6->sin6_flowinfo, 4);
    memcpy(out + 8, &sin6->sin6_addr, 16);
    uint32_t scope = sin6->sin6_scope_id;
    if (scope != 0) scope = IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ? 1u : 2u;
    memcpy(out + 24, &scope, 4);
  } else if (ss.ss_family == AF_UNIX) {
    const auto* sun = reinterpret_cast<const sockaddr_un*>(&ss);
    const char* gpath = "";
    char stripped[path::kMax] = {};
    if (slen > offsetof(sockaddr_un, sun_path) && sun->sun_path[0]) {
      size_t rl = strlen(path::root());
      if (strncmp(sun->sun_path, path::root(), rl) == 0) {
        gpath = sun->sun_path[rl] ? sun->sun_path + rl : "/";
      } else {
        SpinHold lk(g_unix_lock);
        for (const auto& e : g_unix_map) {
          if (e.hash && strcmp(e.short_host, sun->sun_path) == 0) {
            snprintf(stripped, sizeof stripped, "%s", e.guest_path);
            gpath = stripped;
            break;
          }
        }
        if (!gpath[0]) gpath = sun->sun_path;
      }
    }
    size_t plen = strlen(gpath);
    if (plen > 103) plen = 103;
    dlen = static_cast<uint32_t>(2 + plen + (plen ? 1 : 0));
    out[0] = static_cast<uint8_t>(dlen);
    out[1] = kDarwinAfUnix;
    if (plen) memcpy(out + 2, gpath, plen + 1);
  } else {
    dlen = 2;
    out[0] = 2;
    out[1] = kDarwinAfUnspec;
  }

  if (gaddr && cap > 0 && vm::range_in_guest(gaddr, cap < dlen ? cap : dlen)) {
    uint32_t copy_n = cap < dlen ? cap : dlen;
    memobj::prepare_write(gaddr, copy_n);
    memcpy(gp<void>(gaddr), out, copy_n);
  }
  memobj::prepare_write(glen_ptr, 4);
  memcpy(gp<void>(glen_ptr), &dlen, 4);
}

int msg_flags_to_linux(uint32_t df, bool is_send) {
  int lf = is_send ? MSG_NOSIGNAL : 0;
  if (df & 0x01) lf |= MSG_OOB;
  if (df & 0x02) lf |= MSG_PEEK;
  if (df & 0x04) lf |= MSG_DONTROUTE;
  if (df & 0x08) lf |= MSG_EOR;
  if (df & 0x40) lf |= MSG_WAITALL;
  if (df & 0x80) lf |= MSG_DONTWAIT;
  return lf;
}

uint32_t msg_flags_to_darwin(int lf) {
  uint32_t df = 0;
  if (lf & MSG_OOB) df |= 0x01;
  if (lf & MSG_EOR) df |= 0x08;
  if (lf & MSG_TRUNC) df |= 0x10;
  if (lf & MSG_CTRUNC) df |= 0x20;
  return df;
}

// Darwin 64-bit struct msghdr (48 bytes).
struct DarwinMsghdr {
  uint64_t msg_name;
  uint32_t msg_namelen;
  uint32_t pad0;
  uint64_t msg_iov;
  int32_t msg_iovlen;
  uint32_t pad1;
  uint64_t msg_control;
  uint32_t msg_controllen;
  int32_t msg_flags;
};
static_assert(sizeof(DarwinMsghdr) == 48);

// Darwin 64-bit struct msghdr_x (56 bytes, used by sendmsg_x / recvmsg_x).
struct DarwinMsghdrX {
  DarwinMsghdr hdr;
  uint64_t msg_datalen;
};
static_assert(sizeof(DarwinMsghdrX) == 56);

// Darwin cmsghdr is 12 bytes (uint32_t cmsg_len, int32_t level, int32_t type) and 4-byte aligned.
constexpr uint32_t darwin_cmsg_align(uint32_t n) { return (n + 3u) & ~3u; }

void build_darwin_sdl(uint8_t sdl[20], bool is_lo) {
  memset(sdl, 0, 20);
  uint16_t index = is_lo ? 1 : 2;
  sdl[0] = 20;
  sdl[1] = kDarwinAfLink;
  memcpy(sdl + 2, &index, 2);
  sdl[4] = is_lo ? 0x18 /*IFT_LOOP*/ : 0x06 /*IFT_ETHER*/;
  sdl[5] = 3;
  sdl[6] = is_lo ? 0 : 6;
  sdl[7] = 0;
  memcpy(sdl + 8, is_lo ? "lo0" : "en0", 3);
  if (!is_lo) {
    static const uint8_t kMac[6] = {0x02, 0x00, 0x5e, 0x10, 0x27, 0x01};
    memcpy(sdl + 11, kMac, 6);
  }
}

void cmsg_darwin_to_linux(uint64_t gctrl, uint32_t gclen, const sockaddr_storage* dst_sa,
                          std::vector<uint8_t>* lbuf) {
  lbuf->clear();
  if (!gctrl || gclen < 12 || gclen > 65536 || !vm::range_in_guest(gctrl, gclen)) return;
  const uint8_t* p = gp<uint8_t>(gctrl);
  uint32_t off = 0;

  auto append_linux_cmsg = [&](int llevel, int ltype, const void* data, size_t len) {
    size_t space = CMSG_SPACE(len);
    size_t cur = lbuf->size();
    lbuf->resize(cur + space, 0);
    auto* ch = reinterpret_cast<cmsghdr*>(lbuf->data() + cur);
    ch->cmsg_len = CMSG_LEN(len);
    ch->cmsg_level = llevel;
    ch->cmsg_type = ltype;
    if (len && data) memcpy(CMSG_DATA(ch), data, len);
  };

  while (off + 12 <= gclen) {
    uint32_t clen;
    int32_t dlevel, dtype;
    memcpy(&clen, p + off, 4);
    memcpy(&dlevel, p + off + 4, 4);
    memcpy(&dtype, p + off + 8, 4);
    if (clen < 12 || off + clen > gclen) break;
    uint32_t payload = clen - 12;
    const uint8_t* cdata = p + off + 12;

    if (dlevel == 0xffff) {  // SOL_SOCKET
      if (dtype == 0x01 && payload > 0) append_linux_cmsg(SOL_SOCKET, SCM_RIGHTS, cdata, payload);
      else if (dtype == 0x02 && payload > 0) append_linux_cmsg(SOL_SOCKET, SO_TIMESTAMP, cdata, payload);
    } else if (dlevel == IPPROTO_IP) {
      if (dtype == 7 /*IP_RECVDSTADDR / IP_SENDSRCADDR*/ && payload >= 4) {
        in_pktinfo pkt{};
        memcpy(&pkt.ipi_spec_dst, cdata, 4);
        append_linux_cmsg(IPPROTO_IP, IP_PKTINFO, &pkt, sizeof pkt);
      } else if (dtype == 26 /*IP_PKTINFO*/ && payload >= sizeof(in_pktinfo)) {
        in_pktinfo pkt{};
        memcpy(&pkt, cdata, sizeof pkt);
        bool mcast = dst_sa && dst_sa->ss_family == AF_INET &&
                     IN_MULTICAST(ntohl(reinterpret_cast<const sockaddr_in*>(dst_sa)->sin_addr.s_addr));
        pkt.ipi_ifindex = static_cast<int>(
            guest_ifindex_to_host(static_cast<uint32_t>(pkt.ipi_ifindex), mcast));
        append_linux_cmsg(IPPROTO_IP, IP_PKTINFO, &pkt, sizeof pkt);
      } else if ((dtype == 24 || dtype == 4) && payload >= 1) {
        int ttl = (payload >= 4) ? 0 : cdata[0];
        if (payload >= 4) memcpy(&ttl, cdata, 4);
        append_linux_cmsg(IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
      } else if (dtype == 3 && payload >= 1) {
        int tos = (payload >= 4) ? 0 : cdata[0];
        if (payload >= 4) memcpy(&tos, cdata, 4);
        append_linux_cmsg(IPPROTO_IP, IP_TOS, &tos, sizeof tos);
      }
    } else if (dlevel == IPPROTO_IPV6) {
      if ((dtype == 46 || dtype == 19 || dtype == 61) && payload >= sizeof(in6_pktinfo)) {
        in6_pktinfo pkt6{};
        memcpy(&pkt6, cdata, sizeof pkt6);
        bool need_if = false;
        if (dst_sa && dst_sa->ss_family == AF_INET6) {
          const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(dst_sa);
          need_if = IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) ||
                    IN6_IS_ADDR_MULTICAST(&sin6->sin6_addr);
        }
        pkt6.ipi6_ifindex = guest_ifindex_to_host(pkt6.ipi6_ifindex, need_if);
        append_linux_cmsg(IPPROTO_IPV6, IPV6_PKTINFO, &pkt6, sizeof pkt6);
      } else if ((dtype == 47 || dtype == 20 || dtype == 37) && payload >= 1) {
        int hops = (payload >= 4) ? 0 : cdata[0];
        if (payload >= 4) memcpy(&hops, cdata, 4);
        append_linux_cmsg(IPPROTO_IPV6, IPV6_HOPLIMIT, &hops, sizeof hops);
      } else if ((dtype == 36 || dtype == 35) && payload >= 1) {
        int tc = (payload >= 4) ? 0 : cdata[0];
        if (payload >= 4) memcpy(&tc, cdata, 4);
        append_linux_cmsg(IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof tc);
      }
    }
    off += darwin_cmsg_align(clen);
  }
}

uint32_t cmsg_linux_to_darwin(int fd, const msghdr& lmsg, uint64_t gctrl, uint32_t gcap,
                              uint32_t* dflags_inout) {
  if (!gctrl || gcap < 12 || !vm::range_in_guest(gctrl, gcap)) return 0;
  memobj::prepare_write(gctrl, gcap);
  uint8_t* dst = gp<uint8_t>(gctrl);
  uint32_t written = 0;
  const uint8_t req = (fd >= 0 && fd < kFdCap)
                          ? g_fd_cmsg_flags[fd].load(std::memory_order_relaxed)
                          : 0;

  auto emit = [&](int32_t dlevel, int32_t dtype, const void* payload_ptr, uint32_t payload_len) -> bool {
    uint32_t dlen = 12 + payload_len;
    uint32_t aligned = darwin_cmsg_align(dlen);
    if (written + dlen > gcap) {
      *dflags_inout |= 0x20;  // MSG_CTRUNC
      return false;
    }
    uint32_t clear_n = (written + aligned <= gcap) ? aligned : (gcap - written);
    memset(dst + written, 0, clear_n);
    memcpy(dst + written, &dlen, 4);
    memcpy(dst + written + 4, &dlevel, 4);
    memcpy(dst + written + 8, &dtype, 4);
    if (payload_len && payload_ptr) memcpy(dst + written + 12, payload_ptr, payload_len);
    written += (written + aligned <= gcap) ? aligned : dlen;
    return true;
  };

  for (cmsghdr* ch = CMSG_FIRSTHDR(const_cast<msghdr*>(&lmsg)); ch;
       ch = CMSG_NXTHDR(const_cast<msghdr*>(&lmsg), ch)) {
    if (ch->cmsg_len < CMSG_LEN(0)) break;
    uint32_t payload = static_cast<uint32_t>(ch->cmsg_len - CMSG_LEN(0));
    const uint8_t* cdata = CMSG_DATA(ch);

    if (ch->cmsg_level == SOL_SOCKET) {
      if (ch->cmsg_type == SCM_RIGHTS) {
        int nfds = static_cast<int>(payload / sizeof(int));
        for (int i = 0; i < nfds; ++i) {
          int rfd = -1;
          memcpy(&rfd, cdata + i * sizeof(int), sizeof(int));
          if (rfd >= 0 && rfd < kFdCap) {
            g_fd_kind[rfd].store(kFdUnknown, std::memory_order_relaxed);
            g_fd_cmsg_flags[rfd].store(0, std::memory_order_relaxed);
          }
        }
        if (!emit(0xffff, 0x01, cdata, payload)) {
          for (int i = 0; i < nfds; ++i) {
            int rfd = -1;
            memcpy(&rfd, cdata + i * sizeof(int), sizeof(int));
            if (rfd >= 0) close(rfd);
          }
          break;
        }
      } else if (ch->cmsg_type == SO_TIMESTAMP) {
        if (!emit(0xffff, 0x02, cdata, payload)) break;
      }
    } else if (ch->cmsg_level == IPPROTO_IP) {
      if (ch->cmsg_type == IP_PKTINFO && payload >= sizeof(in_pktinfo)) {
        in_pktinfo pkt{};
        memcpy(&pkt, cdata, sizeof pkt);
        bool is_lo = (ntohl(pkt.ipi_addr.s_addr) >> 24) == 127 ||
                     (ntohl(pkt.ipi_spec_dst.s_addr) >> 24) == 127;
        uint8_t ip_bits = req & (kCmsgIpRecvDstAddr | kCmsgIpRecvIf | kCmsgIpPktInfo);
        if (ip_bits == 0) ip_bits = kCmsgIpPktInfo;
        if ((ip_bits & kCmsgIpRecvDstAddr) && !emit(IPPROTO_IP, 7, &pkt.ipi_addr, 4)) break;
        if (ip_bits & kCmsgIpRecvIf) {
          uint8_t sdl[20];
          build_darwin_sdl(sdl, is_lo);
          if (!emit(IPPROTO_IP, 20, sdl, sizeof sdl)) break;
        }
        if (ip_bits & kCmsgIpPktInfo) {
          pkt.ipi_ifindex = is_lo ? 1 : 2;
          if (!emit(IPPROTO_IP, 26, &pkt, sizeof pkt)) break;
        }
      } else if ((ch->cmsg_type == IP_TTL || ch->cmsg_type == 12 /*IP_RECVTTL*/) && payload >= 1) {
        // XNU's IP_RECVTTL (24) delivers a 1-byte u_char (ip->ip_ttl), whereas Linux delivers int.
        int ttl_int = cdata[0];
        if (payload >= 4) memcpy(&ttl_int, cdata, 4);
        uint8_t ttl_byte = static_cast<uint8_t>(ttl_int);
        if (!emit(IPPROTO_IP, 24, &ttl_byte, 1)) break;
      } else if (ch->cmsg_type == IP_TOS && payload >= 1) {
        int tos_int = cdata[0];
        if (payload >= 4) memcpy(&tos_int, cdata, 4);
        uint8_t tos_byte = static_cast<uint8_t>(tos_int);
        if (!emit(IPPROTO_IP, 3, &tos_byte, 1)) break;
      }
    } else if (ch->cmsg_level == IPPROTO_IPV6) {
      if (ch->cmsg_type == IPV6_PKTINFO && payload >= sizeof(in6_pktinfo)) {
        in6_pktinfo pkt6{};
        memcpy(&pkt6, cdata, sizeof pkt6);
        pkt6.ipi6_ifindex = IN6_IS_ADDR_LOOPBACK(&pkt6.ipi6_addr) ? 1u : 2u;
        int32_t dtype = (req & kCmsgIpv6_2292Pkt) ? 19 : 46;
        if (!emit(IPPROTO_IPV6, dtype, &pkt6, sizeof pkt6)) break;
      } else if (ch->cmsg_type == IPV6_HOPLIMIT && payload >= 4) {
        int32_t dtype = (req & kCmsgIpv6_2292Hop) ? 20 : 47;
        if (!emit(IPPROTO_IPV6, dtype, cdata, 4)) break;
      } else if (ch->cmsg_type == IPV6_TCLASS && payload >= 4) {
        if (!emit(IPPROTO_IPV6, 36, cdata, 4)) break;
      }
    }
  }
  return written;
}

ssize_t do_sendmsg_one(int fd, const DarwinMsghdr& dm, uint32_t dflags, int* out_derr) {
  *out_derr = 0;
  if (dm.msg_iovlen < 0 || dm.msg_iovlen > 1024) { *out_derr = d::EMSGSIZE_; return -1; }
  if (dm.msg_iovlen > 0 && !vm::range_in_guest(dm.msg_iov, static_cast<uint64_t>(dm.msg_iovlen) * sizeof(iovec))) {
    *out_derr = d::EFAULT_;
    return -1;
  }
  sockaddr_storage ss{};
  socklen_t sslen = 0;
  if (dm.msg_name && dm.msg_namelen > 0) {
    if (int e = sockaddr_to_linux(dm.msg_name, dm.msg_namelen, &ss, &sslen)) {
      *out_derr = e;
      return -1;
    }
  }
  std::vector<uint8_t> ctrl;
  if (dm.msg_control && dm.msg_controllen > 0)
    cmsg_darwin_to_linux(dm.msg_control, dm.msg_controllen, sslen > 0 ? &ss : nullptr, &ctrl);

  msghdr lm{};
  if (sslen > 0) {
    lm.msg_name = &ss;
    lm.msg_namelen = sslen;
  }
  lm.msg_iov = dm.msg_iovlen > 0 ? gp<iovec>(dm.msg_iov) : nullptr;
  lm.msg_iovlen = static_cast<size_t>(dm.msg_iovlen);
  if (!ctrl.empty()) {
    lm.msg_control = ctrl.data();
    lm.msg_controllen = ctrl.size();
  }
  const bool udgram = is_unix_dgram_fd(fd);
  int lflags = msg_flags_to_linux(dflags, true) | (udgram ? MSG_DONTWAIT : 0);
  ssize_t r = sendmsg(fd, &lm, lflags);
  if (r < 0) {
    if (udgram && (errno == EAGAIN || errno == EWOULDBLOCK))
      *out_derr = unix_dgram_wouldblock_err(fd, (dflags & 0x80) != 0);
    else
      *out_derr = d::err(errno);
  }
  return r;
}

ssize_t do_recvmsg_one(int fd, DarwinMsghdr* dm, uint32_t dflags, int* out_derr) {
  *out_derr = 0;
  if (dm->msg_iovlen < 0 || dm->msg_iovlen > 1024) { *out_derr = d::EMSGSIZE_; return -1; }
  if (dm->msg_iovlen > 0 && !vm::range_in_guest(dm->msg_iov, static_cast<uint64_t>(dm->msg_iovlen) * sizeof(iovec))) {
    *out_derr = d::EFAULT_;
    return -1;
  }
  auto* iov = dm->msg_iovlen > 0 ? gp<iovec>(dm->msg_iov) : nullptr;
  sockaddr_storage ss{};
  uint8_t ctrl[4096];
  msghdr lm{};
  if (dm->msg_name && dm->msg_namelen > 0) {
    lm.msg_name = &ss;
    lm.msg_namelen = sizeof ss;
  }
  lm.msg_iov = iov;
  lm.msg_iovlen = static_cast<size_t>(dm->msg_iovlen);
  if (dm->msg_control && dm->msg_controllen > 0) {
    lm.msg_control = ctrl;
    lm.msg_controllen = sizeof ctrl;
  }
  int lflags = msg_flags_to_linux(dflags, false);
  ssize_t r = recvmsg(fd, &lm, lflags);
  if (r < 0 && errno == EFAULT && dm->msg_iovlen > 0) {
    bool hit = false;
    for (int i = 0; i < dm->msg_iovlen; ++i)
      hit |= memobj::prepare_write(reinterpret_cast<uint64_t>(iov[i].iov_base), iov[i].iov_len);
    if (hit) {
      lm.msg_namelen = (dm->msg_name && dm->msg_namelen > 0) ? sizeof ss : 0;
      lm.msg_controllen = (dm->msg_control && dm->msg_controllen > 0) ? sizeof ctrl : 0;
      r = recvmsg(fd, &lm, lflags);
    }
  }
  if (r < 0) {
    *out_derr = d::err(errno);
    return -1;
  }
  if (dm->msg_name && dm->msg_namelen > 0) {
    uint32_t cap = dm->msg_namelen;
    uint8_t sa_out[128] = {};
    uint32_t dlen = 0;
    if (ss.ss_family == AF_INET && lm.msg_namelen >= sizeof(sockaddr_in)) {
      const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
      dlen = 16;
      sa_out[0] = 16;
      sa_out[1] = kDarwinAfInet;
      memcpy(sa_out + 2, &sin->sin_port, 2);
      memcpy(sa_out + 4, &sin->sin_addr, 4);
    } else if (ss.ss_family == AF_INET6 && lm.msg_namelen >= sizeof(sockaddr_in6)) {
      const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
      dlen = 28;
      sa_out[0] = 28;
      sa_out[1] = kDarwinAfInet6;
      memcpy(sa_out + 2, &sin6->sin6_port, 2);
      memcpy(sa_out + 4, &sin6->sin6_flowinfo, 4);
      memcpy(sa_out + 8, &sin6->sin6_addr, 16);
      uint32_t scope = sin6->sin6_scope_id;
      if (scope != 0) scope = IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ? 1u : 2u;
      memcpy(sa_out + 24, &scope, 4);
    } else if (ss.ss_family == AF_UNIX) {
      const auto* sun = reinterpret_cast<const sockaddr_un*>(&ss);
      const char* gpath = "";
      char stripped[path::kMax] = {};
      if (lm.msg_namelen > offsetof(sockaddr_un, sun_path) && sun->sun_path[0]) {
        size_t rl = strlen(path::root());
        if (strncmp(sun->sun_path, path::root(), rl) == 0) {
          gpath = sun->sun_path[rl] ? sun->sun_path + rl : "/";
        } else {
          SpinHold lk(g_unix_lock);
          for (const auto& e : g_unix_map) {
            if (e.hash && strcmp(e.short_host, sun->sun_path) == 0) {
              snprintf(stripped, sizeof stripped, "%s", e.guest_path);
              gpath = stripped;
              break;
            }
          }
          if (!gpath[0]) gpath = sun->sun_path;
        }
      }
      size_t plen = strlen(gpath);
      if (plen > 103) plen = 103;
      dlen = static_cast<uint32_t>(2 + plen + (plen ? 1 : 0));
      sa_out[0] = static_cast<uint8_t>(dlen);
      sa_out[1] = kDarwinAfUnix;
      if (plen) memcpy(sa_out + 2, gpath, plen + 1);
    }
    uint32_t ncopy = cap < dlen ? cap : dlen;
    if (ncopy && vm::range_in_guest(dm->msg_name, ncopy)) {
      memobj::prepare_write(dm->msg_name, ncopy);
      memcpy(gp<void>(dm->msg_name), sa_out, ncopy);
    }
    dm->msg_namelen = dlen;
  } else {
    dm->msg_namelen = 0;
  }

  uint32_t df = msg_flags_to_darwin(lm.msg_flags);
  if (dm->msg_control && dm->msg_controllen > 0 && lm.msg_controllen > 0) {
    dm->msg_controllen = cmsg_linux_to_darwin(fd, lm, dm->msg_control, dm->msg_controllen, &df);
  } else {
    dm->msg_controllen = 0;
  }
  dm->msg_flags = static_cast<int32_t>(df);
  return r;
}

// ---- NET_RT_IFLIST (3) & NET_RT_IFLIST2 (6) builder ----------------------------------------

void append_bytes(std::vector<uint8_t>* out, const void* p, size_t n) {
  const auto* b = static_cast<const uint8_t*>(p);
  out->insert(out->end(), b, b + n);
}

void append_ifinfo(std::vector<uint8_t>* out, bool v2, uint16_t index, const char* name,
                   uint8_t if_type, int32_t flags, uint32_t mtu, const uint8_t* mac6) {
  uint8_t sdl[20] = {};
  uint8_t nlen = static_cast<uint8_t>(strlen(name));
  uint8_t alen = mac6 ? 6 : 0;
  sdl[0] = 20;
  sdl[1] = kDarwinAfLink;
  memcpy(sdl + 2, &index, 2);
  sdl[4] = if_type;
  sdl[5] = nlen;
  sdl[6] = alen;
  sdl[7] = 0;
  memcpy(sdl + 8, name, nlen);
  if (mac6) memcpy(sdl + 8 + nlen, mac6, 6);

  if (!v2) {
    // struct if_msghdr (112 bytes) + sockaddr_dl (20 bytes) = 132 bytes.
    uint8_t hdr[112] = {};
    uint16_t msglen = 132;
    int32_t addrs = 0x10;  // RTA_IFP
    uint32_t baud = 1000000000u;
    memcpy(hdr + 0, &msglen, 2);
    hdr[2] = 5;            // RTM_VERSION
    hdr[3] = 0x0e;         // RTM_IFINFO
    memcpy(hdr + 4, &addrs, 4);
    memcpy(hdr + 8, &flags, 4);
    memcpy(hdr + 12, &index, 2);
    hdr[16] = if_type;
    hdr[19] = alen;
    hdr[20] = mac6 ? 14 : 0;
    memcpy(hdr + 24, &mtu, 4);
    memcpy(hdr + 32, &baud, 4);
    append_bytes(out, hdr, sizeof hdr);
    append_bytes(out, sdl, sizeof sdl);
  } else {
    // struct if_msghdr2 (160 bytes) + sockaddr_dl (20 bytes) = 180 bytes.
    uint8_t hdr[160] = {};
    uint16_t msglen = 180;
    int32_t addrs = 0x10;  // RTA_IFP
    uint64_t baud = 1000000000ull;
    memcpy(hdr + 0, &msglen, 2);
    hdr[2] = 5;            // RTM_VERSION
    hdr[3] = 0x12;         // RTM_IFINFO2
    memcpy(hdr + 4, &addrs, 4);
    memcpy(hdr + 8, &flags, 4);
    memcpy(hdr + 12, &index, 2);
    hdr[32] = if_type;
    hdr[35] = alen;
    hdr[36] = mac6 ? 14 : 0;
    memcpy(hdr + 40, &mtu, 4);
    memcpy(hdr + 48, &baud, 8);
    append_bytes(out, hdr, sizeof hdr);
    append_bytes(out, sdl, sizeof sdl);
  }
}

void append_newaddr_v4(std::vector<uint8_t>* out, uint16_t index, int32_t flags,
                       in_addr addr, in_addr mask, in_addr brd) {
  // XNU's sysctl_iflist (rtsock.c) always emits RTA_NETMASK (0x04), RTA_IFA (0x20), and
  // RTA_BRD (0x80 = ia_dstaddr) on every IPv4 RTM_NEWADDR — including lo0 — and configd's
  // IPv4 monitor dereferences &((sockaddr_in*)ifa->ifa_dstaddr)->sin_addr without a NULL check.
  uint16_t msglen = 68;  // ifa_msghdr (20 B) + netmask (16 B) + ifa (16 B) + brd (16 B)
  int32_t addrs = 0x04 /*RTA_NETMASK*/ | 0x20 /*RTA_IFA*/ | 0x80 /*RTA_BRD*/;
  uint8_t hdr[20] = {};
  memcpy(hdr + 0, &msglen, 2);
  hdr[2] = 5;
  hdr[3] = 0x0c;  // RTM_NEWADDR
  memcpy(hdr + 4, &addrs, 4);
  memcpy(hdr + 8, &flags, 4);
  memcpy(hdr + 12, &index, 2);
  append_bytes(out, hdr, sizeof hdr);

  auto put_sin = [&](in_addr a) {
    uint8_t sa[16] = {};
    sa[0] = 16;
    sa[1] = kDarwinAfInet;
    memcpy(sa + 4, &a, 4);
    append_bytes(out, sa, sizeof sa);
  };
  put_sin(mask);
  put_sin(addr);
  put_sin(brd);
}

void append_newaddr_v6(std::vector<uint8_t>* out, uint16_t index, int32_t flags,
                       const in6_addr& addr, const in6_addr& mask) {
  // ifa_msghdr (20 B) + netmask (28 B) + ifa (28 B) = 76 bytes (already 4-byte aligned).
  uint16_t msglen = 76;
  int32_t addrs = 0x04 /*RTA_NETMASK*/ | 0x20 /*RTA_IFA*/;
  uint8_t hdr[20] = {};
  memcpy(hdr + 0, &msglen, 2);
  hdr[2] = 5;
  hdr[3] = 0x0c;  // RTM_NEWADDR
  memcpy(hdr + 4, &addrs, 4);
  memcpy(hdr + 8, &flags, 4);
  memcpy(hdr + 12, &index, 2);
  append_bytes(out, hdr, sizeof hdr);

  auto put_sin6 = [&](const in6_addr& a) {
    uint8_t sa[28] = {};
    sa[0] = 28;
    sa[1] = kDarwinAfInet6;
    memcpy(sa + 8, &a, 16);
    append_bytes(out, sa, sizeof sa);
  };
  put_sin6(mask);
  put_sin6(addr);
}

void build_rt_iflist(int af_filter, bool v2, uint16_t idx_filter, std::vector<uint8_t>* out) {
  out->clear();
  HostNetSnapshot s = current_net_snapshot();

  // 1. lo0 (index 1): UP | LOOPBACK | RUNNING | MULTICAST (0x8049), IFT_LOOP (0x18).
  constexpr int32_t kLoFlags = 0x1 | 0x8 | 0x40 | 0x8000;
  if (idx_filter == 0 || idx_filter == 1) {
    append_ifinfo(out, v2, 1, "lo0", 0x18, kLoFlags, 16384, nullptr);
    if (af_filter == 0 || af_filter == kDarwinAfInet) {
      in_addr lo{}, lomask{};
      lo.s_addr = htonl(INADDR_LOOPBACK);
      lomask.s_addr = htonl(0xff000000u);
      append_newaddr_v4(out, 1, kLoFlags, lo, lomask, lo);
    }
    if (af_filter == 0 || af_filter == kDarwinAfInet6) {
      in6_addr lo6 = IN6ADDR_LOOPBACK_INIT, mask6{};
      memset(&mask6, 0xff, 16);
      append_newaddr_v6(out, 1, kLoFlags, lo6, mask6);
    }
  }

  // 2. en0 (index 2): UP | BROADCAST | RUNNING | SIMPLEX | MULTICAST (0x8863), IFT_ETHER (0x06).
  if (idx_filter == 0 || idx_filter == 2) {
    const bool active = s.has_v4 || s.has_v6;
    const int32_t en_flags = (active ? (0x1 | 0x40) : 0) | 0x2 | 0x800 | 0x8000;
    static const uint8_t kMac[6] = {0x02, 0x00, 0x5e, 0x10, 0x27, 0x01};
    append_ifinfo(out, v2, 2, "en0", 0x06, en_flags, 1500, kMac);
    if (s.has_v4 && (af_filter == 0 || af_filter == kDarwinAfInet)) {
      append_newaddr_v4(out, 2, en_flags, s.v4_addr, s.v4_mask, s.v4_bcast);
    }
    if (s.has_v6 && (af_filter == 0 || af_filter == kDarwinAfInet6)) {
      append_newaddr_v6(out, 2, en_flags, s.v6_addr, s.v6_mask);
    }
  }
}

// ---- setsockopt / getsockopt translation ---------------------------------------------------

bool map_sockopt(int32_t dlevel, int32_t dname, int* llevel, int* lname) {
  if (dlevel == 0xffff) {  // SOL_SOCKET
    *llevel = SOL_SOCKET;
    switch (dname) {
      case 0x0001: *lname = SO_DEBUG; return true;
      case 0x0002: *lname = SO_ACCEPTCONN; return true;
      case 0x0004: *lname = SO_REUSEADDR; return true;
      case 0x0008: *lname = SO_KEEPALIVE; return true;
      case 0x0010: *lname = SO_DONTROUTE; return true;
      case 0x0020: *lname = SO_BROADCAST; return true;
      case 0x0080: case 0x1080: *lname = SO_LINGER; return true;
      case 0x0100: *lname = SO_OOBINLINE; return true;
      case 0x0200: *lname = SO_REUSEPORT; return true;
      case 0x0400: *lname = SO_TIMESTAMP; return true;
      case 0x1001: *lname = SO_SNDBUF; return true;
      case 0x1002: *lname = SO_RCVBUF; return true;
      case 0x1003: *lname = SO_SNDLOWAT; return true;
      case 0x1004: *lname = SO_RCVLOWAT; return true;
      case 0x1005: *lname = SO_SNDTIMEO; return true;
      case 0x1006: *lname = SO_RCVTIMEO; return true;
      case 0x1007: *lname = SO_ERROR; return true;
      case 0x1008: *lname = SO_TYPE; return true;
      default: return false;
    }
  }
  if (dlevel == IPPROTO_TCP) {
    *llevel = IPPROTO_TCP;
    switch (dname) {
      case 0x01: *lname = TCP_NODELAY; return true;
      case 0x02: *lname = TCP_MAXSEG; return true;
      case 0x10: *lname = TCP_KEEPIDLE; return true;   // Darwin TCP_KEEPALIVE
      case 0x20: *lname = 18 /*TCP_USER_TIMEOUT*/; return true;  // TCP_CONNECTIONTIMEOUT
      case 0x101: *lname = TCP_KEEPINTVL; return true;
      case 0x102: *lname = TCP_KEEPCNT; return true;
      default: return false;
    }
  }
  if (dlevel == IPPROTO_IP) {
    *llevel = IPPROTO_IP;
    switch (dname) {
      case 1: *lname = IP_OPTIONS; return true;
      case 2: *lname = IP_HDRINCL; return true;
      case 3: *lname = IP_TOS; return true;
      case 4: *lname = IP_TTL; return true;
      case 7: *lname = IP_PKTINFO; return true;   // Darwin IP_RECVDSTADDR (synthesized via IP_PKTINFO)
      case 9: *lname = IP_MULTICAST_IF; return true;
      case 10: *lname = IP_MULTICAST_TTL; return true;
      case 11: *lname = IP_MULTICAST_LOOP; return true;
      case 12: *lname = IP_ADD_MEMBERSHIP; return true;
      case 13: *lname = IP_DROP_MEMBERSHIP; return true;
      case 20: *lname = IP_PKTINFO; return true;  // Darwin IP_RECVIF (synthesized via IP_PKTINFO)
      case 24: *lname = IP_RECVTTL; return true;
      case 26: *lname = IP_PKTINFO; return true;  // Darwin IP_PKTINFO / IP_RECVPKTINFO
      default: return false;
    }
  }
  if (dlevel == IPPROTO_IPV6) {
    *llevel = IPPROTO_IPV6;
    switch (dname) {
      case 4: *lname = IPV6_UNICAST_HOPS; return true;
      case 9: *lname = IPV6_MULTICAST_IF; return true;
      case 10: *lname = IPV6_MULTICAST_HOPS; return true;
      case 11: *lname = IPV6_MULTICAST_LOOP; return true;
      case 12: *lname = IPV6_JOIN_GROUP; return true;
      case 13: *lname = IPV6_LEAVE_GROUP; return true;
      case 19: case 46: case 61: *lname = IPV6_RECVPKTINFO; return true;
      case 20: case 37: case 47: *lname = IPV6_RECVHOPLIMIT; return true;
      case 27: *lname = IPV6_V6ONLY; return true;
      case 35: *lname = IPV6_RECVTCLASS; return true;
      case 36: *lname = IPV6_TCLASS; return true;
      default: return false;
    }
  }
  return false;
}

int read_opt_int(uint64_t gval, uint32_t glen) {
  if (!gval || glen == 0) return 0;
  if (glen == 1) return *gp<uint8_t>(gval);
  if (glen == 2) {
    uint16_t v = 0;
    memcpy(&v, gp<void>(gval), 2);
    return v;
  }
  int32_t v = 0;
  memcpy(&v, gp<void>(gval), 4);
  return v;
}

void update_fd_cmsg_flags(int fd, uint8_t set_mask, uint8_t clear_mask) {
  if (fd < 0 || fd >= kFdCap) return;
  uint8_t cur = g_fd_cmsg_flags[fd].load(std::memory_order_relaxed);
  for (;;) {
    uint8_t next = static_cast<uint8_t>((cur & ~clear_mask) | set_mask);
    if (g_fd_cmsg_flags[fd].compare_exchange_weak(cur, next, std::memory_order_relaxed)) break;
  }
}

Sys do_setsockopt(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  int32_t dlevel = static_cast<int32_t>(a[1]);
  int32_t dname = static_cast<int32_t>(a[2]);
  uint64_t gval = a[3];
  uint32_t glen = static_cast<uint32_t>(a[4]);
  if (fcntl(fd, F_GETFD) < 0) return Sys::fail(d::EBADF_);
  if (glen > 4096 || (glen > 0 && (!gval || !vm::range_in_guest(gval, glen)))) return Sys::fail(d::EFAULT_);

  int llevel = 0, lname = 0;
  if (!map_sockopt(dlevel, dname, &llevel, &lname)) {
    // Darwin-specific advisory options (SO_NOSIGPIPE, SO_TRAFFIC_CLASS, SO_NECP_*,
    // IP_BOUND_IF, IPV6_BOUND_IF, TCP_NOTSENT_LOWAT, ...): accept quietly.
    return Sys::ok();
  }

  // Track Darwin IP_RECVDSTADDR (7), IP_RECVIF (20), and IP_PKTINFO (26) per-fd so recvmsg()
  // emits the exact Darwin cmsghdr format(s) requested (required by mDNSResponder).
  if (dlevel == IPPROTO_IP && (dname == 7 || dname == 20 || dname == 26)) {
    uint8_t bit = (dname == 7) ? kCmsgIpRecvDstAddr
                               : ((dname == 20) ? kCmsgIpRecvIf : kCmsgIpPktInfo);
    int on = read_opt_int(gval, glen) != 0 ? 1 : 0;
    if (on) update_fd_cmsg_flags(fd, bit, 0);
    else update_fd_cmsg_flags(fd, 0, bit);
    uint8_t all = (fd >= 0 && fd < kFdCap)
                      ? (g_fd_cmsg_flags[fd].load(std::memory_order_relaxed) &
                         (kCmsgIpRecvDstAddr | kCmsgIpRecvIf | kCmsgIpPktInfo))
                      : static_cast<uint8_t>(on);
    int want_pktinfo = all ? 1 : 0;
    setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &want_pktinfo, sizeof want_pktinfo);
    return Sys::ok();
  }

  if (dlevel == IPPROTO_IPV6 && (dname == 19 || dname == 46 || dname == 61)) {
    if (dname == 19) update_fd_cmsg_flags(fd, kCmsgIpv6_2292Pkt, 0);
    else update_fd_cmsg_flags(fd, 0, kCmsgIpv6_2292Pkt);
    int on = read_opt_int(gval, glen) != 0 ? 1 : 0;
    setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof on);
    return Sys::ok();
  }
  if (dlevel == IPPROTO_IPV6 && (dname == 20 || dname == 37 || dname == 47)) {
    if (dname == 20) update_fd_cmsg_flags(fd, kCmsgIpv6_2292Hop, 0);
    else update_fd_cmsg_flags(fd, 0, kCmsgIpv6_2292Hop);
    int on = read_opt_int(gval, glen) != 0 ? 1 : 0;
    setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on);
    return Sys::ok();
  }

  // Translate guest interface index (1=lo0, 2=en0) and BSD 0.0.0.index multicast conventions,
  // and tolerate Android multicast restrictions so unicast DNS sockets never abort setup.
  if (dlevel == IPPROTO_IP && dname == 9 /*IP_MULTICAST_IF*/ && glen >= 4) {
    in_addr ia{};
    memcpy(&ia, gp<void>(gval), 4);
    uint32_t host_order = ntohl(ia.s_addr);
    if (host_order != 0 && (host_order & 0xff000000u) == 0) {
      ip_mreqn mr{};
      mr.imr_ifindex = static_cast<int>(guest_ifindex_to_host(host_order, true));
      setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &mr, sizeof mr);
    } else {
      setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ia, sizeof ia);
    }
    return Sys::ok();
  }
  if (dlevel == IPPROTO_IP && (dname == 12 /*IP_ADD_MEMBERSHIP*/ || dname == 13 /*IP_DROP_MEMBERSHIP*/) &&
      glen >= 8) {
    ip_mreqn mr{};
    memcpy(&mr.imr_multiaddr, gp<uint8_t>(gval), 4);
    in_addr iface{};
    memcpy(&iface, gp<uint8_t>(gval) + 4, 4);
    uint32_t host_order = ntohl(iface.s_addr);
    if (host_order != 0 && (host_order & 0xff000000u) == 0)
      mr.imr_ifindex = static_cast<int>(guest_ifindex_to_host(host_order, true));
    else
      mr.imr_address = iface;
    setsockopt(fd, IPPROTO_IP, lname, &mr, sizeof mr);
    return Sys::ok();
  }
  if (dlevel == IPPROTO_IPV6 && dname == 9 /*IPV6_MULTICAST_IF*/ && glen >= 4) {
    uint32_t gidx = 0;
    memcpy(&gidx, gp<void>(gval), 4);
    int hidx = static_cast<int>(guest_ifindex_to_host(gidx, true));
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &hidx, sizeof hidx);
    return Sys::ok();
  }
  if (dlevel == IPPROTO_IPV6 && (dname == 12 /*IPV6_JOIN_GROUP*/ || dname == 13 /*IPV6_LEAVE_GROUP*/) &&
      glen >= sizeof(ipv6_mreq)) {
    ipv6_mreq mr6{};
    memcpy(&mr6, gp<void>(gval), sizeof mr6);
    mr6.ipv6mr_interface = guest_ifindex_to_host(mr6.ipv6mr_interface, true);
    setsockopt(fd, IPPROTO_IPV6, lname, &mr6, sizeof mr6);
    return Sys::ok();
  }

  if (llevel == SOL_SOCKET && (lname == SO_SNDTIMEO || lname == SO_RCVTIMEO) && glen >= 16) {
    int64_t sec = 0;
    int32_t usec = 0;
    memcpy(&sec, gp<uint8_t>(gval), 8);
    memcpy(&usec, gp<uint8_t>(gval) + 8, 4);
    struct timeval tv{static_cast<time_t>(sec), static_cast<suseconds_t>(usec)};
    return host(setsockopt(fd, llevel, lname, &tv, sizeof tv));
  }
  if (llevel == IPPROTO_TCP && lname == 18 /*TCP_USER_TIMEOUT*/ && glen >= 4) {
    int32_t secs = 0;
    memcpy(&secs, gp<void>(gval), 4);
    int ms = secs > 0 ? secs * 1000 : 0;
    setsockopt(fd, llevel, lname, &ms, sizeof ms);
    return Sys::ok();
  }

  // BSD callers often pass 1-byte u_char values for TTL/loop/hops options; widen to 4-byte int
  // for integer IPPROTO_IP / IPPROTO_IPV6 / SOL_SOCKET options so Linux ipv6_setsockopt accepts them.
  int widened = 0;
  const void* opt_ptr = glen ? gp<void>(gval) : nullptr;
  uint32_t opt_len = glen;
  if (glen > 0 && glen < 4 && (llevel == IPPROTO_IP || llevel == IPPROTO_IPV6 || llevel == SOL_SOCKET) &&
      lname != IP_OPTIONS) {
    widened = read_opt_int(gval, glen);
    opt_ptr = &widened;
    opt_len = sizeof widened;
  }

  if (setsockopt(fd, llevel, lname, opt_ptr, opt_len) != 0) {
    if (errno == ENOTSOCK || errno == EOPNOTSUPP || errno == ENOPROTOOPT) return Sys::ok();
    return Sys::fail(d::err(errno));
  }
  return Sys::ok();
}

Sys do_getsockopt(const uint64_t* a) {
  int fd = static_cast<int>(a[0]);
  int32_t dlevel = static_cast<int32_t>(a[1]);
  int32_t dname = static_cast<int32_t>(a[2]);
  uint64_t gval = a[3];
  uint64_t glenp = a[4];
  if (fcntl(fd, F_GETFD) < 0) return Sys::fail(d::EBADF_);
  if (!glenp || !vm::range_in_guest(glenp, 4)) return Sys::fail(d::EFAULT_);
  uint32_t cap = 0;
  memcpy(&cap, gp<void>(glenp), 4);
  if (cap > 4096) cap = 4096;
  if (cap > 0 && (!gval || !vm::range_in_guest(gval, cap))) return Sys::fail(d::EFAULT_);
  if (cap > 0) memobj::prepare_write(gval, cap);

  auto write_i32 = [&](int32_t v) {
    uint32_t n = cap < 4 ? cap : 4;
    if (n) memcpy(gp<void>(gval), &v, n);
    memobj::prepare_write(glenp, 4);
    memcpy(gp<void>(glenp), &n, 4);
    return Sys::ok();
  };

  // SOL_LOCAL (0) peer credentials on AF_UNIX sockets (XPC / mDNSResponder / configd).
  if (dlevel == 0) {
    ucred uc{getpid(), proc::cred().euid, proc::cred().egid};
    socklen_t ulen = sizeof uc;
    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &ulen);
    if (dname == 0x001) {  // LOCAL_PEERCRED: struct xucred (76 bytes)
      uint8_t xu[76] = {};
      uint32_t ver = 0;
      uint32_t uid = uc.uid;
      int16_t ngroups = 1;
      uint32_t gid = uc.gid;
      memcpy(xu + 0, &ver, 4);
      memcpy(xu + 4, &uid, 4);
      memcpy(xu + 8, &ngroups, 2);
      memcpy(xu + 12, &gid, 4);
      uint32_t n = cap < sizeof xu ? cap : static_cast<uint32_t>(sizeof xu);
      if (n) memcpy(gp<void>(gval), xu, n);
      memobj::prepare_write(glenp, 4);
      memcpy(gp<void>(glenp), &n, 4);
      return Sys::ok();
    }
    if (dname == 0x002 || dname == 0x003) {  // LOCAL_PEERPID, LOCAL_PEEREPID
      return write_i32(proc::self_pid());
    }
    if (cap) memset(gp<void>(gval), 0, cap);
    return Sys::ok();
  }

  if (dlevel == IPPROTO_IP && (dname == 7 || dname == 20 || dname == 26)) {
    uint8_t bit = (dname == 7) ? kCmsgIpRecvDstAddr
                               : ((dname == 20) ? kCmsgIpRecvIf : kCmsgIpPktInfo);
    uint8_t fl = (fd >= 0 && fd < kFdCap) ? g_fd_cmsg_flags[fd].load(std::memory_order_relaxed) : 0;
    return write_i32((fl & bit) ? 1 : 0);
  }

  if (dlevel == 0xffff && dname == 0x1020) {  // SO_NREAD
    int avail = 0;
    ioctl(fd, FIONREAD, &avail);
    return write_i32(avail);
  }
  if (dlevel == 0xffff && dname == 0x1024) {  // SO_NWRITE
    int queued = 0;
    ioctl(fd, TIOCOUTQ, &queued);
    return write_i32(queued);
  }
  if (dlevel == 0xffff && dname == 0x1010) {  // SO_NKE / SO_PROTOTYPE (0x1029)
    return write_i32(0);
  }

  int llevel = 0, lname = 0;
  if (!map_sockopt(dlevel, dname, &llevel, &lname)) {
    if (cap) memset(gp<void>(gval), 0, cap);
    return Sys::ok();
  }

  if (llevel == SOL_SOCKET && lname == SO_ERROR) {
    int lerr = 0;
    socklen_t sl = sizeof lerr;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &lerr, &sl) != 0) {
      if (errno == ENOTSOCK) return write_i32(0);
      return Sys::fail(d::err(errno));
    }
    return write_i32(lerr ? d::err(lerr) : 0);
  }

  if (llevel == SOL_SOCKET && (lname == SO_SNDTIMEO || lname == SO_RCVTIMEO)) {
    struct timeval tv{};
    socklen_t sl = sizeof tv;
    if (getsockopt(fd, llevel, lname, &tv, &sl) == 0 && cap >= 16) {
      int64_t sec = tv.tv_sec;
      int32_t usec = static_cast<int32_t>(tv.tv_usec), pad = 0;
      memcpy(gp<uint8_t>(gval), &sec, 8);
      memcpy(gp<uint8_t>(gval) + 8, &usec, 4);
      memcpy(gp<uint8_t>(gval) + 12, &pad, 4);
      uint32_t outl = 16;
      memobj::prepare_write(glenp, 4);
      memcpy(gp<void>(glenp), &outl, 4);
      return Sys::ok();
    }
  }

  uint8_t buf[4096] = {};
  socklen_t sl = cap;
  if (getsockopt(fd, llevel, lname, buf, &sl) != 0) {
    if (errno == ENOTSOCK || errno == ENOPROTOOPT || errno == EOPNOTSUPP) {
      if (cap) memset(gp<void>(gval), 0, cap);
      return Sys::ok();
    }
    return Sys::fail(d::err(errno));
  }
  uint32_t n = sl < cap ? static_cast<uint32_t>(sl) : cap;
  if (n) memcpy(gp<void>(gval), buf, n);
  memobj::prepare_write(glenp, 4);
  memcpy(gp<void>(glenp), &n, 4);
  return Sys::ok();
}

}  // namespace

void net_reset_after_fork() {
  g_unix_lock.reset();
  g_snap_lock.reset();
  for (auto& k : g_fd_kind) k.store(kFdUnknown, std::memory_order_relaxed);
}

void net_fd_set(int fd, bool is_unix_dgram) {
  if (fd >= 0 && fd < kFdCap) {
    g_fd_kind[fd].store(is_unix_dgram ? kFdUnixDgram : kFdOther, std::memory_order_relaxed);
    g_fd_cmsg_flags[fd].store(0, std::memory_order_relaxed);
  }
}

void net_fd_reset(int fd) {
  if (fd >= 0 && fd < kFdCap) {
    g_fd_kind[fd].store(kFdUnknown, std::memory_order_relaxed);
    g_fd_cmsg_flags[fd].store(0, std::memory_order_relaxed);
  }
}

void net_fd_dup(int oldfd, int newfd) {
  if (newfd < 0 || newfd >= kFdCap) return;
  if (oldfd >= 0 && oldfd < kFdCap) {
    g_fd_kind[newfd].store(g_fd_kind[oldfd].load(std::memory_order_relaxed), std::memory_order_relaxed);
    g_fd_cmsg_flags[newfd].store(g_fd_cmsg_flags[oldfd].load(std::memory_order_relaxed),
                                 std::memory_order_relaxed);
  } else {
    net_fd_reset(newfd);
  }
}

bool net_write_unix_dgram(int fd, const void* buf, size_t len, Sys* out) {
  if (!is_unix_dgram_fd(fd)) return false;
  ssize_t r = send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
  if (r >= 0) {
    *out = Sys::ok(static_cast<uint64_t>(r));
    return true;
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK) {
    *out = Sys::fail(unix_dgram_wouldblock_err(fd, false));
    return true;
  }
  *out = Sys::fail(d::err(errno));
  return true;
}

bool net_writev_unix_dgram(int fd, const iovec* iov, int iovcnt, Sys* out) {
  if (!is_unix_dgram_fd(fd)) return false;
  if (iovcnt < 0 || iovcnt > 1024) {
    *out = Sys::fail(d::EINVAL_);
    return true;
  }
  msghdr lm{};
  lm.msg_iov = const_cast<iovec*>(iov);
  lm.msg_iovlen = static_cast<size_t>(iovcnt);
  ssize_t r = sendmsg(fd, &lm, MSG_NOSIGNAL | MSG_DONTWAIT);
  if (r >= 0) {
    *out = Sys::ok(static_cast<uint64_t>(r));
    return true;
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK) {
    *out = Sys::fail(unix_dgram_wouldblock_err(fd, false));
    return true;
  }
  *out = Sys::fail(d::err(errno));
  return true;
}

// Handles CTL_NET (4), PF_ROUTE (17) sysctls (NET_RT_DUMP=1, NET_RT_FLAGS=2, NET_RT_IFLIST=3,
// NET_RT_IFLIST2=6).
bool net_sysctl(const int* name, unsigned nlen, uint64_t oldp, uint64_t oldlenp, Sys* out) {
  if (nlen < 2 || name[0] != 4 /*CTL_NET*/) return false;
  if (name[1] != kDarwinAfRoute) return false;
  int af_filter = nlen > 3 ? name[3] : 0;
  int op = nlen > 4 ? name[4] : 0;
  uint16_t idx_filter = nlen > 5 && name[5] > 0 ? static_cast<uint16_t>(name[5]) : 0;

  std::vector<uint8_t> data;
  if (op == 3 /*NET_RT_IFLIST*/ || op == 6 /*NET_RT_IFLIST2*/) {
    build_rt_iflist(af_filter, op == 6, idx_filter, &data);
  } else if (op == 1 /*NET_RT_DUMP*/ || op == 2 /*NET_RT_FLAGS*/ || op == 7 /*NET_RT_DUMP2*/) {
    // Empty kernel routing dump (routing happens seamlessly in the host Linux kernel).
    data.clear();
  } else {
    return false;
  }

  if (!oldlenp || !vm::range_in_guest(oldlenp, 8)) {
    *out = Sys::fail(d::EFAULT_);
    return true;
  }
  uint64_t cap = 0;
  memcpy(&cap, gp<void>(oldlenp), 8);
  uint64_t total = data.size();
  if (!oldp) {
    // Add headroom so callers allocating exact size + second pass never hit ENOMEM if an
    // address appears between calls.
    uint64_t padded = total + 256;
    memobj::prepare_write(oldlenp, 8);
    memcpy(gp<void>(oldlenp), &padded, 8);
    *out = Sys::ok();
    return true;
  }
  if (!vm::range_in_guest(oldp, cap < total ? cap : total)) {
    *out = Sys::fail(d::EFAULT_);
    return true;
  }
  if (cap < total) {
    memobj::prepare_write(oldlenp, 8);
    memcpy(gp<void>(oldlenp), &total, 8);
    *out = Sys::fail(d::ENOMEM_);
    return true;
  }
  if (total) {
    memobj::prepare_write(oldp, total);
    memcpy(gp<void>(oldp), data.data(), total);
  }
  memobj::prepare_write(oldlenp, 8);
  memcpy(gp<void>(oldlenp), &total, 8);
  *out = Sys::ok();
  return true;
}

// Handles socket/interface 'i' group ioctls (SIOCGIF*).
bool net_ioctl(int fd, uint32_t cmd, uint64_t arg, Sys* out) {
  (void)fd;
  if (((cmd >> 8) & 0xff) != 'i') return false;

  // SIOCGIFCONF (0xc00c6924): on 64-bit Darwin struct ifconf is #pragma pack(4):
  // int ifc_len (4 B) + union ifcu_buf (8 B) = 12 B.
  if (cmd == 0xc00c6924u || cmd == 0xc0106924u) {
    if (!arg || !vm::range_in_guest(arg, 12)) { *out = Sys::fail(d::EFAULT_); return true; }
    int32_t cap = 0;
    uint64_t buf = 0;
    memcpy(&cap, gp<uint8_t>(arg), 4);
    memcpy(&buf, gp<uint8_t>(arg) + (cmd == 0xc00c6924u ? 4 : 8), 8);
    HostNetSnapshot s = current_net_snapshot();
    // Each Darwin struct ifreq entry in SIOCGIFCONF is IFNAMSIZ (16) + sa_len (>= 16) bytes.
    uint8_t entries[64] = {};
    int32_t pos = 0;
    // lo0: 127.0.0.1
    strcpy(reinterpret_cast<char*>(entries + pos), "lo0");
    entries[pos + 16] = 16;
    entries[pos + 17] = kDarwinAfInet;
    uint32_t lo = htonl(INADDR_LOOPBACK);
    memcpy(entries + pos + 20, &lo, 4);
    pos += 32;
    if (s.has_v4) {
      strcpy(reinterpret_cast<char*>(entries + pos), "en0");
      entries[pos + 16] = 16;
      entries[pos + 17] = kDarwinAfInet;
      memcpy(entries + pos + 20, &s.v4_addr, 4);
      pos += 32;
    }
    int32_t ncopy = cap < pos ? (cap & ~31) : pos;
    if (buf && ncopy > 0 && vm::range_in_guest(buf, static_cast<uint64_t>(ncopy))) {
      memobj::prepare_write(buf, static_cast<uint64_t>(ncopy));
      memcpy(gp<void>(buf), entries, static_cast<size_t>(ncopy));
    }
    int32_t out_len = buf ? ncopy : pos;
    memobj::prepare_write(arg, 4);
    memcpy(gp<uint8_t>(arg), &out_len, 4);
    *out = Sys::ok();
    return true;
  }

  // Standard 32-byte struct ifreq { char ifr_name[16]; union ifr_ifru (16 B); }
  uint32_t sz = (cmd >> 16) & 0x1fff;
  if (!arg || (sz && !vm::range_in_guest(arg, sz))) {
    *out = Sys::fail(d::EFAULT_);
    return true;
  }
  if (sz < 20) {
    if (cmd & 0x40000000u) {
      memobj::prepare_write(arg, sz);
      memset(gp<void>(arg), 0, sz);
      *out = Sys::ok();
      return true;
    }
    return false;
  }

  char ifname[17] = {};
  memcpy(ifname, gp<void>(arg), 16);
  bool is_lo = strcmp(ifname, "lo0") == 0;
  bool is_en = strcmp(ifname, "en0") == 0;
  if (!is_lo && !is_en) {
    *out = Sys::fail(d::ENXIO_);
    return true;
  }
  HostNetSnapshot s = current_net_snapshot();
  memobj::prepare_write(arg, sz);
  uint8_t* ifr = gp<uint8_t>(arg);

  auto write_sin_ifr = [&](in_addr a) {
    memset(ifr + 16, 0, 16);
    ifr[16] = 16;
    ifr[17] = kDarwinAfInet;
    memcpy(ifr + 20, &a, 4);
  };

  switch (cmd & 0xff) {
    case 17: {  // SIOCGIFFLAGS (0xc0206911)
      int16_t fl = is_lo ? static_cast<int16_t>(0x8049)
                         : static_cast<int16_t>(((s.has_v4 || s.has_v6) ? 0x41 : 0) | 0x8822);
      memcpy(ifr + 16, &fl, 2);
      *out = Sys::ok();
      return true;
    }
    case 23: {  // SIOCGIFMETRIC
      int32_t z = 0;
      memcpy(ifr + 16, &z, 4);
      *out = Sys::ok();
      return true;
    }
    case 33: {  // SIOCGIFADDR (0xc0206921)
      if (is_lo) {
        in_addr lo{htonl(INADDR_LOOPBACK)};
        write_sin_ifr(lo);
        *out = Sys::ok();
        return true;
      }
      if (!s.has_v4) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
      write_sin_ifr(s.v4_addr);
      *out = Sys::ok();
      return true;
    }
    case 34:    // SIOCGIFDSTADDR
    case 35: {  // SIOCGIFBRDADDR (0xc0206923)
      if (is_lo) {
        in_addr lo{htonl(INADDR_LOOPBACK)};
        write_sin_ifr(lo);
        *out = Sys::ok();
        return true;
      }
      if (!s.has_v4) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
      write_sin_ifr(s.v4_bcast);
      *out = Sys::ok();
      return true;
    }
    case 37: {  // SIOCGIFNETMASK (0xc0206925)
      if (is_lo) {
        in_addr m{htonl(0xff000000u)};
        write_sin_ifr(m);
        *out = Sys::ok();
        return true;
      }
      if (!s.has_v4) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
      write_sin_ifr(s.v4_mask);
      *out = Sys::ok();
      return true;
    }
    case 51: {  // SIOCGIFMTU (0xc0206933)
      int32_t mtu = is_lo ? 16384 : 1500;
      memcpy(ifr + 16, &mtu, 4);
      *out = Sys::ok();
      return true;
    }
    case 72: {  // SIOCGIFMEDIA (0xc02c6948, 44-byte struct ifmediareq on 64-bit Darwin)
      if (is_lo || sz < 44) {
        *out = Sys::fail(d::EOPNOTSUPP_);
        return true;
      }
      int32_t req_count = 0;
      uint64_t ulist_ptr = 0;
      memcpy(&req_count, ifr + 32, 4);
      memcpy(&ulist_ptr, ifr + 36, 8);
      int32_t current = 0x20;  // IFM_ETHER | IFM_AUTO
      int32_t mask = 0;
      int32_t status = 0x01 /*IFM_AVALID*/ | ((s.has_v4 || s.has_v6) ? 0x02 /*IFM_ACTIVE*/ : 0);
      int32_t active = 0x100030;  // IFM_ETHER | IFM_1000_T | IFM_FDX
      int32_t count = 1;
      memcpy(ifr + 16, &current, 4);
      memcpy(ifr + 20, &mask, 4);
      memcpy(ifr + 24, &status, 4);
      memcpy(ifr + 28, &active, 4);
      memcpy(ifr + 32, &count, 4);
      if (req_count >= 1 && ulist_ptr && vm::range_in_guest(ulist_ptr, 4)) {
        memobj::prepare_write(ulist_ptr, 4);
        memcpy(gp<void>(ulist_ptr), &active, 4);
      }
      *out = Sys::ok();
      return true;
    }
    case 173: {  // SIOCGIFFUNCTIONALTYPE (0xc02069ad): 1=loopback, 3=wifi
      uint32_t ft = is_lo ? 1 : 3;
      memcpy(ifr + 16, &ft, 4);
      *out = Sys::ok();
      return true;
    }
    default:
      if (cmd & 0x40000000u) {
        memset(ifr + 16, 0, sz - 16);
        *out = Sys::ok();
        return true;
      }
      if (cmd & 0x80000000u) {
        *out = Sys::ok();
        return true;
      }
      return false;
  }
}

bool net_call(Ctx&, int n, const uint64_t* a, Sys* out) {
  switch (n) {
    case B_socket:
    case B_socket_delegate: {
      int ddom = static_cast<int>(a[0]);
      int dtype = static_cast<int>(a[1]) & 0xf;
      int dproto = static_cast<int>(a[2]);

      if (ddom == kDarwinAfSystem) {
        if (dproto == 1) {  // SYSPROTO_EVENT
          int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
          if (fd >= 0) net_fd_set(fd, false);
          *out = host(fd);
          return true;
        }
        if (dproto == 2) {  // SYSPROTO_CONTROL
          int fds[2];
          if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds) != 0) {
            *out = Sys::fail(d::err(errno));
            return true;
          }
          int keep = fcntl(fds[1], F_DUPFD_CLOEXEC, 900);
          close(fds[1]);
          if (keep < 0) { close(fds[0]); *out = Sys::fail(d::EMFILE_); return true; }
          net_fd_set(fds[0], true);
          net_fd_set(keep, true);
          *out = Sys::ok(static_cast<uint64_t>(fds[0]));
          return true;
        }
      }
      if (ddom == kDarwinAfRoute) {
        // An inert routing monitor socket: opens cleanly, never emits link-down changes;
        // writes succeed into the parked peer end.
        int fds[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0) {
          *out = Sys::fail(d::err(errno));
          return true;
        }
        int keep = fcntl(fds[1], F_DUPFD_CLOEXEC, 900);
        close(fds[1]);
        if (keep < 0) { close(fds[0]); *out = Sys::fail(d::EMFILE_); return true; }
        net_fd_set(fds[0], true);
        net_fd_set(keep, true);
        *out = Sys::ok(static_cast<uint64_t>(fds[0]));
        return true;
      }

      int ldom = -1;
      if (ddom == kDarwinAfUnix) ldom = AF_UNIX;
      else if (ddom == kDarwinAfInet) ldom = AF_INET;
      else if (ddom == kDarwinAfInet6) ldom = AF_INET6;
      else {
        ILOG(kMissing, "socket domain %d type %d protocol %d", ddom, dtype, dproto);
        *out = Sys::fail(d::EAFNOSUPPORT_);
        return true;
      }

      int ltype = 0;
      if (dtype == 1) ltype = SOCK_STREAM;
      else if (dtype == 2) ltype = SOCK_DGRAM;
      else if (dtype == 3) ltype = SOCK_RAW;
      else if (dtype == 5) ltype = SOCK_SEQPACKET;
      else { *out = Sys::fail(d::EPROTOTYPE_); return true; }

      int lproto = (ldom == AF_UNIX) ? 0 : dproto;
      int fd = socket(ldom, ltype, lproto);
      // Unprivileged ICMP ping socket fallback on Android Linux kernels.
      if (fd < 0 && (errno == EPERM || errno == EACCES) && ltype == SOCK_RAW &&
          ((ldom == AF_INET && lproto == IPPROTO_ICMP) || (ldom == AF_INET6 && lproto == IPPROTO_ICMPV6))) {
        fd = socket(ldom, SOCK_DGRAM, lproto);
      }
      if (fd < 0) {
        *out = Sys::fail(d::err(errno));
        return true;
      }
      if (ldom == AF_INET6) {
        // Match XNU's dual-stack default unless the guest explicitly sets IPV6_V6ONLY = 1.
        int zero = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
      }
      net_fd_set(fd, ldom == AF_UNIX && ltype == SOCK_DGRAM);
      *out = Sys::ok(static_cast<uint64_t>(fd));
      return true;
    }

    case B_socketpair: {
      int ddom = static_cast<int>(a[0]);
      int dtype = static_cast<int>(a[1]) & 0xf;
      if (ddom != kDarwinAfUnix) { *out = Sys::fail(d::EAFNOSUPPORT_); return true; }
      int ltype = dtype == 1 ? SOCK_STREAM : dtype == 2 ? SOCK_DGRAM : dtype == 5 ? SOCK_SEQPACKET : 0;
      if (!ltype) { *out = Sys::fail(d::EPROTOTYPE_); return true; }
      if (!a[3] || !vm::range_in_guest(a[3], 8)) { *out = Sys::fail(d::EFAULT_); return true; }
      int fds[2];
      if (socketpair(AF_UNIX, ltype, 0, fds) != 0) { *out = Sys::fail(d::err(errno)); return true; }
      net_fd_set(fds[0], ltype == SOCK_DGRAM);
      net_fd_set(fds[1], ltype == SOCK_DGRAM);
      memobj::prepare_write(a[3], 8);
      memcpy(gp<void>(a[3]), fds, 8);
      *out = Sys::ok();
      return true;
    }

    case B_bind: {
      int fd = static_cast<int>(a[0]);
      sockaddr_storage ss{};
      socklen_t sl = 0;
      if (int e = sockaddr_to_linux(a[1], static_cast<uint32_t>(a[2]), &ss, &sl, true)) {
        *out = Sys::fail(e);
        return true;
      }
      int r = bind(fd, reinterpret_cast<sockaddr*>(&ss), sl);
      if (r != 0 && errno == EADDRINUSE && ss.ss_family == AF_UNIX) {
        const auto* sun = reinterpret_cast<const sockaddr_un*>(&ss);
        if (sun->sun_path[0]) {
          struct stat st{};
          if (lstat(sun->sun_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            bool dead = false;
            if (probe >= 0) {
              if (connect(probe, reinterpret_cast<const sockaddr*>(&ss), sl) != 0 && errno == ECONNREFUSED)
                dead = true;
              else if (errno == EPROTOTYPE) {
                close(probe);
                probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if (probe >= 0 && connect(probe, reinterpret_cast<const sockaddr*>(&ss), sl) != 0 &&
                    errno == ECONNREFUSED)
                  dead = true;
              }
              if (probe >= 0) close(probe);
            }
            if (dead) {
              unlink(sun->sun_path);
              r = bind(fd, reinterpret_cast<sockaddr*>(&ss), sl);
            }
          }
        }
      }
      *out = host(r);
      return true;
    }

    case B_listen:
      *out = host(listen(static_cast<int>(a[0]), static_cast<int>(a[1])));
      return true;

    case B_accept:
    case B_accept_nocancel: {
      sockaddr_storage ss{};
      socklen_t sl = sizeof ss;
      int r = accept(static_cast<int>(a[0]), a[1] ? reinterpret_cast<sockaddr*>(&ss) : nullptr,
                     a[1] ? &sl : nullptr);
      if (r < 0) {
        *out = Sys::fail(d::err(errno));
        return true;
      }
      net_fd_set(r, false);
      if (a[1] && a[2]) sockaddr_to_darwin(ss, sl, a[1], a[2]);
      *out = Sys::ok(static_cast<uint64_t>(r));
      return true;
    }

    case B_connect:
    case B_connect_nocancel: {
      if (a[1] && vm::range_in_guest(a[1], 2) && gp<uint8_t>(a[1])[1] == kDarwinAfSystem) {
        *out = Sys::ok();
        return true;
      }
      sockaddr_storage ss{};
      socklen_t sl = 0;
      if (int e = sockaddr_to_linux(a[1], static_cast<uint32_t>(a[2]), &ss, &sl)) {
        *out = Sys::fail(e);
        return true;
      }
      *out = host(connect(static_cast<int>(a[0]), reinterpret_cast<sockaddr*>(&ss), sl));
      return true;
    }

    case B_connectx: {
      // connectx(int s, const sa_endpoints_t* ep, sae_associd_t associd, unsigned int flags,
      //          const struct iovec* iov, unsigned int iovcnt, size_t* len, sae_connid_t* connid)
      int fd = static_cast<int>(a[0]);
      if (!a[1] || !vm::range_in_guest(a[1], 40)) { *out = Sys::fail(d::EFAULT_); return true; }
      struct Endpoints {
        uint32_t srcif, pad0;
        uint64_t srcaddr;
        uint32_t srcaddrlen, pad1;
        uint64_t dstaddr;
        uint32_t dstaddrlen, pad2;
      } ep{};
      memcpy(&ep, gp<void>(a[1]), sizeof ep);
      if (!ep.dstaddr || !ep.dstaddrlen) { *out = Sys::fail(d::EINVAL_); return true; }

      if (ep.srcaddr && ep.srcaddrlen) {
        sockaddr_storage src{};
        socklen_t srclen = 0;
        if (sockaddr_to_linux(ep.srcaddr, ep.srcaddrlen, &src, &srclen) == 0)
          bind(fd, reinterpret_cast<sockaddr*>(&src), srclen);
      }
      sockaddr_storage dst{};
      socklen_t dstlen = 0;
      if (int e = sockaddr_to_linux(ep.dstaddr, ep.dstaddrlen, &dst, &dstlen)) {
        *out = Sys::fail(e);
        return true;
      }
      if (a[7] && vm::range_in_guest(a[7], 4)) {
        memobj::prepare_write(a[7], 4);
        uint32_t cid = 1;
        memcpy(gp<void>(a[7]), &cid, 4);
      }
      uint64_t bytes_sent = 0;
      int r = connect(fd, reinterpret_cast<sockaddr*>(&dst), dstlen);
      int saved_err = errno;
      if (r == 0 && a[4] && a[5] > 0 && a[5] <= 1024 &&
          vm::range_in_guest(a[4], a[5] * sizeof(iovec))) {
        msghdr lm{};
        lm.msg_iov = gp<iovec>(a[4]);
        lm.msg_iovlen = static_cast<size_t>(a[5]);
        ssize_t w = sendmsg(fd, &lm, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) bytes_sent = static_cast<uint64_t>(w);
      }
      if (a[6] && vm::range_in_guest(a[6], 8)) {
        memobj::prepare_write(a[6], 8);
        memcpy(gp<void>(a[6]), &bytes_sent, 8);
      }
      *out = r == 0 ? Sys::ok() : Sys::fail(d::err(saved_err));
      return true;
    }

    case B_disconnectx: {
      int fd = static_cast<int>(a[0]);
      sockaddr sa{};
      sa.sa_family = AF_UNSPEC;
      connect(fd, &sa, sizeof(sa.sa_family));
      *out = Sys::ok();
      return true;
    }

    case B_peeloff:
      *out = Sys::fail(d::EOPNOTSUPP_);
      return true;

    case B_sendto:
    case B_sendto_nocancel: {
      int fd = static_cast<int>(a[0]);
      uint32_t dflags = static_cast<uint32_t>(a[3]);
      const bool udgram = is_unix_dgram_fd(fd);
      int lflags = msg_flags_to_linux(dflags, true) | (udgram ? MSG_DONTWAIT : 0);
      ssize_t r;
      if (a[4] && a[5] > 0) {
        sockaddr_storage ss{};
        socklen_t sl = 0;
        if (int e = sockaddr_to_linux(a[4], static_cast<uint32_t>(a[5]), &ss, &sl)) {
          *out = Sys::fail(e);
          return true;
        }
        r = sendto(fd, gp<void>(a[1]), a[2], lflags, reinterpret_cast<sockaddr*>(&ss), sl);
      } else {
        r = send(fd, gp<void>(a[1]), a[2], lflags);
      }
      if (r < 0) {
        if (udgram && (errno == EAGAIN || errno == EWOULDBLOCK))
          *out = Sys::fail(unix_dgram_wouldblock_err(fd, (dflags & 0x80) != 0));
        else
          *out = Sys::fail(d::err(errno));
        return true;
      }
      *out = Sys::ok(static_cast<uint64_t>(r));
      return true;
    }

    case B_recvfrom:
    case B_recvfrom_nocancel: {
      int fd = static_cast<int>(a[0]);
      int lflags = msg_flags_to_linux(static_cast<uint32_t>(a[3]), false);
      sockaddr_storage ss{};
      socklen_t sl = sizeof ss;
      bool want_addr = a[4] != 0 && a[5] != 0;
      ssize_t r = recvfrom(fd, gp<void>(a[1]), a[2], lflags,
                           want_addr ? reinterpret_cast<sockaddr*>(&ss) : nullptr,
                           want_addr ? &sl : nullptr);
      if (r < 0 && errno == EFAULT && memobj::prepare_write(a[1], a[2])) {
        sl = sizeof ss;
        r = recvfrom(fd, gp<void>(a[1]), a[2], lflags,
                     want_addr ? reinterpret_cast<sockaddr*>(&ss) : nullptr,
                     want_addr ? &sl : nullptr);
      }
      if (r < 0) {
        *out = Sys::fail(d::err(errno));
        return true;
      }
      if (want_addr) {
        if (sl > 0) sockaddr_to_darwin(ss, sl, a[4], a[5]);
        else if (vm::range_in_guest(a[5], 4)) {
          memobj::prepare_write(a[5], 4);
          memset(gp<void>(a[5]), 0, 4);
        }
      }
      *out = Sys::ok(static_cast<uint64_t>(r));
      return true;
    }

    case B_sendmsg:
    case B_sendmsg_nocancel: {
      if (!a[1] || !vm::range_in_guest(a[1], sizeof(DarwinMsghdr))) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      DarwinMsghdr dm{};
      memcpy(&dm, gp<void>(a[1]), sizeof dm);
      int derr = 0;
      ssize_t r = do_sendmsg_one(static_cast<int>(a[0]), dm, static_cast<uint32_t>(a[2]), &derr);
      *out = r < 0 ? Sys::fail(derr) : Sys::ok(static_cast<uint64_t>(r));
      return true;
    }

    case B_recvmsg:
    case B_recvmsg_nocancel: {
      if (!a[1] || !vm::range_in_guest(a[1], sizeof(DarwinMsghdr))) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      DarwinMsghdr dm{};
      memcpy(&dm, gp<void>(a[1]), sizeof dm);
      int derr = 0;
      ssize_t r = do_recvmsg_one(static_cast<int>(a[0]), &dm, static_cast<uint32_t>(a[2]), &derr);
      if (r < 0) {
        *out = Sys::fail(derr);
        return true;
      }
      memobj::prepare_write(a[1], sizeof dm);
      memcpy(gp<void>(a[1]), &dm, sizeof dm);
      *out = Sys::ok(static_cast<uint64_t>(r));
      return true;
    }

    case B_sendmsg_x: {
      // sendmsg_x(int s, const struct msghdr_x* msgp, u_int cnt, int flags)
      int fd = static_cast<int>(a[0]);
      uint32_t cnt = static_cast<uint32_t>(a[2]);
      uint32_t dflags = static_cast<uint32_t>(a[3]) | 0x80 /*MSG_DONTWAIT*/;
      if (!cnt || cnt > 1024 || !a[1] || !vm::range_in_guest(a[1], uint64_t{cnt} * sizeof(DarwinMsghdrX))) {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      uint32_t sent = 0;
      int first_err = 0;
      for (uint32_t i = 0; i < cnt; ++i) {
        DarwinMsghdrX mx{};
        memcpy(&mx, gp<uint8_t>(a[1]) + i * sizeof(DarwinMsghdrX), sizeof mx);
        int derr = 0;
        ssize_t r = do_sendmsg_one(fd, mx.hdr, dflags, &derr);
        if (r < 0) {
          if (i == 0) first_err = derr;
          break;
        }
        mx.msg_datalen = static_cast<uint64_t>(r);
        memobj::prepare_write(a[1] + i * sizeof(DarwinMsghdrX) + 48, 8);
        memcpy(gp<uint8_t>(a[1]) + i * sizeof(DarwinMsghdrX) + 48, &mx.msg_datalen, 8);
        ++sent;
      }
      *out = sent > 0 ? Sys::ok(sent) : Sys::fail(first_err ? first_err : d::EIO_);
      return true;
    }

    case B_recvmsg_x: {
      // recvmsg_x(int s, struct msghdr_x* msgp, u_int cnt, int flags)
      int fd = static_cast<int>(a[0]);
      uint32_t cnt = static_cast<uint32_t>(a[2]);
      uint32_t dflags = static_cast<uint32_t>(a[3]);
      if (!cnt || cnt > 1024 || !a[1] || !vm::range_in_guest(a[1], uint64_t{cnt} * sizeof(DarwinMsghdrX))) {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      uint32_t got = 0;
      int first_err = 0;
      for (uint32_t i = 0; i < cnt; ++i) {
        DarwinMsghdrX mx{};
        memcpy(&mx, gp<uint8_t>(a[1]) + i * sizeof(DarwinMsghdrX), sizeof mx);
        int derr = 0;
        ssize_t r = do_recvmsg_one(fd, &mx.hdr, i == 0 ? dflags : (dflags | 0x80 /*MSG_DONTWAIT*/), &derr);
        if (r < 0) {
          if (i == 0) first_err = derr;
          break;
        }
        mx.msg_datalen = static_cast<uint64_t>(r);
        memobj::prepare_write(a[1] + i * sizeof(DarwinMsghdrX), sizeof mx);
        memcpy(gp<uint8_t>(a[1]) + i * sizeof(DarwinMsghdrX), &mx, sizeof mx);
        ++got;
      }
      *out = got > 0 ? Sys::ok(got) : Sys::fail(first_err ? first_err : d::EAGAIN_);
      return true;
    }

    case B_getsockname:
    case B_getpeername: {
      sockaddr_storage ss{};
      socklen_t sl = sizeof ss;
      int r = (n == B_getsockname)
                  ? getsockname(static_cast<int>(a[0]), reinterpret_cast<sockaddr*>(&ss), &sl)
                  : getpeername(static_cast<int>(a[0]), reinterpret_cast<sockaddr*>(&ss), &sl);
      if (r != 0) {
        *out = Sys::fail(d::err(errno));
        return true;
      }
      if (a[1] && a[2]) sockaddr_to_darwin(ss, sl, a[1], a[2]);
      *out = Sys::ok();
      return true;
    }

    case B_shutdown:
      *out = host(shutdown(static_cast<int>(a[0]), static_cast<int>(a[1])));
      return true;

    case B_setsockopt:
      *out = do_setsockopt(a);
      return true;

    case B_getsockopt:
      *out = do_getsockopt(a);
      return true;

    case B_sendfile: {
      // Darwin sendfile(int fd, int s, off_t offset, off_t* len, struct sf_hdtr* hdtr, int flags):
      // returns 0 (or EAGAIN) and writes actual bytes sent into *len!
      int in_fd = static_cast<int>(a[0]), sock_fd = static_cast<int>(a[1]);
      off_t off = static_cast<off_t>(a[2]);
      uint64_t lenp = a[3], hdtrp = a[4];
      if (!lenp || !vm::range_in_guest(lenp, 8)) { *out = Sys::fail(d::EFAULT_); return true; }
      int64_t req_len = 0;
      memcpy(&req_len, gp<void>(lenp), 8);
      int64_t total_sent = 0;

      if (hdtrp && vm::range_in_guest(hdtrp, 32)) {
        struct SfHdtr {
          uint64_t headers;
          int32_t hdr_cnt, pad0;
          uint64_t trailers;
          int32_t trl_cnt, pad1;
        } hd{};
        memcpy(&hd, gp<void>(hdtrp), sizeof hd);
        if (hd.headers && hd.hdr_cnt > 0 && hd.hdr_cnt <= 1024 &&
            vm::range_in_guest(hd.headers, static_cast<uint64_t>(hd.hdr_cnt) * sizeof(iovec))) {
          msghdr lm{};
          lm.msg_iov = gp<iovec>(hd.headers);
          lm.msg_iovlen = static_cast<size_t>(hd.hdr_cnt);
          ssize_t w = sendmsg(sock_fd, &lm, MSG_NOSIGNAL);
          if (w < 0) {
            int e = d::err(errno);
            memobj::prepare_write(lenp, 8);
            memcpy(gp<void>(lenp), &total_sent, 8);
            *out = Sys::fail(e);
            return true;
          }
          total_sent += w;
        }
      }

      size_t count = req_len > 0 ? static_cast<size_t>(req_len) : (1u << 26);
      ssize_t sf = ::sendfile(sock_fd, in_fd, &off, count);
      int saved_err = errno;
      if (sf > 0) total_sent += sf;
      memobj::prepare_write(lenp, 8);
      memcpy(gp<void>(lenp), &total_sent, 8);
      if (sf < 0) {
        *out = Sys::fail(d::err(saved_err));
        return true;
      }
      *out = Sys::ok();
      return true;
    }

    // Network.framework (nw_path_evaluator_evaluate) has a complete userspace fallback
    // (nw_path_snapshot_path) whenever necp_open returns ENOSYS: returning ENOSYS quietly
    // switches libnetwork onto getifaddrs() + SCDynamicStore DNS without log spam.
    case B_necp_open:
    case B_necp_client_action:
    case B_necp_match_policy:
    case B_necp_session_open:
    case B_necp_session_action:
      *out = Sys::fail(d::ENOSYS_);
      return true;

    default:
      return false;
  }
}

}  // namespace idroid::trap
