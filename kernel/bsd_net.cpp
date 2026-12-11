// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin Internet sockets and Network.framework's network path queries.
#include <arpa/inet.h>
#include "proc.h"
#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string_view>

#include "darwin.h"
#include "gen/trap_names.inc"
#include "kevent.h"
#include "log.h"
#include "memobj.h"
#include "trap.h"
#include "vm.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::trap {
namespace {
using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }
Sys host(long r) { return r < 0 ? Sys::fail(d::err(errno)) : Sys::ok(static_cast<uint64_t>(r)); }

constexpr uint32_t kInterfaceIndex = 4;
constexpr int kIpOutIf = 0x25e0;

// Tracks inert PF_SYSTEM control socketpairs so blocking sends cannot hang if their
// unread peer buffer fills.
constexpr int kInertBits = 1024;
std::atomic<uint64_t> g_inert_ctl[kInertBits / 64];

void set_inert_ctl(int fd, bool v) {
  if (fd < 0 || fd >= kInertBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (v) g_inert_ctl[fd >> 6].fetch_or(bit, std::memory_order_relaxed);
  else g_inert_ctl[fd >> 6].fetch_and(~bit, std::memory_order_relaxed);
}

bool is_inert_ctl(int fd) {
  return fd >= 0 && fd < kInertBits &&
         (g_inert_ctl[fd >> 6].load(std::memory_order_relaxed) & (1ull << (fd & 63))) != 0;
}

bool fill_random(uint8_t* dst, size_t n) {
  uint8_t tmp[16];
  if (n > sizeof tmp) return false;
  size_t got = 0;
  while (got < n) {
    ssize_t r = getrandom(tmp + got, n - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    got += static_cast<size_t>(r);
  }
  memcpy(dst, tmp, n);
  return true;
}

// IPv4 and IPv6 have the same layout after Darwin's length and family bytes.
struct Address {
  sockaddr_storage storage{};
  socklen_t len = sizeof storage;

  sockaddr* ptr() { return reinterpret_cast<sockaddr*>(&storage); }

  int read(uint64_t addr, uint32_t size) {
    if (size < 2) return d::EINVAL_;
    if (!vm::range_in_guest(addr, size)) return d::EFAULT_;
    auto* src = gp<uint8_t>(addr);
    int family = src[1] == 2 ? AF_INET : src[1] == 30 ? AF_INET6 : AF_UNSPEC;
    if (!family) return d::EAFNOSUPPORT_;
    len = family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    if (size < len) return d::EINVAL_;
    memcpy(&storage, src, len);
    storage.ss_family = family;
    return 0;
  }

  void write(void* dst, uint32_t* size) {
    if (storage.ss_family != AF_INET && storage.ss_family != AF_INET6) {
      *size = 0;
      return;
    }
    uint8_t family = storage.ss_family == AF_INET ? 2 : 30;
    auto* bytes = reinterpret_cast<uint8_t*>(&storage);
    bytes[0] = len;
    bytes[1] = family;
    memcpy(dst, bytes, std::min(*size, len));
    *size = len;
  }
};

int message_flags(uint32_t flags) {
  return ((flags & 2) ? MSG_PEEK : 0) | ((flags & 0x40) ? MSG_WAITALL : 0) |
         ((flags & 0x80) ? MSG_DONTWAIT : 0);
}

// Darwin's msghdr has 32-bit vector and control lengths. The iovec array
// itself has the native arm64 layout. No Darwin control messages pass to Linux.
Sys socket_message(int fd, uint64_t addr, int flags, bool receive) {
  struct Header {
    uint64_t name;
    uint32_t name_len;
    iovec* iov;
    int32_t count;
    uint64_t control;
    uint32_t control_len, flags;
  };
  if (!vm::range_in_guest(addr, sizeof(Header))) return Sys::fail(d::EFAULT_);
  auto& h = *gp<Header>(addr);
  if (h.count < 0 || h.count > 1024) return Sys::fail(d::EINVAL_);
  if (h.count > 0) {
    uint64_t iov_addr = reinterpret_cast<uint64_t>(h.iov);
    if (!vm::range_in_guest(iov_addr, static_cast<uint64_t>(h.count) * sizeof(iovec)))
      return Sys::fail(d::EFAULT_);
    for (int32_t i = 0; i < h.count; ++i) {
      uint64_t base = reinterpret_cast<uint64_t>(h.iov[i].iov_base);
      if (h.iov[i].iov_len && !vm::range_in_guest(base, h.iov[i].iov_len))
        return Sys::fail(d::EFAULT_);
    }
  }
  msghdr msg{};
  msg.msg_iov = h.iov;
  msg.msg_iovlen = h.count;
  Address peer;
  if (h.name) {
    if (receive) {
      if (!vm::range_in_guest(h.name, std::min(h.name_len, 28u))) return Sys::fail(d::EFAULT_);
    } else if (int e = peer.read(h.name, h.name_len)) {
      return Sys::fail(e);
    }
    msg.msg_name = peer.ptr();
    msg.msg_namelen = peer.len;
  }
  if (!receive) {
    if (h.control_len) return Sys::fail(d::ENOTSUP_);
    int sflags = flags | MSG_NOSIGNAL | (is_inert_ctl(fd) ? MSG_DONTWAIT : 0);
    return host(sendmsg(fd, &msg, sflags));
  }
  ssize_t r = recvmsg(fd, &msg, flags);
  if (r < 0 && errno == EFAULT) {
    bool prepared = false;
    for (int32_t i = 0; i < h.count; ++i) {
      if (h.iov[i].iov_len &&
          memobj::prepare_write(reinterpret_cast<uint64_t>(h.iov[i].iov_base), h.iov[i].iov_len))
        prepared = true;
    }
    if (prepared) r = recvmsg(fd, &msg, flags);
  }
  if (r < 0) return Sys::fail(d::err(errno));
  if (h.name) {
    peer.len = msg.msg_namelen;
    peer.write(gp<void>(h.name), &h.name_len);
  }
  h.control_len = 0;
  h.flags = ((msg.msg_flags & MSG_OOB) ? 0x1u : 0u) |
            ((msg.msg_flags & MSG_EOR) ? 0x8u : 0u) |
            ((msg.msg_flags & MSG_TRUNC) ? 0x10u : 0u);
  return Sys::ok(r);
}

Sys open_socket(int domain, int type, int protocol) {
  if (domain == 2 || domain == 30) {
    if ((type != SOCK_STREAM && type != SOCK_DGRAM) ||
        (protocol && protocol != IPPROTO_TCP && protocol != IPPROTO_UDP))
      return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(domain == 2 ? AF_INET : AF_INET6, type, protocol);
    if (fd >= 0) set_inert_ctl(fd, false);
    return host(fd);
  }
  // PF_SYSTEM: configd needs an event socket even when no events arrive.
  if (domain == 32 && protocol == 1) {
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd >= 0) set_inert_ctl(fd, false);
    return host(fd);
  }
  if ((domain == 32 && protocol == 2) || domain == 17) {
    // Keep the other end of the inert kernel control / PF_ROUTE socket outside the guest's
    // fd range, and mark pair[0] nonblocking so synchronous reads (e.g. Preferences.app
    // NStatManager / IO80211 / route monitors) return EAGAIN instead of hanging.
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair))
      return Sys::fail(d::err(errno));
    int keep = fcntl(pair[1], F_DUPFD_CLOEXEC, 900);
    close(pair[1]);
    if (keep < 0) { close(pair[0]); return Sys::fail(d::EMFILE_); }
    set_inert_ctl(pair[0], true);
    return Sys::ok(pair[0]);
  }
  ILOG(kMissing, "socket domain %d type %d protocol %d", domain, type, protocol);
  return Sys::fail(d::EAFNOSUPPORT_);
}

// Whether a connection's peer is this device itself: 127.0.0.0/8, ::1, or the former mapped
// into IPv6.
bool loopback(const sockaddr_storage& ss) {
  if (ss.ss_family == AF_INET)
    return (ntohl(reinterpret_cast<const sockaddr_in&>(ss).sin_addr.s_addr) >> 24) == 127;
  if (ss.ss_family == AF_INET6) {
    const in6_addr& a6 = reinterpret_cast<const sockaddr_in6&>(ss).sin6_addr;
    return IN6_IS_ADDR_LOOPBACK(&a6) || (IN6_IS_ADDR_V4MAPPED(&a6) && a6.s6_addr[12] == 127);
  }
  return true;  // not an Internet socket: nothing arrives from outside
}

// Listening sockets take connections from inside the device only. The firmware's launchd
// listens for lockdownd (62078) and remote pairing on every interface; on the Android device
// that would put them on its Wi-Fi. Bound to the loopback interface where the host allows it
// (unprivileged since Linux 5.7), so that nothing from outside is even queued; accept_socket
// turns away what arrives where it does not.
Sys listen_socket(int fd, int backlog) {
  int domain = 0;
  socklen_t len = sizeof domain;
  if (!getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) && (domain == AF_INET || domain == AF_INET6) &&
      setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) != 0)
    ILOG(kMissing, "listen fd %d: not bound to the loopback interface (%s)", fd, strerror(errno));
  return host(listen(fd, backlog));
}

// (fd, sockaddr* peer, socklen_t* len)
Sys accept_socket(int fd, uint64_t dst, uint64_t len) {
  if (dst && (!vm::range_in_guest(len, 4) || !vm::range_in_guest(dst, std::min(*gp<uint32_t>(len), 28u))))
    return Sys::fail(d::EFAULT_);
  Address peer;
  int conn = accept(fd, peer.ptr(), &peer.len);
  if (conn < 0) return Sys::fail(d::err(errno));
  // Through the loopback interface everything is the device's own, whatever address it used.
  char dev[16] = {};
  socklen_t dev_len = sizeof dev;
  bool local = !getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, &dev_len) && !strcmp(dev, "lo");
  if (!local && !loopback(peer.storage)) {
    close(conn);
    return Sys::fail(d::err(ECONNABORTED));
  }
  set_inert_ctl(conn, false);
  // Darwin's new socket has the listener's O_NONBLOCK; Linux's starts without.
  int flags = fcntl(fd, F_GETFL);
  if (flags >= 0 && (flags & O_NONBLOCK)) fcntl(conn, F_SETFL, fcntl(conn, F_GETFL) | O_NONBLOCK);
  if (dst) peer.write(gp<void>(dst), gp<uint32_t>(len));
  return Sys::ok(static_cast<uint64_t>(conn));
}

Sys connect_socket(int fd, Address& dst) {
  // Without full NECP flow feedback, Network.framework / URLSession / WebKit stall on
  // QUIC (UDP/443) path migration or Alt-Svc h3 upgrades. Fail UDP/443 fast so TCP/TLS
  // wins cleanly across Safari, Irisin package downloads, and system frameworks.
  uint16_t port = dst.storage.ss_family == AF_INET
                      ? reinterpret_cast<sockaddr_in*>(dst.ptr())->sin_port
                      : (dst.storage.ss_family == AF_INET6
                             ? reinterpret_cast<sockaddr_in6*>(dst.ptr())->sin6_port
                             : 0);
  if (port == htons(443)) {
    int type = 0;
    socklen_t length = sizeof type;
    if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) && type == SOCK_DGRAM)
      return Sys::fail(d::err(ENETUNREACH));
  }
  Sys result = host(connect(fd, dst.ptr(), dst.len));
  if (!result.err || result.err == d::EINPROGRESS_) kevent::socket_connecting(fd);
  return result;
}

Sys socket_option(int fd, const uint64_t* a, bool get) {
  int level = a[1], opt = a[2];
  int domain;
  socklen_t domain_len = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domain_len) < 0) {
    if (errno == EBADF) return Sys::fail(d::EBADF_);
    // Non-socket descriptors (e.g. eventfd for PF_SYSTEM): advisory options.
    if (get && a[3] && a[4]) {
      if (!vm::range_in_guest(a[4], sizeof(uint32_t))) return Sys::fail(d::EFAULT_);
      uint32_t n = std::min(*gp<uint32_t>(a[4]), 4096u);
      if (n && !vm::range_in_guest(a[3], n)) return Sys::fail(d::EFAULT_);
      if (n) memset(gp<void>(a[3]), 0, n);
    }
    return Sys::ok();
  }
  if (domain != AF_INET && domain != AF_INET6) {
    // Local socket pairs and inert control sockets have advisory options.
    if (get && a[3] && a[4]) {
      if (!vm::range_in_guest(a[4], sizeof(uint32_t))) return Sys::fail(d::EFAULT_);
      uint32_t n = std::min(*gp<uint32_t>(a[4]), 4096u);
      if (n && !vm::range_in_guest(a[3], n)) return Sys::fail(d::EFAULT_);
      if (n) memset(gp<void>(a[3]), 0, n);
    }
    return Sys::ok();
  }
  const int orig_opt = opt;
  const bool out_if = get && ((level == IPPROTO_IP && (opt == kIpOutIf || opt == 25 /*IP_BOUND_IF*/)) ||
                              (level == IPPROTO_IPV6 && opt == 125 /*IPV6_BOUND_IF*/));
  bool nosigpipe = false;
  bool is_timeval = false;
  bool is_linger = false;
  bool is_sec_to_ms = false;
  bool noop = false;
  if (level == 0xffff) {
    level = SOL_SOCKET;
    switch (opt) {
      case 4: opt = SO_REUSEADDR; break;
      case 8: opt = SO_KEEPALIVE; break;
      case 0x10: opt = SO_DONTROUTE; break;
      case 0x20: opt = SO_BROADCAST; break;
      case 0x80: case 0x1080: opt = SO_LINGER; is_linger = true; break;
      case 0x100: opt = SO_OOBINLINE; break;
      case 0x200: opt = SO_REUSEPORT; break;
      case 0x400: case 0x800: opt = SO_TIMESTAMP; break;
      case 0x1001: opt = SO_SNDBUF; break;
      case 0x1002: opt = SO_RCVBUF; break;
      case 0x1003: opt = SO_SNDLOWAT; break;
      case 0x1004: opt = SO_RCVLOWAT; break;
      case 0x1005: opt = SO_SNDTIMEO; is_timeval = true; break;
      case 0x1006: opt = SO_RCVTIMEO; is_timeval = true; break;
      case 0x1007: opt = SO_ERROR; break;
      case 0x1008: opt = SO_TYPE; break;
      case 0x1022:
        if (!get) return Sys::ok();  // send uses MSG_NOSIGNAL
        nosigpipe = true;
        break;
      // Darwin/NECP advisory & metadata socket options (libnetwork / NSURLSession):
      case 0x0040:  // SO_USELOOPBACK
      case 0x1020:  // SO_NREAD
      case 0x1021:  // SO_NKE
      case 0x1023:  // SO_NOADDRERR
      case 0x1024:  // SO_NWRITE
      case 0x1025:  // SO_REUSESHAREUID
      case 0x1026:  // SO_NOTIFYCONFLICT
      case 0x1081:  // SO_RESTRICTIONS
      case 0x1082:  // SO_RANDOMPORT
      case 0x1083:  // SO_NP_EXTENSIONS
      case 0x1085:  // SO_EXECPATH
      case 0x1086:  // SO_TRAFFIC_CLASS
      case 0x1087:  // SO_RECV_TRAFFIC_CLASS
      case 0x1088:  // SO_TRAFFIC_CLASS_DBG
      case 0x1090:  // SO_PRIVILEGED_TRAFFIC_CLASS
      case 0x1100:  // SO_DEFUNCTOK
      case 0x1101:  // SO_ISDEFUNCT
      case 0x1104:  // SO_RECV_ANYIF
      case 0x1107:  // SO_DELEGATED
      case 0x1108:  // SO_DELEGATED_UUID
      case 0x1109:  // SO_NECP_ATTRIBUTES
      case 0x1110:  // SO_CFIL_SOCK_ID
      case 0x1111:  // SO_NECP_CLIENTUUID
      case 0x1112:  // SO_NUMRCVPKT
      case 0x1116:  // SO_NET_SERVICE_TYPE
      case 0x1118:  // SO_MARK_KNOWN_TRACKER
      case 0x1119:  // SO_TRACKER_ATTRIBUTE
      case 0x1120:  // SO_NECP_LISTENUUID
      case 0x1126:  // SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED
      case 0x1137:  // SO_ iOS 27 libnetwork advisory option
      case 0x10000: // SO_NOWAKEFROMSLEEP
      case 0x20000: // SO_NOAPNFALLBK
        noop = true;
        break;
      default:
        noop = false;
        {
          static std::atomic<uint32_t> s_unk{0};
          if (s_unk.fetch_add(1, std::memory_order_relaxed) < 32)
            logf("ikernel: unknown SOL_SOCKET opt %#x (%s, pid %d)", orig_opt, get ? "get" : "set", proc::self_pid());
        }
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_IP) {
    switch (opt) {
      case 2: opt = IP_HDRINCL; break;
      case 3: opt = IP_TOS; break;
      case 4: opt = IP_TTL; break;
      case 9: opt = IP_MULTICAST_IF; break;
      case 10: opt = IP_MULTICAST_TTL; break;
      case 11: opt = IP_MULTICAST_LOOP; break;
      case 12: opt = IP_ADD_MEMBERSHIP; break;
      case 13: opt = IP_DROP_MEMBERSHIP; break;
      case 24: opt = IP_RECVTTL; break;
      case 26: opt = IP_PKTINFO; break;
      case 27: opt = IP_RECVTOS; break;
      case 20:  // IP_RECVIF
      case 23:  // IP_STRIPHDR
      case 25:  // IP_BOUND_IF
      case 28:  // IP_DONTFRAG
      case 69:  // IP_NO_IFT_CELLULAR
      case kIpOutIf:
        if (!out_if) noop = true;
        break;
      default:
        {
          static std::atomic<uint32_t> s_unk{0};
          if (s_unk.fetch_add(1, std::memory_order_relaxed) < 32)
            logf("ikernel: unknown IPPROTO_IP opt %d (%s, pid %d)", orig_opt, get ? "get" : "set", proc::self_pid());
        }
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_TCP) {
    switch (opt) {
      case 1: opt = TCP_NODELAY; break;
      case 2: opt = TCP_MAXSEG; break;
      case 0x10: opt = TCP_KEEPIDLE; break;     // Darwin TCP_KEEPALIVE (seconds)
      case 0x20: opt = TCP_USER_TIMEOUT; is_sec_to_ms = true; break;  // Darwin TCP_CONNECTIONTIMEOUT
      case 0x101: opt = TCP_KEEPINTVL; break;
      case 0x102: opt = TCP_KEEPCNT; break;
      case 0x201: opt = TCP_NOTSENT_LOWAT; break;
      case 4:      // TCP_NOPUSH
      case 5:      // TCP_NOOPT
      case 0x80:   // TCP_RXT_CONNDROPTIME
      case 0x100:  // TCP_RXT_FINDROP
      case 0x103:  // TCP_SENDMOREACKS
      case 0x104:  // TCP_ENABLE_ECN
      case 0x105:  // TCP_FASTOPEN
      case 0x106:  // TCP_CONNECTION_INFO
      case 0x200:  // TCP_MEASURE_SND_BW
      case 0x202:  // TCP_MEASURE_BW_BURST
      case 0x203:  // TCP_PEER_PID
      case 0x204:  // TCP_ADAPTIVE_READ_TIMEOUT
      case 0x205:  // TCP_FASTOPEN_FORCE_HEURISTICS
      case 0x206:  // TCP_ADAPTIVE_WRITE_TIMEOUT
      case 0x207:  // TCP_SND_CONGESTION_ALGORITHM
      case 0x208:  // TCP_ECN_MODE
      case 0x209:  // TCP_KEEPALIVE_OFFLOAD
        noop = true;
        break;
      default:
        {
          static std::atomic<uint32_t> s_unk{0};
          if (s_unk.fetch_add(1, std::memory_order_relaxed) < 32)
            logf("ikernel: unknown IPPROTO_TCP opt %#x (%s, pid %d)", orig_opt, get ? "get" : "set", proc::self_pid());
        }
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_IPV6) {
    switch (opt) {
      case 4: opt = IPV6_UNICAST_HOPS; break;
      case 9: opt = IPV6_MULTICAST_IF; break;
      case 10: opt = IPV6_MULTICAST_HOPS; break;
      case 11: opt = IPV6_MULTICAST_LOOP; break;
      case 12: opt = IPV6_ADD_MEMBERSHIP; break;
      case 13: opt = IPV6_DROP_MEMBERSHIP; break;
      case 27: opt = IPV6_V6ONLY; break;
      case 35: opt = IPV6_RECVTCLASS; break;
      case 36: opt = IPV6_TCLASS; break;
      case 37: case 60: opt = IPV6_RECVHOPLIMIT; break;
      case 19: case 61: opt = IPV6_RECVPKTINFO; break;
      case 42:   // IPV6_PREFER_TEMPADDR
      case 62:   // IPV6_RECVPATHMTU
      case 125:  // IPV6_BOUND_IF
      case 6969: // IPV6_NO_IFT_CELLULAR
        if (!out_if) noop = true;
        break;
      default:
        {
          static std::atomic<uint32_t> s_unk{0};
          if (s_unk.fetch_add(1, std::memory_order_relaxed) < 32)
            logf("ikernel: unknown IPPROTO_IPV6 opt %d (%s, pid %d)", orig_opt, get ? "get" : "set", proc::self_pid());
        }
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (!out_if) {
    return Sys::fail(d::ENOPROTOOPT_);
  }
  if (noop) {
    if (get && a[3] && a[4]) {
      if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
      auto* len = gp<socklen_t>(a[4]);
      uint32_t n = std::min<uint32_t>(*len, 4096u);
      if (n && !vm::range_in_guest(a[3], n)) return Sys::fail(d::EFAULT_);
      if (n) memset(gp<void>(a[3]), 0, n);
    }
    return Sys::ok();
  }
  if (is_linger) {
    struct Linger { int32_t onoff; int32_t linger; };
    if (!get) {
      if (a[4] < sizeof(Linger) || !vm::range_in_guest(a[3], sizeof(Linger))) return Sys::fail(d::EINVAL_);
      Linger dl{};
      memcpy(&dl, gp<void>(a[3]), sizeof dl);
      linger ll{dl.onoff, orig_opt == 0x1080 ? dl.linger : (dl.linger + 99) / 100};
      return host(setsockopt(fd, level, opt, &ll, sizeof ll));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < sizeof(Linger) || !vm::range_in_guest(a[3], sizeof(Linger))) return Sys::fail(d::EINVAL_);
    linger ll{};
    socklen_t llen = sizeof ll;
    if (getsockopt(fd, level, opt, &ll, &llen) < 0) return Sys::fail(d::err(errno));
    Linger dl{ll.l_onoff, orig_opt == 0x1080 ? ll.l_linger : ll.l_linger * 100};
    memcpy(gp<void>(a[3]), &dl, sizeof dl);
    *len = sizeof dl;
    return Sys::ok();
  }
  if (is_sec_to_ms) {
    if (!get) {
      if (a[4] < sizeof(int) || !vm::range_in_guest(a[3], sizeof(int))) return Sys::fail(d::EINVAL_);
      int sec = *gp<int>(a[3]);
      int ms = sec > 0 ? (sec > 2000000 ? 2000000000 : sec * 1000) : 0;
      return host(setsockopt(fd, level, opt, &ms, sizeof ms));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < sizeof(int) || !vm::range_in_guest(a[3], sizeof(int))) return Sys::fail(d::EINVAL_);
    int ms = 0;
    socklen_t llen = sizeof ms;
    if (getsockopt(fd, level, opt, &ms, &llen) < 0) return Sys::fail(d::err(errno));
    *gp<int>(a[3]) = ms / 1000;
    *len = sizeof(int);
    return Sys::ok();
  }
  // Darwin arm64 struct timeval has 32-bit tv_usec + 4-byte padding; Linux uses 64-bit tv_usec.
  struct DarwinTimeval { int64_t sec; int32_t usec; int32_t pad; };
  static_assert(sizeof(DarwinTimeval) == 16);
  if (is_timeval) {
    if (!get) {
      if (a[4] != sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
      if (!vm::range_in_guest(a[3], sizeof(DarwinTimeval))) return Sys::fail(d::EFAULT_);
      DarwinTimeval dtv;
      memcpy(&dtv, gp<void>(a[3]), sizeof dtv);
      timeval ltv{dtv.sec, dtv.usec};
      return host(setsockopt(fd, level, opt, &ltv, sizeof ltv));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
    if (!vm::range_in_guest(a[3], sizeof(DarwinTimeval))) return Sys::fail(d::EFAULT_);
    timeval ltv{};
    socklen_t llen = sizeof ltv;
    if (getsockopt(fd, level, opt, &ltv, &llen) < 0) return Sys::fail(d::err(errno));
    DarwinTimeval dtv{ltv.tv_sec, static_cast<int32_t>(ltv.tv_usec), 0};
    memcpy(gp<void>(a[3]), &dtv, sizeof dtv);
    *len = sizeof dtv;
    return Sys::ok();
  }
  if (!get) {
    if (a[4] && !vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
    return host(setsockopt(fd, level, opt, gp<void>(a[3]), a[4]));
  }
  if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
  auto* len = gp<socklen_t>(a[4]);
  if (out_if || nosigpipe || (level == SOL_SOCKET && opt == SO_ERROR)) {
    if (!vm::range_in_guest(a[3], sizeof(int))) return Sys::fail(d::EFAULT_);
    if (*len < sizeof(int)) return Sys::fail(d::EINVAL_);
    int value = 0;
    *len = sizeof value;
    if (nosigpipe) {
      value = 1;
    } else if (out_if) {
      // Network.framework associates a connected socket with its NECP path.
      sockaddr_storage peer{};
      socklen_t size = sizeof peer;
      if (!getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size)) value = kInterfaceIndex;
      else if (errno != ENOTCONN) return Sys::fail(d::err(errno));
    } else {
      if (getsockopt(fd, level, opt, &value, len) < 0) return Sys::fail(d::err(errno));
      if (value) value = d::err(value);
    }
    *gp<int>(a[3]) = value;
    return Sys::ok();
  }
  if (*len && !vm::range_in_guest(a[3], *len)) return Sys::fail(d::EFAULT_);
  return host(getsockopt(fd, level, opt, gp<void>(a[3]), len));
}

// A UDP connect selects a route without sending any packets.
bool ipv4_route() {
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(80);
  dst.sin_addr.s_addr = htonl(0xc0000201);
  bool ok = connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0;
  if (!ok) {
    dst.sin_addr.s_addr = htonl(0x08080808);
    ok = connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0;
  }
  close(fd);
  return ok;
}

Sys necp_action(const uint64_t* a) {
  if (fcntl(static_cast<int>(a[0]), F_GETFD) < 0) return Sys::fail(d::EBADF_);
  auto* id = gp<uint8_t>(a[2]);
  auto* buf = gp<uint8_t>(a[4]);
  size_t size = a[5];
  if (a[3] && !vm::range_in_guest(a[2], a[3])) return Sys::fail(d::EFAULT_);
  if (size && !vm::range_in_guest(a[4], size)) return Sys::fail(d::EFAULT_);
  if (a[1] == 9) {  // COPY_INTERFACE
    struct Interface {
      char name[16];
      uint32_t index, generation, type, delegate, flags, mtu;
    };
    if (a[3] != 4 || size < sizeof(Interface)) return Sys::fail(d::EINVAL_);
    uint32_t req_index = 0;
    memcpy(&req_index, id, sizeof req_index);
    Interface iface{};
    if (req_index == kInterfaceIndex) iface = {"en0", kInterfaceIndex, 1, 3, 0, 0x1400, 1500};
    else if (req_index == 1) iface = {"lo0", 1, 1, 1, 0, 0, 16384};
    else return Sys::fail(d::ENOENT_);
    memset(buf, 0, size);
    memcpy(buf, &iface, sizeof iface);
    return Sys::ok();
  }
  if (a[3] != 16) return Sys::fail(d::EINVAL_);
  switch (a[1]) {
    case 1:  // ADD
      if (!fill_random(id, 16)) return Sys::fail(d::EIO_);
      id[9] &= ~1;
      return Sys::ok();
    case 2: case 18: return Sys::ok();
    case 4: case 16: case 26: {
      static constexpr uint8_t empty[16]{};
      if (!memcmp(id, empty, 16)) return Sys::fail(d::ENOENT_);
      // NECP results use packed TLVs with a one-byte type and a native 32-bit length.
      struct __attribute__((packed)) Field { uint8_t type; uint32_t length, value; };
      // Preferences.app has no IO80211/akd/AppleAccount hardware backing and stalls its
      // main runloop querying live Wi-Fi & Apple Account state when NECP reports en0 up.
      bool up = std::string_view(g_exe_path) != "/Applications/Preferences.app/Preferences" &&
                ipv4_route();
      Field result[] = {{7, 4, up ? 0x24u : 0u}, {2, 4, 1}, {5, 4, kInterfaceIndex}, {10, 4, 1500}};
      if (size < sizeof result) return Sys::fail(d::ERANGE_);
      memcpy(buf, result, sizeof result);
      return Sys::ok(sizeof result);
    }
    case 17:  // ADD_FLOW
      if (size < 36) return Sys::fail(d::EINVAL_);
      if (!fill_random(buf + 16, 16)) return Sys::fail(d::EIO_);
      buf[25] |= 1;
      return Sys::ok();
    default: return Sys::fail(d::ENOTSUP_);
  }
}
}  // namespace

void net_fd_closed(int fd) { set_inert_ctl(fd, false); }

// The static NDK resolver cannot query this phone's DNS. Use Android's resolver
// socket for AF_INET / SOCK_STREAM results, with the app's default network.
Sys resolve4(const uint64_t* a) {
  if (!a[5] || a[5] > 254) return Sys::fail(d::EINVAL_);
  if (!vm::range_in_guest(a[4], a[5]) || !vm::range_in_guest(a[3], sizeof(size_t)))
    return Sys::fail(d::EFAULT_);
  const char* name = gp<char>(a[4]);
  size_t nlen = a[5];
  for (size_t i = 0; i < nlen; ++i)
    if (static_cast<unsigned char>(name[i]) <= ' ') return Sys::fail(d::EINVAL_);
  while (nlen > 0 && name[nlen - 1] == '.') --nlen;
  if (!nlen) return Sys::fail(d::EINVAL_);
  auto* len = gp<size_t>(a[3]);
  size_t cap = *len;
  *len = 0;
  if (!cap) return Sys::ok();
  if (!vm::range_in_guest(a[2], cap)) return Sys::fail(d::EFAULT_);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return Sys::fail(d::err(errno));
  timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  sockaddr_un server{AF_UNIX, "/dev/socket/dnsproxyd"};
  char query[320];
  int n = snprintf(query, sizeof query, "getaddrinfo %.*s ^ 0 2 1 6 0", int(nlen), name) + 1;
  char status[4];
  if (connect(fd, reinterpret_cast<sockaddr*>(&server), sizeof server) == 0 &&
      send(fd, query, n, MSG_NOSIGNAL) == n && recv(fd, status, 4, MSG_WAITALL) == 4 &&
      !memcmp(status, "222", 4)) {
    uint32_t present = 0;
    while (recv(fd, &present, sizeof present, MSG_WAITALL) == sizeof present && present) {
      uint32_t header[5];
      if (recv(fd, header, sizeof header, MSG_WAITALL) != sizeof header) break;
      uint32_t addrlen = ntohl(header[4]);
      if (addrlen > 128) break;
      uint8_t sbuf[128]{};
      if (addrlen && recv(fd, sbuf, addrlen, MSG_WAITALL) != static_cast<ssize_t>(addrlen)) break;
      uint32_t raw_canon = 0;
      if (recv(fd, &raw_canon, sizeof raw_canon, MSG_WAITALL) != sizeof raw_canon) break;
      uint32_t canon_len = ntohl(raw_canon);
      if (canon_len > 1024) break;
      char cbuf[256];
      uint32_t rem = canon_len;
      bool drained = true;
      while (rem > 0) {
        uint32_t chunk = std::min<uint32_t>(rem, sizeof cbuf);
        if (recv(fd, cbuf, chunk, MSG_WAITALL) != static_cast<ssize_t>(chunk)) { drained = false; break; }
        rem -= chunk;
      }
      if (!drained) break;
      const auto* sin = reinterpret_cast<const sockaddr_in*>(sbuf);
      if (addrlen >= sizeof(sockaddr_in) && sin->sin_family == AF_INET && *len + 4 <= cap) {
        memcpy(gp<uint8_t>(a[2]) + *len, &sin->sin_addr, 4);
        *len += 4;
      }
    }
  }
  close(fd);
  return Sys::ok();
}

bool net_call(int n, const uint64_t* a, Sys* out) {
  int fd = a[0];
  switch (n) {
    case B_socket: *out = open_socket(a[0], a[1], a[2]); return true;
    case B_socketpair: {
      if (!vm::range_in_guest(a[3], sizeof(int[2]))) { *out = Sys::fail(d::EFAULT_); return true; }
      int pair[2];
      int domain = a[0] == 1 ? AF_UNIX : int(a[0]);
      *out = host(socketpair(domain, a[1], a[2], pair));
      if (!out->err) {
        set_inert_ctl(pair[0], false);
        set_inert_ctl(pair[1], false);
        memcpy(gp<void>(a[3]), pair, sizeof pair);
      }
      return true;
    }
    case B_connectx: {
      struct Endpoints {
        uint32_t srcif;
        uint64_t src;
        uint32_t src_len;
        uint64_t dst;
        uint32_t dst_len;
      };
      if (!vm::range_in_guest(a[1], sizeof(Endpoints))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[6] && !vm::range_in_guest(a[6], sizeof(size_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[7] && !vm::range_in_guest(a[7], sizeof(uint32_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      Endpoints ep;
      memcpy(&ep, gp<void>(a[1]), sizeof ep);
      if (ep.srcif && ep.srcif != 1 && ep.srcif != kInterfaceIndex) {
        *out = Sys::fail(d::ENOTSUP_);
        return true;
      }
      if (a[5] > 1024) { *out = Sys::fail(d::EINVAL_); return true; }
      if (a[5] > 0) {
        if (!a[4] || !vm::range_in_guest(a[4], a[5] * sizeof(iovec))) {
          *out = Sys::fail(d::EFAULT_);
          return true;
        }
        const auto* iov = gp<iovec>(a[4]);
        for (uint64_t i = 0; i < a[5]; ++i) {
          uint64_t base = reinterpret_cast<uint64_t>(iov[i].iov_base);
          if (iov[i].iov_len && !vm::range_in_guest(base, iov[i].iov_len)) {
            *out = Sys::fail(d::EFAULT_);
            return true;
          }
        }
      }
      Address dst, src;
      int e = dst.read(ep.dst, ep.dst_len);
      if (!e && ep.src) {
        e = src.read(ep.src, ep.src_len);
        if (!e && bind(fd, src.ptr(), src.len) < 0) e = d::err(errno);
      }
      *out = e ? Sys::fail(e) : connect_socket(fd, dst);
      if (!out->err || out->err == d::EINPROGRESS_) {
        size_t sent = 0;
        if (!out->err && a[4] && a[5] > 0) {
          msghdr msg{};
          msg.msg_iov = gp<iovec>(a[4]);
          msg.msg_iovlen = static_cast<size_t>(a[5]);
          ssize_t sr = sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
          if (sr > 0) sent = static_cast<size_t>(sr);
        }
        if (a[6]) *gp<size_t>(a[6]) = sent;
        if (a[7]) *gp<uint32_t>(a[7]) = 1;
      }
      return true;
    }
    case B_disconnectx:
    case B_socket_delegate:
      *out = Sys::ok();
      return true;
    case B_bind: case B_connect: case B_connect_nocancel: {
      Address addr;
      int e = addr.read(a[1], a[2]);
      if (e == d::EAFNOSUPPORT_ && n != B_bind && gp<uint8_t>(a[1])[1] == 32)
        *out = Sys::ok();  // PF_SYSTEM control socket
      else if (e) *out = Sys::fail(e);
      else *out = n == B_bind ? host(bind(fd, addr.ptr(), addr.len)) : connect_socket(fd, addr);
      return true;
    }
    case B_getsockname: case B_getpeername: case B_recvfrom: case B_recvfrom_nocancel: {
      bool recv = n == B_recvfrom || n == B_recvfrom_nocancel;
      uint64_t dst = a[recv ? 4 : 1], len = a[recv ? 5 : 2];
      if ((!recv || dst) && (!vm::range_in_guest(len, 4) ||
          !vm::range_in_guest(dst, std::min(*gp<uint32_t>(len), 28u)))) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      Address addr;
      ssize_t r;
      if (recv) {
        auto receive = [&] {
          return recvfrom(fd, gp<void>(a[1]), a[2], message_flags(a[3]),
                          dst ? addr.ptr() : nullptr, dst ? &addr.len : nullptr);
        };
        r = receive();
        if (r < 0 && errno == EFAULT && memobj::prepare_write(a[1], a[2])) r = receive();
      } else {
        r = n == B_getpeername ? getpeername(fd, addr.ptr(), &addr.len)
                              : getsockname(fd, addr.ptr(), &addr.len);
      }
      if (r >= 0 && dst) addr.write(gp<void>(dst), gp<uint32_t>(len));
      *out = host(r);
      return true;
    }
    case B_sendto: case B_sendto_nocancel: {
      Address addr;
      int e = a[4] ? addr.read(a[4], a[5]) : 0;
      int sflags = MSG_NOSIGNAL | message_flags(a[3]) | (is_inert_ctl(fd) ? MSG_DONTWAIT : 0);
      *out = e ? Sys::fail(e) : host(sendto(fd, gp<void>(a[1]), a[2], sflags,
                                            a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0));
      return true;
    }
    case B_sendmsg: case B_sendmsg_nocancel: case B_recvmsg: case B_recvmsg_nocancel:
      *out = socket_message(fd, a[1], message_flags(a[2]), n == B_recvmsg || n == B_recvmsg_nocancel);
      return true;
    case B_listen: *out = listen_socket(fd, static_cast<int>(a[1])); return true;
    case B_accept: case B_accept_nocancel: *out = accept_socket(fd, a[1], a[2]); return true;
    case B_shutdown: *out = host(shutdown(fd, a[1])); return true;
    case B_getsockopt: case B_setsockopt:
      *out = socket_option(fd, a, n == B_getsockopt);
      return true;
    case B_necp_open: *out = host(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)); return true;
    case B_necp_client_action: *out = necp_action(a); return true;
    default: return false;
  }
}
}  // namespace idroid::trap
