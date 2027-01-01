// SPDX-License-Identifier: GPL-3.0-or-later

// Userspace virtual utun interfaces and clean-room IPv6/TCP/UDP/ICMPv6 bridge.
#include "utun.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <utility>
#include <vector>

namespace idroid {
int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg)
    __attribute__((weak));
void logf(const char* fmt, ...) __attribute__((weak, format(printf, 1, 2)));
}  // namespace idroid

namespace idroid::utun {
namespace {

constexpr uint32_t kDarwinAfInet6 = 30;
constexpr size_t kInternalFdBits = 4096;
constexpr int kMinInternalFd = 900;
constexpr int kSocketBufSize = 2 * 1024 * 1024;
constexpr int kBridgeBufSize = 512 * 1024;
constexpr size_t kTcpBufCap = 512 * 1024;
constexpr size_t kMaxOooSegments = 64;
constexpr uint32_t kInitialRtoMs = 200;
constexpr uint32_t kMaxRtoMs = 4000;
constexpr int kMaxTcpRetries = 8;
constexpr int64_t kTimeWaitMs = 2000;
constexpr int64_t kZwpIntervalMs = 500;

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

constexpr uint8_t kIcmpv6EchoReq = 128;
constexpr uint8_t kIcmpv6EchoReply = 129;

Table* g_table = nullptr;
std::atomic<uint64_t> g_internal_fd_bits[kInternalFdBits / 64]{};

void mark_internal_fd(int fd, bool on) {
  if (fd < 0 || static_cast<size_t>(fd) >= kInternalFdBits) return;
  const uint64_t bit = 1ull << (fd & 63);
  if (on) {
    g_internal_fd_bits[fd >> 6].fetch_or(bit, std::memory_order_release);
  } else {
    g_internal_fd_bits[fd >> 6].fetch_and(~bit, std::memory_order_release);
  }
}

void close_internal_fd(int fd) {
  if (fd < 0) return;
  mark_internal_fd(fd, false);
  close(fd);
}

int dup_to_internal(int fd) {
  if (fd < 0) return -1;
  if (fd >= kMinInternalFd) {
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    mark_internal_fd(fd, true);
    return fd;
  }
  int hi = fcntl(fd, F_DUPFD_CLOEXEC, kMinInternalFd);
  if (hi < 0) return -1;
  close(fd);
  mark_internal_fd(hi, true);
  return hi;
}

void log_utun(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void log_utun(const char* fmt, ...) {
  if (!idroid::logf) return;
  char buf[256];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  idroid::logf("%s", buf);
}

// Self-contained process-shared futex lock (avoids mandatory link dependency on shm.o).
struct TableLock {
  explicit TableLock(Table* t) : t_(t) {
    if (!t_) return;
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
      timespec ts{0, 10'000'000L};  // 10ms timeout prevents deadlock if a peer dies mid-update
      syscall(SYS_futex, &t_->lock, FUTEX_WAIT, 2, &ts, nullptr, 0);
      if (++attempts >= 100) {
        // Last-resort stale-lock recovery after 1 second waiting on an in-memory critical section.
        t_->lock.store(2, std::memory_order_release);
        return;
      }
    }
  }
  ~TableLock() {
    if (!t_) return;
    if (t_->lock.exchange(0, std::memory_order_release) == 2) {
      syscall(SYS_futex, &t_->lock, FUTEX_WAKE, 1, nullptr, nullptr, 0);
    }
  }
  TableLock(const TableLock&) = delete;
  TableLock& operator=(const TableLock&) = delete;
  Table* t_;
};

int64_t monotonic_ms() {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1'000'000LL;
}

bool is_zero_16(const uint8_t a[16]) {
  uint8_t acc = 0;
  for (int i = 0; i < 16; ++i) acc |= a[i];
  return acc == 0;
}

bool is_link_local_v6(const uint8_t a[16]) {
  return a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
}

int mask_prefix_len(const uint8_t mask[16]) {
  int bits = 0;
  for (int i = 0; i < 16; ++i) {
    uint8_t b = mask[i];
    if (b == 0xff) {
      bits += 8;
      continue;
    }
    for (int bit = 7; bit >= 0; --bit) {
      if (b & (1u << bit)) ++bits;
      else return bits;
    }
  }
  return bits;
}

bool prefix_match_16(const uint8_t dst[16], const uint8_t net[16], const uint8_t mask[16]) {
  for (int i = 0; i < 16; ++i) {
    if ((dst[i] & mask[i]) != (net[i] & mask[i])) return false;
  }
  return true;
}

inline uint16_t read_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t read_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void write_be16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>((v >> 8) & 0xff);
  p[1] = static_cast<uint8_t>(v & 0xff);
}

inline void write_be32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>((v >> 24) & 0xff);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xff);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xff);
  p[3] = static_cast<uint8_t>(v & 0xff);
}

inline bool seq_lt(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }
inline bool seq_le(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) <= 0; }
inline bool seq_gt(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) > 0; }

bool parse_unit_name(const char* name, uint32_t* out_unit) {
  if (!name || strncmp(name, "utun", 4) != 0 || !name[4]) return false;
  uint32_t val = 0;
  for (const char* p = name + 4; *p; ++p) {
    if (*p < '0' || *p > '9') return false;
    val = val * 10 + static_cast<uint32_t>(*p - '0');
    if (val >= kMaxUnits) return false;
  }
  if (name[4] == '0' && name[5] != '\0') return false;
  if (out_unit) *out_unit = val;
  return true;
}

void snapshot_slot(const Slot& s, IfInfo* out) {
  out->unit = s.unit;
  out->ifindex = s.ifindex;
  out->generation = s.generation;
  out->mtu = s.mtu;
  out->flags = s.flags;
  out->directlink = s.directlink;
  out->utun_flags = s.utun_flags.load(std::memory_order_acquire);
  const uint32_t mp = s.max_pending_packets.load(std::memory_order_acquire);
  out->max_pending_packets = mp ? mp : 1u;
  snprintf(out->name, sizeof out->name, "utun%u", s.unit);
  memcpy(out->tcp_sock_path, s.tcp_sock_path, sizeof out->tcp_sock_path);
  memcpy(out->udp_sock_path, s.udp_sock_path, sizeof out->udp_sock_path);
  memcpy(out->addrs, s.addrs, sizeof out->addrs);
  memcpy(out->routes, s.routes, sizeof out->routes);
  out->rx_packets = s.rx_packets.load(std::memory_order_relaxed);
  out->tx_packets = s.tx_packets.load(std::memory_order_relaxed);
  out->rx_bytes = s.rx_bytes.load(std::memory_order_relaxed);
  out->tx_bytes = s.tx_bytes.load(std::memory_order_relaxed);
}

void reap_dead_slots_locked() {
  if (!g_table) return;
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    Slot& s = g_table->slots[i];
    if (!s.active) continue;
    if (s.owner_host_pid > 0 && kill(s.owner_host_pid, 0) < 0 && errno == ESRCH) {
      if (s.tcp_sock_path[0]) unlink(s.tcp_sock_path);
      if (s.udp_sock_path[0]) unlink(s.udp_sock_path);
      s.active = false;
      s.directlink = 0;
      s.owner_host_pid = 0;
      s.guest_dev = 0;
      s.guest_ino = 0;
      s.utun_flags.store(0, std::memory_order_relaxed);
      s.max_pending_packets.store(0, std::memory_order_relaxed);
      s.tcp_sock_path[0] = '\0';
      s.udp_sock_path[0] = '\0';
      memset(s.addrs, 0, sizeof s.addrs);
      memset(s.routes, 0, sizeof s.routes);
    }
  }
}

void reap_stale_bounds_locked(int64_t now) {
  if (!g_table) return;
  for (size_t i = 0; i < kMaxBound; ++i) {
    BoundCtl& b = g_table->bound[i];
    if (!b.active) continue;
    const int64_t age = now - b.created_ms;
    const bool expired = age > 60'000;
    const bool dead_binder = b.binder_host_pid > 0 && age > 5'000 &&
                             kill(b.binder_host_pid, 0) < 0 && errno == ESRCH;
    const bool unit_taken = b.assigned_unit > 0 && b.assigned_unit <= kMaxUnits &&
                            g_table->slots[b.assigned_unit - 1].active;
    if (expired || dead_binder || unit_taken) {
      b = BoundCtl{};
    }
  }
}

bool pick_src_addr(const Slot& s, const uint8_t dst[16], uint8_t out_src[16]) {
  const bool want_ll = is_link_local_v6(dst);
  const Addr6* fallback = nullptr;
  for (size_t i = 0; i < kMaxAddrs; ++i) {
    if (!s.addrs[i].valid) continue;
    if (!fallback) fallback = &s.addrs[i];
    if (is_link_local_v6(s.addrs[i].addr) == want_ll) {
      memcpy(out_src, s.addrs[i].addr, 16);
      return true;
    }
  }
  if (fallback) {
    memcpy(out_src, fallback->addr, 16);
    return true;
  }
  return false;
}

uint32_t random_u32() {
  uint32_t v = 0;
  if (getrandom(&v, sizeof v, 0) != sizeof v) {
    v = static_cast<uint32_t>(monotonic_ms() ^ (static_cast<int64_t>(getpid()) << 16));
  }
  return v;
}

int create_unix_listener(const char* path, int type) {
  if (!path || !path[0] || strlen(path) >= sizeof(sockaddr_un::sun_path)) return -ENAMETOOLONG;
  unlink(path);
  int fd = socket(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) return -errno;
  sockaddr_un un{};
  un.sun_family = AF_UNIX;
  memcpy(un.sun_path, path, strlen(path) + 1);
  const socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + strlen(path) + 1);
  if (bind(fd, reinterpret_cast<sockaddr*>(&un), len) < 0) {
    int e = -errno;
    close(fd);
    return e;
  }
  if (listen(fd, 32) < 0) {
    int e = -errno;
    close(fd);
    unlink(path);
    return e;
  }
  int hi = dup_to_internal(fd);
  if (hi < 0) {
    int e = -errno;
    close(fd);
    unlink(path);
    return e;
  }
  return hi;
}

struct PendingBridge {
  int fd = -1;
  bool is_tcp = false;
  uint8_t buf[sizeof(BridgeReq) + 108] = {};
  size_t got = 0;
  size_t need = sizeof(BridgeReq);
  int64_t deadline_ms = 0;
};

struct TcpListener {
  int ctrl_fd = -1;
  uint8_t local_ip[16] = {};
  uint16_t local_port = 0;
  char unix_path[108] = {};
};

struct TcpConn {
  enum class State {
    kSynSent,
    kSynRcvd,
    kEstablished,
    kFinWait1,
    kFinWait2,
    kCloseWait,
    kClosing,
    kLastAck,
    kTimeWait,
    kClosed,
  };

  int fd = -1;
  bool need_status_reply = false;
  bool guest_eof = false;
  bool peer_fin = false;
  bool fin_sent = false;
  bool fin_acked = false;
  bool fd_wr_shutdown = false;
  bool wscale_enabled = false;
  bool advertised_zero_wnd = false;

  uint8_t local_ip[16] = {};
  uint8_t remote_ip[16] = {};
  uint16_t local_port = 0;
  uint16_t remote_port = 0;
  char listener_unix_path[108] = {};

  State state = State::kSynSent;
  uint32_t snd_una = 0;
  uint32_t snd_nxt = 0;
  uint32_t snd_wnd = 0;
  uint32_t rcv_nxt = 0;
  uint16_t peer_mss = 1220;
  uint8_t snd_wscale = 0;
  uint8_t rcv_wscale = 6;

  std::deque<uint8_t> tx_buf;
  size_t tx_sent = 0;
  std::deque<uint8_t> rx_buf;
  std::map<uint32_t, std::vector<uint8_t>> ooo;

  uint32_t rto_ms = kInitialRtoMs;
  int retries = 0;
  int64_t rto_deadline_ms = 0;
  int64_t time_wait_deadline_ms = 0;
  int64_t zwp_deadline_ms = 0;
};

struct UdpConn {
  int fd = -1;
  bool framed = false;
  uint8_t local_ip[16] = {};
  uint8_t remote_ip[16] = {};
  uint16_t local_port = 0;
  uint16_t remote_port = 0;
};

struct Engine {
  uint32_t unit = 0;
  uint32_t generation = 0;
  int peer_fd = -1;
  int tcp_listen_fd = -1;
  int udp_listen_fd = -1;
  char tcp_sock_path[108] = {};
  char udp_sock_path[108] = {};
  uint16_t next_ephemeral = 49152;
  bool peer_dead = false;

  std::vector<PendingBridge> pending;
  std::vector<TcpListener> tcp_listeners;
  std::vector<TcpConn> tcp_conns;
  std::vector<UdpConn> udp_conns;

  uint32_t current_mtu() const {
    if (!g_table) return kDefaultMtu;
    uint32_t m = g_table->slots[unit].mtu;
    return m >= 1280 ? m : 1280;
  }

  uint16_t our_mss() const {
    const uint32_t m = current_mtu();
    const uint32_t mss = m > 60 ? (m - 60) : 1220;
    return static_cast<uint16_t>(std::clamp<uint32_t>(mss, 536, 1440));
  }

  bool port_in_use(uint16_t port) const {
    for (const auto& l : tcp_listeners) {
      if (l.ctrl_fd >= 0 && l.local_port == port) return true;
    }
    for (const auto& c : tcp_conns) {
      if (c.local_port == port) return true;
    }
    for (const auto& c : udp_conns) {
      if (c.local_port == port) return true;
    }
    return false;
  }

  uint16_t alloc_port(uint16_t requested) {
    if (requested != 0) return requested;
    for (int i = 0; i < 16384; ++i) {
      uint16_t p = next_ephemeral++;
      if (next_ephemeral < 49152) next_ephemeral = 49152;
      if (!port_in_use(p)) return p;
    }
    return 49152;
  }

  void send_ipv6_to_guest(const uint8_t src[16], const uint8_t dst[16], uint8_t next_hdr,
                          const uint8_t* payload, size_t payload_len) {
    if (peer_dead || peer_fd < 0 || payload_len > 65535) return;
    std::vector<uint8_t> frame(4 + 40 + payload_len);
    write_be32(frame.data(), kDarwinAfInet6);
    uint8_t* ip = frame.data() + 4;
    ip[0] = 0x60;  // version 6
    write_be16(ip + 4, static_cast<uint16_t>(payload_len));
    ip[6] = next_hdr;
    ip[7] = 64;  // hop limit
    memcpy(ip + 8, src, 16);
    memcpy(ip + 24, dst, 16);
    if (payload_len > 0) memcpy(ip + 40, payload, payload_len);

    ssize_t n = send(peer_fd, frame.data(), frame.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n > 0) {
      if (g_table) {
        Slot& s = g_table->slots[unit];
        s.tx_packets.fetch_add(1, std::memory_order_relaxed);
        s.tx_bytes.fetch_add(static_cast<uint64_t>(40 + payload_len), std::memory_order_relaxed);
      }
      return;
    }
    if (n < 0 && (errno == ECONNREFUSED || errno == EPIPE || errno == ENOTCONN ||
                  errno == ECONNRESET)) {
      peer_dead = true;
    }
  }

  void send_tcp_seg(const uint8_t src_ip[16], uint16_t src_port, const uint8_t dst_ip[16],
                    uint16_t dst_port, uint32_t seq, uint32_t ack, uint8_t flags, uint16_t win,
                    const uint8_t* opts, size_t opts_len, const uint8_t* data, size_t data_len) {
    const size_t hdr_len = 20 + opts_len;
    std::vector<uint8_t> seg(hdr_len + data_len, 0);
    write_be16(seg.data() + 0, src_port);
    write_be16(seg.data() + 2, dst_port);
    write_be32(seg.data() + 4, seq);
    write_be32(seg.data() + 8, ack);
    seg[12] = static_cast<uint8_t>((hdr_len / 4) << 4);
    seg[13] = flags;
    write_be16(seg.data() + 14, win);
    if (opts_len > 0) memcpy(seg.data() + 20, opts, opts_len);
    if (data_len > 0) memcpy(seg.data() + hdr_len, data, data_len);
    uint16_t csum = ipv6_upper_checksum(src_ip, dst_ip, IPPROTO_TCP, seg.data(), seg.size());
    write_be16(seg.data() + 16, csum);
    send_ipv6_to_guest(src_ip, dst_ip, IPPROTO_TCP, seg.data(), seg.size());
  }

  uint16_t tcp_advertised_window(const TcpConn& c) const {
    const size_t avail = c.rx_buf.size() < kTcpBufCap ? (kTcpBufCap - c.rx_buf.size()) : 0;
    const size_t scaled = c.wscale_enabled ? (avail >> c.rcv_wscale) : avail;
    return static_cast<uint16_t>(std::min<size_t>(scaled, 65535u));
  }

  void send_tcp_syn(TcpConn& c) {
    uint8_t opts[8] = {
        2, 4, static_cast<uint8_t>((our_mss() >> 8) & 0xff),
        static_cast<uint8_t>(our_mss() & 0xff),
        3, 3, c.rcv_wscale,
        1,  // NOP padding to 8 bytes
    };
    // Per RFC 7323 §2.2, window in SYN is never scaled.
    const size_t avail = c.rx_buf.size() < kTcpBufCap ? (kTcpBufCap - c.rx_buf.size()) : 0;
    const uint16_t win = static_cast<uint16_t>(std::min<size_t>(avail, 65535u));
    send_tcp_seg(c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.snd_una, 0, kTcpSyn,
                 win, opts, sizeof opts, nullptr, 0);
  }

  void send_tcp_synack(TcpConn& c) {
    uint8_t opts[8] = {
        2, 4, static_cast<uint8_t>((our_mss() >> 8) & 0xff),
        static_cast<uint8_t>(our_mss() & 0xff),
        3, 3, c.rcv_wscale,
        1,  // NOP padding to 8 bytes
    };
    const size_t avail = c.rx_buf.size() < kTcpBufCap ? (kTcpBufCap - c.rx_buf.size()) : 0;
    const uint16_t win = static_cast<uint16_t>(std::min<size_t>(avail, 65535u));
    send_tcp_seg(c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.snd_una, c.rcv_nxt,
                 kTcpSyn | kTcpAck, win, opts, sizeof opts, nullptr, 0);
  }

  void send_tcp_ack(TcpConn& c) {
    const uint16_t win = tcp_advertised_window(c);
    c.advertised_zero_wnd = (win == 0);
    send_tcp_seg(c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.snd_nxt, c.rcv_nxt,
                 kTcpAck, win, nullptr, 0, nullptr, 0);
  }

  void send_tcp_rst(const TcpConn& c) {
    send_tcp_seg(c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.snd_nxt, c.rcv_nxt,
                 kTcpRst | kTcpAck, 0, nullptr, 0, nullptr, 0);
  }

  void send_tcp_status(TcpConn& c, int32_t err) {
    if (!c.need_status_reply || c.fd < 0) return;
    (void)send(c.fd, &err, sizeof err, MSG_DONTWAIT | MSG_NOSIGNAL);
    c.need_status_reply = false;
  }

  void close_tcp_conn(TcpConn& c) {
    if (c.fd >= 0) {
      close_internal_fd(c.fd);
      c.fd = -1;
    }
    c.state = TcpConn::State::kClosed;
    c.rto_deadline_ms = 0;
    c.zwp_deadline_ms = 0;
    c.time_wait_deadline_ms = 0;
  }

  void send_tx_segment(TcpConn& c, size_t offset, size_t count, bool include_fin) {
    std::vector<uint8_t> data(count);
    for (size_t i = 0; i < count; ++i) data[i] = c.tx_buf[offset + i];
    uint8_t flags = kTcpAck;
    if (count > 0) flags |= kTcpPsh;
    if (include_fin) flags |= kTcpFin;
    const uint16_t win = tcp_advertised_window(c);
    c.advertised_zero_wnd = (win == 0);
    send_tcp_seg(c.local_ip, c.local_port, c.remote_ip, c.remote_port,
                 c.snd_una + static_cast<uint32_t>(offset), c.rcv_nxt, flags, win, nullptr, 0,
                 data.empty() ? nullptr : data.data(), data.size());
  }

  void pump_tcp_tx(TcpConn& c, int64_t now) {
    if (c.state != TcpConn::State::kEstablished && c.state != TcpConn::State::kCloseWait) return;
    const uint32_t in_flight = c.snd_nxt - c.snd_una;
    uint32_t usable = c.snd_wnd > in_flight ? (c.snd_wnd - in_flight) : 0;
    const size_t mss = std::max<uint16_t>(c.peer_mss, 536);

    while (c.tx_sent < c.tx_buf.size() && usable > 0) {
      const size_t rem = c.tx_buf.size() - c.tx_sent;
      const size_t chunk = std::min<size_t>({mss, rem, static_cast<size_t>(usable)});
      const bool send_fin_now =
          c.guest_eof && !c.fin_sent && (c.tx_sent + chunk == c.tx_buf.size());
      send_tcp_segment_and_advance(c, chunk, send_fin_now, now);
      usable -= static_cast<uint32_t>(chunk);
      if (send_fin_now) break;
    }

    if (c.guest_eof && !c.fin_sent && c.tx_sent == c.tx_buf.size()) {
      send_tx_segment(c, c.tx_sent, 0, true);
      c.fin_sent = true;
      c.snd_nxt += 1;
      c.state = (c.state == TcpConn::State::kEstablished) ? TcpConn::State::kFinWait1
                                                          : TcpConn::State::kLastAck;
      if (c.rto_deadline_ms == 0) c.rto_deadline_ms = now + c.rto_ms;
    }

    if (c.snd_wnd == 0 && c.tx_sent < c.tx_buf.size()) {
      if (c.zwp_deadline_ms == 0) c.zwp_deadline_ms = now + kZwpIntervalMs;
    } else {
      c.zwp_deadline_ms = 0;
    }
  }

  void send_tcp_segment_and_advance(TcpConn& c, size_t chunk, bool with_fin, int64_t now) {
    send_tx_segment(c, c.tx_sent, chunk, with_fin);
    c.tx_sent += chunk;
    c.snd_nxt += static_cast<uint32_t>(chunk);
    if (with_fin) {
      c.fin_sent = true;
      c.snd_nxt += 1;
      c.state = (c.state == TcpConn::State::kEstablished) ? TcpConn::State::kFinWait1
                                                          : TcpConn::State::kLastAck;
    }
    if (c.rto_deadline_ms == 0) c.rto_deadline_ms = now + c.rto_ms;
  }

  void pump_tcp_rx_to_fd(TcpConn& c) {
    if (c.fd < 0 || c.need_status_reply) return;
    while (!c.rx_buf.empty() && !c.fd_wr_shutdown) {
      uint8_t chunk[16384];
      const size_t n = std::min<size_t>(sizeof chunk, c.rx_buf.size());
      for (size_t i = 0; i < n; ++i) chunk[i] = c.rx_buf[i];
      ssize_t w = send(c.fd, chunk, n, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (w > 0) {
        c.rx_buf.erase(c.rx_buf.begin(), c.rx_buf.begin() + w);
        continue;
      }
      if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
      if (w < 0 && (errno == EPIPE || errno == ECONNRESET)) {
        send_tcp_rst(c);
        close_tcp_conn(c);
        return;
      }
      break;
    }
    if (c.advertised_zero_wnd && c.state != TcpConn::State::kClosed &&
        c.state != TcpConn::State::kTimeWait &&
        kTcpBufCap - c.rx_buf.size() >= std::max<size_t>(c.peer_mss, 1220)) {
      send_tcp_ack(c);
    }
    if (c.peer_fin && c.rx_buf.empty() && !c.fd_wr_shutdown) {
      shutdown(c.fd, SHUT_WR);
      c.fd_wr_shutdown = true;
    }
  }

  void handle_tcp_options(TcpConn& c, const uint8_t* opts, size_t len) {
    bool peer_wscale = false;
    uint8_t shift = 0;
    size_t i = 0;
    while (i < len) {
      uint8_t kind = opts[i];
      if (kind == 0) break;  // End of option list
      if (kind == 1) {       // NOP
        ++i;
        continue;
      }
      if (i + 1 >= len) break;
      uint8_t olen = opts[i + 1];
      if (olen < 2 || i + olen > len) break;
      if (kind == 2 && olen == 4) {
        uint16_t mss = read_be16(opts + i + 2);
        if (mss >= 536) c.peer_mss = std::min<uint16_t>(mss, our_mss());
      } else if (kind == 3 && olen == 3) {
        peer_wscale = true;
        shift = std::min<uint8_t>(opts[i + 2], 14);
      }
      i += olen;
    }
    if (peer_wscale) {
      c.wscale_enabled = true;
      c.snd_wscale = shift;
      c.rcv_wscale = 6;
    } else {
      c.wscale_enabled = false;
      c.snd_wscale = 0;
      c.rcv_wscale = 0;
    }
  }

  void handle_incoming_tcp(const uint8_t src_ip[16], const uint8_t dst_ip[16],
                           const uint8_t* seg, size_t seg_len, int64_t now) {
    if (seg_len < 20) return;
    const size_t hdr_len = static_cast<size_t>((seg[12] >> 4) & 0x0f) * 4;
    if (hdr_len < 20 || hdr_len > seg_len) return;
    const uint16_t src_port = read_be16(seg + 0);
    const uint16_t dst_port = read_be16(seg + 2);
    const uint32_t seq = read_be32(seg + 4);
    const uint32_t ack = read_be32(seg + 8);
    const uint8_t flags = seg[13];
    const uint16_t win = read_be16(seg + 14);
    const uint8_t* payload = seg + hdr_len;
    const size_t payload_len = seg_len - hdr_len;

    TcpConn* match = nullptr;
    for (auto& c : tcp_conns) {
      if (c.state == TcpConn::State::kClosed) continue;
      if (c.local_port == dst_port && c.remote_port == src_port &&
          memcmp(c.local_ip, dst_ip, 16) == 0 && memcmp(c.remote_ip, src_ip, 16) == 0) {
        match = &c;
        break;
      }
    }
    if (!match) {
      if ((flags & kTcpSyn) && !(flags & kTcpAck)) {
        const TcpListener* listener = nullptr;
        for (const auto& l : tcp_listeners) {
          if (l.ctrl_fd < 0 || l.local_port != dst_port) continue;
          if (memcmp(l.local_ip, dst_ip, 16) == 0) {
            listener = &l;
            break;
          }
          if (!listener && is_zero_16(l.local_ip)) listener = &l;
        }
        if (listener && listener->unix_path[0]) {
          TcpConn c;
          c.fd = -1;
          c.need_status_reply = false;
          memcpy(c.local_ip, dst_ip, 16);
          memcpy(c.remote_ip, src_ip, 16);
          c.local_port = dst_port;
          c.remote_port = src_port;
          memcpy(c.listener_unix_path, listener->unix_path, sizeof c.listener_unix_path);
          c.peer_mss = our_mss();
          handle_tcp_options(c, seg + 20, hdr_len - 20);
          c.rcv_nxt = seq + 1;
          c.snd_una = random_u32();
          c.snd_nxt = c.snd_una + 1;
          c.snd_wnd = win;
          c.rto_ms = kInitialRtoMs;
          c.rto_deadline_ms = now + c.rto_ms;
          c.state = TcpConn::State::kSynRcvd;
          send_tcp_synack(c);
          tcp_conns.push_back(std::move(c));
          return;
        }
      }
      if (!(flags & kTcpRst)) {
        if (flags & kTcpAck) {
          send_tcp_seg(dst_ip, dst_port, src_ip, src_port, ack, 0, kTcpRst, 0, nullptr, 0,
                       nullptr, 0);
        } else {
          const uint32_t next_ack =
              seq + static_cast<uint32_t>(payload_len) + ((flags & kTcpSyn) ? 1u : 0u) +
              ((flags & kTcpFin) ? 1u : 0u);
          send_tcp_seg(dst_ip, dst_port, src_ip, src_port, 0, next_ack, kTcpRst | kTcpAck, 0,
                       nullptr, 0, nullptr, 0);
        }
      }
      return;
    }

    TcpConn& c = *match;
    if (c.state == TcpConn::State::kSynSent) {
      if (flags & kTcpRst) {
        send_tcp_status(c, ECONNREFUSED);
        close_tcp_conn(c);
        return;
      }
      if ((flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) && ack == c.snd_nxt) {
        handle_tcp_options(c, seg + 20, hdr_len - 20);
        c.snd_una = ack;
        c.rcv_nxt = seq + 1;
        // Per RFC 7323 §2.2, window in SYN-ACK is never scaled.
        c.snd_wnd = win;
        c.rto_ms = kInitialRtoMs;
        c.retries = 0;
        c.rto_deadline_ms = 0;
        c.state = TcpConn::State::kEstablished;
        send_tcp_ack(c);
        send_tcp_status(c, 0);
        pump_tcp_tx(c, now);
      }
      return;
    }

    bool skip_ack = false;
    if (c.state == TcpConn::State::kSynRcvd) {
      if (flags & kTcpRst) {
        close_tcp_conn(c);
        return;
      }
      if ((flags & kTcpSyn) && !(flags & kTcpAck)) {
        send_tcp_synack(c);
        return;
      }
      if ((flags & kTcpAck) && ack == c.snd_nxt) {
        int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (sfd < 0) {
          send_tcp_rst(c);
          close_tcp_conn(c);
          return;
        }
        sockaddr_un un{};
        un.sun_family = AF_UNIX;
        const size_t ulen_str = strnlen(c.listener_unix_path, sizeof(c.listener_unix_path) - 1);
        memcpy(un.sun_path, c.listener_unix_path, ulen_str + 1);
        const socklen_t ulen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + ulen_str + 1);
        if (connect(sfd, reinterpret_cast<sockaddr*>(&un), ulen) < 0) {
          close(sfd);
          send_tcp_rst(c);
          close_tcp_conn(c);
          return;
        }
        int hi = dup_to_internal(sfd);
        if (hi < 0) {
          close(sfd);
          send_tcp_rst(c);
          close_tcp_conn(c);
          return;
        }
        int buf = kBridgeBufSize;
        setsockopt(hi, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
        setsockopt(hi, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
        TcpAcceptHdr ah{};
        memcpy(ah.local_ip, c.local_ip, 16);
        memcpy(ah.peer_ip, c.remote_ip, 16);
        ah.local_port_be = htons(c.local_port);
        ah.peer_port_be = htons(c.remote_port);
        ah.ifindex = kBaseIfIndex + unit;
        if (send(hi, &ah, sizeof ah, MSG_DONTWAIT | MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof ah)) {
          close_internal_fd(hi);
          send_tcp_rst(c);
          close_tcp_conn(c);
          return;
        }
        c.fd = hi;
        c.need_status_reply = false;
        c.snd_una = ack;
        c.snd_wnd = static_cast<uint32_t>(win) << (c.wscale_enabled ? c.snd_wscale : 0);
        c.rto_ms = kInitialRtoMs;
        c.retries = 0;
        c.rto_deadline_ms = 0;
        c.state = TcpConn::State::kEstablished;
        if (payload_len == 0 && !(flags & kTcpFin)) return;
        skip_ack = true;
      } else {
        return;
      }
    }

    if (flags & kTcpRst) {
      close_tcp_conn(c);
      return;
    }

    if (c.state == TcpConn::State::kTimeWait) {
      if ((flags & kTcpFin) || payload_len > 0) send_tcp_ack(c);
      return;
    }

    bool need_ack = false;
    if (!skip_ack && (flags & kTcpAck)) {
      c.snd_wnd = static_cast<uint32_t>(win) << (c.wscale_enabled ? c.snd_wscale : 0);
      if (seq_gt(ack, c.snd_una) && seq_le(ack, c.snd_nxt)) {
        const uint32_t acked = ack - c.snd_una;
        const size_t data_acked = std::min<size_t>(acked, c.tx_buf.size());
        if (data_acked > 0) {
          c.tx_buf.erase(c.tx_buf.begin(),
                         c.tx_buf.begin() + static_cast<std::ptrdiff_t>(data_acked));
          c.tx_sent = c.tx_sent >= data_acked ? (c.tx_sent - data_acked) : 0;
        }
        if (acked > data_acked && c.fin_sent && !c.fin_acked) {
          c.fin_acked = true;
        }
        c.snd_una = ack;
        c.rto_ms = kInitialRtoMs;
        c.retries = 0;
        if (c.snd_una == c.snd_nxt) {
          c.rto_deadline_ms = 0;
        } else {
          c.rto_deadline_ms = now + c.rto_ms;
        }
        if (c.fin_acked) {
          if (c.state == TcpConn::State::kFinWait1) {
            c.state = TcpConn::State::kFinWait2;
            c.rto_deadline_ms = 0;
          } else if (c.state == TcpConn::State::kClosing) {
            c.state = TcpConn::State::kTimeWait;
            c.rto_deadline_ms = 0;
            c.time_wait_deadline_ms = now + kTimeWaitMs;
          } else if (c.state == TcpConn::State::kLastAck) {
            close_tcp_conn(c);
            return;
          }
        }
      }
    }

    if (payload_len > 0) {
      const size_t room = c.rx_buf.size() < kTcpBufCap ? (kTcpBufCap - c.rx_buf.size()) : 0;
      const uint32_t seg_end = seq + static_cast<uint32_t>(payload_len);
      if (seq_le(seg_end, c.rcv_nxt)) {
        // Duplicate segment; re-ACK so peer advances.
        need_ack = true;
      } else if (seq_le(seq, c.rcv_nxt)) {
        const size_t skip = static_cast<size_t>(c.rcv_nxt - seq);
        const size_t take = std::min(payload_len - skip, room);
        for (size_t i = 0; i < take; ++i) c.rx_buf.push_back(payload[skip + i]);
        c.rcv_nxt += static_cast<uint32_t>(take);
        need_ack = true;
        drain_ooo(c);
      } else if (c.ooo.size() < kMaxOooSegments &&
                 (seq - c.rcv_nxt) < static_cast<uint32_t>(room)) {
        const size_t max_take = room - static_cast<size_t>(seq - c.rcv_nxt);
        const size_t take = std::min(payload_len, max_take);
        if (take > 0) {
          auto it = c.ooo.find(seq);
          if (it == c.ooo.end() || it->second.size() < take) {
            c.ooo[seq] = std::vector<uint8_t>(payload, payload + take);
          }
        }
        need_ack = true;
      } else {
        need_ack = true;
      }
    } else if (!(flags & kTcpFin) && (seq != c.rcv_nxt || (flags & kTcpSyn))) {
      // RFC 9293 §3.8.4 / §3.10.7.4: ACK 0-byte keepalive probes (seq == rcv_nxt - 1)
      // and out-of-window / duplicate SYN segments so peers do not time out idle connections.
      need_ack = true;
    }

    if ((flags & kTcpFin) && !c.peer_fin) {
      const uint32_t fin_seq = seq + static_cast<uint32_t>(payload_len);
      if (fin_seq == c.rcv_nxt) {
        c.rcv_nxt += 1;
        c.peer_fin = true;
        need_ack = true;
        if (c.state == TcpConn::State::kEstablished) {
          c.state = TcpConn::State::kCloseWait;
        } else if (c.state == TcpConn::State::kFinWait1) {
          c.state = TcpConn::State::kClosing;
        } else if (c.state == TcpConn::State::kFinWait2) {
          c.state = TcpConn::State::kTimeWait;
          c.time_wait_deadline_ms = now + kTimeWaitMs;
        }
      } else if (seq_gt(fin_seq, c.rcv_nxt)) {
        need_ack = true;
      }
    }

    pump_tcp_rx_to_fd(c);
    if (c.state == TcpConn::State::kClosed) return;
    if (need_ack) send_tcp_ack(c);
    pump_tcp_tx(c, now);
  }

  void drain_ooo(TcpConn& c) {
    while (!c.ooo.empty()) {
      auto it = c.ooo.begin();
      const uint32_t seg_seq = it->first;
      const auto& buf = it->second;
      if (seq_gt(seg_seq, c.rcv_nxt)) break;
      const uint32_t seg_end = seg_seq + static_cast<uint32_t>(buf.size());
      if (seq_le(seg_end, c.rcv_nxt)) {
        c.ooo.erase(it);
        continue;
      }
      const size_t skip = static_cast<size_t>(c.rcv_nxt - seg_seq);
      const size_t room = c.rx_buf.size() < kTcpBufCap ? (kTcpBufCap - c.rx_buf.size()) : 0;
      const size_t take = std::min(buf.size() - skip, room);
      if (take == 0) break;
      for (size_t i = 0; i < take; ++i) c.rx_buf.push_back(buf[skip + i]);
      c.rcv_nxt += static_cast<uint32_t>(take);
      c.ooo.erase(it);
    }
  }

  void handle_incoming_udp(const uint8_t src_ip[16], const uint8_t dst_ip[16],
                           const uint8_t* seg, size_t seg_len) {
    if (seg_len < 8) return;
    const uint16_t src_port = read_be16(seg + 0);
    const uint16_t dst_port = read_be16(seg + 2);
    const uint16_t udp_len = read_be16(seg + 4);
    if (udp_len < 8 || udp_len > seg_len) return;
    const uint8_t* payload = seg + 8;
    const size_t payload_len = udp_len - 8;

    UdpConn* matched = nullptr;
    for (auto& u : udp_conns) {
      if (u.fd < 0 || u.local_port != dst_port) continue;
      if (memcmp(u.local_ip, dst_ip, 16) == 0) {
        matched = &u;
        break;
      }
      if (!matched && is_zero_16(u.local_ip)) matched = &u;
    }
    if (!matched) return;
    UdpConn& u = *matched;
    ssize_t w = -1;
    if (u.framed) {
      UdpFrameHdr hdr{};
      memcpy(hdr.ip, src_ip, 16);
      hdr.port_be = htons(src_port);
      iovec iov[2] = {
          {&hdr, sizeof hdr},
          {const_cast<uint8_t*>(payload), payload_len},
      };
      msghdr msg{};
      msg.msg_iov = iov;
      msg.msg_iovlen = payload_len > 0 ? 2 : 1;
      w = sendmsg(u.fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
    } else {
      w = send(u.fd, payload, payload_len, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    if (w < 0 && (errno == EPIPE || errno == ECONNRESET || errno == ECONNREFUSED)) {
      close_internal_fd(u.fd);
      u.fd = -1;
    }
  }

  void handle_incoming_icmpv6(const uint8_t src_ip[16], const uint8_t dst_ip[16],
                              const uint8_t* seg, size_t seg_len) {
    if (seg_len < 8 || seg[0] != kIcmpv6EchoReq) return;
    std::vector<uint8_t> reply(seg, seg + seg_len);
    reply[0] = kIcmpv6EchoReply;
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 0;
    uint16_t csum = ipv6_upper_checksum(dst_ip, src_ip, 58, reply.data(), reply.size());
    write_be16(reply.data() + 2, csum);
    send_ipv6_to_guest(dst_ip, src_ip, 58, reply.data(), reply.size());
  }

  void handle_guest_frame(const uint8_t* frame, size_t n, int64_t now) {
    if (n < 4 + 40) return;
    if (read_be32(frame) != kDarwinAfInet6) return;
    const uint8_t* ip = frame + 4;
    const size_t ip_len = n - 4;
    if ((ip[0] >> 4) != 6) return;
    const uint16_t payload_len = read_be16(ip + 4);
    if (40u + payload_len > ip_len) return;

    uint8_t next_hdr = ip[6];
    const uint8_t* src_ip = ip + 8;
    const uint8_t* dst_ip = ip + 24;
    size_t offset = 40;
    const size_t end = 40u + payload_len;

    for (int ext = 0; ext < 8; ++ext) {
      if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
        if (offset + 2 > end) return;
        const uint8_t nh = ip[offset];
        const size_t hlen = (static_cast<size_t>(ip[offset + 1]) + 1u) * 8u;
        if (offset + hlen > end) return;
        next_hdr = nh;
        offset += hlen;
        continue;
      }
      break;
    }

    if (g_table) {
      Slot& s = g_table->slots[unit];
      s.rx_packets.fetch_add(1, std::memory_order_relaxed);
      s.rx_bytes.fetch_add(static_cast<uint64_t>(ip_len), std::memory_order_relaxed);
    }

    const uint8_t* upper = ip + offset;
    const size_t upper_len = end - offset;
    if (next_hdr == IPPROTO_TCP) {
      handle_incoming_tcp(src_ip, dst_ip, upper, upper_len, now);
    } else if (next_hdr == IPPROTO_UDP) {
      handle_incoming_udp(src_ip, dst_ip, upper, upper_len);
    } else if (next_hdr == 58) {
      handle_incoming_icmpv6(src_ip, dst_ip, upper, upper_len);
    }
  }

  void start_bridge(int fd, bool is_tcp, const BridgeReq& req, int64_t now) {
    if (req.magic != kBridgeMagic || req.proto != (is_tcp ? IPPROTO_TCP : IPPROTO_UDP)) {
      close_internal_fd(fd);
      return;
    }
    if (is_tcp) {
      TcpConn c;
      c.fd = fd;
      c.need_status_reply = (req.flags & 1u) == 0;
      memcpy(c.local_ip, req.src_ip, 16);
      memcpy(c.remote_ip, req.dst_ip, 16);
      c.local_port = alloc_port(req.src_port);
      c.remote_port = req.dst_port;
      c.snd_una = random_u32();
      c.snd_nxt = c.snd_una + 1;
      c.peer_mss = our_mss();
      c.rto_ms = kInitialRtoMs;
      c.rto_deadline_ms = now + c.rto_ms;
      c.state = TcpConn::State::kSynSent;
      send_tcp_syn(c);
      tcp_conns.push_back(std::move(c));
    } else {
      UdpConn u;
      u.fd = fd;
      u.framed = (req.flags & kBridgeUdpFramed) != 0;
      memcpy(u.local_ip, req.src_ip, 16);
      memcpy(u.remote_ip, req.dst_ip, 16);
      u.local_port = alloc_port(req.src_port);
      u.remote_port = req.dst_port;
      udp_conns.push_back(std::move(u));
    }
  }

  void accept_from(int listen_fd, bool is_tcp, int64_t now) {
    while (true) {
      int fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
      if (fd < 0) break;
      int hi = dup_to_internal(fd);
      if (hi < 0) {
        close(fd);
        continue;
      }
      int buf = kBridgeBufSize;
      setsockopt(hi, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
      setsockopt(hi, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
      PendingBridge pb;
      pb.fd = hi;
      pb.is_tcp = is_tcp;
      pb.deadline_ms = now + 2000;
      pending.push_back(pb);
    }
  }

  void handle_timers(int64_t now) {
    for (auto& c : tcp_conns) {
      if (c.state == TcpConn::State::kClosed) continue;
      if (c.state == TcpConn::State::kTimeWait) {
        if (now >= c.time_wait_deadline_ms) close_tcp_conn(c);
        continue;
      }
      if (c.rto_deadline_ms > 0 && now >= c.rto_deadline_ms) {
        if (c.retries >= kMaxTcpRetries) {
          send_tcp_status(c, ETIMEDOUT);
          close_tcp_conn(c);
          continue;
        }
        ++c.retries;
        c.rto_ms = std::min<uint32_t>(c.rto_ms * 2, kMaxRtoMs);
        c.rto_deadline_ms = now + c.rto_ms;
        if (c.state == TcpConn::State::kSynSent) {
          send_tcp_syn(c);
        } else if (c.state == TcpConn::State::kSynRcvd) {
          send_tcp_synack(c);
        } else if (!c.tx_buf.empty()) {
          const size_t chunk = std::min<size_t>(std::max<uint16_t>(c.peer_mss, 536), c.tx_buf.size());
          const bool with_fin = c.fin_sent && (chunk == c.tx_buf.size());
          send_tx_segment(c, 0, chunk, with_fin);
        } else if (c.fin_sent && !c.fin_acked) {
          send_tx_segment(c, 0, 0, true);
        }
      }
      if (c.zwp_deadline_ms > 0 && now >= c.zwp_deadline_ms &&
          (c.state == TcpConn::State::kEstablished || c.state == TcpConn::State::kCloseWait)) {
        if (c.snd_wnd == 0 && !c.tx_buf.empty()) {
          send_tx_segment(c, 0, 1, false);
          c.zwp_deadline_ms = now + kZwpIntervalMs;
        } else {
          c.zwp_deadline_ms = 0;
        }
      }
    }
  }

  void run() {
    std::vector<uint8_t> pkt(65540);
    std::vector<pollfd> pfds;
    std::vector<std::pair<int, size_t>> index_map;  // (kind, vec_idx): 0=peer,1=tcpl,2=udpl,3=pend,4=tcp,5=udp

    while (!peer_dead) {
      int64_t now = monotonic_ms();
      bool have_timer = false;
      for (const auto& c : tcp_conns) {
        if (c.rto_deadline_ms > 0 || c.zwp_deadline_ms > 0 || c.time_wait_deadline_ms > 0) {
          have_timer = true;
          break;
        }
      }
      const int timeout_ms = have_timer ? 20 : 250;

      pfds.clear();
      index_map.clear();
      pfds.push_back({peer_fd, POLLIN, 0});
      index_map.push_back({0, 0});
      pfds.push_back({tcp_listen_fd, POLLIN, 0});
      index_map.push_back({1, 0});
      pfds.push_back({udp_listen_fd, POLLIN, 0});
      index_map.push_back({2, 0});

      for (size_t i = 0; i < pending.size(); ++i) {
        if (pending[i].fd < 0) continue;
        pfds.push_back({pending[i].fd, POLLIN, 0});
        index_map.push_back({3, i});
      }
      for (size_t i = 0; i < tcp_conns.size(); ++i) {
        const auto& c = tcp_conns[i];
        if (c.fd < 0 || c.state == TcpConn::State::kClosed || c.need_status_reply) continue;
        short ev = 0;
        if (!c.guest_eof && c.tx_buf.size() < kTcpBufCap) ev |= POLLIN;
        if (!c.rx_buf.empty() && !c.fd_wr_shutdown) ev |= POLLOUT;
        if (ev == 0) continue;
        pfds.push_back({c.fd, ev, 0});
        index_map.push_back({4, i});
      }
      for (size_t i = 0; i < udp_conns.size(); ++i) {
        if (udp_conns[i].fd < 0) continue;
        pfds.push_back({udp_conns[i].fd, POLLIN, 0});
        index_map.push_back({5, i});
      }
      for (size_t i = 0; i < tcp_listeners.size(); ++i) {
        if (tcp_listeners[i].ctrl_fd < 0) continue;
        pfds.push_back({tcp_listeners[i].ctrl_fd, POLLIN, 0});
        index_map.push_back({6, i});
      }

      int pr = poll(pfds.data(), pfds.size(), timeout_ms);
      if (pr < 0) {
        if (errno == EINTR) continue;
        break;
      }

      now = monotonic_ms();
      if (pr > 0) {
        for (size_t k = 0; k < pfds.size(); ++k) {
          const short rev = pfds[k].revents;
          if (rev == 0) continue;
          const int kind = index_map[k].first;
          const size_t idx = index_map[k].second;

          if (kind == 0) {
            if (rev & POLLIN) {
              while (!peer_dead) {
                ssize_t r = recv(peer_fd, pkt.data(), pkt.size(), MSG_DONTWAIT);
                if (r > 0) {
                  handle_guest_frame(pkt.data(), static_cast<size_t>(r), now);
                  continue;
                }
                if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                  peer_dead = true;
                }
                break;
              }
            } else if (rev & (POLLHUP | POLLERR | POLLNVAL)) {
              peer_dead = true;
            }
          } else if (kind == 1) {
            if (rev & POLLIN) accept_from(tcp_listen_fd, true, now);
          } else if (kind == 2) {
            if (rev & POLLIN) accept_from(udp_listen_fd, false, now);
          } else if (kind == 3) {
            auto& pb = pending[idx];
            if (pb.fd < 0) continue;
            if (pb.is_tcp) {
              ssize_t r = recv(pb.fd, pb.buf + pb.got, pb.need - pb.got, MSG_DONTWAIT);
              if (r > 0) {
                pb.got += static_cast<size_t>(r);
                if (pb.got == sizeof(BridgeReq) && pb.need == sizeof(BridgeReq)) {
                  BridgeReq req{};
                  memcpy(&req, pb.buf, sizeof req);
                  if (req.magic == kBridgeMagic && req.proto == IPPROTO_TCP &&
                      (req.flags & kBridgeTcpListen) != 0) {
                    pb.need = sizeof(BridgeReq) + 108;
                  } else {
                    int bfd = pb.fd;
                    pb.fd = -1;
                    start_bridge(bfd, true, req, now);
                  }
                } else if (pb.got == pb.need && pb.need == sizeof(BridgeReq) + 108) {
                  BridgeReq req{};
                  memcpy(&req, pb.buf, sizeof req);
                  int bfd = pb.fd;
                  pb.fd = -1;
                  if (req.magic != kBridgeMagic || req.proto != IPPROTO_TCP ||
                      !(req.flags & kBridgeTcpListen)) {
                    close_internal_fd(bfd);
                  } else {
                    TcpListener l;
                    l.ctrl_fd = bfd;
                    memcpy(l.local_ip, req.src_ip, 16);
                    l.local_port = alloc_port(req.src_port);
                    memcpy(l.unix_path, pb.buf + sizeof(BridgeReq), sizeof(l.unix_path) - 1);
                    l.unix_path[sizeof(l.unix_path) - 1] = '\0';
                    if (l.unix_path[0]) {
                      tcp_listeners.push_back(std::move(l));
                    } else {
                      close_internal_fd(bfd);
                    }
                  }
                }
              } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close_internal_fd(pb.fd);
                pb.fd = -1;
              }
            } else {
              ssize_t r = recv(pb.fd, pb.buf, sizeof(pb.buf), MSG_DONTWAIT);
              if (r == static_cast<ssize_t>(sizeof(BridgeReq))) {
                BridgeReq req{};
                memcpy(&req, pb.buf, sizeof req);
                int bfd = pb.fd;
                pb.fd = -1;
                start_bridge(bfd, false, req, now);
              } else if (r >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close_internal_fd(pb.fd);
                pb.fd = -1;
              }
            }
          } else if (kind == 4) {
            if (idx >= tcp_conns.size()) continue;
            auto& c = tcp_conns[idx];
            if (c.fd < 0 || c.state == TcpConn::State::kClosed) continue;
            if (rev & POLLOUT) pump_tcp_rx_to_fd(c);
            if (c.fd < 0 || c.state == TcpConn::State::kClosed) continue;
            if (rev & (POLLIN | POLLHUP | POLLERR)) {
              while (!c.guest_eof && c.tx_buf.size() < kTcpBufCap) {
                uint8_t tmp[16384];
                const size_t space = std::min<size_t>(sizeof tmp, kTcpBufCap - c.tx_buf.size());
                ssize_t r = recv(c.fd, tmp, space, MSG_DONTWAIT);
                if (r > 0) {
                  c.tx_buf.insert(c.tx_buf.end(), tmp, tmp + r);
                  continue;
                }
                if (r == 0) {
                  c.guest_eof = true;
                  break;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                c.guest_eof = true;
                break;
              }
              pump_tcp_tx(c, now);
            }
          } else if (kind == 5) {
            if (idx >= udp_conns.size()) continue;
            auto& u = udp_conns[idx];
            if (u.fd < 0) continue;
            if (rev & POLLIN) {
              while (!peer_dead) {
                uint8_t dgram[65536];
                ssize_t r = recv(u.fd, dgram, sizeof dgram, MSG_DONTWAIT);
                if (r >= 0) {
                  uint8_t src_ip[16]{}, dst_ip[16]{};
                  uint16_t dst_port = 0;
                  const uint8_t* pay = dgram;
                  size_t pay_len = static_cast<size_t>(r);
                  if (u.framed) {
                    if (r < static_cast<ssize_t>(sizeof(UdpFrameHdr))) continue;
                    UdpFrameHdr hdr{};
                    memcpy(&hdr, dgram, sizeof hdr);
                    if (hdr.port_be == 0) continue;
                    memcpy(dst_ip, hdr.ip, 16);
                    dst_port = ntohs(hdr.port_be);
                    memcpy(src_ip, u.local_ip, 16);
                    if (is_zero_16(src_ip) && g_table) {
                      TableLock hold(g_table);
                      pick_src_addr(g_table->slots[unit], dst_ip, src_ip);
                    }
                    if (is_zero_16(src_ip)) continue;
                    pay = dgram + sizeof hdr;
                    pay_len = static_cast<size_t>(r) - sizeof hdr;
                  } else {
                    memcpy(src_ip, u.local_ip, 16);
                    memcpy(dst_ip, u.remote_ip, 16);
                    dst_port = u.remote_port;
                  }
                  std::vector<uint8_t> udp(8 + pay_len);
                  write_be16(udp.data() + 0, u.local_port);
                  write_be16(udp.data() + 2, dst_port);
                  write_be16(udp.data() + 4, static_cast<uint16_t>(udp.size()));
                  write_be16(udp.data() + 6, 0);
                  if (pay_len > 0) memcpy(udp.data() + 8, pay, pay_len);
                  uint16_t csum = ipv6_upper_checksum(src_ip, dst_ip, IPPROTO_UDP,
                                                      udp.data(), udp.size());
                  if (csum == 0) csum = 0xffff;
                  write_be16(udp.data() + 6, csum);
                  send_ipv6_to_guest(src_ip, dst_ip, IPPROTO_UDP, udp.data(), udp.size());
                  continue;
                }
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                  close_internal_fd(u.fd);
                  u.fd = -1;
                }
                break;
              }
            } else if (rev & (POLLHUP | POLLERR)) {
              close_internal_fd(u.fd);
              u.fd = -1;
            }
          } else if (kind == 6) {
            if (idx >= tcp_listeners.size()) continue;
            auto& l = tcp_listeners[idx];
            if (l.ctrl_fd < 0) continue;
            uint8_t tmp[16];
            ssize_t r = recv(l.ctrl_fd, tmp, sizeof tmp, MSG_DONTWAIT);
            if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
                (rev & (POLLHUP | POLLERR))) {
              close_internal_fd(l.ctrl_fd);
              l.ctrl_fd = -1;
            }
          }
        }
      }

      handle_timers(now);

      for (auto& pb : pending) {
        if (pb.fd >= 0 && now >= pb.deadline_ms) {
          close_internal_fd(pb.fd);
          pb.fd = -1;
        }
      }
      std::erase_if(pending, [](const PendingBridge& p) { return p.fd < 0; });
      std::erase_if(tcp_conns, [](const TcpConn& c) {
        return c.fd < 0 && c.state == TcpConn::State::kClosed;
      });
      std::erase_if(udp_conns, [](const UdpConn& u) { return u.fd < 0; });
      std::erase_if(tcp_listeners, [](const TcpListener& l) { return l.ctrl_fd < 0; });
    }

    for (auto& pb : pending) close_internal_fd(pb.fd);
    for (auto& l : tcp_listeners) close_internal_fd(l.ctrl_fd);
    for (auto& c : tcp_conns) close_tcp_conn(c);
    for (auto& u : udp_conns) close_internal_fd(u.fd);
    close_internal_fd(tcp_listen_fd);
    close_internal_fd(udp_listen_fd);
    close_internal_fd(peer_fd);
    if (tcp_sock_path[0]) unlink(tcp_sock_path);
    if (udp_sock_path[0]) unlink(udp_sock_path);

    if (g_table) {
      TableLock hold(g_table);
      Slot& s = g_table->slots[unit];
      if (s.active && s.generation == generation) {
        s.active = false;
        s.directlink = 0;
        s.owner_host_pid = 0;
        s.guest_dev = 0;
        s.guest_ino = 0;
        s.utun_flags.store(0, std::memory_order_relaxed);
        s.max_pending_packets.store(0, std::memory_order_relaxed);
        s.tcp_sock_path[0] = '\0';
        s.udp_sock_path[0] = '\0';
        memset(s.addrs, 0, sizeof s.addrs);
        memset(s.routes, 0, sizeof s.routes);
      }
    }
    log_utun("utun: detached utun%u (gen=%u)", unit, generation);
  }
};

void* engine_thread_main(void* arg) {
  auto* eng = static_cast<Engine*>(arg);
  eng->run();
  delete eng;
  return nullptr;
}

}  // namespace

uint16_t ipv6_upper_checksum(const uint8_t src[16], const uint8_t dst[16],
                             uint8_t next_hdr, const uint8_t* payload, size_t len) {
  uint32_t sum = 0;
  for (int i = 0; i < 16; i += 2) sum += read_be16(src + i);
  for (int i = 0; i < 16; i += 2) sum += read_be16(dst + i);
  sum += static_cast<uint32_t>((len >> 16) & 0xffff);
  sum += static_cast<uint32_t>(len & 0xffff);
  sum += static_cast<uint32_t>(next_hdr);
  size_t i = 0;
  for (; i + 1 < len; i += 2) sum += read_be16(payload + i);
  if (i < len) sum += static_cast<uint32_t>(payload[i]) << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return static_cast<uint16_t>(~sum & 0xffff);
}

bool register_virtual_sock(int fd, uint32_t ifindex, uint8_t proto,
                           const uint8_t local_ip[16], uint16_t local_port_be, uint32_t local_scope,
                           const uint8_t peer_ip[16], uint16_t peer_port_be, uint32_t peer_scope,
                           uint8_t flags) {
  if (!g_table || fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  const int64_t now = monotonic_ms();

  TableLock hold(g_table);
  size_t chosen = kMaxVirtualSocks;
  size_t oldest_idx = 0;
  int64_t oldest_ms = INT64_MAX;
  for (size_t i = 0; i < kMaxVirtualSocks; ++i) {
    VirtualSock& v = g_table->vsocks[i];
    if (v.active && v.dev == dev && v.ino == ino) {
      chosen = i;
      break;
    }
    if (!v.active && chosen == kMaxVirtualSocks) chosen = i;
    if (v.active && v.created_ms < oldest_ms) {
      oldest_ms = v.created_ms;
      oldest_idx = i;
    }
  }
  if (chosen == kMaxVirtualSocks) chosen = oldest_idx;
  VirtualSock& dst = g_table->vsocks[chosen];
  dst = VirtualSock{};
  dst.active = true;
  dst.proto = proto;
  dst.local_port = local_port_be;
  dst.peer_port = peer_port_be;
  dst.flags = flags;
  dst.ifindex = ifindex;
  dst.local_scope = local_scope;
  dst.peer_scope = peer_scope;
  dst.dev = dev;
  dst.ino = ino;
  if (local_ip) memcpy(dst.local_ip, local_ip, 16);
  if (peer_ip) memcpy(dst.peer_ip, peer_ip, 16);
  dst.created_ms = now;
  return true;
}

bool lookup_virtual_sock(int fd, uint32_t* ifindex, uint8_t* proto,
                         uint8_t local_ip[16], uint16_t* local_port_be, uint32_t* local_scope,
                         uint8_t peer_ip[16], uint16_t* peer_port_be, uint32_t* peer_scope,
                         uint8_t* flags) {
  if (!g_table || fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);

  TableLock hold(g_table);
  for (size_t i = 0; i < kMaxVirtualSocks; ++i) {
    const VirtualSock& v = g_table->vsocks[i];
    if (!v.active || v.dev != dev || v.ino != ino) continue;
    if (ifindex) *ifindex = v.ifindex;
    if (proto) *proto = v.proto;
    if (local_ip) memcpy(local_ip, v.local_ip, 16);
    if (local_port_be) *local_port_be = v.local_port;
    if (local_scope) *local_scope = v.local_scope;
    if (peer_ip) memcpy(peer_ip, v.peer_ip, 16);
    if (peer_port_be) *peer_port_be = v.peer_port;
    if (peer_scope) *peer_scope = v.peer_scope;
    if (flags) *flags = v.flags;
    return true;
  }
  return false;
}

uint16_t alloc_ephemeral_port() {
  static std::atomic<uint32_t> s_local_next{49152u};
  std::atomic<uint32_t>& counter = g_table ? g_table->next_ephemeral : s_local_next;
  uint32_t v = counter.fetch_add(1, std::memory_order_relaxed);
  return static_cast<uint16_t>(49152u + (v % 16384u));
}

void init(Table* table) {
  g_table = table;
  if (g_table) {
    g_table->lock.store(0, std::memory_order_relaxed);
    if (g_table->next_gen.load(std::memory_order_relaxed) == 0) {
      g_table->next_gen.store(1, std::memory_order_relaxed);
    }
    if (g_table->next_ephemeral.load(std::memory_order_relaxed) == 0) {
      g_table->next_ephemeral.store(49152u, std::memory_order_relaxed);
    }
  }
}

int attach(int guest_fd, int peer_fd, uint32_t req_unit, const char* shm_dir,
           uint32_t* out_unit, uint32_t* out_ifindex, uint32_t initial_flags,
           uint32_t initial_max_pending) {
  if (!g_table || peer_fd < 0 || !shm_dir || !shm_dir[0]) return -ENOTSUP;

  struct stat gst{};
  const bool has_guest_stat = guest_fd >= 0 && fstat(guest_fd, &gst) == 0;

  uint32_t unit = kMaxUnits;
  uint32_t gen = 0;
  char tcp_path[108] = {};
  char udp_path[108] = {};

  {
    TableLock hold(g_table);
    reap_dead_slots_locked();
    if (req_unit > 0) {
      const uint32_t want = req_unit - 1;
      if (want >= kMaxUnits) return -EINVAL;
      if (g_table->slots[want].active) return -EBUSY;
      unit = want;
    } else {
      for (uint32_t i = 0; i < kMaxUnits; ++i) {
        if (!g_table->slots[i].active) {
          unit = i;
          break;
        }
      }
      if (unit >= kMaxUnits) return -ENOMEM;
    }
    gen = g_table->next_gen.fetch_add(1, std::memory_order_relaxed);
    if (gen == 0) gen = g_table->next_gen.fetch_add(1, std::memory_order_relaxed);
    int nt = snprintf(tcp_path, sizeof tcp_path, "%s/utun-%u-%u.tcp", shm_dir, unit, gen);
    int nu = snprintf(udp_path, sizeof udp_path, "%s/utun-%u-%u.udp", shm_dir, unit, gen);
    if (nt <= 0 || static_cast<size_t>(nt) >= sizeof tcp_path ||
        nu <= 0 || static_cast<size_t>(nu) >= sizeof udp_path) {
      return -ENAMETOOLONG;
    }
    Slot& s = g_table->slots[unit];
    s.active = true;
    s.unit = unit;
    s.ifindex = kBaseIfIndex + unit;
    s.generation = gen;
    s.mtu = kDefaultMtu;
    s.flags = kDefaultFlags;
    s.directlink = 0;
    s.owner_host_pid = static_cast<int32_t>(getpid());
    s.guest_dev = has_guest_stat ? static_cast<uint64_t>(gst.st_dev) : 0;
    s.guest_ino = has_guest_stat ? static_cast<uint64_t>(gst.st_ino) : 0;
    s.utun_flags.store(initial_flags, std::memory_order_release);
    s.max_pending_packets.store(initial_max_pending ? initial_max_pending : 1u,
                                std::memory_order_release);
    memcpy(s.tcp_sock_path, tcp_path, sizeof s.tcp_sock_path);
    memcpy(s.udp_sock_path, udp_path, sizeof s.udp_sock_path);
    memset(s.addrs, 0, sizeof s.addrs);
    memset(s.routes, 0, sizeof s.routes);
    s.rx_packets.store(0, std::memory_order_relaxed);
    s.tx_packets.store(0, std::memory_order_relaxed);
    s.rx_bytes.store(0, std::memory_order_relaxed);
    s.tx_bytes.store(0, std::memory_order_relaxed);
  }

  auto rollback = [&] {
    unlink(tcp_path);
    unlink(udp_path);
    TableLock hold(g_table);
    Slot& s = g_table->slots[unit];
    if (s.active && s.generation == gen) {
      s.active = false;
      s.directlink = 0;
      s.owner_host_pid = 0;
      s.guest_dev = 0;
      s.guest_ino = 0;
      s.utun_flags.store(0, std::memory_order_relaxed);
      s.max_pending_packets.store(0, std::memory_order_relaxed);
      s.tcp_sock_path[0] = '\0';
      s.udp_sock_path[0] = '\0';
    }
  };

  int tcp_fd = create_unix_listener(tcp_path, SOCK_STREAM);
  if (tcp_fd < 0) {
    rollback();
    return tcp_fd;
  }
  int udp_fd = create_unix_listener(udp_path, SOCK_SEQPACKET);
  if (udp_fd < 0) {
    close_internal_fd(tcp_fd);
    rollback();
    return udp_fd;
  }

  int buf = kSocketBufSize;
  if (guest_fd >= 0) {
    setsockopt(guest_fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
    setsockopt(guest_fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
  }
  setsockopt(peer_fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
  setsockopt(peer_fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);

  auto* eng = new Engine();
  eng->unit = unit;
  eng->generation = gen;
  eng->peer_fd = peer_fd;
  eng->tcp_listen_fd = tcp_fd;
  eng->udp_listen_fd = udp_fd;
  memcpy(eng->tcp_sock_path, tcp_path, sizeof eng->tcp_sock_path);
  memcpy(eng->udp_sock_path, udp_path, sizeof eng->udp_sock_path);

  mark_internal_fd(peer_fd, true);

  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_t tid{};
  int rc = idroid::create_host_thread ? idroid::create_host_thread(&tid, &attr, engine_thread_main, eng)
                                      : pthread_create(&tid, &attr, engine_thread_main, eng);
  pthread_attr_destroy(&attr);
  if (rc != 0) {
    mark_internal_fd(peer_fd, false);
    close_internal_fd(tcp_fd);
    close_internal_fd(udp_fd);
    delete eng;
    rollback();
    return -rc;
  }

  if (out_unit) *out_unit = unit;
  if (out_ifindex) *out_ifindex = kBaseIfIndex + unit;
  return 0;
}

int bind_ctl_fd(int fd, uint32_t req_unit, uint32_t* out_sc_unit) {
  if (!g_table) return -ENOTSUP;
  struct stat st{};
  if (fd < 0 || fstat(fd, &st) != 0) return -errno;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  const int64_t now = monotonic_ms();

  TableLock hold(g_table);
  reap_dead_slots_locked();
  reap_stale_bounds_locked(now);

  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    const Slot& s = g_table->slots[i];
    if (s.active && s.guest_dev == dev && s.guest_ino == ino) return -EINVAL;
  }
  for (size_t i = 0; i < kMaxBound; ++i) {
    const BoundCtl& b = g_table->bound[i];
    if (b.active && b.dev == dev && b.ino == ino) return -EINVAL;
  }

  uint32_t assigned = 0;
  if (req_unit > 0) {
    if (req_unit > kMaxUnits) return -EINVAL;
    if (g_table->slots[req_unit - 1].active) return -EBUSY;
    for (size_t i = 0; i < kMaxBound; ++i) {
      if (g_table->bound[i].active && g_table->bound[i].assigned_unit == req_unit) return -EBUSY;
    }
    assigned = req_unit;
  } else {
    for (uint32_t u = 0; u < kMaxUnits; ++u) {
      if (g_table->slots[u].active) continue;
      bool reserved = false;
      for (size_t i = 0; i < kMaxBound; ++i) {
        if (g_table->bound[i].active && g_table->bound[i].assigned_unit == u + 1) {
          reserved = true;
          break;
        }
      }
      if (!reserved) {
        assigned = u + 1;
        break;
      }
    }
    if (assigned == 0) {
      for (uint32_t u = 0; u < kMaxUnits; ++u) {
        if (!g_table->slots[u].active) {
          assigned = u + 1;
          break;
        }
      }
    }
    if (assigned == 0) return -ENOMEM;
  }

  size_t slot_idx = 0;
  bool found_free = false;
  for (size_t i = 0; i < kMaxBound; ++i) {
    if (!g_table->bound[i].active) {
      slot_idx = i;
      found_free = true;
      break;
    }
  }
  if (!found_free) {
    int64_t oldest = g_table->bound[0].created_ms;
    for (size_t i = 1; i < kMaxBound; ++i) {
      if (g_table->bound[i].created_ms < oldest) {
        oldest = g_table->bound[i].created_ms;
        slot_idx = i;
      }
    }
  }

  BoundCtl& dst = g_table->bound[slot_idx];
  dst.active = true;
  dst.dev = dev;
  dst.ino = ino;
  dst.req_unit = req_unit;
  dst.assigned_unit = assigned;
  dst.utun_flags = 0;
  dst.max_pending_packets = 1u;
  dst.binder_host_pid = static_cast<int32_t>(getpid());
  dst.created_ms = now;
  if (out_sc_unit) *out_sc_unit = assigned;
  return 0;
}

bool find_bound_by_fd(int fd, uint32_t* out_sc_unit, uint32_t* out_req_unit,
                      uint32_t* out_flags, uint32_t* out_max_pending) {
  if (!g_table || fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  const int64_t now = monotonic_ms();

  TableLock hold(g_table);
  reap_dead_slots_locked();
  reap_stale_bounds_locked(now);
  for (size_t i = 0; i < kMaxBound; ++i) {
    const BoundCtl& b = g_table->bound[i];
    if (!b.active || b.dev != dev || b.ino != ino) continue;
    if (out_sc_unit) *out_sc_unit = b.assigned_unit;
    if (out_req_unit) *out_req_unit = b.req_unit;
    if (out_flags) *out_flags = b.utun_flags;
    if (out_max_pending) *out_max_pending = b.max_pending_packets ? b.max_pending_packets : 1u;
    return true;
  }
  return false;
}

bool set_bound_flags_by_fd(int fd, uint32_t flags) {
  if (!g_table || fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  const int64_t now = monotonic_ms();

  TableLock hold(g_table);
  reap_dead_slots_locked();
  reap_stale_bounds_locked(now);
  for (size_t i = 0; i < kMaxBound; ++i) {
    BoundCtl& b = g_table->bound[i];
    if (!b.active || b.dev != dev || b.ino != ino) continue;
    b.utun_flags = flags;
    return true;
  }
  return false;
}

bool set_bound_max_pending_by_fd(int fd, uint32_t val) {
  if (!g_table || fd < 0 || val == 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  const int64_t now = monotonic_ms();

  TableLock hold(g_table);
  reap_dead_slots_locked();
  reap_stale_bounds_locked(now);
  for (size_t i = 0; i < kMaxBound; ++i) {
    BoundCtl& b = g_table->bound[i];
    if (!b.active || b.dev != dev || b.ino != ino) continue;
    b.max_pending_packets = val;
    return true;
  }
  return false;
}

bool consume_bound_by_fd(int fd, uint32_t* out_sc_unit, uint32_t* out_req_unit,
                         uint32_t* out_flags, uint32_t* out_max_pending) {
  if (!g_table || fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  const int64_t now = monotonic_ms();

  TableLock hold(g_table);
  reap_dead_slots_locked();
  reap_stale_bounds_locked(now);
  for (size_t i = 0; i < kMaxBound; ++i) {
    BoundCtl& b = g_table->bound[i];
    if (!b.active || b.dev != dev || b.ino != ino) continue;
    if (out_sc_unit) *out_sc_unit = b.assigned_unit;
    if (out_req_unit) *out_req_unit = b.req_unit;
    if (out_flags) *out_flags = b.utun_flags;
    if (out_max_pending) *out_max_pending = b.max_pending_packets ? b.max_pending_packets : 1u;
    b = BoundCtl{};
    return true;
  }
  return false;
}

bool find_by_guest_fd(int fd, IfInfo* out) {
  if (!g_table || fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0) return false;
  const uint64_t dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t ino = static_cast<uint64_t>(st.st_ino);
  if (dev == 0 && ino == 0) return false;

  TableLock hold(g_table);
  reap_dead_slots_locked();
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    const Slot& s = g_table->slots[i];
    if (!s.active || s.guest_dev != dev || s.guest_ino != ino) continue;
    if (out) snapshot_slot(s, out);
    return true;
  }
  return false;
}

bool set_ctl_flags(uint32_t unit, uint32_t flags) {
  if (!g_table || unit >= kMaxUnits) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  g_table->slots[unit].utun_flags.store(flags, std::memory_order_release);
  return true;
}

bool set_max_pending_packets(uint32_t unit, uint32_t val) {
  if (!g_table || unit >= kMaxUnits || val == 0) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  g_table->slots[unit].max_pending_packets.store(val, std::memory_order_release);
  return true;
}

bool is_internal_fd(int fd) {
  if (fd < 0 || static_cast<size_t>(fd) >= kInternalFdBits) return false;
  return (g_internal_fd_bits[fd >> 6].load(std::memory_order_acquire) &
          (1ull << (fd & 63))) != 0;
}

void after_fork_child() {
  for (size_t w = 0; w < kInternalFdBits / 64; ++w) {
    uint64_t bits = g_internal_fd_bits[w].exchange(0, std::memory_order_acq_rel);
    while (bits) {
      int bit = __builtin_ctzll(bits);
      bits &= bits - 1;
      close(static_cast<int>(w * 64 + bit));
    }
  }
}

std::vector<IfInfo> list() {
  std::vector<IfInfo> out;
  if (!g_table) return out;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    if (!g_table->slots[i].active) continue;
    IfInfo info;
    snapshot_slot(g_table->slots[i], &info);
    out.push_back(info);
  }
  return out;
}

bool find_by_name(const char* name, IfInfo* out) {
  uint32_t unit = 0;
  if (!g_table || !parse_unit_name(name, &unit)) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  if (out) snapshot_slot(g_table->slots[unit], out);
  return true;
}

bool find_by_ifindex(uint32_t ifindex, IfInfo* out) {
  if (!g_table || ifindex < kBaseIfIndex || ifindex >= kBaseIfIndex + kMaxUnits) return false;
  const uint32_t unit = ifindex - kBaseIfIndex;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  if (out) snapshot_slot(g_table->slots[unit], out);
  return true;
}

bool has_ifindex(uint32_t ifindex) { return find_by_ifindex(ifindex, nullptr); }

uint32_t max_ifindex() {
  if (!g_table) return 0;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  uint32_t hi = 0;
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    if (g_table->slots[i].active && g_table->slots[i].ifindex > hi) {
      hi = g_table->slots[i].ifindex;
    }
  }
  return hi;
}

bool match_ipv6(const uint8_t dst[16], uint32_t scope_ifindex, IfInfo* out,
                uint8_t out_src[16]) {
  if (!g_table || !dst) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();

  auto emit = [&](const Slot& s) {
    if (out) snapshot_slot(s, out);
    if (out_src) {
      if (!pick_src_addr(s, dst, out_src)) memset(out_src, 0, 16);
    }
    return true;
  };

  // 1. Explicit scope_ifindex matching an active utun interface.
  if (scope_ifindex >= kBaseIfIndex && scope_ifindex < kBaseIfIndex + kMaxUnits) {
    const Slot& s = g_table->slots[scope_ifindex - kBaseIfIndex];
    if (s.active) return emit(s);
  }

  // 2. Exact match against any slot's point-to-point peer address.
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    const Slot& s = g_table->slots[i];
    if (!s.active) continue;
    for (size_t j = 0; j < kMaxAddrs; ++j) {
      if (s.addrs[j].valid && s.addrs[j].has_dst && memcmp(s.addrs[j].dst, dst, 16) == 0) {
        return emit(s);
      }
    }
  }

  // 3. Longest-prefix match against any slot's Addr6 (non-zero mask) or Route6.
  const Slot* best = nullptr;
  int best_plen = -1;
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    const Slot& s = g_table->slots[i];
    if (!s.active) continue;
    for (size_t j = 0; j < kMaxAddrs; ++j) {
      const Addr6& a = s.addrs[j];
      if (!a.valid || is_zero_16(a.mask)) continue;
      if (!prefix_match_16(dst, a.addr, a.mask)) continue;
      const int plen = mask_prefix_len(a.mask);
      if (plen > best_plen) {
        best_plen = plen;
        best = &s;
      }
    }
    for (size_t j = 0; j < kMaxRoutes; ++j) {
      const Route6& r = s.routes[j];
      if (!r.valid || is_zero_16(r.mask)) continue;
      if (!prefix_match_16(dst, r.dst, r.mask)) continue;
      const int plen = mask_prefix_len(r.mask);
      if (plen > best_plen) {
        best_plen = plen;
        best = &s;
      }
    }
  }
  if (best) return emit(*best);

  // 4. Exact match against any slot's local address.
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    const Slot& s = g_table->slots[i];
    if (!s.active) continue;
    for (size_t j = 0; j < kMaxAddrs; ++j) {
      if (s.addrs[j].valid && memcmp(s.addrs[j].addr, dst, 16) == 0) {
        return emit(s);
      }
    }
  }
  return false;
}

bool is_local_ipv6(const uint8_t addr[16], IfInfo* out) {
  if (!g_table || !addr) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  for (uint32_t i = 0; i < kMaxUnits; ++i) {
    const Slot& s = g_table->slots[i];
    if (!s.active) continue;
    for (size_t j = 0; j < kMaxAddrs; ++j) {
      if (s.addrs[j].valid && memcmp(s.addrs[j].addr, addr, 16) == 0) {
        if (out) snapshot_slot(s, out);
        return true;
      }
    }
  }
  return false;
}

bool set_flags(const char* name, uint32_t flags) {
  uint32_t unit = 0;
  if (!g_table || !parse_unit_name(name, &unit)) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  g_table->slots[unit].flags = flags | 0x40u;  // keep IFF_RUNNING semantics
  return true;
}

bool set_directlink(const char* name, uint32_t val) {
  uint32_t unit = 0;
  if (!g_table || !parse_unit_name(name, &unit)) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  g_table->slots[unit].directlink = val ? 1u : 0u;
  return true;
}

bool set_mtu(const char* name, uint32_t mtu) {
  uint32_t unit = 0;
  if (!g_table || !parse_unit_name(name, &unit) || mtu < 1280 || mtu > 65535) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  if (!g_table->slots[unit].active) return false;
  g_table->slots[unit].mtu = mtu;
  return true;
}

bool add_addr6(const char* name, const uint8_t addr[16], const uint8_t dst[16],
               bool has_dst, const uint8_t mask[16]) {
  uint32_t unit = 0;
  if (!g_table || !parse_unit_name(name, &unit) || !addr) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  Slot& s = g_table->slots[unit];
  if (!s.active) return false;
  int free_idx = -1;
  for (size_t i = 0; i < kMaxAddrs; ++i) {
    if (s.addrs[i].valid && memcmp(s.addrs[i].addr, addr, 16) == 0) {
      free_idx = static_cast<int>(i);
      break;
    }
    if (!s.addrs[i].valid && free_idx < 0) free_idx = static_cast<int>(i);
  }
  if (free_idx < 0) return false;
  Addr6& a = s.addrs[free_idx];
  memcpy(a.addr, addr, 16);
  if (has_dst && dst) memcpy(a.dst, dst, 16);
  else memset(a.dst, 0, 16);
  if (mask) memcpy(a.mask, mask, 16);
  else memset(a.mask, 0, 16);
  a.has_dst = has_dst && dst && !is_zero_16(dst);
  a.valid = true;
  return true;
}

bool del_addr6(const char* name, const uint8_t addr[16]) {
  uint32_t unit = 0;
  if (!g_table || !parse_unit_name(name, &unit) || !addr) return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  Slot& s = g_table->slots[unit];
  if (!s.active) return false;
  for (size_t i = 0; i < kMaxAddrs; ++i) {
    if (s.addrs[i].valid && memcmp(s.addrs[i].addr, addr, 16) == 0) {
      memset(&s.addrs[i], 0, sizeof s.addrs[i]);
      return true;
    }
  }
  return false;
}

bool add_route6(uint32_t ifindex, const uint8_t dst[16], const uint8_t mask[16]) {
  if (!g_table || ifindex < kBaseIfIndex || ifindex >= kBaseIfIndex + kMaxUnits || !dst || !mask)
    return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  Slot& s = g_table->slots[ifindex - kBaseIfIndex];
  if (!s.active) return false;
  int free_idx = -1;
  for (size_t i = 0; i < kMaxRoutes; ++i) {
    if (s.routes[i].valid && memcmp(s.routes[i].dst, dst, 16) == 0 &&
        memcmp(s.routes[i].mask, mask, 16) == 0) {
      return true;
    }
    if (!s.routes[i].valid && free_idx < 0) free_idx = static_cast<int>(i);
  }
  if (free_idx < 0) return false;
  Route6& r = s.routes[free_idx];
  memcpy(r.dst, dst, 16);
  memcpy(r.mask, mask, 16);
  r.valid = true;
  return true;
}

bool del_route6(uint32_t ifindex, const uint8_t dst[16], const uint8_t mask[16]) {
  if (!g_table || ifindex < kBaseIfIndex || ifindex >= kBaseIfIndex + kMaxUnits || !dst || !mask)
    return false;
  TableLock hold(g_table);
  reap_dead_slots_locked();
  Slot& s = g_table->slots[ifindex - kBaseIfIndex];
  if (!s.active) return false;
  for (size_t i = 0; i < kMaxRoutes; ++i) {
    if (s.routes[i].valid && memcmp(s.routes[i].dst, dst, 16) == 0 &&
        memcmp(s.routes[i].mask, mask, 16) == 0) {
      memset(&s.routes[i], 0, sizeof s.routes[i]);
      return true;
    }
  }
  return false;
}

}  // namespace idroid::utun
