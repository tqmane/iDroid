// SPDX-License-Identifier: GPL-3.0-or-later

// Userspace virtual utun interfaces and IPv6/TCP/UDP/ICMPv6 bridge for non-root hosts.
// Lets macOS CoreDevice (remotepairingd, CoreDeviceService, remoted) bring up CDTunnel
// over AF_SYSTEM/SYSPROTO_CONTROL ("com.apple.net.utun_control") without /dev/net/tun
// or Android VpnService.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace idroid::utun {

constexpr uint32_t kCtlId = 3;
constexpr uint32_t kMaxUnits = 8;
constexpr size_t kMaxBound = 16;
constexpr size_t kMaxVirtualSocks = 128;
constexpr uint32_t kBaseIfIndex = 10;
constexpr size_t kMaxAddrs = 8;
constexpr size_t kMaxRoutes = 8;
constexpr uint32_t kDefaultMtu = 1500;
constexpr uint32_t kDefaultFlags = 0x8051;  // IFF_UP | IFF_POINTOPOINT | IFF_RUNNING | IFF_MULTICAST
constexpr uint32_t kBridgeMagic = 0x5554554eu;  // 'UTUN'

struct Addr6 {
  uint8_t addr[16];
  uint8_t dst[16];
  uint8_t mask[16];
  bool has_dst;
  bool valid;
};

struct Route6 {
  uint8_t dst[16];
  uint8_t mask[16];
  bool valid;
};

struct Slot {
  bool active;
  uint32_t unit;
  uint32_t ifindex;
  uint32_t generation;
  uint32_t mtu;
  uint32_t flags;
  uint32_t directlink;
  int32_t owner_host_pid;
  uint64_t guest_dev;
  uint64_t guest_ino;
  std::atomic<uint32_t> utun_flags;
  std::atomic<uint32_t> max_pending_packets;
  char tcp_sock_path[108];
  char udp_sock_path[108];
  Addr6 addrs[kMaxAddrs];
  Route6 routes[kMaxRoutes];
  std::atomic<uint64_t> rx_packets;
  std::atomic<uint64_t> tx_packets;
  std::atomic<uint64_t> rx_bytes;
  std::atomic<uint64_t> tx_bytes;
};

struct BoundCtl {
  bool active;
  uint64_t dev;
  uint64_t ino;
  uint32_t req_unit;
  uint32_t assigned_unit;
  uint32_t utun_flags;
  uint32_t max_pending_packets;
  int32_t binder_host_pid;
  int64_t created_ms;
};

struct VirtualSock {
  bool active;
  uint8_t proto;
  uint16_t local_port;  // network byte order
  uint16_t peer_port;   // network byte order
  uint8_t flags;
  uint8_t pad;
  uint32_t ifindex;
  uint32_t local_scope;
  uint32_t peer_scope;
  uint64_t dev;
  uint64_t ino;
  uint8_t local_ip[16];
  uint8_t peer_ip[16];
  int64_t created_ms;
};

struct Table {
  std::atomic<uint32_t> lock;
  std::atomic<uint32_t> next_gen;
  std::atomic<uint32_t> next_ephemeral;
  Slot slots[kMaxUnits];
  BoundCtl bound[kMaxBound];
  VirtualSock vsocks[kMaxVirtualSocks];
};

struct IfInfo {
  uint32_t unit = 0;
  uint32_t ifindex = 0;
  uint32_t generation = 0;
  uint32_t mtu = kDefaultMtu;
  uint32_t flags = kDefaultFlags;
  uint32_t directlink = 0;
  uint32_t utun_flags = 0;
  uint32_t max_pending_packets = 1;
  char name[16] = {};
  char tcp_sock_path[108] = {};
  char udp_sock_path[108] = {};
  Addr6 addrs[kMaxAddrs] = {};
  Route6 routes[kMaxRoutes] = {};
  uint64_t rx_packets = 0;
  uint64_t tx_packets = 0;
  uint64_t rx_bytes = 0;
  uint64_t tx_bytes = 0;
};

constexpr uint8_t kBridgeNonBlock = 1u << 0;
constexpr uint8_t kBridgeUdpFramed = 1u << 1;
constexpr uint8_t kBridgeTcpListen = 1u << 2;

constexpr uint8_t kVsockUdpFramed = 1u << 0;
constexpr uint8_t kVsockConnected = 1u << 1;

struct BridgeReq {
  uint32_t magic;
  uint8_t proto;       // IPPROTO_TCP (6) or IPPROTO_UDP (17)
  uint8_t flags;       // kBridgeNonBlock | kBridgeUdpFramed | kBridgeTcpListen
  uint16_t src_port;   // host byte order; 0 = auto-allocate ephemeral
  uint16_t dst_port;   // host byte order
  uint16_t pad;
  uint8_t src_ip[16];
  uint8_t dst_ip[16];
};
static_assert(sizeof(BridgeReq) == 44);

struct UdpFrameHdr {
  uint8_t ip[16];
  uint16_t port_be;
  uint16_t pad;
};
static_assert(sizeof(UdpFrameHdr) == 20);

struct TcpAcceptHdr {
  uint8_t local_ip[16];
  uint8_t peer_ip[16];
  uint16_t local_port_be;
  uint16_t peer_port_be;
  uint32_t ifindex;
};
static_assert(sizeof(TcpAcceptHdr) == 40);

void init(Table* table);

// Attaches a new virtual utun unit backed by peer_fd (AF_UNIX SOCK_SEQPACKET).
// Ownership of peer_fd transfers to the engine thread on success; on failure,
// the caller retains ownership of peer_fd. Returns 0 or a negative Linux errno.
int attach(int guest_fd, int peer_fd, uint32_t req_unit, const char* shm_dir,
           uint32_t* out_unit, uint32_t* out_ifindex, uint32_t initial_flags = 0,
           uint32_t initial_max_pending = 1);

int bind_ctl_fd(int fd, uint32_t req_unit, uint32_t* out_sc_unit = nullptr);
bool find_bound_by_fd(int fd, uint32_t* out_sc_unit = nullptr, uint32_t* out_req_unit = nullptr,
                      uint32_t* out_flags = nullptr, uint32_t* out_max_pending = nullptr);
bool set_bound_flags_by_fd(int fd, uint32_t flags);
bool set_bound_max_pending_by_fd(int fd, uint32_t val);
bool consume_bound_by_fd(int fd, uint32_t* out_sc_unit = nullptr, uint32_t* out_req_unit = nullptr,
                         uint32_t* out_flags = nullptr, uint32_t* out_max_pending = nullptr);
bool find_by_guest_fd(int fd, IfInfo* out = nullptr);
bool set_ctl_flags(uint32_t unit, uint32_t flags);
bool set_max_pending_packets(uint32_t unit, uint32_t val);

bool is_internal_fd(int fd);
void after_fork_child();

std::vector<IfInfo> list();
bool find_by_name(const char* name, IfInfo* out);
bool find_by_ifindex(uint32_t ifindex, IfInfo* out);
bool has_ifindex(uint32_t ifindex);
uint32_t max_ifindex();
bool match_ipv6(const uint8_t dst[16], uint32_t scope_ifindex, IfInfo* out,
                uint8_t out_src[16] = nullptr);
bool is_local_ipv6(const uint8_t addr[16], IfInfo* out = nullptr);

bool set_flags(const char* name, uint32_t flags);
bool set_directlink(const char* name, uint32_t val);
bool set_mtu(const char* name, uint32_t mtu);
bool add_addr6(const char* name, const uint8_t addr[16], const uint8_t dst[16],
               bool has_dst, const uint8_t mask[16]);
bool del_addr6(const char* name, const uint8_t addr[16]);
bool add_route6(uint32_t ifindex, const uint8_t dst[16], const uint8_t mask[16]);
bool del_route6(uint32_t ifindex, const uint8_t dst[16], const uint8_t mask[16]);

bool register_virtual_sock(int fd, uint32_t ifindex, uint8_t proto,
                           const uint8_t local_ip[16], uint16_t local_port_be, uint32_t local_scope,
                           const uint8_t peer_ip[16], uint16_t peer_port_be, uint32_t peer_scope,
                           uint8_t flags = 0);
bool lookup_virtual_sock(int fd, uint32_t* ifindex, uint8_t* proto,
                         uint8_t local_ip[16], uint16_t* local_port_be, uint32_t* local_scope,
                         uint8_t peer_ip[16], uint16_t* peer_port_be, uint32_t* peer_scope,
                         uint8_t* flags = nullptr);

uint16_t alloc_ephemeral_port();

uint16_t ipv6_upper_checksum(const uint8_t src[16], const uint8_t dst[16],
                             uint8_t next_hdr, const uint8_t* payload, size_t len);

}  // namespace idroid::utun
