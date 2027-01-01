// SPDX-License-Identifier: GPL-3.0-or-later

// Synthetic route records; exercise the real production NET_RT_DUMP serializer.
#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <ifaddrs.h>
#include <initializer_list>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <string>
#include <unistd.h>
#include <vector>
#include "../../kernel/network_route.h"
#include "../../kernel/network_v6.h"
#include "../../kernel/wifi.h"
#include "../../kernel/proc.h"
#include "../../kernel/trap.h"

namespace {
bool g_mock_ifaddrs = false;
bool g_fail_netlink = false;
int g_netlink_attempts = 0;
char g_clat_name[] = "v4-rmnet_data0";
sockaddr_in g_clat_addr{};
sockaddr_in g_clat_mask{};
ifaddrs g_clat_if{};
}  // namespace

extern "C" int __real_getifaddrs(struct ifaddrs**);
extern "C" int __wrap_getifaddrs(struct ifaddrs** ifap) {
  if (!g_mock_ifaddrs) return __real_getifaddrs(ifap);
  *ifap = &g_clat_if;
  return 0;
}

extern "C" void __real_freeifaddrs(struct ifaddrs*);
extern "C" void __wrap_freeifaddrs(struct ifaddrs* ifa) {
  if (g_mock_ifaddrs && ifa == &g_clat_if) return;
  __real_freeifaddrs(ifa);
}

extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int domain, int type, int protocol) {
  if (g_fail_netlink && domain == AF_NETLINK) {
    ++g_netlink_attempts;
    errno = EACCES;
    return -1;
  }
  return __real_socket(domain, type, protocol);
}

namespace idroid::wifi {
CarPlayLink active;
CarPlayLink carplay_link() { return active; }
bool enabled() { return false; }
bool powered() { return false; }
bool associated() { return false; }
bool control_plane() { return false; }
}
namespace idroid::proc { int32_t self_pid() { return 1; } Transfers& transfers() { static Transfers value{}; return value; } }
namespace idroid::path {
static std::string g_test_root = "/";
const char* root() { return g_test_root.c_str(); }
size_t root_len() { return g_test_root.size(); }
}
namespace idroid::trap {
static NetworkRoute fixture;
NetworkRoute network_route() { return fixture; }
uint32_t net_guest_ifindex_to_host(uint32_t) { return 0; }
uint32_t net_host_ifindex_to_guest(uint32_t) { return 0; }
void necp_route_event() {}
bool net_loopback(const sockaddr_storage&) { return false; }
bool copy_in(void* dst, uint64_t src, size_t n) { memcpy(dst, reinterpret_cast<void*>(src), n); return true; }
bool copy_out(uint64_t dst, const void* src, size_t n) { memcpy(reinterpret_cast<void*>(dst), src, n); return true; }
Sys net_mib(const int*, unsigned, uint64_t, uint64_t);
Sys net_route_write(int, uint64_t, size_t);
Sys net_route_write_buf(int, const void*, size_t);
void net_note_peer(const sockaddr_storage&, uint32_t guest_ifindex = 0);
bool net_ioctl(int, uint32_t, uint64_t, Sys*);
}
int main() {
  using namespace idroid::trap;
  fixture.addr = 1; fixture.mask = 0xffffff; fixture.published = true; fixture.flags = 0x0864;
  const int name[] = {4,17,0,2,1,0};
  unsigned char bytes[512] = {};
  auto dump = [&] {
    uint64_t size = sizeof bytes;
    auto result = net_mib(name, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&size));
    return result.err ? UINT64_MAX : size;
  };
  if (!fixture.routed() || dump() != 0) {
    fprintf(stderr, "NET_RT_DUMP published nondefault omitted: FAILED\n"); return 1;
  }
  fixture.flags |= 1;
  if (!fixture.routed() || dump() != 144 || bytes[2] != 5 || bytes[3] != 4) return 2;
  fixture.addr = 0;
  if (fixture.routed() || dump() != 0) return 3;
  // CarPlay is an extra local address for the sender. Both copies of
  // getifaddrs see it, but NET_RT_DUMP and the default address stay intact.
  using idroid::wifi::active;
  active = {htonl(0xc0a80132), htonl(0xffffff00), htonl(0xc0a80116), 1};
  if (dump() != 0) return 4;
  fixture.addr = htonl(0x0a000002);
  if (dump() != 144) return 5;
  uint32_t addr, mask;
  if (!net_en0_ipv4(&addr, &mask) || addr != fixture.addr || mask != fixture.mask) return 6;
  for (int op : {3, 6}) {
    int list[] = {4, 17, 0, 2, op, 4};
    size_t first = (op == 3 ? 112 : 160) + 24;
    auto addresses = [&] {
      uint64_t size = sizeof bytes;
      auto r = net_mib(list, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&size));
      return r.err ? UINT64_MAX : size;
    };
    if (addresses() != first + 2 * 68 || memcmp(bytes + first + 40, &active.local, 4) ||
        memcmp(bytes + first + 24, &active.mask, 4) || memcmp(bytes + first + 108, &fixture.addr, 4)) return 7;
    uint32_t old = fixture.addr;
    fixture.addr = active.local;
    if (addresses() != first + 68) return 8;
    fixture.addr = old;
    active.mdns_responder = true;
    if (addresses() != first + 68 || memcmp(bytes + first + 40, &active.local, 4)) return 9;
    active.mdns_responder = false;
  }
  active = {};
  // PF_ROUTE RTM_GET_SILENT / RTM_GET resolution for Simulator Network.framework.
  {
    int rfd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (rfd < 0) return 9;
    sockaddr_un sun{};
    sun.sun_family = AF_UNIX;
    socklen_t slen = sizeof sun;
    if (bind(rfd, reinterpret_cast<sockaddr*>(&sun), offsetof(sockaddr_un, sun_path)) ||
        getsockname(rfd, reinterpret_cast<sockaddr*>(&sun), &slen) ||
        connect(rfd, reinterpret_cast<sockaddr*>(&sun), slen)) {
      close(rfd);
      return 10;
    }
    auto make_req = [](uint8_t rtm_type, uint16_t idx, int32_t flags, int32_t addrs, int32_t seq,
                       const uint8_t* dst, size_t dst_len) {
      std::vector<uint8_t> req(92 + dst_len + 20, 0);
      uint16_t len16 = static_cast<uint16_t>(req.size());
      memcpy(req.data() + 0, &len16, 2);
      req[2] = 5;
      req[3] = rtm_type;
      memcpy(req.data() + 4, &idx, 2);
      memcpy(req.data() + 8, &flags, 4);
      memcpy(req.data() + 12, &addrs, 4);
      memcpy(req.data() + 20, &seq, 4);
      memcpy(req.data() + 92, dst, dst_len);
      req[92 + dst_len + 0] = 20;
      req[92 + dst_len + 1] = 18;  // AF_LINK
      return req;
    };
    auto parse_ifp_index = [](const uint8_t* buf, ssize_t n, int32_t want_seq) -> int {
      if (n < 92 || buf[2] != 5 || buf[3] != 0x04) return -1;
      int32_t addrs = 0, pid = 0, seq = 0;
      memcpy(&addrs, buf + 12, 4);
      memcpy(&pid, buf + 16, 4);
      memcpy(&seq, buf + 20, 4);
      if (pid != 1 || seq != want_seq || (addrs & 0x10) == 0) return -2;
      size_t off = 92;
      for (int bit = 0; bit < 4; ++bit) {
        if ((addrs & (1 << bit)) == 0) continue;
        if (off >= static_cast<size_t>(n)) return -3;
        uint8_t sl = buf[off];
        off += sl ? ((sl + 3u) & ~3u) : 4u;
      }
      if (off + 4 > static_cast<size_t>(n) || buf[off + 1] != 18) return -4;
      uint16_t idx = 0;
      memcpy(&idx, buf + off + 2, 2);
      return idx;
    };

    fixture.addr = htonl(0x0a000002);
    fixture.mask = htonl(0xffffff00);
    fixture.gateway = htonl(0x0a000001);
    fixture.published = true;
    fixture.flags = 0x0865;

    // 1. Default IPv4 route via RTM_GET_SILENT -> RTM_GET with en0 (4)
    uint8_t dst4[16] = {};
    dst4[0] = 16;
    dst4[1] = 2;
    auto req = make_req(0x11, 0, 0x807, 0x11, 42, dst4, sizeof dst4);
    auto wr = net_route_write(rfd, reinterpret_cast<uint64_t>(req.data()), req.size());
    uint8_t rep[316] = {};
    ssize_t rn = recv(rfd, rep, sizeof rep, MSG_DONTWAIT);
    if (wr.err || wr.v0 != req.size() || parse_ifp_index(rep, rn, 42) != 4) {
      close(rfd);
      return 11;
    }

    // 2. IPv4 loopback 127.0.0.1 -> lo0 (1)
    uint32_t lo4 = htonl(0x7f000001);
    memcpy(dst4 + 4, &lo4, 4);
    req = make_req(0x11, 0, 0x807, 0x11, 43, dst4, sizeof dst4);
    wr = net_route_write(rfd, reinterpret_cast<uint64_t>(req.data()), req.size());
    rn = recv(rfd, rep, sizeof rep, MSG_DONTWAIT);
    if (wr.err || wr.v0 != req.size() || parse_ifp_index(rep, rn, 43) != 1) {
      close(rfd);
      return 12;
    }

    // 3. IPv6 loopback ::1 -> lo0 (1)
    uint8_t dst6[28] = {};
    dst6[0] = 28;
    dst6[1] = 30;
    dst6[23] = 1;
    req = make_req(0x11, 0, 0x807, 0x11, 44, dst6, sizeof dst6);
    wr = net_route_write(rfd, reinterpret_cast<uint64_t>(req.data()), req.size());
    rn = recv(rfd, rep, sizeof rep, MSG_DONTWAIT);
    if (wr.err || wr.v0 != req.size() || parse_ifp_index(rep, rn, 44) != 1) {
      close(rfd);
      return 13;
    }

    // 4. Scoped RTF_IFSCOPE index=1 for 0.0.0.0 -> lo0 (1)
    memset(dst4 + 4, 0, 4);
    req = make_req(0x11, 1, 0x01000807, 0x11, 45, dst4, sizeof dst4);
    wr = net_route_write(rfd, reinterpret_cast<uint64_t>(req.data()), req.size());
    rn = recv(rfd, rep, sizeof rep, MSG_DONTWAIT);
    if (wr.err || wr.v0 != req.size() || parse_ifp_index(rep, rn, 45) != 1) {
      close(rfd);
      return 14;
    }

    // 5. Offline -> ESRCH (3)
    fixture.addr = 0;
    req = make_req(0x11, 0, 0x807, 0x11, 46, dst4, sizeof dst4);
    wr = net_route_write(rfd, reinterpret_cast<uint64_t>(req.data()), req.size());
    if (wr.err != 3) {
      close(rfd);
      return 15;
    }

    // 6. Non-GET (RTM_ADD = 1) keeps RTF_DONE echo behavior
    req = make_req(0x01, 0, 0x1, 0x1, 47, dst4, sizeof dst4);
    wr = net_route_write(rfd, reinterpret_cast<uint64_t>(req.data()), req.size());
    rn = recv(rfd, rep, sizeof rep, MSG_DONTWAIT);
    if (wr.err || wr.v0 != req.size() || rn != static_cast<ssize_t>(req.size()) ||
        rep[3] != 0x01 || (rep[8] & 0x40) == 0) {
      close(rfd);
      return 16;
    }

    // 7. net_route_write_buf (used by writev/sendmsg) resolves RTM_GET_SILENT to en0 (4)
    fixture.addr = htonl(0x0a000002);
    memset(dst4 + 4, 0, 4);
    req = make_req(0x11, 0, 0x807, 0x11, 48, dst4, sizeof dst4);
    wr = net_route_write_buf(rfd, req.data(), req.size());
    rn = recv(rfd, rep, sizeof rep, MSG_DONTWAIT);
    if (wr.err || wr.v0 != req.size() || parse_ifp_index(rep, rn, 48) != 4) {
      close(rfd);
      return 17;
    }
    close(rfd);
  }
  // Published direct cellular/VPN default route (gateway == 0, flags bit 0 set):
  // NET_RT_DUMP emits an AF_LINK default route while NET_RT_FLAGS(RTF_GATEWAY) omits it.
  fixture.addr = htonl(0x0a141e28);
  fixture.mask = htonl(0xffffffffu);
  fixture.gateway = 0;
  fixture.flags = 0x076d;
  fixture.published = true;
  if (dump() != 144 || bytes[92 + 16 + 1] != 18 /* AF_LINK */) return 10;
  const int gw_flags[] = {4, 17, 0, 2, 2 /* NET_RT_FLAGS */, 2 /* RTF_GATEWAY */};
  uint64_t gw_size = sizeof bytes;
  if (net_mib(gw_flags, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&gw_size)).err || gw_size != 0)
    return 11;
  // Unpublished live route fallback (e.g. stacked 464XLAT CLAT 192.0.0.4/29 when
  // Android denies AF_NETLINK): stub getifaddrs() and force AF_NETLINK to fail so
  // the test is independent of host interfaces and routing policy.
  g_clat_addr.sin_family = AF_INET;
  g_clat_addr.sin_addr.s_addr = htonl(0xc0000004u);
  g_clat_mask.sin_family = AF_INET;
  g_clat_mask.sin_addr.s_addr = htonl(0xfffffff8u);
  g_clat_if.ifa_next = nullptr;
  g_clat_if.ifa_name = g_clat_name;
  g_clat_if.ifa_addr = reinterpret_cast<sockaddr*>(&g_clat_addr);
  g_clat_if.ifa_netmask = reinterpret_cast<sockaddr*>(&g_clat_mask);
  g_mock_ifaddrs = true;
  g_fail_netlink = true;
  g_netlink_attempts = 0;
  fixture = {};
  fixture.addr = g_clat_addr.sin_addr.s_addr;
  fixture.published = false;
  if (dump() != 144 || bytes[92 + 16 + 1] != 18 /* AF_LINK */ || g_netlink_attempts != 1) return 12;
  if (!net_en0_ipv4(&addr, &mask) || addr != g_clat_addr.sin_addr.s_addr ||
      mask != g_clat_mask.sin_addr.s_addr || g_netlink_attempts != 2) return 13;
  // An unpublished address not present on any host interface must still be dropped.
  g_netlink_attempts = 0;
  fixture.addr = htonl(0xc6336401u);  // 198.51.100.1 (TEST-NET-2)
  if (dump() != 0 || g_netlink_attempts != 0) return 14;
  g_mock_ifaddrs = false;
  g_fail_netlink = false;
  // Published network-v6 fallback when host ifindex lookup is unavailable (Android SELinux).
  {
    char tmp_dir[] = "/tmp/netiftest-v6-XXXXXX";
    if (!mkdtemp(tmp_dir)) return 18;
    const std::string home = tmp_dir;
    const std::string root_dir = home + "/root";
    if (mkdir(root_dir.c_str(), 0700) != 0) return 19;
    const std::string v6_path = home + "/network-v6";
    uint8_t recs[40] = {};
    in6_addr ll{}, gl{}, peer_same{}, peer_other{};
    inet_pton(AF_INET6, "fe80::72a2:ffa1:e146:6ded", &ll);
    inet_pton(AF_INET6, "240b:11:b960:3d10::1", &gl);
    inet_pton(AF_INET6, "240b:11:b960:3d10::42", &peer_same);
    inet_pton(AF_INET6, "2001:db8::99", &peer_other);
    memcpy(recs + 0, ll.s6_addr, 16);
    recs[16] = 64;
    memcpy(recs + 20, gl.s6_addr, 16);
    recs[36] = 64;
    FILE* f = fopen(v6_path.c_str(), "wb");
    if (!f || fwrite(recs, 1, sizeof recs, f) != sizeof recs) {
      if (f) fclose(f);
      return 20;
    }
    fclose(f);

    idroid::path::g_test_root = root_dir;
    const auto parsed = read_published_ipv6(idroid::path::root());
    const bool prefix_ok = parsed.size() == 2 &&
                           ipv6_matches_published_prefix(peer_same.s6_addr, parsed) &&
                           !ipv6_matches_published_prefix(peer_other.s6_addr, parsed);
    int list_v6[] = {4, 17, 0, 2, 3 /* NET_RT_IFLIST */, 4};
    uint8_t buf_v6[512] = {};
    uint64_t sz_v6 = sizeof buf_v6;
    // Filter AF_INET6 only: list_v6[3] = 30 (Darwin AF_INET6)
    list_v6[3] = 30;
    auto r_v6 = net_mib(list_v6, 6, reinterpret_cast<uint64_t>(buf_v6), reinterpret_cast<uint64_t>(&sz_v6));
    idroid::path::g_test_root = "/";
    unlink(v6_path.c_str());
    rmdir(root_dir.c_str());
    rmdir(home.c_str());
    // Expected: RTM_IFINFO (112) + sockaddr_dl (24) + 2 * RTM_NEWADDR (20 + 2 * 28 = 76) = 288
    constexpr size_t kIfHdr = 112 + 24;
    constexpr size_t kAddrMsg = 20 + 2 * 28;
    uint32_t ll_scope = 0, gl_scope = 0;
    memcpy(&ll_scope, buf_v6 + kIfHdr + 48 + 24, 4);
    memcpy(&gl_scope, buf_v6 + kIfHdr + kAddrMsg + 48 + 24, 4);
    if (!prefix_ok || r_v6.err || sz_v6 != kIfHdr + 2 * kAddrMsg ||
        memcmp(buf_v6 + kIfHdr + 48 + 8, ll.s6_addr, 16) != 0 || ll_scope != 4 ||
        memcmp(buf_v6 + kIfHdr + kAddrMsg + 48 + 8, gl.s6_addr, 16) != 0 || gl_scope != 0) {
      return 21;
    }
  }
  // LAN neighbor table: net_note_peer populates NET_RT_FLAGS(RTF_LLINFO) and SIOCGNBRINFO_IN6
  // while NET_RT_FLAGS(RTF_GATEWAY) omits neighbor entries.
  {
    sockaddr_storage ss{};
    auto* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
    s6->sin6_family = AF_INET6;
    if (inet_pton(AF_INET6, "fe80::34:a823:30e:91b", &s6->sin6_addr) != 1) return 22;
    net_note_peer(ss);

    const int ll_oid[] = {4, 17, 0, 30, 2 /* NET_RT_FLAGS */, 0x400 /* RTF_LLINFO */};
    uint8_t ll_buf[512] = {};
    uint64_t ll_sz = sizeof ll_buf;
    auto ll_res = net_mib(ll_oid, 6, reinterpret_cast<uint64_t>(ll_buf), reinterpret_cast<uint64_t>(&ll_sz));
    int32_t rtm_flags = 0, rmx_expire = 0;
    memcpy(&rtm_flags, ll_buf + 8, 4);
    memcpy(&rmx_expire, ll_buf + 48, 4);
    uint8_t expected_wire[16] = {};
    memcpy(expected_wire, s6->sin6_addr.s6_addr, 16);
    expected_wire[2] = 0;
    expected_wire[3] = 4;
    const uint8_t* sdl = ll_buf + 92 + 28;
    if (ll_res.err || ll_sz != 140 || ll_buf[2] != 5 || ll_buf[3] != 4 ||
        (rtm_flags & 0x400) == 0 || rmx_expire <= static_cast<int32_t>(time(nullptr)) ||
        memcmp(ll_buf + 92 + 8, expected_wire, 16) != 0 ||
        sdl[1] != 18 /* AF_LINK */ || sdl[6] != 6 /* sdl_alen */) {
      return 23;
    }

    const int gw6_oid[] = {4, 17, 0, 30, 2 /* NET_RT_FLAGS */, 2 /* RTF_GATEWAY */};
    uint64_t gw6_sz = sizeof ll_buf;
    if (net_mib(gw6_oid, 6, reinterpret_cast<uint64_t>(ll_buf), reinterpret_cast<uint64_t>(&gw6_sz)).err ||
        gw6_sz != 0) {
      return 24;
    }

    int sfd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (sfd < 0) return 25;
    uint8_t nbr[56] = {};
    memcpy(nbr, "en0", 3);
    memcpy(nbr + 16, expected_wire, 16);
    Sys io_res{};
    bool handled = net_ioctl(sfd, 0xc038694eu /* SIOCGNBRINFO_IN6 */,
                             reinterpret_cast<uint64_t>(nbr), &io_res);
    int32_t state = 0, expire = 0;
    memcpy(&state, nbr + 44, 4);
    memcpy(&expire, nbr + 48, 4);
    if (!handled || io_res.err || state != 2 /* ND6_LLINFO_REACHABLE */ ||
        expire <= static_cast<int32_t>(time(nullptr))) {
      close(sfd);
      return 26;
    }

    uint8_t miss[56] = {};
    memcpy(miss, "en0", 3);
    inet_pton(AF_INET6, "fe80::dead:beef", miss + 16);
    Sys miss_res{};
    bool miss_handled = net_ioctl(sfd, 0xc038694eu /* SIOCGNBRINFO_IN6 */,
                                  reinterpret_cast<uint64_t>(miss), &miss_res);
    close(sfd);
    if (!miss_handled || miss_res.err != 22 /* EINVAL */) return 27;

    // NET_RT_DUMPX_FLAGS (op = 9) emits 136-byte rt_msghdr_ext (RTM_GET_EXT = 0x15)
    // with rt_reach_info at offset 96.
    const int ext_oid[] = {4, 17, 0, 30, 9 /* NET_RT_DUMPX_FLAGS */, 0x400 /* RTF_LLINFO */};
    uint8_t ext_buf[512] = {};
    uint64_t ext_sz = sizeof ext_buf;
    auto ext_res = net_mib(ext_oid, 6, reinterpret_cast<uint64_t>(ext_buf),
                           reinterpret_cast<uint64_t>(&ext_sz));
    uint16_t ext_len = 0, ext_idx = 0;
    uint32_t ext_flags = 0, ext_addrs = 0, ri_refcnt = 0, ri_probes = 1;
    uint64_t ri_snd_exp = 0, ri_rcv_exp = 0;
    memcpy(&ext_len, ext_buf + 0, 2);
    memcpy(&ext_idx, ext_buf + 4, 2);
    memcpy(&ext_flags, ext_buf + 8, 4);
    memcpy(&ext_addrs, ext_buf + 16, 4);
    memcpy(&ri_refcnt, ext_buf + 96, 4);
    memcpy(&ri_probes, ext_buf + 100, 4);
    memcpy(&ri_snd_exp, ext_buf + 104, 8);
    memcpy(&ri_rcv_exp, ext_buf + 112, 8);
    const uint64_t now_s = static_cast<uint64_t>(time(nullptr));
    const uint8_t* ext_sdl = ext_buf + 136 + 28;
    if (ext_res.err || ext_sz != 184 || ext_len != 184 ||
        ext_buf[2] != 5 || ext_buf[3] != 0x15 || ext_idx != 4 ||
        (ext_flags & 0x400) == 0 || ext_addrs != 3 ||
        ri_refcnt != 1 || ri_probes != 0 ||
        ri_snd_exp <= now_s || ri_rcv_exp <= now_s ||
        memcmp(ext_buf + 136 + 8, expected_wire, 16) != 0 ||
        ext_sdl[1] != 18 /* AF_LINK */ || ext_sdl[6] != 6 /* sdl_alen */) {
      return 28;
    }
  }
  puts("route interface replay: default and scoped addresses ok");
}
