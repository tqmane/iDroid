// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit tests for kernel/utun.cpp:
// - Unit allocation, explicit unit collision (-EBUSY), and max_ifindex()
// - IPv6 address/route management and longest-prefix / peer matching
// - ICMPv6 Echo Request -> Echo Reply with RFC 8200 checksum verification
// - TCP over IPv6: blocking & non-blocking connect, MSS/WScale negotiation,
//   128 KiB bidirectional streaming, out-of-order reassembly, FIN/EOF, and RST -> ECONNREFUSED
// - UDP over IPv6: bidirectional datagrams with valid RFC 8200 UDP checksums
// - Teardown on closing guest_fd (engine exits, sockets unlinked, slot inactive)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "../../kernel/utun.h"

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* what) {
  ++g_checks;
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  } else {
    printf("ok %s\n", what);
  }
}

uint16_t rbe16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t rbe32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
void wbe16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>((v >> 8) & 0xff);
  p[1] = static_cast<uint8_t>(v & 0xff);
}
void wbe32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>((v >> 24) & 0xff);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xff);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xff);
  p[3] = static_cast<uint8_t>(v & 0xff);
}

std::vector<uint8_t> build_ip6_frame(const uint8_t src[16], const uint8_t dst[16],
                                     uint8_t next_hdr, const uint8_t* payload, size_t len) {
  std::vector<uint8_t> frame(4 + 40 + len, 0);
  wbe32(frame.data(), 30);  // Darwin AF_INET6
  uint8_t* ip = frame.data() + 4;
  ip[0] = 0x60;
  wbe16(ip + 4, static_cast<uint16_t>(len));
  ip[6] = next_hdr;
  ip[7] = 64;
  memcpy(ip + 8, src, 16);
  memcpy(ip + 24, dst, 16);
  if (len) memcpy(ip + 40, payload, len);
  return frame;
}

bool recv_frame(int fd, std::vector<uint8_t>* out, int timeout_ms = 2000) {
  pollfd pfd{fd, POLLIN, 0};
  int pr = poll(&pfd, 1, timeout_ms);
  if (pr <= 0 || !(pfd.revents & POLLIN)) return false;
  out->resize(65540);
  ssize_t n = recv(fd, out->data(), out->size(), 0);
  if (n <= 0) return false;
  out->resize(static_cast<size_t>(n));
  return true;
}

int connect_bridge(const char* path, int type, const idroid::utun::BridgeReq& req, bool nonblock) {
  int fd = socket(AF_UNIX, type | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0), 0);
  if (fd < 0) return -1;
  sockaddr_un un{};
  un.sun_family = AF_UNIX;
  memcpy(un.sun_path, path, strlen(path) + 1);
  socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + strlen(path) + 1);
  if (connect(fd, reinterpret_cast<sockaddr*>(&un), len) < 0) {
    close(fd);
    return -1;
  }
  if (send(fd, &req, sizeof req, MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof req)) {
    close(fd);
    return -1;
  }
  return fd;
}

std::vector<uint8_t> build_tcp_seg(const uint8_t src_ip[16], uint16_t src_port,
                                   const uint8_t dst_ip[16], uint16_t dst_port,
                                   uint32_t seq, uint32_t ack, uint8_t flags, uint16_t win,
                                   const uint8_t* opts, size_t opts_len,
                                   const uint8_t* data, size_t data_len) {
  size_t hdr_len = 20 + opts_len;
  std::vector<uint8_t> seg(hdr_len + data_len, 0);
  wbe16(seg.data() + 0, src_port);
  wbe16(seg.data() + 2, dst_port);
  wbe32(seg.data() + 4, seq);
  wbe32(seg.data() + 8, ack);
  seg[12] = static_cast<uint8_t>((hdr_len / 4) << 4);
  seg[13] = flags;
  wbe16(seg.data() + 14, win);
  if (opts_len) memcpy(seg.data() + 20, opts, opts_len);
  if (data_len) memcpy(seg.data() + hdr_len, data, data_len);
  uint16_t csum = idroid::utun::ipv6_upper_checksum(src_ip, dst_ip, IPPROTO_TCP, seg.data(), seg.size());
  wbe16(seg.data() + 16, csum);
  return seg;
}

bool wait_file_gone(const char* path, int timeout_ms = 2000) {
  struct stat st{};
  for (int elapsed = 0; elapsed < timeout_ms; elapsed += 20) {
    if (stat(path, &st) != 0 && errno == ENOENT) return true;
    usleep(20000);
  }
  return false;
}

}  // namespace

int main() {
  using namespace idroid;

  char tmpdir[] = "/tmp/idroid-utuntest-XXXXXX";
  check(mkdtemp(tmpdir) != nullptr, "mkdtemp");

  utun::Table table{};
  utun::init(&table);

  int pair0[2] = {-1, -1};
  check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair0) == 0, "socketpair 0");
  uint32_t u0 = 0, idx0 = 0;
  check(utun::attach(pair0[0], pair0[1], 0, tmpdir, &u0, &idx0) == 0 && u0 == 0 && idx0 == 10,
        "attach allocates utun0 (ifindex 10)");

  int pair1[2] = {-1, -1};
  check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair1) == 0, "socketpair 1");
  uint32_t u1 = 0, idx1 = 0;
  check(utun::attach(pair1[0], pair1[1], 0, tmpdir, &u1, &idx1) == 0 && u1 == 1 && idx1 == 11,
        "attach allocates utun1 (ifindex 11)");

  int pair_dup[2] = {-1, -1};
  check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair_dup) == 0, "socketpair dup");
  check(utun::attach(pair_dup[0], pair_dup[1], 1, tmpdir, nullptr, nullptr) == -EBUSY,
        "duplicate explicit unit returns -EBUSY");
  close(pair_dup[0]);
  close(pair_dup[1]);
  check(utun::max_ifindex() == 11, "max_ifindex is 11");

  // IPv6 address & route matching.
  uint8_t local_ip[16]{}, peer_ip[16]{}, other_ip[16]{}, mask64[16]{}, mask128[16]{}, rnet[16]{};
  inet_pton(AF_INET6, "fd41:1234::2", local_ip);
  inet_pton(AF_INET6, "fd41:1234::1", peer_ip);
  inet_pton(AF_INET6, "fd99::1", other_ip);
  inet_pton(AF_INET6, "ffff:ffff:ffff:ffff::", mask64);
  memset(mask128, 0xff, 16);
  inet_pton(AF_INET6, "fd41:5678::", rnet);

  check(utun::add_addr6("utun0", local_ip, peer_ip, true, mask64), "add_addr6 utun0");
  utun::IfInfo info;
  uint8_t chosen[16]{};
  check(utun::match_ipv6(peer_ip, 0, &info, chosen) && info.ifindex == 10 &&
            memcmp(chosen, local_ip, 16) == 0,
        "match_ipv6 finds peer address on utun0");
  check(utun::is_local_ipv6(local_ip, &info) && info.ifindex == 10, "is_local_ipv6 matches");
  check(!utun::match_ipv6(other_ip, 0, &info, nullptr), "match_ipv6 ignores unrelated address");
  check(utun::match_ipv6(other_ip, 10, &info, chosen) && info.ifindex == 10 &&
            memcmp(chosen, local_ip, 16) == 0,
        "match_ipv6 matches explicit ifindex 10 with local_ip");
  uint16_t p1 = utun::alloc_ephemeral_port();
  uint16_t p2 = utun::alloc_ephemeral_port();
  check(p1 >= 49152 && p2 >= 49152 && p1 != p2, "alloc_ephemeral_port advances in [49152, 65535]");

  // Test shared virtual socket registration and lookup across dup'd fd sharing inode.
  {
    int sp[2] = {-1, -1};
    check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "vsock socketpair");
    int dup_fd = dup(sp[0]);
    check(dup_fd >= 0, "vsock dup");
    const uint16_t lport = htons(51234), pport = htons(61175);
    check(utun::register_virtual_sock(sp[0], 10, IPPROTO_TCP, local_ip, lport, 0, peer_ip, pport, 0),
          "register_virtual_sock");
    uint32_t out_if = 0, out_ls = 99, out_ps = 99;
    uint8_t out_proto = 0, out_lip[16]{}, out_pip[16]{};
    uint16_t out_lp = 0, out_pp = 0;
    check(utun::lookup_virtual_sock(dup_fd, &out_if, &out_proto, out_lip, &out_lp, &out_ls,
                                    out_pip, &out_pp, &out_ps) &&
              out_if == 10 && out_proto == IPPROTO_TCP && out_lp == lport && out_pp == pport &&
              out_ls == 0 && out_ps == 0 && memcmp(out_lip, local_ip, 16) == 0 &&
              memcmp(out_pip, peer_ip, 16) == 0,
          "lookup_virtual_sock matches dup fd inode");
    close(dup_fd);
    close(sp[0]);
    close(sp[1]);
  }

  check(utun::add_route6(11, rnet, mask64), "add_route6 utun1");
  uint8_t rtarget[16]{};
  inet_pton(AF_INET6, "fd41:5678::42", rtarget);
  check(utun::match_ipv6(rtarget, 0, &info, nullptr) && info.ifindex == 11,
        "match_ipv6 matches explicit route on utun1");
  check(utun::del_route6(11, rnet, mask64), "del_route6 utun1");
  check(!utun::match_ipv6(rtarget, 0, &info, nullptr), "deleted route no longer matches");

  utun::IfInfo info0;
  check(utun::find_by_name("utun0", &info0) && info0.directlink == 0 &&
            info0.max_pending_packets == 1,
        "find_by_name utun0 with initial directlink=0 and max_pending_packets=1");
  check(!utun::set_max_pending_packets(0, 0), "set_max_pending_packets rejects 0");
  check(utun::set_max_pending_packets(0, 64), "set_max_pending_packets accepts 64");
  check(utun::find_by_name("utun0", &info0) && info0.max_pending_packets == 64,
        "find_by_name utun0 sees max_pending_packets=64");
  check(utun::set_directlink("utun0", 1), "set_directlink utun0 to 1");
  check(utun::find_by_name("utun0", &info0) && info0.directlink == 1,
        "find_by_name utun0 sees directlink=1");
  const std::string tcp_path = info0.tcp_sock_path;
  const std::string udp_path = info0.udp_sock_path;

  // Test ICMPv6 Echo Request -> Echo Reply.
  {
    uint8_t icmp[12] = {128, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, 'p', 'i', 'n', 'g'};
    wbe16(icmp + 2, utun::ipv6_upper_checksum(peer_ip, local_ip, 58, icmp, sizeof icmp));
    auto req = build_ip6_frame(peer_ip, local_ip, 58, icmp, sizeof icmp);
    check(send(pair0[0], req.data(), req.size(), 0) == static_cast<ssize_t>(req.size()),
          "send ICMPv6 echo request");
    std::vector<uint8_t> reply;
    check(recv_frame(pair0[0], &reply) && reply.size() == req.size() &&
              rbe32(reply.data()) == 30 && reply[4 + 6] == 58 && reply[4 + 40] == 129 &&
              memcmp(reply.data() + 4 + 8, local_ip, 16) == 0 &&
              memcmp(reply.data() + 4 + 24, peer_ip, 16) == 0 &&
              utun::ipv6_upper_checksum(local_ip, peer_ip, 58, reply.data() + 44, sizeof icmp) == 0,
          "ICMPv6 echo reply valid with zero RFC 8200 checksum");
  }

  // Test TCP RST -> ECONNREFUSED on blocking connect.
  {
    utun::BridgeReq req{};
    req.magic = utun::kBridgeMagic;
    req.proto = IPPROTO_TCP;
    req.flags = 0;  // blocking status reply
    req.src_port = 50001;
    req.dst_port = 9999;
    memcpy(req.src_ip, local_ip, 16);
    memcpy(req.dst_ip, peer_ip, 16);
    int cfd = connect_bridge(tcp_path.c_str(), SOCK_STREAM, req, false);
    check(cfd >= 0, "TCP RST test bridge connect");
    std::vector<uint8_t> syn;
    check(recv_frame(pair0[0], &syn) && syn.size() >= 64 && syn[4 + 6] == IPPROTO_TCP &&
              (syn[4 + 40 + 13] & 0x02) != 0,
          "TCP RST test received SYN");
    uint32_t client_isn = rbe32(syn.data() + 4 + 40 + 4);
    auto rst = build_tcp_seg(peer_ip, 9999, local_ip, 50001, 0, client_isn + 1, 0x14 /*RST|ACK*/,
                             0, nullptr, 0, nullptr, 0);
    auto rst_frame = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, rst.data(), rst.size());
    check(send(pair0[0], rst_frame.data(), rst_frame.size(), 0) > 0, "send RST|ACK");
    int32_t status = 0;
    check(recv(cfd, &status, sizeof status, MSG_WAITALL) == sizeof status && status == ECONNREFUSED,
          "TCP RST yields ECONNREFUSED");
    close(cfd);
  }

  // Test TCP bidirectional 128 KiB + out-of-order reassembly + clean FIN EOF.
  {
    constexpr size_t kTotal = 128 * 1024;
    std::vector<uint8_t> tx_data(kTotal), rx_expected(kTotal);
    for (size_t i = 0; i < kTotal; ++i) {
      tx_data[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
      rx_expected[i] = static_cast<uint8_t>((i * 17 + 99) & 0xff);
    }

    utun::BridgeReq req{};
    req.magic = utun::kBridgeMagic;
    req.proto = IPPROTO_TCP;
    req.flags = 1;  // non-blocking (no status reply)
    req.src_port = 50002;
    req.dst_port = 58783;
    memcpy(req.src_ip, local_ip, 16);
    memcpy(req.dst_ip, peer_ip, 16);
    int cfd = connect_bridge(tcp_path.c_str(), SOCK_STREAM, req, true);
    check(cfd >= 0, "TCP stream bridge connect");

    std::vector<uint8_t> syn;
    check(recv_frame(pair0[0], &syn) && (syn[4 + 40 + 13] & 0x02) != 0, "TCP stream received SYN");
    const uint32_t client_isn = rbe32(syn.data() + 4 + 40 + 4);
    const uint32_t peer_isn = 0x10002000u;

    // Reply SYN-ACK with MSS=1220 and WScale=4.
    uint8_t sa_opts[8] = {2, 4, 0x04, 0xc4, 3, 3, 4, 1};
    auto synack = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_isn, client_isn + 1,
                                0x12 /*SYN|ACK*/, 4096, sa_opts, sizeof sa_opts, nullptr, 0);
    auto sa_frame = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, synack.data(), synack.size());
    check(send(pair0[0], sa_frame.data(), sa_frame.size(), 0) > 0, "send SYN-ACK");

    std::vector<uint8_t> ack_frame;
    check(recv_frame(pair0[0], &ack_frame) && (ack_frame[4 + 40 + 13] & 0x10) != 0 &&
              rbe32(ack_frame.data() + 4 + 40 + 8) == peer_isn + 1,
          "TCP handshake ACK received");

    // Verify 0-byte TCP keepalive probe (seq = rcv_nxt - 1) elicits an ACK.
    auto ka = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_isn, client_isn + 1,
                            0x10 /*ACK*/, 4096, nullptr, 0, nullptr, 0);
    auto ka_frame = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, ka.data(), ka.size());
    check(send(pair0[0], ka_frame.data(), ka_frame.size(), 0) > 0, "send TCP keepalive probe");
    std::vector<uint8_t> ka_ack;
    check(recv_frame(pair0[0], &ka_ack) && ka_ack.size() >= 64 && ka_ack[4 + 6] == IPPROTO_TCP &&
              (ka_ack[4 + 40 + 13] & 0x10) != 0 &&
              rbe32(ka_ack.data() + 4 + 40 + 4) == client_isn + 1 &&
              rbe32(ka_ack.data() + 4 + 40 + 8) == peer_isn + 1 &&
              utun::ipv6_upper_checksum(local_ip, peer_ip, IPPROTO_TCP, ka_ack.data() + 44,
                                        ka_ack.size() - 44) == 0,
          "TCP keepalive probe elicits valid ACK");

    // Pump 128 KiB client->peer while verifying checksums and ACKing, and peer->client with OOO!
    size_t c_written = 0;
    size_t peer_got_base = client_isn + 1;
    std::vector<uint8_t> peer_received;
    peer_received.reserve(kTotal);
    size_t p_sent = 0;
    bool sent_ooo = false;
    bool peer_sent_fin = false;
    bool client_saw_fin = false;
    bool client_closed_wr = false;
    std::vector<uint8_t> client_received;
    client_received.reserve(kTotal);
    uint32_t peer_seq_next = peer_isn + 1;
    bool tcp_csum_ok = true;
    bool fin_from_client = false;

    for (int iter = 0; iter < 4000 && (!fin_from_client || !client_saw_fin); ++iter) {
      // Client writes up to 8 KiB per loop.
      if (c_written < kTotal) {
        size_t chunk = std::min<size_t>(8192, kTotal - c_written);
        ssize_t w = send(cfd, tx_data.data() + c_written, chunk, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w > 0) c_written += static_cast<size_t>(w);
      } else if (!client_closed_wr) {
        shutdown(cfd, SHUT_WR);
        client_closed_wr = true;
      }

      // Peer sends up to 1200 B per loop, injecting one out-of-order pair once.
      if (p_sent < kTotal && !sent_ooo && kTotal - p_sent >= 2400) {
        auto seg2 = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_seq_next + 1200,
                                  static_cast<uint32_t>(peer_got_base + peer_received.size()),
                                  0x18, 4096, nullptr, 0, rx_expected.data() + p_sent + 1200, 1200);
        auto seg1 = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_seq_next,
                                  static_cast<uint32_t>(peer_got_base + peer_received.size()),
                                  0x18, 4096, nullptr, 0, rx_expected.data() + p_sent, 1200);
        auto f2 = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, seg2.data(), seg2.size());
        auto f1 = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, seg1.data(), seg1.size());
        send(pair0[0], f2.data(), f2.size(), 0);
        send(pair0[0], f1.data(), f1.size(), 0);
        peer_seq_next += 2400;
        p_sent += 2400;
        sent_ooo = true;
      } else if (p_sent < kTotal) {
        size_t chunk = std::min<size_t>(1200, kTotal - p_sent);
        auto seg = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_seq_next,
                                 static_cast<uint32_t>(peer_got_base + peer_received.size()),
                                 0x18, 4096, nullptr, 0, rx_expected.data() + p_sent, chunk);
        auto f = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, seg.data(), seg.size());
        send(pair0[0], f.data(), f.size(), 0);
        peer_seq_next += static_cast<uint32_t>(chunk);
        p_sent += chunk;
      } else if (!peer_sent_fin) {
        auto seg = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_seq_next,
                                 static_cast<uint32_t>(peer_got_base + peer_received.size()),
                                 0x11 /*FIN|ACK*/, 4096, nullptr, 0, nullptr, 0);
        auto f = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, seg.data(), seg.size());
        send(pair0[0], f.data(), f.size(), 0);
        peer_seq_next += 1;
        peer_sent_fin = true;
      }

      // Client reads available data.
      uint8_t rbuf[16384];
      ssize_t cr = recv(cfd, rbuf, sizeof rbuf, MSG_DONTWAIT);
      if (cr > 0) {
        client_received.insert(client_received.end(), rbuf, rbuf + cr);
      } else if (cr == 0) {
        client_saw_fin = true;
      }

      // Peer drains frames from utun0.
      std::vector<uint8_t> frm;
      while (recv_frame(pair0[0], &frm, 5)) {
        if (frm.size() < 64 || frm[4 + 6] != IPPROTO_TCP) continue;
        const uint8_t* seg = frm.data() + 44;
        size_t slen = frm.size() - 44;
        if (utun::ipv6_upper_checksum(local_ip, peer_ip, IPPROTO_TCP, seg, slen) != 0)
          tcp_csum_ok = false;
        size_t hlen = static_cast<size_t>((seg[12] >> 4) & 0xf) * 4;
        uint32_t sseq = rbe32(seg + 4);
        uint8_t sflags = seg[13];
        size_t dlen = slen - hlen;
        uint32_t expect = static_cast<uint32_t>(peer_got_base + peer_received.size());
        if (dlen > 0 && sseq == expect) {
          peer_received.insert(peer_received.end(), seg + hlen, seg + hlen + dlen);
        }
        bool got_fin_now = (sflags & 0x01) != 0 &&
                           sseq + static_cast<uint32_t>(dlen) ==
                               static_cast<uint32_t>(peer_got_base + peer_received.size());
        if (got_fin_now) fin_from_client = true;
        if (dlen > 0 || got_fin_now) {
          uint32_t ack_val = static_cast<uint32_t>(peer_got_base + peer_received.size()) +
                             (fin_from_client ? 1u : 0u);
          auto ackseg = build_tcp_seg(peer_ip, 58783, local_ip, 50002, peer_seq_next, ack_val,
                                      0x10, 4096, nullptr, 0, nullptr, 0);
          auto af = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, ackseg.data(), ackseg.size());
          send(pair0[0], af.data(), af.size(), 0);
        }
      }
    }

    check(tcp_csum_ok, "all outgoing TCP segments have valid RFC 8200 checksums");
    check(peer_received == tx_data, "TCP client->peer 128 KiB intact");
    check(client_received == rx_expected, "TCP peer->client 128 KiB (with OOO) intact");
    check(fin_from_client && client_saw_fin, "TCP bidirectional FIN/EOF complete");
    close(cfd);
  }

  // Test UDP bidirectional datagrams over utun0.
  {
    utun::BridgeReq req{};
    req.magic = utun::kBridgeMagic;
    req.proto = IPPROTO_UDP;
    req.src_port = 51000;
    req.dst_port = 5353;
    memcpy(req.src_ip, local_ip, 16);
    memcpy(req.dst_ip, peer_ip, 16);
    int ufd = connect_bridge(udp_path.c_str(), SOCK_SEQPACKET, req, false);
    check(ufd >= 0, "UDP bridge connect");

    const char* out_msg = "hello-utun-udp";
    check(send(ufd, out_msg, strlen(out_msg), 0) == static_cast<ssize_t>(strlen(out_msg)),
          "UDP send payload");
    std::vector<uint8_t> ufrm;
    check(recv_frame(pair0[0], &ufrm) && ufrm.size() == 4 + 40 + 8 + strlen(out_msg) &&
              ufrm[4 + 6] == IPPROTO_UDP &&
              utun::ipv6_upper_checksum(local_ip, peer_ip, IPPROTO_UDP, ufrm.data() + 44,
                                        ufrm.size() - 44) == 0 &&
              memcmp(ufrm.data() + 52, out_msg, strlen(out_msg)) == 0,
          "UDP outgoing IPv6 packet and checksum valid");

    const char* in_msg = "reply-utun-udp";
    size_t in_len = strlen(in_msg);
    std::vector<uint8_t> rudp(8 + in_len, 0);
    wbe16(rudp.data() + 0, 5353);
    wbe16(rudp.data() + 2, 51000);
    wbe16(rudp.data() + 4, static_cast<uint16_t>(rudp.size()));
    memcpy(rudp.data() + 8, in_msg, in_len);
    uint16_t csum = utun::ipv6_upper_checksum(peer_ip, local_ip, IPPROTO_UDP, rudp.data(), rudp.size());
    wbe16(rudp.data() + 6, csum ? csum : 0xffff);
    auto rfrm = build_ip6_frame(peer_ip, local_ip, IPPROTO_UDP, rudp.data(), rudp.size());
    check(send(pair0[0], rfrm.data(), rfrm.size(), 0) > 0, "UDP send reply frame");

    char got[64] = {};
    ssize_t rn = recv(ufd, got, sizeof got, 0);
    check(rn == static_cast<ssize_t>(in_len) && memcmp(got, in_msg, in_len) == 0,
          "UDP reply payload received intact");
    close(ufd);
  }

  // Test framed bound UDP (kBridgeUdpFramed) bidirectional datagrams with UdpFrameHdr.
  {
    utun::BridgeReq req{};
    req.magic = utun::kBridgeMagic;
    req.proto = IPPROTO_UDP;
    req.flags = utun::kBridgeUdpFramed;
    req.src_port = 52000;
    memcpy(req.src_ip, local_ip, 16);
    int ufd = connect_bridge(udp_path.c_str(), SOCK_SEQPACKET, req, false);
    check(ufd >= 0, "framed UDP bridge connect");

    // Remote -> guest delivers UdpFrameHdr + payload.
    const char* in_msg = "framed-in";
    size_t in_len = strlen(in_msg);
    std::vector<uint8_t> rudp(8 + in_len, 0);
    wbe16(rudp.data() + 0, 44444);
    wbe16(rudp.data() + 2, 52000);
    wbe16(rudp.data() + 4, static_cast<uint16_t>(rudp.size()));
    memcpy(rudp.data() + 8, in_msg, in_len);
    uint16_t csum = utun::ipv6_upper_checksum(peer_ip, local_ip, IPPROTO_UDP, rudp.data(), rudp.size());
    wbe16(rudp.data() + 6, csum ? csum : 0xffff);
    auto rfrm = build_ip6_frame(peer_ip, local_ip, IPPROTO_UDP, rudp.data(), rudp.size());
    check(send(pair0[0], rfrm.data(), rfrm.size(), 0) > 0, "framed UDP send incoming IPv6 packet");

    uint8_t fbuf[128] = {};
    ssize_t rn = recv(ufd, fbuf, sizeof fbuf, 0);
    utun::UdpFrameHdr in_hdr{};
    if (rn >= static_cast<ssize_t>(sizeof in_hdr)) memcpy(&in_hdr, fbuf, sizeof in_hdr);
    check(rn == static_cast<ssize_t>(sizeof in_hdr + in_len) &&
              memcmp(in_hdr.ip, peer_ip, 16) == 0 && ntohs(in_hdr.port_be) == 44444 &&
              memcmp(fbuf + sizeof in_hdr, in_msg, in_len) == 0,
          "framed UDP receive includes UdpFrameHdr and intact payload");

    // Guest -> remote with UdpFrameHdr emits valid IPv6 UDP packet to that destination.
    const char* out_msg = "framed-out";
    size_t out_len = strlen(out_msg);
    utun::UdpFrameHdr out_hdr{};
    memcpy(out_hdr.ip, peer_ip, 16);
    out_hdr.port_be = htons(55555);
    std::vector<uint8_t> opkt(sizeof out_hdr + out_len);
    memcpy(opkt.data(), &out_hdr, sizeof out_hdr);
    memcpy(opkt.data() + sizeof out_hdr, out_msg, out_len);
    check(send(ufd, opkt.data(), opkt.size(), 0) == static_cast<ssize_t>(opkt.size()),
          "framed UDP send with UdpFrameHdr");
    std::vector<uint8_t> ufrm;
    check(recv_frame(pair0[0], &ufrm) && ufrm.size() == 4 + 40 + 8 + out_len &&
              ufrm[4 + 6] == IPPROTO_UDP &&
              rbe16(ufrm.data() + 44) == 52000 && rbe16(ufrm.data() + 46) == 55555 &&
              utun::ipv6_upper_checksum(local_ip, peer_ip, IPPROTO_UDP, ufrm.data() + 44,
                                        ufrm.size() - 44) == 0 &&
              memcmp(ufrm.data() + 52, out_msg, out_len) == 0,
          "framed UDP outgoing IPv6 packet and checksum valid");
    close(ufd);
  }

  // Test virtual TCP listener (kBridgeTcpListen) SYN -> SYN-ACK -> ACK -> TcpAcceptHdr + data.
  {
    char lpath[108] = {};
    snprintf(lpath, sizeof lpath, "%s/utun-test-listen.sock", tmpdir);
    unlink(lpath);
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un lun{};
    lun.sun_family = AF_UNIX;
    memcpy(lun.sun_path, lpath, strlen(lpath) + 1);
    const socklen_t lun_len =
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + strlen(lpath) + 1);
    check(lfd >= 0 && bind(lfd, reinterpret_cast<sockaddr*>(&lun), lun_len) == 0 &&
              listen(lfd, 4) == 0,
          "virtual TCP listener Unix socket ready");

    int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un cun{};
    cun.sun_family = AF_UNIX;
    memcpy(cun.sun_path, tcp_path.c_str(), tcp_path.size() + 1);
    const socklen_t cun_len =
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + tcp_path.size() + 1);
    uint8_t init_buf[sizeof(utun::BridgeReq) + 108] = {};
    utun::BridgeReq req{};
    req.magic = utun::kBridgeMagic;
    req.proto = IPPROTO_TCP;
    req.flags = utun::kBridgeTcpListen;
    req.src_port = 53000;
    memcpy(req.src_ip, local_ip, 16);
    memcpy(init_buf, &req, sizeof req);
    memcpy(init_buf + sizeof req, lpath, strlen(lpath) + 1);
    check(cfd >= 0 && connect(cfd, reinterpret_cast<sockaddr*>(&cun), cun_len) == 0 &&
              send(cfd, init_buf, sizeof init_buf, 0) == static_cast<ssize_t>(sizeof init_buf),
          "virtual TCP listener registered");
    usleep(50000);

    const uint32_t peer_isn = 0x20003000u;
    uint8_t syn_opts[8] = {2, 4, 0x04, 0xc4, 3, 3, 4, 1};
    auto syn = build_tcp_seg(peer_ip, 60000, local_ip, 53000, peer_isn, 0,
                             0x02 /*SYN*/, 4096, syn_opts, sizeof syn_opts, nullptr, 0);
    auto syn_frm = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, syn.data(), syn.size());
    check(send(pair0[0], syn_frm.data(), syn_frm.size(), 0) > 0, "send incoming SYN");

    std::vector<uint8_t> synack;
    check(recv_frame(pair0[0], &synack) && synack.size() >= 64 && synack[4 + 6] == IPPROTO_TCP &&
              (synack[4 + 40 + 13] & 0x12) == 0x12 &&
              rbe32(synack.data() + 4 + 40 + 8) == peer_isn + 1,
          "virtual TCP listener replied SYN-ACK");
    const uint32_t srv_isn = rbe32(synack.data() + 4 + 40 + 4);
    auto ack = build_tcp_seg(peer_ip, 60000, local_ip, 53000, peer_isn + 1, srv_isn + 1,
                             0x10 /*ACK*/, 4096, nullptr, 0, nullptr, 0);
    auto ack_frm = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, ack.data(), ack.size());
    check(send(pair0[0], ack_frm.data(), ack_frm.size(), 0) > 0, "send handshake ACK");

    pollfd lp{lfd, POLLIN, 0};
    check(poll(&lp, 1, 2000) > 0, "virtual TCP listener accepted connection");
    int afd = accept(lfd, nullptr, nullptr);
    utun::TcpAcceptHdr ah{};
    check(afd >= 0 && recv(afd, &ah, sizeof ah, MSG_WAITALL) == static_cast<ssize_t>(sizeof ah) &&
              memcmp(ah.local_ip, local_ip, 16) == 0 && memcmp(ah.peer_ip, peer_ip, 16) == 0 &&
              ntohs(ah.local_port_be) == 53000 && ntohs(ah.peer_port_be) == 60000 &&
              ah.ifindex == 10,
          "accepted socket delivered valid TcpAcceptHdr");

    const char* p2s = "hello-listener";
    auto pdata = build_tcp_seg(peer_ip, 60000, local_ip, 53000, peer_isn + 1, srv_isn + 1,
                               0x18 /*PSH|ACK*/, 4096, nullptr, 0,
                               reinterpret_cast<const uint8_t*>(p2s), strlen(p2s));
    auto pfrm = build_ip6_frame(peer_ip, local_ip, IPPROTO_TCP, pdata.data(), pdata.size());
    check(send(pair0[0], pfrm.data(), pfrm.size(), 0) > 0, "send peer->listener data");
    char rbuf[64] = {};
    ssize_t got = recv(afd, rbuf, sizeof rbuf, 0);
    check(got == static_cast<ssize_t>(strlen(p2s)) && memcmp(rbuf, p2s, strlen(p2s)) == 0,
          "listener received peer payload");

    const char* s2p = "hello-peer";
    check(send(afd, s2p, strlen(s2p), 0) == static_cast<ssize_t>(strlen(s2p)),
          "listener sent reply payload");
    bool got_s2p = false;
    for (int i = 0; i < 10 && !got_s2p; ++i) {
      std::vector<uint8_t> frm;
      if (!recv_frame(pair0[0], &frm)) break;
      if (frm.size() > 4 + 40 + 20 && frm[4 + 6] == IPPROTO_TCP) {
        size_t hdr_len = static_cast<size_t>((frm[4 + 40 + 12] >> 4) & 0x0f) * 4;
        size_t pay_len = frm.size() - 4 - 40 - hdr_len;
        if (pay_len == strlen(s2p) && memcmp(frm.data() + 4 + 40 + hdr_len, s2p, pay_len) == 0)
          got_s2p = true;
      }
    }
    check(got_s2p, "peer received listener reply payload");
    close(afd);
    close(cfd);
    close(lfd);
    unlink(lpath);
  }

  // Test clean teardown when guest_fd closes.
  close(pair0[0]);
  check(wait_file_gone(tcp_path.c_str()), "utun0 TCP socket unlinked on close");
  check(wait_file_gone(udp_path.c_str()), "utun0 UDP socket unlinked on close");
  check(!utun::find_by_name("utun0", &info0), "utun0 slot marked inactive on close");

  close(pair1[0]);
  utun::IfInfo info1;
  (void)info1;
  for (int i = 0; i < 100 && utun::find_by_name("utun1", &info1); ++i) usleep(20000);
  check(!utun::find_by_name("utun1", &info1), "utun1 slot marked inactive on close");

  // Test bind_ctl_fd dynamic allocation, collision, double-bind, cross-fd flags, and consume.
  {
    int bpair1[2] = {-1, -1}, bpair2[2] = {-1, -1}, bpair3[2] = {-1, -1};
    check(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, bpair1) == 0 &&
              socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, bpair2) == 0 &&
              socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, bpair3) == 0,
          "bind test socketpairs");

    uint32_t sc1 = 0, sc2 = 0;
    check(utun::bind_ctl_fd(bpair1[0], 0, &sc1) == 0 && sc1 == 1,
          "bind_ctl_fd dynamic allocates sc_unit 1");
    check(utun::bind_ctl_fd(bpair2[0], 0, &sc2) == 0 && sc2 == 2,
          "bind_ctl_fd dynamic allocates sc_unit 2");
    check(utun::bind_ctl_fd(bpair3[0], 1, nullptr) == -EBUSY,
          "bind_ctl_fd explicit reserved unit returns -EBUSY");
    check(utun::bind_ctl_fd(bpair1[0], 0, nullptr) == -EINVAL,
          "bind_ctl_fd double bind returns -EINVAL");

    int dup1 = dup(bpair1[0]);
    check(dup1 >= 0, "dup bound ctl fd");
    uint32_t got_sc = 0, got_req = 99, got_flags = 0, got_mp = 0;
    check(utun::find_bound_by_fd(dup1, &got_sc, &got_req, &got_flags, &got_mp) && got_sc == 1 &&
              got_req == 0 && got_flags == 0 && got_mp == 1,
          "find_bound_by_fd matches dup fd");
    check(utun::set_bound_flags_by_fd(dup1, 0x3u), "set_bound_flags_by_fd via dup fd");
    check(!utun::set_bound_max_pending_by_fd(dup1, 0), "set_bound_max_pending_by_fd rejects 0");
    check(utun::set_bound_max_pending_by_fd(dup1, 32), "set_bound_max_pending_by_fd via dup fd");
    check(utun::consume_bound_by_fd(bpair1[0], &got_sc, &got_req, &got_flags, &got_mp) &&
              got_sc == 1 && got_req == 0 && got_flags == 0x3u && got_mp == 32,
          "consume_bound_by_fd returns persisted flags and max_pending");
    check(!utun::find_bound_by_fd(dup1), "consumed bound entry removed");

    int apair[2] = {-1, -1};
    check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, apair) == 0, "attach test pair");
    int adup = dup(apair[0]);
    check(adup >= 0, "dup attached guest fd");
    uint32_t au = 0, aidx = 0;
    check(utun::attach(apair[0], apair[1], got_sc, tmpdir, &au, &aidx, got_flags, got_mp) == 0 &&
              au == 0 && aidx == 10,
          "attach with consumed unit and initial flags");
    utun::IfInfo ainfo;
    check(utun::find_by_guest_fd(apair[0], &ainfo) && ainfo.unit == 0 && ainfo.utun_flags == 0x3u &&
              ainfo.max_pending_packets == 32,
          "find_by_guest_fd matches original fd, flags, and max_pending");
    check(utun::find_by_guest_fd(adup, &ainfo) && ainfo.unit == 0 && ainfo.utun_flags == 0x3u &&
              ainfo.max_pending_packets == 32,
          "find_by_guest_fd matches dup fd, flags, and max_pending");
    check(utun::set_ctl_flags(0, 0x5u), "set_ctl_flags updates active slot");
    check(utun::find_by_guest_fd(adup, &ainfo) && ainfo.utun_flags == 0x5u,
          "find_by_guest_fd sees updated ctl flags");

    uint32_t c_sc = 0;
    check(utun::consume_bound_by_fd(bpair2[0], &c_sc, nullptr, nullptr) && c_sc == 2,
          "cleanup bound entry 2");
    close(adup);
    close(apair[0]);
    for (int i = 0; i < 100 && utun::find_by_name("utun0", &ainfo); ++i) usleep(20000);
    check(!utun::find_by_name("utun0", &ainfo), "bound-attached utun0 inactive on close");

    close(bpair1[0]);
    close(bpair1[1]);
    close(bpair2[0]);
    close(bpair2[1]);
    close(bpair3[0]);
    close(bpair3[1]);
  }

  rmdir(tmpdir);

  if (g_failures) {
    fprintf(stderr, "utuntest: %d/%d failed\n", g_failures, g_checks);
    return 1;
  }
  printf("utuntest: all %d checks ok\n", g_checks);
  return 0;
}
