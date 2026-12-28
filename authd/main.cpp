// SPDX-License-Identifier: GPL-3.0-or-later

#include "service.h"
#include "util.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

namespace {

using namespace idroid::authd;

volatile sig_atomic_t g_stop = 0;
std::atomic<int> g_active_workers{0};
constexpr int kMaxWorkers = 16;
constexpr size_t kMaxHeaders = 8192;
constexpr size_t kMaxBody = 8 * 1024 * 1024;

void on_signal(int) { g_stop = 1; }

const char* http_reason(int status) {
  switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default: return "OK";
  }
}

bool send_all(int fd, const char* buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

void send_response(int fd, int status, const std::string& content_type, const std::string& body) {
  const char* ct = content_type.empty() ? "application/json" : content_type.c_str();
  char head[320];
  int hlen = snprintf(head, sizeof head,
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      status, http_reason(status), ct, body.size());
  if (hlen > 0) (void)send_all(fd, head, static_cast<size_t>(hlen));
  if (!body.empty()) (void)send_all(fd, body.data(), body.size());
}

void send_json(int fd, int status, const std::string& body) {
  send_response(fd, status, "application/json", body);
}

void handle_client(int cfd, AuthService* svc) {
  struct timeval tv {};
  tv.tv_sec = 30;
  tv.tv_usec = 0;
  setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

  std::string raw;
  raw.reserve(2048);
  char buf[4096];
  size_t hdr_end = std::string::npos;
  while (hdr_end == std::string::npos && raw.size() < kMaxHeaders) {
    ssize_t n = recv(cfd, buf, sizeof buf, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(cfd);
      return;
    }
    raw.append(buf, static_cast<size_t>(n));
    size_t pos = raw.find("\r\n\r\n");
    if (pos != std::string::npos) hdr_end = pos + 4;
  }
  if (hdr_end == std::string::npos) {
    send_json(cfd, 400, "{\"ok\":false,\"error\":\"invalid_headers\"}");
    close(cfd);
    return;
  }

  std::string_view head(raw.data(), hdr_end - 4);
  size_t line_end = head.find("\r\n");
  std::string_view req_line =
      (line_end == std::string_view::npos) ? head : head.substr(0, line_end);
  size_t sp1 = req_line.find(' ');
  size_t sp2 = (sp1 == std::string_view::npos) ? std::string_view::npos : req_line.find(' ', sp1 + 1);
  if (sp1 == std::string_view::npos || sp2 == std::string_view::npos || sp2 <= sp1 + 1) {
    send_json(cfd, 400, "{\"ok\":false,\"error\":\"invalid_request_line\"}");
    close(cfd);
    return;
  }
  std::string method(req_line.substr(0, sp1));
  std::string target(req_line.substr(sp1 + 1, sp2 - sp1 - 1));

  size_t content_len = 0;
  if (line_end != std::string_view::npos) {
    size_t cur = line_end + 2;
    while (cur < head.size()) {
      size_t nl = head.find("\r\n", cur);
      std::string_view line =
          (nl == std::string_view::npos) ? head.substr(cur) : head.substr(cur, nl - cur);
      size_t col = line.find(':');
      if (col != std::string_view::npos) {
        std::string lk = ascii_lower(trim_ws(line.substr(0, col)));
        if (lk == "content-length") {
          std::string lv = trim_ws(line.substr(col + 1));
          char* endp = nullptr;
          errno = 0;
          unsigned long long v = strtoull(lv.c_str(), &endp, 10);
          if (errno != 0 || !endp || *endp != '\0' || v > kMaxBody) {
            send_json(cfd, 413, "{\"ok\":false,\"error\":\"payload_too_large\"}");
            close(cfd);
            return;
          }
          content_len = static_cast<size_t>(v);
        }
      }
      if (nl == std::string_view::npos) break;
      cur = nl + 2;
    }
  }

  std::string body;
  body.reserve(content_len);
  body.assign(raw.data() + hdr_end, raw.size() - hdr_end);
  char body_buf[16384];
  while (body.size() < content_len) {
    size_t want = content_len - body.size();
    if (want > sizeof body_buf) want = sizeof body_buf;
    ssize_t n = recv(cfd, body_buf, want, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    body.append(body_buf, static_cast<size_t>(n));
  }
  if (body.size() < content_len) {
    send_json(cfd, 400, "{\"ok\":false,\"error\":\"truncated_body\"}");
    close(cfd);
    return;
  }
  if (body.size() > content_len) body.resize(content_len);

  ApiResponse resp = svc->handle_request(method, target, body);
  send_response(cfd, resp.status, resp.content_type, resp.json);
  close(cfd);
}

}  // namespace

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);
  signal(SIGTERM, on_signal);
  signal(SIGINT, on_signal);
  setvbuf(stderr, nullptr, _IOLBF, 0);

  int port = 6969;
  AuthConfig cfg;
  for (int i = 1; i < argc; ++i) {
    std::string_view arg = argv[i];
    if (arg == "--port" && i + 1 < argc) {
      port = atoi(argv[++i]);
    } else if (arg == "--state-dir" && i + 1 < argc) {
      cfg.state_dir = argv[++i];
    } else if (arg == "--serial" && i + 1 < argc) {
      cfg.serial = argv[++i];
    } else if (arg == "--corefp-dir" && i + 1 < argc) {
      cfg.corefp_dir = argv[++i];
    } else if (arg == "--extra-ca" && i + 1 < argc) {
      cfg.extra_ca_path = argv[++i];
    } else if (arg == "--fairplay-dir" && i + 1 < argc) {
      cfg.fairplay_dir = argv[++i];
    } else if (arg == "--scinfo-dir" && i + 1 < argc) {
      cfg.scinfo_dir = argv[++i];
    } else if (arg == "--device-class" && i + 1 < argc) {
      cfg.device_class = argv[++i];
    } else {
      fprintf(stderr, "idroidauthd: unknown option '%s'\n", argv[i]);
      return 2;
    }
  }
  if (cfg.state_dir.empty() || port <= 0 || port > 65535) {
    fprintf(stderr, "usage: idroidauthd --state-dir DIR [--port 6969] [--serial S] "
                    "[--corefp-dir DIR] [--extra-ca PATH] [--fairplay-dir DIR] "
                    "[--scinfo-dir DIR] [--device-class mac|ios]\n");
    return 2;
  }

  AuthService svc(cfg);
  std::string err;
  if (!svc.init(&err)) {
    fprintf(stderr, "[idroidauthd] init failed: %s\n", err.c_str());
    return 1;
  }

  int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0) {
    fprintf(stderr, "[idroidauthd] socket failed: %s\n", strerror(errno));
    return 1;
  }
  int one = 1;
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0) {
    fprintf(stderr, "[idroidauthd] bind 127.0.0.1:%d failed: %s\n", port, strerror(errno));
    close(lfd);
    return 1;
  }
  if (listen(lfd, 32) != 0) {
    fprintf(stderr, "[idroidauthd] listen failed: %s\n", strerror(errno));
    close(lfd);
    return 1;
  }
  fprintf(stderr, "[idroidauthd] listening on 127.0.0.1:%d (state=%s)\n", port,
          cfg.state_dir.c_str());

  while (!g_stop) {
    struct pollfd pfd {};
    pfd.fd = lfd;
    pfd.events = POLLIN;
    int pr = poll(&pfd, 1, -1);  // zero idle wakeups
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (!(pfd.revents & POLLIN)) continue;
    int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      continue;
    }
    if (g_active_workers.load() >= kMaxWorkers) {
      send_json(cfd, 503, "{\"ok\":false,\"error\":\"busy\"}");
      close(cfd);
      continue;
    }
    g_active_workers.fetch_add(1);
    std::thread([cfd, &svc]() {
      handle_client(cfd, &svc);
      g_active_workers.fetch_sub(1);
    }).detach();
  }

  close(lfd);
  fprintf(stderr, "[idroidauthd] stopped cleanly\n");
  return 0;
}
