// SPDX-License-Identifier: GPL-3.0-or-later

#include "tls_client.h"
#include "util.h"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

namespace idroid::authd {

struct TlsClient::Impl {
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr_drbg;
  mbedtls_x509_crt cacert;
  mbedtls_ssl_config conf;
  bool initialized = false;

  Impl() {
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    mbedtls_x509_crt_init(&cacert);
    mbedtls_ssl_config_init(&conf);
  }

  ~Impl() {
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
  }
};

std::string HttpResponse::header(const std::string& lower_key) const {
  auto it = headers.find(lower_key);
  return it != headers.end() ? it->second : std::string{};
}

static std::string mbedtls_err_str(int rc) {
  char buf[128] = {};
  mbedtls_strerror(rc, buf, sizeof buf);
  return std::string(buf) + " (" + std::to_string(rc) + ")";
}

static int load_ca_dir(mbedtls_x509_crt* crt, const char* dir_path) {
  DIR* d = opendir(dir_path);
  if (!d) return 0;
  int loaded = 0;
  struct dirent* ent;
  while ((ent = readdir(d)) != nullptr) {
    if (ent->d_name[0] == '.') continue;
    std::string full = std::string(dir_path) + "/" + ent->d_name;
    struct stat st {};
    if (stat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
    // Android hashed CA files are PEM certs (some may carry trailing OpenSSL metadata text).
    std::vector<uint8_t> raw;
    if (!read_file_bytes(full, raw, 256 * 1024) || raw.empty()) continue;
    raw.push_back(0);
    // Parse PEM block if present; skip files containing non-X.509 noise cleanly.
    const char* p = reinterpret_cast<const char*>(raw.data());
    const char* begin = strstr(p, "-----BEGIN CERTIFICATE-----");
    if (!begin) {
      if (mbedtls_x509_crt_parse_der(crt, raw.data(), raw.size() - 1) == 0) ++loaded;
      continue;
    }
    const char* end = strstr(begin, "-----END CERTIFICATE-----");
    while (begin && end) {
      const char* block_end = end + strlen("-----END CERTIFICATE-----");
      size_t blen = static_cast<size_t>(block_end - begin);
      std::vector<uint8_t> pem(begin, block_end);
      pem.push_back(0);
      if (mbedtls_x509_crt_parse(crt, pem.data(), pem.size()) == 0) ++loaded;
      begin = strstr(block_end, "-----BEGIN CERTIFICATE-----");
      end = begin ? strstr(begin, "-----END CERTIFICATE-----") : nullptr;
      (void)blen;
    }
  }
  closedir(d);
  return loaded;
}

TlsClient::TlsClient() : impl_(new Impl()) {}
TlsClient::~TlsClient() { delete impl_; }

bool TlsClient::init(std::string* err_out, const std::string& extra_ca_path) {
  static constexpr const char* kPers = "idroidauthd-tls";
  int rc = mbedtls_ctr_drbg_seed(&impl_->ctr_drbg, mbedtls_entropy_func, &impl_->entropy,
                                 reinterpret_cast<const unsigned char*>(kPers), strlen(kPers));
  if (rc != 0) {
    if (err_out) *err_out = "ctr_drbg_seed: " + mbedtls_err_str(rc);
    return false;
  }

  int certs_loaded = 0;
  for (const char* dir : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) {
    int n = load_ca_dir(&impl_->cacert, dir);
    if (n > 0) {
      certs_loaded = n;
      ca_source_ = std::string(dir) + " (" + std::to_string(n) + ")";
      break;
    }
  }
  if (certs_loaded == 0) {
    for (const char* bundle : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                               "/etc/ssl/cert.pem"}) {
      if (mbedtls_x509_crt_parse_file(&impl_->cacert, bundle) == 0) {
        certs_loaded = 1;
        ca_source_ = bundle;
        break;
      }
    }
  }
  if (certs_loaded == 0) {
    int n = load_ca_dir(&impl_->cacert, "/etc/ssl/certs");
    if (n > 0) {
      certs_loaded = n;
      ca_source_ = "/etc/ssl/certs (" + std::to_string(n) + ")";
    }
  }
  if (!extra_ca_path.empty()) {
    struct stat est {};
    if (stat(extra_ca_path.c_str(), &est) == 0) {
      int extra_n = 0;
      if (S_ISDIR(est.st_mode)) {
        extra_n = load_ca_dir(&impl_->cacert, extra_ca_path.c_str());
      } else if (S_ISREG(est.st_mode)) {
        if (mbedtls_x509_crt_parse_file(&impl_->cacert, extra_ca_path.c_str()) == 0) extra_n = 1;
      }
      if (extra_n > 0) {
        certs_loaded += extra_n;
        ca_source_ += (ca_source_.empty() ? "" : " + ") + extra_ca_path + " (" +
                      std::to_string(extra_n) + ")";
      }
    }
  }
  if (certs_loaded == 0) {
    if (err_out) *err_out = "no CA certificates found";
    return false;
  }

  rc = mbedtls_ssl_config_defaults(&impl_->conf, MBEDTLS_SSL_IS_CLIENT,
                                   MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
  if (rc != 0) {
    if (err_out) *err_out = "ssl_config_defaults: " + mbedtls_err_str(rc);
    return false;
  }
  mbedtls_ssl_conf_authmode(&impl_->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  mbedtls_ssl_conf_ca_chain(&impl_->conf, &impl_->cacert, nullptr);
  mbedtls_ssl_conf_rng(&impl_->conf, mbedtls_ctr_drbg_random, &impl_->ctr_drbg);

  impl_->initialized = true;
  ready_ = true;
  return true;
}

struct ParsedUrl {
  bool https = true;
  std::string host;
  std::string port;
  std::string target;  // path + optional ?query
};

static bool parse_url(const std::string& url, ParsedUrl& out) {
  out = ParsedUrl{};
  std::string_view v = url;
  if (v.substr(0, 8) == "https://") {
    out.https = true;
    out.port = "443";
    v.remove_prefix(8);
  } else if (v.substr(0, 7) == "http://") {
    out.https = false;
    out.port = "80";
    v.remove_prefix(7);
  } else {
    return false;
  }
  size_t slash = v.find('/');
  std::string_view auth = (slash == std::string_view::npos) ? v : v.substr(0, slash);
  out.target = (slash == std::string_view::npos) ? "/" : std::string(v.substr(slash));
  if (auth.empty()) return false;
  if (auth.front() == '[') {
    size_t rb = auth.find(']');
    if (rb == std::string_view::npos) return false;
    out.host = std::string(auth.substr(1, rb - 1));
    if (rb + 1 < auth.size() && auth[rb + 1] == ':') out.port = std::string(auth.substr(rb + 2));
  } else {
    size_t col = auth.rfind(':');
    if (col != std::string_view::npos) {
      out.host = std::string(auth.substr(0, col));
      out.port = std::string(auth.substr(col + 1));
    } else {
      out.host = std::string(auth);
    }
  }
  return !out.host.empty() && !out.port.empty();
}

static int connect_with_timeout(const std::string& host, const std::string& port, int timeout_ms) {
  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return -1;

  int connected = -1;
  int per_ip_ms = timeout_ms > 4000 ? 4000 : timeout_ms;
  // Prefer IPv4 first to avoid broken IPv6 routes on mobile carriers.
  for (int pass = 0; pass < 2 && connected < 0; ++pass) {
    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
      if (pass == 0 && ai->ai_family != AF_INET) continue;
      if (pass == 1 && ai->ai_family == AF_INET) continue;
      int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (fd < 0) continue;
      int fl = fcntl(fd, F_GETFL, 0);
      if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
      int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
      if (rc == 0 || (rc < 0 && errno == EINPROGRESS)) {
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int pr = poll(&pfd, 1, per_ip_ms);
        if (pr > 0) {
          int so_err = 0;
          socklen_t sl = sizeof so_err;
          if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 && so_err == 0) {
            if (fl >= 0) (void)fcntl(fd, F_SETFL, fl);
            struct timeval tv {};
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            connected = fd;
            break;
          }
        }
      }
      close(fd);
    }
  }
  freeaddrinfo(res);
  return connected;
}

static bool decode_chunked(const uint8_t* data, size_t len, std::vector<uint8_t>& out) {
  out.clear();
  size_t pos = 0;
  while (pos < len) {
    size_t eol = pos;
    while (eol + 1 < len && !(data[eol] == '\r' && data[eol + 1] == '\n')) ++eol;
    if (eol + 1 >= len) return false;
    std::string line(reinterpret_cast<const char*>(data + pos), eol - pos);
    size_t semi = line.find(';');
    if (semi != std::string::npos) line.resize(semi);
    line = trim_ws(line);
    if (line.empty()) return false;
    char* endp = nullptr;
    errno = 0;
    unsigned long chunk = strtoul(line.c_str(), &endp, 16);
    if (errno != 0 || !endp || *endp != '\0') return false;
    pos = eol + 2;
    if (chunk == 0) return true;
    if (chunk > len - pos) return false;
    out.insert(out.end(), data + pos, data + pos + chunk);
    pos += chunk;
    if (pos + 2 <= len && data[pos] == '\r' && data[pos + 1] == '\n') pos += 2;
  }
  return true;
}

static bool parse_http_response(const std::vector<uint8_t>& raw, HttpResponse& resp) {
  const char* p = reinterpret_cast<const char*>(raw.data());
  size_t total = raw.size();
  size_t hdr_end = 0;
  bool found = false;
  for (size_t i = 0; i + 3 < total; ++i) {
    if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') {
      hdr_end = i + 4;
      found = true;
      break;
    }
  }
  if (!found) {
    resp.error = "truncated HTTP response headers";
    return false;
  }
  std::string_view head(p, hdr_end - 4);
  size_t fl = head.find("\r\n");
  std::string_view status_line = (fl == std::string_view::npos) ? head : head.substr(0, fl);
  size_t sp = status_line.find(' ');
  if (sp == std::string_view::npos) {
    resp.error = "invalid HTTP status line";
    return false;
  }
  resp.status = atoi(std::string(status_line.substr(sp + 1)).c_str());

  if (fl != std::string_view::npos) {
    size_t cur = fl + 2;
    while (cur < head.size()) {
      size_t nl = head.find("\r\n", cur);
      std::string_view line =
          (nl == std::string_view::npos) ? head.substr(cur) : head.substr(cur, nl - cur);
      size_t col = line.find(':');
      if (col != std::string_view::npos) {
        std::string k = ascii_lower(trim_ws(line.substr(0, col)));
        std::string v = trim_ws(line.substr(col + 1));
        resp.headers[k] = v;
      }
      if (nl == std::string_view::npos) break;
      cur = nl + 2;
    }
  }

  const uint8_t* body_ptr = raw.data() + hdr_end;
  size_t body_len = total - hdr_end;
  std::string te = ascii_lower(resp.header("transfer-encoding"));
  if (te.find("chunked") != std::string::npos) {
    if (!decode_chunked(body_ptr, body_len, resp.body)) {
      resp.error = "invalid chunked encoding";
      return false;
    }
  } else {
    resp.body.assign(body_ptr, body_ptr + body_len);
  }
  return true;
}

HttpResponse TlsClient::request(const std::string& method,
                                const std::string& url,
                                const std::map<std::string, std::string>& headers,
                                const uint8_t* body,
                                size_t body_len,
                                int timeout_ms) {
  HttpResponse resp;
  if (!ready_) {
    resp.error = "TLS client not initialized";
    return resp;
  }
  std::string cur_url = url;
  std::string cur_method = method;
  const uint8_t* cur_body = body;
  size_t cur_body_len = body_len;

  for (int hop = 0; hop < 4; ++hop) {
    resp = HttpResponse{};
    ParsedUrl u;
    if (!parse_url(cur_url, u)) {
      resp.error = "invalid URL: " + cur_url;
      return resp;
    }
    int fd = connect_with_timeout(u.host, u.port, timeout_ms);
    if (fd < 0) {
      resp.error = "connect failed to " + u.host + ":" + u.port;
      return resp;
    }

    std::string req;
    req.reserve(512 + cur_body_len);
    req += cur_method + " " + u.target + " HTTP/1.1\r\n";
    req += "Host: " + u.host;
    if ((u.https && u.port != "443") || (!u.https && u.port != "80")) req += ":" + u.port;
    req += "\r\n";
    bool has_cl = false;
    bool has_conn = false;
    for (const auto& [k, v] : headers) {
      std::string lk = ascii_lower(k);
      if (lk == "host") continue;
      if (lk == "content-length") has_cl = true;
      if (lk == "connection") has_conn = true;
      req += k + ": " + v + "\r\n";
    }
    if (!has_cl && (cur_body_len > 0 || cur_method == "POST")) {
      req += "Content-Length: " + std::to_string(cur_body_len) + "\r\n";
    }
    if (!has_conn) req += "Connection: close\r\n";
    req += "\r\n";

    std::vector<uint8_t> raw;
    raw.reserve(4096);
    if (u.https) {
      mbedtls_ssl_context ssl;
      mbedtls_ssl_init(&ssl);
      mbedtls_net_context net;
      net.fd = fd;
      int rc = mbedtls_ssl_setup(&ssl, &impl_->conf);
      if (rc == 0) rc = mbedtls_ssl_set_hostname(&ssl, u.host.c_str());
      if (rc == 0) mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, nullptr);
      while (rc == 0 && (rc = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) break;
      }
      if (rc != 0) {
        resp.error = "TLS handshake failed: " + mbedtls_err_str(rc);
        mbedtls_ssl_free(&ssl);
        close(fd);
        return resp;
      }
      auto ssl_write_all = [&](const uint8_t* buf, size_t n) -> bool {
        size_t off = 0;
        while (off < n) {
          int w = mbedtls_ssl_write(&ssl, buf + off, n - off);
          if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
          if (w <= 0) return false;
          off += static_cast<size_t>(w);
        }
        return true;
      };
      bool wok = ssl_write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size());
      if (wok && cur_body_len > 0 && cur_body) wok = ssl_write_all(cur_body, cur_body_len);
      if (!wok) {
        resp.error = "TLS write failed";
        mbedtls_ssl_free(&ssl);
        close(fd);
        return resp;
      }
      uint8_t tmp[4096];
      constexpr size_t kMaxResp = 4 * 1024 * 1024;
      while (raw.size() < kMaxResp) {
        int r = mbedtls_ssl_read(&ssl, tmp, sizeof tmp);
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == 0) break;
        if (r < 0) break;
        raw.insert(raw.end(), tmp, tmp + r);
      }
      (void)mbedtls_ssl_close_notify(&ssl);
      mbedtls_ssl_free(&ssl);
      close(fd);
    } else {
      auto write_all = [&](const uint8_t* buf, size_t n) -> bool {
        size_t off = 0;
        while (off < n) {
          ssize_t w = write(fd, buf + off, n - off);
          if (w < 0 && errno == EINTR) continue;
          if (w <= 0) return false;
          off += static_cast<size_t>(w);
        }
        return true;
      };
      bool wok = write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size());
      if (wok && cur_body_len > 0 && cur_body) wok = write_all(cur_body, cur_body_len);
      if (!wok) {
        resp.error = "HTTP write failed";
        close(fd);
        return resp;
      }
      uint8_t tmp[4096];
      constexpr size_t kMaxResp = 4 * 1024 * 1024;
      while (raw.size() < kMaxResp) {
        ssize_t r = read(fd, tmp, sizeof tmp);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        raw.insert(raw.end(), tmp, tmp + r);
      }
      close(fd);
    }

    if (!parse_http_response(raw, resp)) return resp;
    if ((resp.status == 301 || resp.status == 302 || resp.status == 303 ||
         resp.status == 307 || resp.status == 308) &&
        !resp.header("location").empty()) {
      std::string loc = resp.header("location");
      if (loc.find("://") == std::string::npos) {
        if (!loc.empty() && loc.front() == '/')
          loc = (u.https ? "https://" : "http://") + u.host + loc;
        else
          break;
      }
      cur_url = loc;
      if (resp.status == 303) {
        cur_method = "GET";
        cur_body = nullptr;
        cur_body_len = 0;
      }
      continue;
    }
    return resp;
  }
  return resp;
}

}  // namespace idroid::authd
