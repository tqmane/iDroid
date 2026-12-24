// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace idroid::authd {

struct HttpResponse {
  int status = 0;
  std::map<std::string, std::string> headers;  // lower-cased header keys
  std::vector<uint8_t> body;
  std::string error;

  std::string header(const std::string& lower_key) const;
  std::string body_string() const {
    return std::string(reinterpret_cast<const char*>(body.data()), body.size());
  }
};

// Minimal HTTPS/1.1 client using Mbed TLS 3.6.2 (zero dependency on libcurl or system TLS).
// Loads root CAs from Android APEX conscrypt (/apex/com.android.conscrypt/cacerts) first,
// then /system/etc/security/cacerts, then standard Linux CA paths.
class TlsClient {
 public:
  TlsClient();
  ~TlsClient();
  TlsClient(const TlsClient&) = delete;
  TlsClient& operator=(const TlsClient&) = delete;

  bool init(std::string* err_out = nullptr, const std::string& extra_ca_path = {});
  bool ready() const { return ready_; }
  const std::string& ca_source() const { return ca_source_; }

  HttpResponse request(const std::string& method,
                       const std::string& url,
                       const std::map<std::string, std::string>& headers,
                       const uint8_t* body = nullptr,
                       size_t body_len = 0,
                       int timeout_ms = 15000);

  HttpResponse get(const std::string& url,
                   const std::map<std::string, std::string>& headers = {},
                   int timeout_ms = 15000) {
    return request("GET", url, headers, nullptr, 0, timeout_ms);
  }

  HttpResponse post(const std::string& url,
                    const std::map<std::string, std::string>& headers,
                    const std::string& body,
                    int timeout_ms = 15000) {
    return request("POST", url, headers,
                   reinterpret_cast<const uint8_t*>(body.data()), body.size(), timeout_ms);
  }

  HttpResponse post(const std::string& url,
                    const std::map<std::string, std::string>& headers,
                    const std::vector<uint8_t>& body,
                    int timeout_ms = 15000) {
    return request("POST", url, headers, body.data(), body.size(), timeout_ms);
  }

 private:
  struct Impl;
  Impl* impl_ = nullptr;
  bool ready_ = false;
  std::string ca_source_;
};

}  // namespace idroid::authd
