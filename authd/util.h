// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace idroid::authd {

std::string ascii_lower(std::string_view s);
std::string trim_ws(std::string_view s);

std::string base64_encode(const uint8_t* data, size_t len);
inline std::string base64_encode(const std::vector<uint8_t>& v) {
  return base64_encode(v.data(), v.size());
}
bool base64_decode(std::string_view in, std::vector<uint8_t>& out);

std::string hex_encode_upper(const uint8_t* data, size_t len);
std::string hex_encode_lower(const uint8_t* data, size_t len);
bool hex_decode(std::string_view in, std::vector<uint8_t>& out);

bool sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]);
bool random_bytes(uint8_t* out, size_t len);
std::string iso8601_utc_now();
int64_t monotonic_ms();

bool mkdir_p(const std::string& path, uint32_t mode = 0700);
bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out, size_t max_bytes = 1024 * 1024);
bool write_file_atomic(const std::string& path, const uint8_t* data, size_t len, uint32_t mode = 0600);
inline bool write_file_atomic(const std::string& path, const std::string& s, uint32_t mode = 0600) {
  return write_file_atomic(path, reinterpret_cast<const uint8_t*>(s.data()), s.size(), mode);
}

std::string json_escape(std::string_view s);

// Flat JSON object representation for authd's HTTP API.
struct JsonObject {
  std::map<std::string, std::string> strings;
  std::map<std::string, int64_t> ints;
  std::map<std::string, bool> bools;

  bool has_string(const std::string& k) const { return strings.count(k) != 0; }
  std::string get_string(const std::string& k, std::string_view def = {}) const;
  bool get_int(const std::string& k, int64_t* out) const;
  bool get_bool(const std::string& k, bool def = false) const;
};

bool parse_json_object(std::string_view body, JsonObject& out);
std::string json_from_string_map(const std::map<std::string, std::string>& m);

// URL query parsing: extracts path (before '?') and decoded key=value pairs.
std::string url_path_only(std::string_view target);
std::map<std::string, std::string> parse_query_string(std::string_view target);
bool parse_positive_dsid(std::string_view s, uint64_t* out);
bool parse_u32_nonzero(std::string_view s, uint32_t* out);

// Minimal XML plist helpers for Apple GSA / Store / SAP responses.
std::string xml_escape(std::string_view s);
bool plist_extract_string_or_data(std::string_view xml, std::string_view key, std::string& out_value,
                                  bool* is_data = nullptr);
bool plist_extract_urls_map(std::string_view xml, std::map<std::string, std::string>& out_urls);

}  // namespace idroid::authd
