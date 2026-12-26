// SPDX-License-Identifier: GPL-3.0-or-later

#include "util.h"

#include <mbedtls/sha256.h>

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace idroid::authd {

std::string ascii_lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
  }
  return out;
}

std::string trim_ws(std::string_view s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
  return std::string(s.substr(a, b - a));
}

std::string base64_encode(const uint8_t* data, size_t len) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTab[(v >> 18) & 0x3F]);
    out.push_back(kTab[(v >> 12) & 0x3F]);
    out.push_back((i + 1 < len) ? kTab[(v >> 6) & 0x3F] : '=');
    out.push_back((i + 2 < len) ? kTab[v & 0x3F] : '=');
  }
  return out;
}

static int b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
  if (c >= '0' && c <= '9') return 52 + (c - '0');
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

bool base64_decode(std::string_view in, std::vector<uint8_t>& out) {
  out.clear();
  std::string clean;
  clean.reserve(in.size());
  for (unsigned char c : in) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    clean.push_back(static_cast<char>(c));
  }
  if (clean.empty()) return true;
  if ((clean.size() % 4) != 0) return false;
  out.reserve((clean.size() / 4) * 3);
  for (size_t i = 0; i < clean.size(); i += 4) {
    int a = b64_val(static_cast<unsigned char>(clean[i]));
    int b = b64_val(static_cast<unsigned char>(clean[i + 1]));
    if (a < 0 || b < 0) return false;
    bool pad_c = (clean[i + 2] == '=');
    bool pad_d = (clean[i + 3] == '=');
    if (pad_c && !pad_d) return false;
    if ((pad_c || pad_d) && i + 4 != clean.size()) return false;
    int c = pad_c ? 0 : b64_val(static_cast<unsigned char>(clean[i + 2]));
    int d = pad_d ? 0 : b64_val(static_cast<unsigned char>(clean[i + 3]));
    if (c < 0 || d < 0) return false;
    uint32_t v = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) |
                 (static_cast<uint32_t>(c) << 6) | static_cast<uint32_t>(d);
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    if (!pad_c) out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    if (!pad_d) out.push_back(static_cast<uint8_t>(v & 0xFF));
  }
  return true;
}

static std::string hex_encode_impl(const uint8_t* data, size_t len, const char* digits) {
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(digits[(data[i] >> 4) & 0xF]);
    out.push_back(digits[data[i] & 0xF]);
  }
  return out;
}

std::string hex_encode_upper(const uint8_t* data, size_t len) {
  return hex_encode_impl(data, len, "0123456789ABCDEF");
}

std::string hex_encode_lower(const uint8_t* data, size_t len) {
  return hex_encode_impl(data, len, "0123456789abcdef");
}

static int hex_nibble(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

bool hex_decode(std::string_view in, std::vector<uint8_t>& out) {
  out.clear();
  std::string s = trim_ws(in);
  if ((s.size() % 2) != 0) return false;
  out.reserve(s.size() / 2);
  for (size_t i = 0; i < s.size(); i += 2) {
    int hi = hex_nibble(static_cast<unsigned char>(s[i]));
    int lo = hex_nibble(static_cast<unsigned char>(s[i + 1]));
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

bool sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]) {
  return mbedtls_sha256(data, len, out, 0) == 0;
}

bool random_bytes(uint8_t* out, size_t len) {
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  size_t off = 0;
  while (off < len) {
    ssize_t n = read(fd, out + off, len - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      return false;
    }
    off += static_cast<size_t>(n);
  }
  close(fd);
  return true;
}

std::string iso8601_utc_now() {
  time_t now = time(nullptr);
  struct tm utc {};
  gmtime_r(&now, &utc);
  char buf[32];
  strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &utc);
  return buf;
}

int64_t monotonic_ms() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

bool mkdir_p(const std::string& path, uint32_t mode) {
  if (path.empty()) return false;
  std::string cur;
  cur.reserve(path.size());
  for (size_t i = 0; i < path.size(); ++i) {
    cur.push_back(path[i]);
    if (path[i] == '/' && cur.size() > 1) {
      if (mkdir(cur.c_str(), static_cast<mode_t>(mode)) != 0 && errno != EEXIST) return false;
    }
  }
  if (mkdir(cur.c_str(), static_cast<mode_t>(mode)) != 0 && errno != EEXIST) return false;
  struct stat st {};
  return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out, size_t max_bytes) {
  out.clear();
  int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st {};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
      static_cast<size_t>(st.st_size) > max_bytes) {
    close(fd);
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out.size()) {
    ssize_t n = read(fd, out.data() + off, out.size() - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      out.clear();
      return false;
    }
    off += static_cast<size_t>(n);
  }
  close(fd);
  return true;
}

bool write_file_atomic(const std::string& path, const uint8_t* data, size_t len, uint32_t mode) {
  size_t slash = path.find_last_of('/');
  if (slash != std::string::npos && slash > 0) {
    if (!mkdir_p(path.substr(0, slash), 0700)) return false;
  }
  std::string tmp = path + ".tmp." + std::to_string(getpid());
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, static_cast<mode_t>(mode));
  if (fd < 0) return false;
  (void)fchmod(fd, static_cast<mode_t>(mode));
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, data + off, len - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      unlink(tmp.c_str());
      return false;
    }
    off += static_cast<size_t>(n);
  }
  (void)fsync(fd);
  if (close(fd) != 0) {
    unlink(tmp.c_str());
    return false;
  }
  if (rename(tmp.c_str(), path.c_str()) != 0) {
    unlink(tmp.c_str());
    return false;
  }
  return true;
}

std::string json_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 4);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

std::string JsonObject::get_string(const std::string& k, std::string_view def) const {
  auto it = strings.find(k);
  return it != strings.end() ? it->second : std::string(def);
}

bool JsonObject::get_int(const std::string& k, int64_t* out) const {
  auto it = ints.find(k);
  if (it != ints.end()) {
    if (out) *out = it->second;
    return true;
  }
  auto sit = strings.find(k);
  if (sit != strings.end() && !sit->second.empty()) {
    char* endp = nullptr;
    errno = 0;
    long long v = strtoll(sit->second.c_str(), &endp, 10);
    if (errno == 0 && endp && *endp == '\0') {
      if (out) *out = static_cast<int64_t>(v);
      return true;
    }
  }
  return false;
}

bool JsonObject::get_bool(const std::string& k, bool def) const {
  auto it = bools.find(k);
  return it != bools.end() ? it->second : def;
}

static void skip_json_ws(std::string_view s, size_t& i) {
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

static bool parse_json_str(std::string_view s, size_t& i, std::string& out) {
  out.clear();
  if (i >= s.size() || s[i] != '"') return false;
  ++i;
  while (i < s.size()) {
    unsigned char c = static_cast<unsigned char>(s[i++]);
    if (c == '"') return true;
    if (c == '\\') {
      if (i >= s.size()) return false;
      char e = s[i++];
      switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          if (i + 4 > s.size()) return false;
          uint32_t cp = 0;
          for (int k = 0; k < 4; ++k) {
            int nib = hex_nibble(static_cast<unsigned char>(s[i + k]));
            if (nib < 0) return false;
            cp = (cp << 4) | static_cast<uint32_t>(nib);
          }
          i += 4;
          if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
          } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
          } else {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
          }
          break;
        }
        default: return false;
      }
    } else if (c < 0x20) {
      return false;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return false;
}

static bool skip_json_value(std::string_view s, size_t& i, int depth) {
  if (depth > 8) return false;
  skip_json_ws(s, i);
  if (i >= s.size()) return false;
  if (s[i] == '"') {
    std::string dummy;
    return parse_json_str(s, i, dummy);
  }
  if (s[i] == '{') {
    ++i;
    skip_json_ws(s, i);
    if (i < s.size() && s[i] == '}') { ++i; return true; }
    while (i < s.size()) {
      std::string dummy;
      skip_json_ws(s, i);
      if (!parse_json_str(s, i, dummy)) return false;
      skip_json_ws(s, i);
      if (i >= s.size() || s[i] != ':') return false;
      ++i;
      if (!skip_json_value(s, i, depth + 1)) return false;
      skip_json_ws(s, i);
      if (i >= s.size()) return false;
      if (s[i] == '}') { ++i; return true; }
      if (s[i] != ',') return false;
      ++i;
    }
    return false;
  }
  if (s[i] == '[') {
    ++i;
    skip_json_ws(s, i);
    if (i < s.size() && s[i] == ']') { ++i; return true; }
    while (i < s.size()) {
      if (!skip_json_value(s, i, depth + 1)) return false;
      skip_json_ws(s, i);
      if (i >= s.size()) return false;
      if (s[i] == ']') { ++i; return true; }
      if (s[i] != ',') return false;
      ++i;
    }
    return false;
  }
  while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
         s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') {
    ++i;
  }
  return true;
}

bool parse_json_object(std::string_view body, JsonObject& out) {
  out = JsonObject{};
  size_t i = 0;
  skip_json_ws(body, i);
  if (i >= body.size() || body[i] != '{') return false;
  ++i;
  skip_json_ws(body, i);
  if (i < body.size() && body[i] == '}') return true;
  while (i < body.size()) {
    skip_json_ws(body, i);
    std::string key;
    if (!parse_json_str(body, i, key)) return false;
    skip_json_ws(body, i);
    if (i >= body.size() || body[i] != ':') return false;
    ++i;
    skip_json_ws(body, i);
    if (i >= body.size()) return false;
    if (body[i] == '"') {
      std::string val;
      if (!parse_json_str(body, i, val)) return false;
      out.strings[key] = std::move(val);
    } else if (body.substr(i, 4) == "true") {
      out.bools[key] = true;
      i += 4;
    } else if (body.substr(i, 5) == "false") {
      out.bools[key] = false;
      i += 5;
    } else if (body.substr(i, 4) == "null") {
      i += 4;
    } else if (body[i] == '-' || (body[i] >= '0' && body[i] <= '9')) {
      size_t start = i;
      while (i < body.size() && (body[i] == '-' || body[i] == '+' || body[i] == '.' ||
                                 body[i] == 'e' || body[i] == 'E' ||
                                 (body[i] >= '0' && body[i] <= '9'))) {
        ++i;
      }
      std::string num(body.substr(start, i - start));
      char* endp = nullptr;
      errno = 0;
      long long v = strtoll(num.c_str(), &endp, 10);
      if (errno == 0 && endp && *endp == '\0') out.ints[key] = static_cast<int64_t>(v);
      else out.strings[key] = num;
    } else if (body[i] == '{' || body[i] == '[') {
      if (!skip_json_value(body, i, 1)) return false;
    } else {
      return false;
    }
    skip_json_ws(body, i);
    if (i >= body.size()) return false;
    if (body[i] == '}') return true;
    if (body[i] != ',') return false;
    ++i;
  }
  return false;
}

std::string json_from_string_map(const std::map<std::string, std::string>& m) {
  std::string out = "{";
  bool first = true;
  for (const auto& [k, v] : m) {
    if (!first) out.push_back(',');
    first = false;
    out.push_back('"');
    out += json_escape(k);
    out += "\":\"";
    out += json_escape(v);
    out.push_back('"');
  }
  out.push_back('}');
  return out;
}

std::string url_path_only(std::string_view target) {
  size_t q = target.find('?');
  return std::string(q == std::string_view::npos ? target : target.substr(0, q));
}

static std::string url_decode(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int hi = hex_nibble(static_cast<unsigned char>(s[i + 1]));
      int lo = hex_nibble(static_cast<unsigned char>(s[i + 2]));
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    if (s[i] == '+') out.push_back(' ');
    else out.push_back(s[i]);
  }
  return out;
}

std::map<std::string, std::string> parse_query_string(std::string_view target) {
  std::map<std::string, std::string> res;
  size_t q = target.find('?');
  if (q == std::string_view::npos) return res;
  std::string_view qs = target.substr(q + 1);
  while (!qs.empty()) {
    size_t amp = qs.find('&');
    std::string_view pair = (amp == std::string_view::npos) ? qs : qs.substr(0, amp);
    if (!pair.empty()) {
      size_t eq = pair.find('=');
      if (eq == std::string_view::npos) res[url_decode(pair)] = "";
      else res[url_decode(pair.substr(0, eq))] = url_decode(pair.substr(eq + 1));
    }
    if (amp == std::string_view::npos) break;
    qs.remove_prefix(amp + 1);
  }
  return res;
}

bool parse_positive_dsid(std::string_view s, uint64_t* out) {
  if (out) *out = 0;
  if (s.empty() || s.size() > 20) return false;
  uint64_t val = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    uint64_t d = static_cast<uint64_t>(c - '0');
    if (val > (UINT64_MAX - d) / 10ULL) return false;
    val = val * 10ULL + d;
  }
  if (val == 0 || val == UINT64_MAX || val == UINT64_MAX - 1ULL) return false;
  if (out) *out = val;
  return true;
}

bool parse_u32_nonzero(std::string_view s, uint32_t* out) {
  if (out) *out = 0;
  if (s.empty() || s.size() > 10) return false;
  uint64_t val = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    val = val * 10ULL + static_cast<uint64_t>(c - '0');
    if (val > 0x7FFFFFFFULL) return false;
  }
  if (val == 0) return false;
  if (out) *out = static_cast<uint32_t>(val);
  return true;
}

std::string xml_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out.push_back(c); break;
    }
  }
  return out;
}

static std::string xml_unescape(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '&') {
      if (s.substr(i, 5) == "&amp;") { out.push_back('&'); i += 4; continue; }
      if (s.substr(i, 4) == "&lt;") { out.push_back('<'); i += 3; continue; }
      if (s.substr(i, 4) == "&gt;") { out.push_back('>'); i += 3; continue; }
      if (s.substr(i, 6) == "&quot;") { out.push_back('"'); i += 5; continue; }
      if (s.substr(i, 6) == "&apos;") { out.push_back('\''); i += 5; continue; }
    }
    out.push_back(s[i]);
  }
  return out;
}

bool plist_extract_string_or_data(std::string_view xml, std::string_view key,
                                  std::string& out_value, bool* is_data) {
  out_value.clear();
  if (is_data) *is_data = false;
  std::string needle = "<key>" + std::string(key) + "</key>";
  size_t pos = 0;
  while ((pos = xml.find(needle, pos)) != std::string_view::npos) {
    size_t cur = pos + needle.size();
    while (cur < xml.size() && (xml[cur] == ' ' || xml[cur] == '\t' || xml[cur] == '\r' || xml[cur] == '\n'))
      ++cur;
    for (const char* tag : {"string", "data", "integer"}) {
      std::string open = std::string("<") + tag + ">";
      std::string close = std::string("</") + tag + ">";
      if (xml.substr(cur, open.size()) == open) {
        size_t vs = cur + open.size();
        size_t ve = xml.find(close, vs);
        if (ve == std::string_view::npos) return false;
        out_value = xml_unescape(trim_ws(xml.substr(vs, ve - vs)));
        if (is_data) *is_data = (std::strcmp(tag, "data") == 0);
        return true;
      }
    }
    pos += needle.size();
  }
  return false;
}

bool plist_extract_urls_map(std::string_view xml, std::map<std::string, std::string>& out_urls) {
  out_urls.clear();
  size_t kpos = xml.find("<key>urls</key>");
  if (kpos == std::string_view::npos) return false;
  size_t dopen = xml.find("<dict>", kpos);
  if (dopen == std::string_view::npos) return false;
  size_t cur = dopen + 6;
  int depth = 1;
  size_t dclose = cur;
  while (dclose < xml.size() && depth > 0) {
    size_t next_o = xml.find("<dict>", dclose);
    size_t next_c = xml.find("</dict>", dclose);
    if (next_c == std::string_view::npos) return false;
    if (next_o != std::string_view::npos && next_o < next_c) {
      ++depth;
      dclose = next_o + 6;
    } else {
      --depth;
      if (depth == 0) {
        dclose = next_c;
        break;
      }
      dclose = next_c + 7;
    }
  }
  std::string_view body = xml.substr(cur, dclose - cur);
  size_t p = 0;
  while (p < body.size()) {
    size_t ko = body.find("<key>", p);
    if (ko == std::string_view::npos) break;
    size_t kc = body.find("</key>", ko + 5);
    if (kc == std::string_view::npos) break;
    std::string k = xml_unescape(trim_ws(body.substr(ko + 5, kc - (ko + 5))));
    size_t vp = kc + 6;
    while (vp < body.size() && (body[vp] == ' ' || body[vp] == '\t' || body[vp] == '\r' || body[vp] == '\n'))
      ++vp;
    if (body.substr(vp, 8) == "<string>") {
      size_t vs = vp + 8;
      size_t ve = body.find("</string>", vs);
      if (ve == std::string_view::npos) break;
      out_urls[k] = xml_unescape(trim_ws(body.substr(vs, ve - vs)));
      p = ve + 9;
    } else {
      p = vp;
    }
  }
  return !out_urls.empty();
}

}  // namespace idroid::authd
