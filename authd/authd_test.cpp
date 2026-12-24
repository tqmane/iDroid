// SPDX-License-Identifier: GPL-3.0-or-later

#include "service.h"
#include "util.h"

#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

using namespace idroid::authd;

static int g_failures = 0;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  } else {
    printf("ok %s\n", what);
  }
}

int main() {
  // 1. Base64 & hex round-trip.
  const std::vector<uint8_t> sample = {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF, 0x42};
  std::string b64 = base64_encode(sample);
  std::vector<uint8_t> dec;
  check(base64_decode(b64, dec) && dec == sample, "base64 round-trip");
  std::string hx = hex_encode_lower(sample.data(), sample.size());
  check(hex_decode(hx, dec) && dec == sample, "hex round-trip");

  // 2. JSON parsing and escaping.
  JsonObject jo;
  check(parse_json_object(R"({"spim":"AQID","type":2,"dsid":"123456789012","ok":true})", jo),
        "json parse");
  int64_t tv = 0, dv = 0;
  check(jo.get_string("spim") == "AQID", "json string");
  check(jo.get_int("type", &tv) && tv == 2, "json int");
  check(jo.get_int("dsid", &dv) && dv == 123456789012LL, "json int from string");
  check(jo.get_bool("ok", false), "json bool");

  // 3. Query string & DSID validation.
  auto q = parse_query_string("/md/finish?dsid=987654321&session_id=7");
  uint64_t dsid = 0;
  uint32_t sid = 0;
  check(parse_positive_dsid(q["dsid"], &dsid) && dsid == 987654321ULL, "positive dsid");
  check(parse_u32_nonzero(q["session_id"], &sid) && sid == 7u, "session_id");
  check(!parse_positive_dsid("0", &dsid), "reject zero dsid");
  check(!parse_positive_dsid("18446744073709551615", &dsid), "reject UINT64_MAX dsid");
  check(!parse_positive_dsid("18446744073709551614", &dsid), "reject UINT64_MAX-1 dsid");

  // 4. XML plist helpers.
  const std::string xml =
      "<plist><dict><key>urls</key><dict>"
      "<key>midStartProvisioning</key><string>https://example.com/start</string>"
      "<key>midFinishProvisioning</key><string>https://example.com/finish</string>"
      "</dict><key>spim</key><data>AAEC</data></dict></plist>";
  std::map<std::string, std::string> urls;
  check(plist_extract_urls_map(xml, urls) &&
            urls["midStartProvisioning"] == "https://example.com/start" &&
            urls["midFinishProvisioning"] == "https://example.com/finish",
        "plist urls extract");
  std::string spim_val;
  bool is_data = false;
  check(plist_extract_string_or_data(xml, "spim", spim_val, &is_data) &&
            spim_val == "AAEC" && is_data,
        "plist data extract");

  // 5. apple-auth v0.1.5 Store V1 MD patch: dsid=0 throws invalid_argument, nonzero dsid fails on
  // SPIM validation (invalid_data), never unsupported.
  apple_auth::HardwareId hw{};
  std::vector<uint8_t> bad_spim(32, 0x11);
  bool threw_zero = false;
  try {
    apple_auth::ProvisioningSession ps(
        apple_auth::ByteView(bad_spim.data(), bad_spim.size()), hw, 1700000000u,
        static_cast<uint64_t>(0));
  } catch (const apple_auth::Error& e) {
    threw_zero = (e.code() == apple_auth::ErrorCode::invalid_argument);
  }
  check(threw_zero, "Store MD dsid=0 throws invalid_argument");

  bool threw_bad_spim = false;
  try {
    apple_auth::ProvisioningSession ps(
        apple_auth::ByteView(bad_spim.data(), bad_spim.size()), hw, 1700000000u,
        static_cast<uint64_t>(123456789ULL));
  } catch (const apple_auth::Error& e) {
    threw_bad_spim = (e.code() == apple_auth::ErrorCode::invalid_data);
  }
  check(threw_bad_spim, "Store MD arbitrary dsid reaches SPIM check");

  // 6. generate_kbsync returns non-empty packet.
  const std::vector<uint8_t> hw6 = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  auto kb = apple_auth::generate_kbsync(
      123456789ULL, apple_auth::ByteView(hw6.data(), hw6.size()));
  check(!kb.empty(), "generate_kbsync non-empty");

  // 7. AuthService HTTP routing (offline).
  char tmpl[] = "/tmp/idroidauthd-test-XXXXXX";
  char* dir = mkdtemp(tmpl);
  check(dir != nullptr, "mkdtemp state dir");
  if (dir) {
    AuthConfig cfg;
    cfg.state_dir = dir;
    cfg.device_class = "mac";
    cfg.offline = true;
    AuthService svc(cfg);
    std::string err;
    check(svc.init(&err), "AuthService init");

    auto h = svc.handle_request("GET", "/health", "");
    check(h.status == 200 && h.json.find("\"ok\":true") != std::string::npos &&
              h.json.find("\"corefp\":false") != std::string::npos,
          "GET /health");

    auto st = svc.handle_request("GET", "/store", "");
    check(st.status == 404, "GET /store unprovisioned -> 404");

    auto md = svc.handle_request("GET", "/md?dsid=123456789", "");
    check(md.status == 404, "GET /md unprovisioned -> 404");

    auto kb_r = svc.handle_request("POST", "/kbsync", R"({"account_id":123456789})");
    JsonObject kjo;
    check(kb_r.status == 200 && parse_json_object(kb_r.json, kjo) &&
              kjo.get_bool("ok", false) && !kjo.get_string("data").empty(),
          "POST /kbsync");

    auto er1 = svc.handle_request("POST", "/store/erase", "");
    auto er2 = svc.handle_request("DELETE", "/md?dsid=123456789", "");
    check(er1.status == 200 && er2.status == 200, "erase endpoints");

    // Clean up temporary directory.
    std::string cmd = std::string("rm -rf '") + dir + "'";
    if (system(cmd.c_str()) != 0) {}
  }

  if (g_failures) {
    fprintf(stderr, "authd_test: %d failed\n", g_failures);
    return 1;
  }
  printf("authd_test: all ok\n");
  return 0;
}
