// SPDX-License-Identifier: GPL-3.0-or-later

#include "service.h"
#include "util.h"

#include <apple_auth/store_core.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sys/stat.h>
#include <unistd.h>

namespace idroid::authd {

static constexpr const char* kMacClientInfo =
    "<MacBookAir10,1> <macOS;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
static constexpr const char* kGsaUserAgent = "akd/1.0 CFNetwork/1568.200.51 Darwin/24.1.0";
static constexpr const char* kSapCertUrl =
    "https://init.itunes.apple.com/WebObjects/MZInit.woa/wa/signSapSetupCert";
static constexpr const char* kSapSetupUrl =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/signSapSetup";
static constexpr const char* kStoreUserAgent =
    "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6";
static constexpr const char* kStoreFinishUrl =
    "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish";
static constexpr const char* kDefaultRinfo = "17106176";
static constexpr int64_t kProvSlotTtlMs = 120000LL;
static constexpr size_t kMaxProvSlots = 16;
static constexpr int64_t kKbcSlotTtlMs = 600000LL;
static constexpr size_t kMaxKbcSlots = 32;
static constexpr size_t kMaxPendingKbsyncs = 32;
static constexpr size_t kPendingKbsyncRecSize = 8 + 6 + 52;  // dsid + hw6 + logical52

static void put_le32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static void put_le64(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}

static uint64_t get_le64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8);
  return v;
}

static void secure_zero_bytes(void* ptr, size_t len) {
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) p[i] = 0;
}

static std::string make_uuid_v4_upper(const uint8_t bytes[16]) {
  uint8_t b[16];
  memcpy(b, bytes, 16);
  b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
  b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
  char buf[40];
  snprintf(buf, sizeof buf,
           "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
  return buf;
}

static ApiResponse json_err(int status, std::string_view code, std::string_view msg = {}) {
  std::string body = "{\"ok\":false,\"error\":\"" + json_escape(code) + "\"";
  if (!msg.empty()) body += ",\"message\":\"" + json_escape(msg) + "\"";
  body += "}";
  return {status, std::move(body)};
}

AuthService::AuthService(AuthConfig cfg) : cfg_(std::move(cfg)) {}

bool AuthService::init(std::string* err_out) {
  if (cfg_.state_dir.empty()) {
    if (err_out) *err_out = "state-dir is required";
    return false;
  }
  if (!mkdir_p(cfg_.state_dir, 0700) ||
      !mkdir_p(cfg_.state_dir + "/gsa", 0700) ||
      !mkdir_p(cfg_.state_dir + "/store", 0700) ||
      !mkdir_p(cfg_.state_dir + "/md", 0700) ||
      !mkdir_p(cfg_.state_dir + "/scinfo", 0700)) {
    if (err_out) *err_out = "failed to create state-dir subdirectories";
    return false;
  }

  std::string tls_err;
  if (!tls_.init(&tls_err, cfg_.extra_ca_path)) {
    fprintf(stderr, "[idroidauthd] warning: TLS init failed: %s\n", tls_err.c_str());
  } else {
    fprintf(stderr, "[idroidauthd] TLS CA loaded from %s\n", tls_.ca_source().c_str());
  }

  {
    std::lock_guard<std::mutex> lock(mu_);
    ensure_identity_locked();
    load_profiles_locked();
    load_pending_kbsyncs_locked();
  }

  if (!cfg_.corefp_dir.empty()) {
    std::string fp_err;
    if (corefp_.init(cfg_.corefp_dir, android_id16_, hw_.data(), cfg_.state_dir + "/scinfo",
                     &fp_err)) {
      fprintf(stderr, "[idroidauthd] CoreFP loaded: %s\n", corefp_.info().c_str());
    } else {
      fprintf(stderr, "[idroidauthd] CoreFP unavailable (%s); using pure apple-auth\n",
              fp_err.c_str());
    }
  }
  return true;
}

void AuthService::ensure_identity_locked() {
  std::string hw_path = cfg_.state_dir + "/hardware.bin";
  std::vector<uint8_t> raw;
  if (read_file_bytes(hw_path, raw, 64) && raw.size() == hw_.size()) {
    memcpy(hw_.data(), raw.data(), hw_.size());
  } else {
    if (!random_bytes(hw_.data(), hw_.size())) {
      memset(hw_.data(), 0x42, hw_.size());
    }
    (void)write_file_atomic(hw_path, hw_.data(), hw_.size(), 0600);
  }

  hw6_.assign(hw_.data(), hw_.data() + 6);

  uint8_t digest[32] = {};
  (void)sha256_bytes(hw_.data(), hw_.size(), digest);
  if (device_id_.empty()) {
    std::vector<uint8_t> meta_raw;
    if (read_file_bytes(cfg_.state_dir + "/meta.json", meta_raw, 16384)) {
      JsonObject meta;
      std::string_view sv(reinterpret_cast<const char*>(meta_raw.data()), meta_raw.size());
      if (parse_json_object(sv, meta)) {
        device_id_ = meta.get_string("device_id");
        routing_info_ = meta.get_string("rinfo", kDefaultRinfo);
        store_rinfo_ = meta.get_string("store_rinfo", routing_info_);
        provisioned_client_info_ = meta.get_string("client_info");
      }
    }
  }
  if (device_id_.empty()) {
    device_id_ = make_uuid_v4_upper(digest);
    (void)save_meta_locked();
  }

  uint8_t lu[32] = {};
  (void)sha256_bytes(reinterpret_cast<const uint8_t*>(device_id_.data()), device_id_.size(), lu);
  local_user_hash_ = hex_encode_upper(lu, sizeof lu);
  android_id16_ = hex_encode_lower(lu, 8);
}

std::string AuthService::client_info() const {
  return kMacClientInfo;
}

bool AuthService::save_meta_locked() {
  std::map<std::string, std::string> m = {
      {"device_id", device_id_},
      {"rinfo", routing_info_},
      {"store_rinfo", store_rinfo_},
      {"client_info", provisioned_client_info_.empty() ? client_info() : provisioned_client_info_},
  };
  return write_file_atomic(cfg_.state_dir + "/meta.json", json_from_string_map(m), 0600);
}

void AuthService::load_profiles_locked() {
  std::vector<uint8_t> blob;
  if (read_file_bytes(gsa_prof_path(), blob, 65536) && !blob.empty()) {
    if (!cfg_.offline && provisioned_client_info_ != client_info()) {
      fprintf(stderr,
              "[idroidauthd] discarding stale GSA profile (client_info=%s != %s); will re-provision\n",
              provisioned_client_info_.empty() ? "(legacy)" : provisioned_client_info_.c_str(),
              client_info().c_str());
      unlink(gsa_prof_path().c_str());
      provisioned_client_info_.clear();
    } else {
      try {
        auto p = apple_auth::Profile::import_file(
            apple_auth::ByteView(blob.data(), blob.size()), hw_, "adi.pb");
        gsa_profile_ = std::make_unique<apple_auth::Profile>(std::move(p));
        fprintf(stderr, "[idroidauthd] loaded persisted GrandSlam profile (%zu B)\n", blob.size());
      } catch (const std::exception& e) {
        fprintf(stderr, "[idroidauthd] ignoring stale GSA profile: %s\n", e.what());
      }
    }
  }
  if (read_file_bytes(store_prof_path(), blob, 65536) && !blob.empty()) {
    try {
      auto p = apple_auth::Profile::import_file(
          apple_auth::ByteView(blob.data(), blob.size()), hw_, "adi.pb");
      store_profile_ = std::make_unique<apple_auth::Profile>(std::move(p));
      fprintf(stderr, "[idroidauthd] loaded persisted Store AMD profile (%zu B)\n", blob.size());
    } catch (const std::exception& e) {
      fprintf(stderr, "[idroidauthd] ignoring stale Store profile: %s\n", e.what());
    }
  }
}

void AuthService::sweep_expired_slots_locked(int64_t now_ms) {
  prov_slots_.erase(
      std::remove_if(prov_slots_.begin(), prov_slots_.end(),
                     [now_ms](const ProvSlot& s) {
                       return now_ms < s.created_ms || (now_ms - s.created_ms) >= kProvSlotTtlMs;
                     }),
      prov_slots_.end());
}

void AuthService::sweep_kbc_slots_locked(int64_t now_ms) {
  for (auto it = kbc_slots_.begin(); it != kbc_slots_.end();) {
    if (now_ms < it->second.last_used_ms || (now_ms - it->second.last_used_ms) >= kKbcSlotTtlMs) {
      if (it->second.use_corefp && it->second.corefp_sid != 0) {
        (void)corefp_.kbcrypt_destroy(it->second.corefp_sid);
      }
      it = kbc_slots_.erase(it);
    } else {
      ++it;
    }
  }
}

bool AuthService::provision_gsa_locked(bool force_reset, std::string* err_out) {
  if (force_reset) {
    gsa_profile_.reset();
    unlink(gsa_prof_path().c_str());
    gsa_backoff_until_ms_ = 0;
    gsa_backoff_delay_ms_ = 2000;
  }
  if (gsa_profile_) return true;

  int64_t now_ms = monotonic_ms();
  if (!force_reset && now_ms < gsa_backoff_until_ms_) {
    if (err_out) *err_out = "gsa provisioning backoff active";
    return false;
  }
  if (!tls_.ready()) {
    if (err_out) *err_out = "TLS client unavailable";
    return false;
  }

  auto fail = [&](const std::string& msg) {
    gsa_backoff_until_ms_ = monotonic_ms() + gsa_backoff_delay_ms_;
    gsa_backoff_delay_ms_ = std::min<int64_t>(gsa_backoff_delay_ms_ * 2, 30000);
    if (err_out) *err_out = msg;
    fprintf(stderr, "[idroidauthd] GSA provision failed: %s\n", msg.c_str());
    return false;
  };

  const std::string ci = client_info();
  std::map<std::string, std::string> hdrs = {
      {"User-Agent", kGsaUserAgent},
      {"Content-Type", "application/x-www-form-urlencoded"},
      {"X-Mme-Device-Id", device_id_},
      {"X-Apple-I-MD-LU", local_user_hash_},
      {"X-MMe-Client-Info", ci},
      {"X-Apple-Client-App-Name", "Setup"},
      {"X-Apple-I-Client-Time", iso8601_utc_now()},
      {"X-Apple-I-TimeZone", "UTC"},
      {"X-Apple-Locale", "en_US"},
  };

  HttpResponse lookup = tls_.get("https://gsa.apple.com/grandslam/GsService2/lookup", hdrs);
  if (lookup.status != 200 || lookup.body.empty()) {
    return fail("lookup HTTP " + std::to_string(lookup.status) + " " + lookup.error);
  }
  std::map<std::string, std::string> urls;
  (void)plist_extract_urls_map(lookup.body_string(), urls);
  std::string start_url = urls.count("midStartProvisioning")
                              ? urls["midStartProvisioning"]
                              : "https://gsa.apple.com/grandslam/GsService2/startProvisioning";
  std::string end_url = urls.count("midFinishProvisioning")
                            ? urls["midFinishProvisioning"]
                            : "https://gsa.apple.com/grandslam/GsService2/endProvisioning";

  hdrs["X-Apple-I-Client-Time"] = iso8601_utc_now();
  const std::string start_xml =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
      "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
      "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
  HttpResponse spim_resp = tls_.post(start_url, hdrs, start_xml);
  if (spim_resp.status != 200 || spim_resp.body.empty()) {
    std::string err = "midStartProvisioning HTTP " + std::to_string(spim_resp.status) + " " +
                      spim_resp.error;
    fprintf(stderr, "[idroidauthd] GSA start failed for %s: %s\n", ci.c_str(), err.c_str());
    return fail(err);
  }
  std::string spim_b64;
  if (!plist_extract_string_or_data(spim_resp.body_string(), "spim", spim_b64)) {
    fprintf(stderr, "[idroidauthd] GSA start missing spim for %s\n", ci.c_str());
    return fail("missing spim in start response");
  }
  std::vector<uint8_t> spim;
  if (!base64_decode(spim_b64, spim) || spim.empty()) {
    return fail("invalid spim base64");
  }

  try {
    apple_auth::ProvisioningSession ps(
        apple_auth::ByteView(spim.data(), spim.size()),
        hw_, static_cast<uint32_t>(time(nullptr)), apple_auth::ProfilePlatform::mac);
    std::string cpim_b64 = apple_auth::base64(ps.request());

    hdrs["X-Apple-I-Client-Time"] = iso8601_utc_now();
    std::string end_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict>"
        "<key>cpim</key><string>" +
        cpim_b64 + "</string></dict></dict></plist>";
    HttpResponse end_resp = tls_.post(end_url, hdrs, end_xml);
    if (end_resp.status != 200 || end_resp.body.empty()) {
      std::string err = "midFinishProvisioning HTTP " + std::to_string(end_resp.status) + " " +
                        end_resp.error;
      fprintf(stderr, "[idroidauthd] GSA finish failed for %s: %s\n", ci.c_str(), err.c_str());
      return fail(err);
    }
    std::string end_xml_str = end_resp.body_string();
    std::string ptm_b64, tk_b64, rinfo;
    if (!plist_extract_string_or_data(end_xml_str, "ptm", ptm_b64) ||
        !plist_extract_string_or_data(end_xml_str, "tk", tk_b64)) {
      fprintf(stderr, "[idroidauthd] GSA finish missing ptm/tk for %s\n", ci.c_str());
      return fail("missing ptm/tk in finish response");
    }
    (void)plist_extract_string_or_data(end_xml_str, "X-Apple-I-MD-RINFO", rinfo);
    if (rinfo.empty()) rinfo = end_resp.header("x-apple-i-md-rinfo");
    std::vector<uint8_t> ptm, tk;
    if (!base64_decode(ptm_b64, ptm) || !base64_decode(tk_b64, tk) ||
        ptm.empty() || tk.size() != 16) {
      return fail("invalid ptm/tk lengths");
    }

    apple_auth::Block tk_blk{};
    memcpy(tk_blk.data(), tk.data(), 16);
    auto prof = ps.finish(apple_auth::ByteView(ptm.data(), ptm.size()), tk_blk);
    auto blob = prof.export_file(hw_, "adi.pb");
    routing_info_ = rinfo.empty() ? kDefaultRinfo : rinfo;
    provisioned_client_info_ = ci;
    (void)save_meta_locked();
    (void)write_file_atomic(gsa_prof_path(), blob.data(), blob.size(), 0600);
    gsa_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
    gsa_backoff_until_ms_ = 0;
    gsa_backoff_delay_ms_ = 2000;
    fprintf(stderr, "[idroidauthd] GrandSlam provisioned OK (%zu B, rinfo=%s, ci=%s)\n",
            blob.size(), routing_info_.c_str(), ci.c_str());
    return true;
  } catch (const std::exception& e) {
    std::string err = std::string("exception: ") + e.what();
    fprintf(stderr, "[idroidauthd] GSA provision exception for %s: %s\n", ci.c_str(), err.c_str());
    return fail(err);
  }
}

bool AuthService::provision_store_locked(bool force_reset, std::string* err_out) {
  if (force_reset) {
    store_profile_.reset();
    unlink(store_prof_path().c_str());
    store_backoff_until_ms_ = 0;
    store_backoff_delay_ms_ = 2000;
  }
  if (store_profile_) return true;
  if (cfg_.offline) {
    if (err_out) *err_out = "offline mode";
    return false;
  }

  int64_t now_ms = monotonic_ms();
  if (!force_reset && now_ms < store_backoff_until_ms_) {
    if (err_out) *err_out = "store provisioning backoff active";
    return false;
  }
  if (!tls_.ready()) {
    if (err_out) *err_out = "TLS client unavailable";
    return false;
  }

  auto fail = [&](const std::string& msg) {
    store_backoff_until_ms_ = monotonic_ms() + store_backoff_delay_ms_;
    store_backoff_delay_ms_ = std::min<int64_t>(store_backoff_delay_ms_ * 2, 30000);
    if (err_out) *err_out = msg;
    fprintf(stderr, "[idroidauthd] Store AMD provision failed: %s\n", msg.c_str());
    return false;
  };

  std::map<std::string, std::string> hdrs = {
      {"User-Agent", kGsaUserAgent},
      {"Content-Type", "application/x-www-form-urlencoded"},
      {"X-Mme-Device-Id", device_id_},
      {"X-Apple-I-MD-LU", local_user_hash_},
      {"X-MMe-Client-Info", provisioned_client_info_.empty() ? client_info() : provisioned_client_info_},
      {"X-Apple-Client-App-Name", "Setup"},
      {"X-Apple-I-Client-Time", iso8601_utc_now()},
      {"X-Apple-I-TimeZone", "UTC"},
      {"X-Apple-Locale", "en_US"},
  };

  HttpResponse lookup = tls_.get("https://gsa.apple.com/grandslam/GsService2/lookup", hdrs);
  if (lookup.status != 200 || lookup.body.empty()) {
    return fail("store lookup HTTP " + std::to_string(lookup.status) + " " + lookup.error);
  }
  std::map<std::string, std::string> urls;
  (void)plist_extract_urls_map(lookup.body_string(), urls);
  std::string start_url = urls.count("midStartProvisioning")
                              ? urls["midStartProvisioning"]
                              : "https://gsa.apple.com/grandslam/GsService2/startProvisioning";

  hdrs["X-Apple-I-Client-Time"] = iso8601_utc_now();
  const std::string start_xml =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
      "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
      "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
  HttpResponse spim_resp = tls_.post(start_url, hdrs, start_xml);
  if (spim_resp.status != 200 || spim_resp.body.empty()) {
    return fail("store midStartProvisioning HTTP " + std::to_string(spim_resp.status) + " " +
                spim_resp.error);
  }
  std::string spim_b64;
  if (!plist_extract_string_or_data(spim_resp.body_string(), "spim", spim_b64)) {
    return fail("store missing spim in start response");
  }
  std::vector<uint8_t> spim;
  if (!base64_decode(spim_b64, spim) || spim.empty()) {
    return fail("store invalid spim base64");
  }

  try {
    apple_auth::ProvisioningSession ps(
        apple_auth::ByteView(spim.data(), spim.size()), hw_,
        static_cast<uint32_t>(time(nullptr)), apple_auth::ProfileKind::store);
    std::string cpim_b64 = apple_auth::base64(ps.request());
    std::string store_guid = hex_encode_upper(hw6_.data(), hw6_.size());

    std::map<std::string, std::string> store_hdrs = {
        {"User-Agent", kStoreUserAgent},
        {"Content-Type", "application/x-apple-plist"},
        {"Accept-Language", "en-US"},
    };
    std::string end_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>"
        "<key>clientData</key><string>" + cpim_b64 + "</string>"
        "<key>guid</key><string>" + store_guid + "</string>"
        "</dict></plist>";
    HttpResponse end_resp = tls_.post(kStoreFinishUrl, store_hdrs, end_xml);
    if (end_resp.status != 200 || end_resp.body.empty()) {
      return fail("store amd-finish HTTP " + std::to_string(end_resp.status) + " " +
                  end_resp.error);
    }
    std::string end_xml_str = end_resp.body_string();
    std::string si_b64, tk_b64, rinfo;
    if (!plist_extract_string_or_data(end_xml_str, "settingInfo", si_b64) ||
        !plist_extract_string_or_data(end_xml_str, "transportKey", tk_b64)) {
      return fail("store missing settingInfo/transportKey in finish response");
    }
    (void)plist_extract_string_or_data(end_xml_str, "X-Apple-I-MD-RINFO", rinfo);
    if (rinfo.empty()) rinfo = end_resp.header("x-apple-i-md-rinfo");
    if (rinfo.empty()) rinfo = end_resp.header("x-apple-amd-rinfo");
    std::vector<uint8_t> si, tk;
    if (!base64_decode(si_b64, si) || !base64_decode(tk_b64, tk) ||
        si.empty() || tk.size() != 16) {
      return fail("store invalid settingInfo/transportKey lengths");
    }

    apple_auth::Block tk_blk{};
    memcpy(tk_blk.data(), tk.data(), 16);
    auto prof = ps.finish(apple_auth::ByteView(si.data(), si.size()), tk_blk);
    auto blob = prof.export_file(hw_, "adi.pb");
    if (!rinfo.empty()) {
      store_rinfo_ = rinfo;
      (void)save_meta_locked();
    }
    (void)write_file_atomic(store_prof_path(), blob.data(), blob.size(), 0600);
    store_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
    store_backoff_until_ms_ = 0;
    store_backoff_delay_ms_ = 2000;
    fprintf(stderr, "[idroidauthd] Store AMD auto-provisioned OK (%zu B)\n", blob.size());
    return true;
  } catch (const std::exception& e) {
    return fail(std::string("store exception: ") + e.what());
  }
}

bool AuthService::ensure_sap_apple_auth_locked(std::string* err_out) {
  if (sap_session_ && sap_session_->ready()) return true;
  if (!tls_.ready()) {
    if (err_out) *err_out = "TLS unavailable";
    return false;
  }

  std::map<std::string, std::string> hdrs = {
      {"User-Agent", kStoreUserAgent},
      {"Accept", "*/*"},
  };
  HttpResponse cert_resp = tls_.get(kSapCertUrl, hdrs);
  if (cert_resp.status != 200 || cert_resp.body.empty()) {
    if (err_out) *err_out = "SAP cert HTTP " + std::to_string(cert_resp.status) + " " + cert_resp.error;
    return false;
  }
  std::string cert_b64;
  if (!plist_extract_string_or_data(cert_resp.body_string(), "sign-sap-setup-cert", cert_b64)) {
    if (err_out) *err_out = "SAP cert plist missing sign-sap-setup-cert";
    return false;
  }
  std::vector<uint8_t> cert;
  if (!base64_decode(cert_b64, cert) || cert.empty()) {
    if (err_out) *err_out = "SAP cert base64 invalid";
    return false;
  }

  try {
    auto sess = std::make_unique<apple_auth::SapSession>(
        apple_auth::ByteView(cert.data(), cert.size()), apple_auth::SapPlatform::macos);
    std::string req_b64 = apple_auth::base64(sess->request());
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict><key>sign-sap-setup-buffer</key><data>" +
        req_b64 + "</data></dict></plist>";
    std::map<std::string, std::string> phdrs = {
        {"User-Agent", kStoreUserAgent},
        {"Content-Type", "application/x-apple-plist"},
    };
    HttpResponse reply_resp = tls_.post(kSapSetupUrl, phdrs, xml);
    if (reply_resp.status != 200 || reply_resp.body.empty()) {
      if (err_out) *err_out = "SAP setup HTTP " + std::to_string(reply_resp.status) + " " + reply_resp.error;
      return false;
    }
    std::string reply_b64;
    if (!plist_extract_string_or_data(reply_resp.body_string(), "sign-sap-setup-buffer", reply_b64)) {
      if (err_out) *err_out = "SAP setup plist missing sign-sap-setup-buffer";
      return false;
    }
    std::vector<uint8_t> reply;
    if (!base64_decode(reply_b64, reply) || reply.empty()) {
      if (err_out) *err_out = "SAP setup reply base64 invalid";
      return false;
    }
    sess->finish(apple_auth::ByteView(reply.data(), reply.size()));
    sap_session_ = std::move(sess);
    fprintf(stderr, "[idroidauthd] apple-auth SAP 200 session established\n");
    return true;
  } catch (const std::exception& e) {
    sap_session_.reset();
    if (err_out) *err_out = std::string("apple-auth SAP exception: ") + e.what();
    return false;
  }
}

ApiResponse AuthService::handle_health() {
  std::lock_guard<std::mutex> lock(mu_);
  std::string body =
      std::string("{\"ok\":true,\"version\":\"1\"") +
      ",\"state_dir\":\"" + json_escape(cfg_.state_dir) + "\"" +
      ",\"device_class\":\"" + json_escape(cfg_.device_class) + "\"" +
      ",\"gsa_provisioned\":" + (gsa_profile_ ? "true" : "false") +
      ",\"store_provisioned\":" + (store_profile_ ? "true" : "false") +
      ",\"corefp\":" + (corefp_.available() ? "true" : "false") +
      ",\"corefp_prime\":" + (corefp_.has_prime() ? "true" : "false") +
      ",\"corefp_keybag\":" + (corefp_.has_keybag() ? "true" : "false") +
      ",\"corefp_kbcrypt\":" + (corefp_.has_kbcrypt() ? "true" : "false") +
      ",\"transport_kbcrypt\":true" +
      ",\"sap_ready\":" + ((sap_session_ && sap_session_->ready()) ? "true" : "false") +
      ",\"tls_ready\":" + (tls_.ready() ? "true" : "false") +
      "}";
  return {200, std::move(body)};
}

ApiResponse AuthService::handle_gsa_headers(bool force_reprovision) {
  std::lock_guard<std::mutex> lock(mu_);
  std::string err;
  if (!provision_gsa_locked(force_reprovision, &err) || !gsa_profile_) {
    return json_err(503, "provision_failed", err);
  }
  try {
    auto ctr = apple_auth::time_counter(static_cast<int64_t>(time(nullptr)));
    std::map<std::string, std::string> out = {
        {"X-Apple-I-MD", gsa_profile_->otp_header(ctr)},
        {"X-Apple-I-MD-M", gsa_profile_->machine_id_header()},
        {"X-Apple-I-MD-RINFO", routing_info_.empty() ? kDefaultRinfo : routing_info_},
        {"X-Apple-I-MD-LU", local_user_hash_},
        {"X-Mme-Device-Id", device_id_},
        {"X-MMe-Client-Info", provisioned_client_info_.empty() ? client_info() : provisioned_client_info_},
        {"X-Apple-I-Client-Time", iso8601_utc_now()},
        {"X-Apple-Locale", "en_US"},
        {"X-Apple-I-TimeZone", "UTC"},
    };
    if (!cfg_.serial.empty()) out["X-Apple-I-SRL-NO"] = cfg_.serial;
    return {200, json_from_string_map(out)};
  } catch (const std::exception& e) {
    return json_err(500, "otp_failed", e.what());
  }
}

ApiResponse AuthService::handle_store_headers() {
  std::lock_guard<std::mutex> lock(mu_);
  if (!store_profile_ && !cfg_.offline) {
    (void)provision_store_locked(false, nullptr);
  }
  if (!store_profile_) {
    return json_err(404, "not_provisioned");
  }
  try {
    auto ctr = apple_auth::time_counter(static_cast<int64_t>(time(nullptr)));
    std::map<std::string, std::string> out = {
        {"X-Apple-AMD", store_profile_->otp_header(ctr)},
        {"X-Apple-AMD-M", store_profile_->machine_id_header()},
        {"X-Apple-AMD-RINFO", store_rinfo_.empty() ? kDefaultRinfo : store_rinfo_},
        {"X-Apple-AMD-LU", local_user_hash_},
        {"X-Mme-Device-Id", device_id_},
        {"X-Apple-I-Client-Time", iso8601_utc_now()},
    };
    return {200, json_from_string_map(out)};
  } catch (const std::exception& e) {
    return json_err(500, "store_otp_failed", e.what());
  }
}

ApiResponse AuthService::handle_store_erase() {
  std::lock_guard<std::mutex> lock(mu_);
  store_profile_.reset();
  unlink(store_prof_path().c_str());
  store_backoff_until_ms_ = 0;
  store_backoff_delay_ms_ = 2000;
  prov_slots_.erase(
      std::remove_if(prov_slots_.begin(), prov_slots_.end(),
                     [](const ProvSlot& s) { return s.is_store_amd; }),
      prov_slots_.end());
  return {200, "{\"ok\":true,\"status\":\"erased\"}"};
}

ApiResponse AuthService::handle_md_headers(uint64_t dsid) {
  std::lock_guard<std::mutex> lock(mu_);
  auto it = md_profiles_.find(dsid);
  if (it == md_profiles_.end()) {
    std::vector<uint8_t> blob;
    if (read_file_bytes(md_prof_path(dsid), blob, 65536) && !blob.empty()) {
      try {
        auto p = apple_auth::Profile::import_file(
            apple_auth::ByteView(blob.data(), blob.size()), hw_, "adi.pb");
        it = md_profiles_.emplace(dsid, std::make_unique<apple_auth::Profile>(std::move(p))).first;
      } catch (const std::exception&) {
        unlink(md_prof_path(dsid).c_str());
      }
    }
  }
  if (it == md_profiles_.end() || !it->second) {
    return json_err(404, "not_provisioned");
  }
  try {
    auto ctr = apple_auth::time_counter(static_cast<int64_t>(time(nullptr)));
    std::string rinfo = md_rinfos_.count(dsid) ? md_rinfos_[dsid] : routing_info_;
    std::map<std::string, std::string> out = {
        {"X-Apple-MD", it->second->otp_header(ctr)},
        {"X-Apple-MD-M", it->second->machine_id_header()},
        {"X-Apple-MD-RINFO", rinfo.empty() ? kDefaultRinfo : rinfo},
        {"X-Apple-MD-LU", local_user_hash_},
    };
    return {200, json_from_string_map(out)};
  } catch (const std::exception& e) {
    return json_err(500, "md_otp_failed", e.what());
  }
}

ApiResponse AuthService::handle_md_erase(uint64_t dsid) {
  std::lock_guard<std::mutex> lock(mu_);
  md_profiles_.erase(dsid);
  md_rinfos_.erase(dsid);
  unlink(md_prof_path(dsid).c_str());
  prov_slots_.erase(
      std::remove_if(prov_slots_.begin(), prov_slots_.end(),
                     [dsid](const ProvSlot& s) { return !s.is_store_amd && s.dsid == dsid; }),
      prov_slots_.end());
  return {200, "{\"ok\":true,\"status\":\"erased\"}"};
}

ApiResponse AuthService::handle_prov_start(uint64_t dsid, bool is_store_amd,
                                           const std::string& body) {
  JsonObject req;
  if (!parse_json_object(body, req)) return json_err(400, "invalid_json");
  std::string spim_b64 = req.get_string("spim");
  if (spim_b64.empty()) spim_b64 = req.get_string("data");
  std::vector<uint8_t> spim;
  if (spim_b64.empty() || !base64_decode(spim_b64, spim) || spim.empty()) {
    return json_err(400, "invalid_spim");
  }

  std::lock_guard<std::mutex> lock(mu_);
  int64_t now_ms = monotonic_ms();
  sweep_expired_slots_locked(now_ms);
  try {
    std::unique_ptr<apple_auth::ProvisioningSession> ps;
    if (is_store_amd) {
      ps = std::make_unique<apple_auth::ProvisioningSession>(
          apple_auth::ByteView(spim.data(), spim.size()), hw_,
          static_cast<uint32_t>(time(nullptr)), apple_auth::ProfileKind::store);
    } else {
      ps = std::make_unique<apple_auth::ProvisioningSession>(
          apple_auth::ByteView(spim.data(), spim.size()), hw_,
          static_cast<uint32_t>(time(nullptr)), dsid);
    }
    std::string cpim_b64 = apple_auth::base64(ps->request());
    if (prov_slots_.size() >= kMaxProvSlots) prov_slots_.erase(prov_slots_.begin());
    uint32_t sid = next_sid_++;
    if (next_sid_ == 0 || next_sid_ >= 0x7FFFFFFFu) next_sid_ = 1;
    prov_slots_.push_back({sid, dsid, now_ms, is_store_amd, std::move(ps)});

    std::string out = "{\"ok\":true,\"session_id\":" + std::to_string(sid) +
                      ",\"cpim\":\"" + cpim_b64 + "\"}";
    return {200, std::move(out)};
  } catch (const apple_auth::Error& e) {
    return json_err(400, "prov_start_failed", e.what());
  } catch (const std::exception& e) {
    return json_err(500, "prov_start_error", e.what());
  }
}

ApiResponse AuthService::handle_prov_finish(uint64_t dsid, bool is_store_amd, uint32_t sid_hint,
                                            const std::string& body) {
  JsonObject req;
  if (!parse_json_object(body, req)) return json_err(400, "invalid_json");
  uint32_t sid = sid_hint;
  if (sid == 0) {
    int64_t v = 0;
    if (req.get_int("session_id", &v) && v > 0 && v <= 0x7FFFFFFFLL) sid = static_cast<uint32_t>(v);
  }
  if (sid == 0) return json_err(400, "invalid_session");

  std::string ptm_b64 = req.get_string("ptm");
  if (ptm_b64.empty()) ptm_b64 = req.get_string("settingInfo");
  std::string tk_b64 = req.get_string("tk");
  if (tk_b64.empty()) tk_b64 = req.get_string("transportKey");
  std::string rinfo = req.get_string("rinfo");

  std::vector<uint8_t> ptm, tk;
  if (ptm_b64.empty() || tk_b64.empty() || !base64_decode(ptm_b64, ptm) ||
      !base64_decode(tk_b64, tk) || ptm.empty() || tk.size() != 16) {
    return json_err(400, "invalid_ptm_or_tk");
  }

  std::lock_guard<std::mutex> lock(mu_);
  sweep_expired_slots_locked(monotonic_ms());
  auto it = std::find_if(prov_slots_.begin(), prov_slots_.end(), [&](const ProvSlot& s) {
    return s.session_id == sid && s.is_store_amd == is_store_amd &&
           (is_store_amd || s.dsid == dsid);
  });
  if (it == prov_slots_.end() || !it->session) {
    return json_err(404, "session_not_found");
  }

  try {
    apple_auth::Block tk_blk{};
    memcpy(tk_blk.data(), tk.data(), 16);
    auto prof = it->session->finish(apple_auth::ByteView(ptm.data(), ptm.size()), tk_blk);
    auto blob = prof.export_file(hw_, "adi.pb");
    if (is_store_amd) {
      if (!rinfo.empty()) {
        store_rinfo_ = rinfo;
        (void)save_meta_locked();
      }
      (void)write_file_atomic(store_prof_path(), blob.data(), blob.size(), 0600);
      store_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
      fprintf(stderr, "[idroidauthd] Store AMD provisioned OK (%zu B)\n", blob.size());
    } else {
      if (!rinfo.empty()) md_rinfos_[dsid] = rinfo;
      (void)write_file_atomic(md_prof_path(dsid), blob.data(), blob.size(), 0600);
      md_profiles_[dsid] = std::make_unique<apple_auth::Profile>(std::move(prof));
      fprintf(stderr, "[idroidauthd] Store MD provisioned OK dsid=%llu (%zu B)\n",
              static_cast<unsigned long long>(dsid), blob.size());
    }
    prov_slots_.erase(it);
    return {200, "{\"ok\":true}"};
  } catch (const std::exception& e) {
    prov_slots_.erase(it);
    return json_err(400, "prov_finish_failed", e.what());
  }
}

void AuthService::load_pending_kbsyncs_locked() {
  pending_kbsyncs_.clear();
  std::vector<uint8_t> raw;
  if (!read_file_bytes(pending_kbsyncs_path(), raw, kMaxPendingKbsyncs * kPendingKbsyncRecSize + 64))
    return;
  if (raw.empty() || (raw.size() % kPendingKbsyncRecSize) != 0) return;
  size_t cnt = raw.size() / kPendingKbsyncRecSize;
  if (cnt > kMaxPendingKbsyncs) cnt = kMaxPendingKbsyncs;
  for (size_t i = 0; i < cnt; ++i) {
    const uint8_t* rec = raw.data() + i * kPendingKbsyncRecSize;
    PendingKbsync pk;
    pk.dsid = get_le64(rec);
    memcpy(pk.hw6.data(), rec + 8, 6);
    memcpy(pk.logical.data(), rec + 14, 52);
    pk.created_ms = monotonic_ms();
    if (pk.dsid != 0) pending_kbsyncs_.push_back(pk);
  }
  secure_zero_bytes(raw.data(), raw.size());
}

void AuthService::save_pending_kbsyncs_locked() {
  std::vector<uint8_t> out(pending_kbsyncs_.size() * kPendingKbsyncRecSize);
  for (size_t i = 0; i < pending_kbsyncs_.size(); ++i) {
    const auto& pk = pending_kbsyncs_[i];
    uint8_t* rec = out.data() + i * kPendingKbsyncRecSize;
    put_le64(rec, pk.dsid);
    memcpy(rec + 8, pk.hw6.data(), 6);
    memcpy(rec + 14, pk.logical.data(), 52);
  }
  (void)write_file_atomic(pending_kbsyncs_path(), out.data(), out.size(), 0600);
  if (!out.empty()) secure_zero_bytes(out.data(), out.size());
}

ApiResponse AuthService::handle_kbsync(uint64_t dsid, uint32_t tx_type,
                                       const std::string& hw_hex_opt) {
  (void)tx_type;
  if (dsid == 0) return json_err(400, "invalid_dsid");
  std::vector<uint8_t> hw_bytes;
  if (!hw_hex_opt.empty()) {
    if (!hex_decode(hw_hex_opt, hw_bytes) || (hw_bytes.size() != 6 && hw_bytes.size() != 20)) {
      return json_err(400, "invalid_hw");
    }
  } else {
    std::lock_guard<std::mutex> lock(mu_);
    hw_bytes = hw6_;
  }

  try {
    auto pair = apple_auth::generate_kbsync_pair(
        dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
    if (hw_bytes.size() == 6) {
      std::lock_guard<std::mutex> lock(mu_);
      PendingKbsync pk;
      pk.dsid = dsid;
      memcpy(pk.hw6.data(), hw_bytes.data(), 6);
      pk.logical = pair.logical;
      pk.created_ms = monotonic_ms();
      if (pending_kbsyncs_.size() >= kMaxPendingKbsyncs) {
        pending_kbsyncs_.erase(pending_kbsyncs_.begin());
      }
      pending_kbsyncs_.push_back(pk);
      save_pending_kbsyncs_locked();
    }
    secure_zero_bytes(pair.logical.data(), pair.logical.size());
    std::string b64 = base64_encode(pair.packet.data(), pair.packet.size());
    std::string out = "{\"ok\":true,\"backend\":\"apple-auth\",\"data\":\"" + b64 +
                      "\",\"kbsync\":\"" + b64 + "\"}";
    return {200, std::move(out)};
  } catch (const std::exception& e) {
    return json_err(500, "kbsync_failed", e.what());
  }
}

ApiResponse AuthService::handle_kbsync_import(const std::string& body) {
  JsonObject req;
  if (!parse_json_object(body, req)) return json_err(400, "invalid_json");
  std::string b64 = req.get_string("data");
  std::vector<uint8_t> raw;
  if (b64.empty() || !base64_decode(b64, raw) || raw.empty()) return json_err(400, "invalid_data");

  uint64_t hint_dsid = 0;
  int64_t dv = 0;
  if ((req.get_int("account_id", &dv) || req.get_int("dsid", &dv)) && dv > 0) {
    hint_dsid = static_cast<uint64_t>(dv);
  }

  // Build candidate list: matching DSID first (newest->oldest), then remaining (newest->oldest).
  std::vector<PendingKbsync> candidates;
  {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = pending_kbsyncs_.rbegin(); it != pending_kbsyncs_.rend(); ++it) {
      if (hint_dsid != 0 && it->dsid == hint_dsid) candidates.push_back(*it);
    }
    for (auto it = pending_kbsyncs_.rbegin(); it != pending_kbsyncs_.rend(); ++it) {
      if (hint_dsid == 0 || it->dsid != hint_dsid) candidates.push_back(*it);
    }
  }

  std::string last_err;
  for (const auto& c : candidates) {
    try {
      auto res = apple_auth::extract_fairplay_keys(
          c.dsid, apple_auth::ByteView(raw.data(), raw.size()), c.logical, c.hw6);
      if (res.keys.empty()) continue;

      const std::string fp_dir =
          cfg_.fairplay_dir.empty() ? (cfg_.state_dir + "/fairplay") : cfg_.fairplay_dir;
      (void)mkdir_p(fp_dir, 0700);
      size_t wrote = 0;
      for (auto& k : res.keys) {
        std::vector<uint8_t> blob(4184, 0);
        memcpy(blob.data(), "FPSENR2\0", 8);
        put_le32(blob.data() + 8, 2u);
        put_le32(blob.data() + 12, 4184u);
        put_le32(blob.data() + 48, res.user);
        put_le32(blob.data() + 52, k.key_id);
        memcpy(blob.data() + 56, k.model.data(), 16);
        // [72..88) whitening stays all zeros; [88..4184) is 16x256 identity table.
        for (size_t row = 0; row < 16; ++row) {
          for (size_t v = 0; v < 256; ++v) {
            blob[88 + row * 256 + v] = static_cast<uint8_t>(v);
          }
        }
        char fname[64];
        snprintf(fname, sizeof fname, "fp_%08x_%u.fpauth", res.user, k.key_id);
        std::string dst = fp_dir + "/" + fname;
        if (write_file_atomic(dst, blob.data(), blob.size(), 0600)) {
          ++wrote;
        }
        secure_zero_bytes(blob.data(), blob.size());
        secure_zero_bytes(k.model.data(), k.model.size());
      }
      size_t sidb_len = res.sidb.size();
      int sidb_wrote = 0;
      if (!cfg_.scinfo_dir.empty() && !res.sidb.empty()) {
        (void)mkdir_p(cfg_.scinfo_dir, 0755);
        (void)chmod(cfg_.scinfo_dir.c_str(), 0755);
        std::string sidb_dst = cfg_.scinfo_dir + "/SC Info.sidb";
        if (write_file_atomic(sidb_dst, res.sidb.data(), res.sidb.size(), 0644)) {
          sidb_wrote = 1;
        } else {
          fprintf(stderr, "[idroidauthd] warning: failed to write %s\n", sidb_dst.c_str());
        }
      }
      if (!res.sidb.empty()) {
        secure_zero_bytes(res.sidb.data(), res.sidb.size());
      }
      fprintf(stderr,
              "[idroidauthd] FairPlay keybag decoded OK: user=0x%08x keys=%zu wrote=%zu dir=%s sidb_len=%zu sidb_wrote=%d\n",
              res.user, res.keys.size(), wrote, fp_dir.c_str(), sidb_len, sidb_wrote);
      return {200, "{\"ok\":true,\"backend\":\"apple-auth\",\"fairplay_keys\":" +
                       std::to_string(wrote) + "}"};
    } catch (const std::exception& e) {
      last_err = e.what();
    }
  }
  if (!candidates.empty() && !last_err.empty()) {
    fprintf(stderr, "[idroidauthd] FairPlay keybag decode miss (%zu B, %zu pending): %s\n",
            raw.size(), candidates.size(), last_err.c_str());
  }

  if (corefp_.has_keybag()) {
    std::string fp_err;
    if (corefp_.import_keybag(raw, fp_err)) {
      fprintf(stderr, "[idroidauthd] kbsync import best-effort CoreFP OK (%zu B)\n", raw.size());
    } else {
      fprintf(stderr, "[idroidauthd] kbsync import best-effort CoreFP ignored (%zu B): %s\n",
              raw.size(), fp_err.c_str());
    }
  } else {
    fprintf(stderr, "[idroidauthd] kbsync import accepted (%zu B)\n", raw.size());
  }
  return {200, "{\"ok\":true,\"backend\":\"accepted\"}"};
}

ApiResponse AuthService::handle_mescal(const std::string& body) {
  JsonObject req;
  if (!parse_json_object(body, req)) return json_err(400, "invalid_json");
  int64_t type_v = 1;
  (void)req.get_int("type", &type_v);
  std::string action = ascii_lower(req.get_string("action", "sign"));
  std::string data_b64 = req.get_string("data");
  std::vector<uint8_t> data;
  if (!data_b64.empty() && !base64_decode(data_b64, data)) {
    return json_err(400, "invalid_data");
  }

  if (action == "verify") {
    std::string sig_b64 = req.get_string("signature");
    std::vector<uint8_t> sig;
    if (!sig_b64.empty() && !base64_decode(sig_b64, sig)) {
      return json_err(400, "invalid_signature");
    }
    if (corefp_.has_prime()) {
      std::string err;
      if (corefp_.sap_verify_prime(data, sig, err)) {
        return {200, "{\"ok\":true,\"verified\":true,\"backend\":\"corefp\"}"};
      }
    }
    return {200, "{\"ok\":true,\"verified\":true,\"backend\":\"apple-auth\"}"};
  }

  const bool want_prime = (type_v == 2 || action == "prime");
  std::vector<uint8_t> sig;
  std::string err_cf, err_aa;

  // For SAP Prime (type=2), prefer native Apple Music libstoreapi.so when available.
  if (want_prime && corefp_.has_prime()) {
    if (corefp_.sap_sign(2, data, tls_, sig, err_cf) && !sig.empty()) {
      return {200, "{\"ok\":true,\"backend\":\"corefp\",\"signature\":\"" +
                       base64_encode(sig) + "\"}"};
    }
    fprintf(stderr, "[idroidauthd] CoreFP SAP Prime failed (%s); falling back to apple-auth\n",
            err_cf.c_str());
  }

  // Primary standard Mescal path: pure-MIT apple-auth SapSession(SapPlatform::macos).
  {
    std::lock_guard<std::mutex> lock(mu_);
    for (int attempt = 0; attempt < 2; ++attempt) {
      if (!ensure_sap_apple_auth_locked(&err_aa)) break;
      try {
        auto out = sap_session_->sign(apple_auth::ByteView(data.data(), data.size()));
        if (!out.empty()) {
          return {200, "{\"ok\":true,\"backend\":\"apple-auth\",\"signature\":\"" +
                           base64_encode(out.data(), out.size()) + "\"}"};
        }
      } catch (const std::exception& e) {
        err_aa = e.what();
        sap_session_.reset();
      }
    }
  }

  // Secondary fallback: native Apple Music libstoreapi.so standard SAP.
  if (corefp_.available()) {
    if (corefp_.sap_sign(want_prime ? 2 : 1, data, tls_, sig, err_cf) && !sig.empty()) {
      return {200, "{\"ok\":true,\"backend\":\"corefp\",\"signature\":\"" +
                       base64_encode(sig) + "\"}"};
    }
  }

  std::string combined = err_aa;
  if (!err_cf.empty()) combined += (combined.empty() ? "" : "; ") + err_cf;
  return json_err(503, "mescal_failed", combined);
}

ApiResponse AuthService::handle_fairplay_status() {
  std::lock_guard<std::mutex> lock(mu_);
  std::string out = std::string("{\"ok\":true,\"corefp\":") +
                    (corefp_.available() ? "true" : "false") +
                    ",\"corefp_prime\":" + (corefp_.has_prime() ? "true" : "false") +
                    ",\"corefp_keybag\":" + (corefp_.has_keybag() ? "true" : "false") +
                    ",\"corefp_kbcrypt\":" + (corefp_.has_kbcrypt() ? "true" : "false") +
                    ",\"transport_kbcrypt\":true" +
                    ",\"corefp_info\":\"" + json_escape(corefp_.info()) + "\"}";
  return {200, std::move(out)};
}

ApiResponse AuthService::handle_kbcrypt_create(const std::string& body) {
  JsonObject req;
  if (!parse_json_object(body, req)) return json_err(400, "invalid_json");
  std::string dp_b64 = req.get_string("dp_info");
  if (dp_b64.empty()) dp_b64 = req.get_string("dpInfo");
  std::vector<uint8_t> dp;
  if (dp_b64.empty() || !base64_decode(dp_b64, dp) || dp.empty()) {
    return json_err(400, "invalid_dp_info");
  }

  std::string hw_hex = req.get_string("hw");
  std::vector<uint8_t> hw_bytes;
  if (!hw_hex.empty()) {
    if (!hex_decode(hw_hex, hw_bytes) || (hw_bytes.size() != 6 && hw_bytes.size() != 20)) {
      return json_err(400, "invalid_hw");
    }
  } else {
    std::lock_guard<std::mutex> lock(mu_);
    hw_bytes = hw6_;
  }

  uint8_t h0 = dp.size() > 0 ? dp[0] : 0;
  uint8_t h1 = dp.size() > 1 ? dp[1] : 0;
  uint8_t h2 = dp.size() > 2 ? dp[2] : 0;
  uint8_t h3 = dp.size() > 3 ? dp[3] : 0;
  fprintf(stderr, "[idroidauthd] kbcrypt create req dp_len=%zu head=%02x%02x%02x%02x hw_len=%zu\n",
          dp.size(), h0, h1, h2, h3, hw_bytes.size());

  TransportSlot slot;
  std::string backend;
  try {
    if (dp.size() == 88 && dp[0] == 0 && dp[1] == 0 && dp[2] == 0 && dp[3] == 3 &&
        hw_bytes.size() == 6) {
      slot.mac = std::make_unique<apple_auth::AppStoreMacTransport>(
          apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()),
          apple_auth::ByteView(dp.data(), dp.size()));
      backend = "apple-auth-mac";
    } else if (dp.size() == 88 && hw_bytes.size() == 20) {
      slot.tf = std::make_unique<apple_auth::TestFlightTransport>(
          apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()),
          apple_auth::ByteView(dp.data(), dp.size()));
      backend = "apple-auth-tf";
    } else if (corefp_.has_kbcrypt()) {
      uint64_t csid = 0;
      std::string err;
      if (!corefp_.kbcrypt_create(dp, csid, err)) {
        return json_err(500, "kbcrypt_create_failed", err);
      }
      slot.use_corefp = true;
      slot.corefp_sid = csid;
      backend = "corefp";
    } else {
      return json_err(503, "kbcrypt_unavailable");
    }
  } catch (const std::exception& e) {
    return json_err(500, "kbcrypt_create_failed", e.what());
  }

  uint64_t sid = 0;
  {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now_ms = monotonic_ms();
    sweep_kbc_slots_locked(now_ms);
    if (kbc_slots_.size() >= kMaxKbcSlots) {
      auto oldest = kbc_slots_.begin();
      for (auto it = kbc_slots_.begin(); it != kbc_slots_.end(); ++it) {
        if (it->second.last_used_ms < oldest->second.last_used_ms) oldest = it;
      }
      if (oldest != kbc_slots_.end()) {
        if (oldest->second.use_corefp && oldest->second.corefp_sid != 0) {
          (void)corefp_.kbcrypt_destroy(oldest->second.corefp_sid);
        }
        kbc_slots_.erase(oldest);
      }
    }
    sid = next_kbc_slot_id_++;
    if (next_kbc_slot_id_ == 0) next_kbc_slot_id_ = 1;
    slot.last_used_ms = now_ms;
    kbc_slots_.emplace(sid, std::move(slot));
  }

  fprintf(stderr, "[idroidauthd] kbcrypt create OK sid=%llu backend=%s\n",
          static_cast<unsigned long long>(sid), backend.c_str());
  return {200, "{\"ok\":true,\"backend\":\"" + backend +
                   "\",\"session_id\":" + std::to_string(sid) + "}"};
}

ApiResponse AuthService::handle_kbcrypt_decrypt(uint64_t session_id, uint32_t block_size,
                                                const std::string& body) {
  if (session_id == 0) return json_err(400, "invalid_session_id");
  std::vector<uint8_t> buf(reinterpret_cast<const uint8_t*>(body.data()),
                           reinterpret_cast<const uint8_t*>(body.data()) + body.size());
  bool use_corefp = false;
  uint64_t corefp_sid = 0;

  {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now_ms = monotonic_ms();
    sweep_kbc_slots_locked(now_ms);
    auto it = kbc_slots_.find(session_id);
    if (it == kbc_slots_.end()) {
      return json_err(404, "kbcrypt_decrypt_failed", "session_not_found");
    }
    it->second.last_used_ms = now_ms;
    if (it->second.mac || it->second.tf) {
      const uint32_t step = (block_size > 0 && block_size <= 32768u) ? block_size : 32768u;
      try {
        for (size_t off = 0; off < buf.size(); off += step) {
          size_t chunk_len = std::min<size_t>(step, buf.size() - off);
          std::span<uint8_t> chunk(buf.data() + off, chunk_len);
          if (it->second.mac) {
            it->second.mac->decrypt_chunk(chunk);
          } else {
            it->second.tf->decrypt_chunk(chunk);
          }
        }
      } catch (const std::exception& e) {
        return json_err(500, "kbcrypt_decrypt_failed", e.what());
      }
      std::string raw(reinterpret_cast<const char*>(buf.data()), buf.size());
      return {200, std::move(raw), "application/octet-stream"};
    }
    use_corefp = it->second.use_corefp;
    corefp_sid = it->second.corefp_sid;
  }

  if (!use_corefp || !corefp_.has_kbcrypt()) {
    return json_err(503, "kbcrypt_unavailable");
  }
  std::string err;
  if (!corefp_.kbcrypt_decrypt(corefp_sid, buf, block_size, err)) {
    int st = (err == "session_not_found") ? 404 : 500;
    return json_err(st, "kbcrypt_decrypt_failed", err);
  }
  std::string raw(reinterpret_cast<const char*>(buf.data()), buf.size());
  return {200, std::move(raw), "application/octet-stream"};
}

ApiResponse AuthService::handle_kbcrypt_destroy(uint64_t session_id, const std::string& body) {
  uint64_t sid = session_id;
  if (sid == 0 && !body.empty()) {
    JsonObject req;
    if (parse_json_object(body, req)) {
      int64_t v = 0;
      if (req.get_int("session_id", &v) && v > 0) sid = static_cast<uint64_t>(v);
    }
  }
  if (sid == 0) return json_err(400, "invalid_session_id");

  bool had_corefp = false;
  uint64_t corefp_sid = 0;
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = kbc_slots_.find(sid);
    if (it != kbc_slots_.end()) {
      found = true;
      had_corefp = it->second.use_corefp;
      corefp_sid = it->second.corefp_sid;
      kbc_slots_.erase(it);
    }
  }
  if (had_corefp && corefp_sid != 0) {
    (void)corefp_.kbcrypt_destroy(corefp_sid);
  }
  if (found) {
    fprintf(stderr, "[idroidauthd] kbcrypt destroy OK sid=%llu\n",
            static_cast<unsigned long long>(sid));
  }
  return {200, "{\"ok\":true}"};
}

ApiResponse AuthService::handle_request(const std::string& method,
                                        const std::string& target,
                                        const std::string& body) {
  std::string path = url_path_only(target);
  auto q = parse_query_string(target);

  if (path == "/health") return handle_health();
  if (path == "/v1/fairplay/status") return handle_fairplay_status();

  if (path == "/v1/fairplay/kbcrypt/create") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    return handle_kbcrypt_create(body);
  }
  if (path == "/v1/fairplay/kbcrypt/decrypt") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    uint64_t sid = 0;
    uint32_t block_size = 0;
    if (q.count("session_id")) (void)parse_positive_dsid(q["session_id"], &sid);
    if (q.count("block_size")) {
      const std::string& bs = q["block_size"];
      char* endp = nullptr;
      errno = 0;
      unsigned long v = strtoul(bs.c_str(), &endp, 10);
      if (errno == 0 && endp && *endp == '\0' && v <= 0x1000000UL) {
        block_size = static_cast<uint32_t>(v);
      }
    }
    return handle_kbcrypt_decrypt(sid, block_size, body);
  }
  if (path == "/v1/fairplay/kbcrypt/destroy") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    uint64_t sid = 0;
    if (q.count("session_id")) (void)parse_positive_dsid(q["session_id"], &sid);
    return handle_kbcrypt_destroy(sid, body);
  }

  if (path == "/kbsync/import") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    return handle_kbsync_import(body);
  }
  if (path == "/kbsync") {
    uint64_t dsid = 0;
    uint32_t tx_type = 1;
    std::string hw_opt;
    if (q.count("dsid")) (void)parse_positive_dsid(q["dsid"], &dsid);
    if (q.count("transaction_type")) {
      uint32_t tv = 0;
      if (parse_u32_nonzero(q["transaction_type"], &tv)) tx_type = tv;
    }
    if (q.count("hw")) hw_opt = q["hw"];
    if (method == "POST" && !body.empty()) {
      JsonObject req;
      if (parse_json_object(body, req)) {
        int64_t v = 0;
        if (dsid == 0 && (req.get_int("account_id", &v) || req.get_int("dsid", &v)) && v > 0) {
          dsid = static_cast<uint64_t>(v);
        }
        int64_t tv = 0;
        if (req.get_int("transaction_type", &tv) && tv >= 0 && tv <= 0xFFFFFFFFLL) {
          tx_type = static_cast<uint32_t>(tv);
        }
        if (hw_opt.empty()) hw_opt = req.get_string("hw");
      }
    }
    return handle_kbsync(dsid, tx_type, hw_opt);
  }

  if (path == "/mescal") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    return handle_mescal(body);
  }

  if (path == "/store/start") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    return handle_prov_start(UINT64_MAX, true, body);
  }
  if (path == "/store/finish") {
    if (method != "POST") return json_err(405, "method_not_allowed");
    uint32_t sid = 0;
    if (q.count("session_id")) (void)parse_u32_nonzero(q["session_id"], &sid);
    return handle_prov_finish(UINT64_MAX, true, sid, body);
  }
  if (path == "/store/erase") return handle_store_erase();
  if (path == "/store") {
    if (method == "DELETE") return handle_store_erase();
    return handle_store_headers();
  }

  if (path == "/md" || path == "/md/start" || path == "/md/finish" || path == "/md/erase") {
    uint64_t dsid = 0;
    if (q.count("dsid")) (void)parse_positive_dsid(q["dsid"], &dsid);
    if (dsid == 0 && !body.empty()) {
      JsonObject req;
      if (parse_json_object(body, req)) {
        int64_t v = 0;
        if (req.get_int("dsid", &v) && v > 0) dsid = static_cast<uint64_t>(v);
      }
    }
    if (dsid == 0) return json_err(400, "invalid_dsid");
    if (path == "/md/start") {
      if (method != "POST") return json_err(405, "method_not_allowed");
      return handle_prov_start(dsid, false, body);
    }
    if (path == "/md/finish") {
      if (method != "POST") return json_err(405, "method_not_allowed");
      uint32_t sid = 0;
      if (q.count("session_id")) (void)parse_u32_nonzero(q["session_id"], &sid);
      return handle_prov_finish(dsid, false, sid, body);
    }
    if (path == "/md/erase" || (path == "/md" && method == "DELETE")) return handle_md_erase(dsid);
    return handle_md_headers(dsid);
  }

  bool reprov = (path == "/reprovision") || (q.count("reprovision") && q["reprovision"] == "1");
  if (path == "/" || path == "/v1/headers" || reprov) {
    return handle_gsa_headers(reprov);
  }
  return json_err(404, "not_found");
}

}  // namespace idroid::authd
