// SPDX-License-Identifier: GPL-3.0-or-later

#include "corefp_bridge.h"
#include "util.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>

namespace idroid::authd {

static constexpr const char* kSapCertUrl =
    "https://init.itunes.apple.com/WebObjects/MZInit.woa/wa/signSapSetupCert";
static constexpr const char* kSapSetupUrl =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/signSapSetup";
static constexpr const char* kSapUserAgent =
    "iTunes/12.13 (Macintosh; OS X 15.2; 24C101) AppleWebKit/620.1.16.11.6";
static constexpr size_t kMaxKbcSessions = 64;
static constexpr int64_t kKbcSessionTtlMs = 600000LL;  // 10 minutes

CoreFpBridge::CoreFpBridge() = default;

CoreFpBridge::~CoreFpBridge() {
  std::lock_guard<std::mutex> lock(mu_);
  for (auto& kv : kbc_sessions_) {
    if (kv.second.handle && fn_kbc_destroy_) {
      (void)fn_kbc_destroy_(kv.second.handle);
    }
  }
  kbc_sessions_.clear();
  teardown_sap_locked();
  // Intentionally avoid dlclose on complex vendor libraries during shutdown.
}

void CoreFpBridge::teardown_sap_locked() {
  if (sap_ctx_ && fn_sap_teardown_) {
    (void)fn_sap_teardown_(sap_ctx_);
  }
  sap_ctx_ = 0;
  sap_version_ = 0;
}

bool CoreFpBridge::init(const std::string& lib_dir, const std::string& android_id16,
                        const uint8_t hw_id[20], const std::string& scinfo_dir,
                        std::string* err_out) {
  std::lock_guard<std::mutex> lock(mu_);
  available_ = false;
  scinfo_dir_ = scinfo_dir;
  if (lib_dir.empty()) {
    if (err_out) *err_out = "no corefp-dir specified";
    return false;
  }

  std::string cxx_path = lib_dir + "/libc++_shared.so";
  std::string adi_path = lib_dir + "/libCoreADI.so";
  std::string fp_path = lib_dir + "/libCoreFP.so";
  std::string api_path = lib_dir + "/libstoreapi.so";

  // Preload libc++_shared.so if present (DT_NEEDED by Apple Music's native libs).
  h_cxx_ = dlopen(cxx_path.c_str(), RTLD_NOW | RTLD_GLOBAL);
  h_adi_ = dlopen(adi_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  h_corefp_ = dlopen(fp_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!h_corefp_) {
    if (err_out) *err_out = std::string("dlopen libCoreFP.so failed: ") + (dlerror() ?: "?");
    return false;
  }
  h_storeapi_ = dlopen(api_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!h_storeapi_) {
    if (err_out) *err_out = std::string("dlopen libstoreapi.so failed: ") + (dlerror() ?: "?");
    return false;
  }

  fn_load_lib_ = reinterpret_cast<FnLoadLib>(dlsym(h_storeapi_, "N8jdR29h"));
  fn_set_android_id_ = reinterpret_cast<FnSetAndroidID>(dlsym(h_storeapi_, "bsawCXd"));
  fn_sap_init_ = reinterpret_cast<FnSapInit>(dlsym(h_storeapi_, "cp2g1b9ro"));
  fn_sap_exchange_ = reinterpret_cast<FnSapExchange>(dlsym(h_storeapi_, "Mib5yocT"));
  fn_sap_sign_ = reinterpret_cast<FnSapSign>(dlsym(h_storeapi_, "Fc3vhtJDvr"));
  fn_sap_prime_ = reinterpret_cast<FnSapPrime>(dlsym(h_storeapi_, "jfkdDAjba3jd"));
  fn_sap_process_resp_ = reinterpret_cast<FnSapProcessResp>(dlsym(h_storeapi_, "gLg1CWr7p"));
  fn_sap_teardown_ = reinterpret_cast<FnSapTeardown>(dlsym(h_storeapi_, "IPaI1oem5iL"));
  fn_dispose_storage_ = reinterpret_cast<FnDisposeStorage>(dlsym(h_storeapi_, "jEHf8Xzsv8K"));

  // Keybag and KBCrypt (dpInfo stream decryption) entry points in libstoreapi.so.
  fn_fp_get_guid_ = reinterpret_cast<FnFpGetGuid>(dlsym(h_storeapi_, "FKgu8fbnvGFG"));
  fn_fp_init_ctx_ = reinterpret_cast<FnFpInitCtx>(dlsym(h_storeapi_, "XtCqEf5X"));
  fn_fp_is_valid_ctx_ = reinterpret_cast<FnFpIsValidCtx>(dlsym(h_storeapi_, "df35957c4e0"));
  fn_fp_kbsync_ = reinterpret_cast<FnFpKbsync>(dlsym(h_storeapi_, "Mt76Vq80ux"));
  fn_fp_import_kb_ = reinterpret_cast<FnFpImportKb>(dlsym(h_storeapi_, "ha0dkchaters6"));
  fn_kbc_create_ = reinterpret_cast<FnKbcCreate>(dlsym(h_storeapi_, "NOAHabXy"));
  fn_kbc_decrypt_ = reinterpret_cast<FnKbcDecrypt>(dlsym(h_storeapi_, "YHrWZQ6wU"));
  fn_kbc_destroy_ = reinterpret_cast<FnKbcDestroy>(dlsym(h_storeapi_, "Hz73b"));

  if (!fn_sap_init_ || !fn_sap_exchange_ || !fn_sap_sign_) {
    if (err_out) *err_out = "libstoreapi.so missing required SAP symbols";
    return false;
  }

  if (fn_load_lib_) {
    int32_t lrc = fn_load_lib_(fp_path.c_str());
    fprintf(stderr, "[idroidauthd] CoreFP LoadLib(%s) rc=%d\n", fp_path.c_str(), lrc);
  }
  if (fn_set_android_id_ && android_id16.size() == 16) {
    int32_t arc = fn_set_android_id_(android_id16.c_str(), 16);
    fprintf(stderr, "[idroidauthd] CoreFP SetAndroidID rc=%d\n", arc);
  }

  if (!scinfo_dir_.empty()) {
    (void)mkdir_p(scinfo_dir_, 0700);
  }

  hw_.id_length = 20;
  memcpy(hw_.id, hw_id, 20);
  available_ = true;
  bool kb_ok = !scinfo_dir_.empty() && fn_fp_init_ctx_ && fn_fp_kbsync_ && fn_fp_import_kb_;
  bool kbc_ok = kb_ok && fn_kbc_create_ && fn_kbc_decrypt_ && fn_kbc_destroy_;
  info_ = std::string("libstoreapi+libCoreFP (prime=") + (fn_sap_prime_ ? "yes" : "no") +
          ", adi=" + (h_adi_ ? "yes" : "no") +
          ", kb=" + (kb_ok ? "yes" : "no") +
          ", kbc=" + (kbc_ok ? "yes" : "no") + ")";
  return true;
}

bool CoreFpBridge::ensure_sap_session_locked(uint32_t sap_version, TlsClient& tls,
                                             std::string& err_out) {
  if (sap_ctx_ && sap_version_ == sap_version) return true;
  teardown_sap_locked();

  std::map<std::string, std::string> hdrs = {
      {"User-Agent", kSapUserAgent},
      {"Accept", "*/*"},
  };
  HttpResponse cert_resp = tls.get(kSapCertUrl, hdrs);
  if (cert_resp.status != 200 || cert_resp.body.empty()) {
    err_out = "SAP cert fetch failed status=" + std::to_string(cert_resp.status) + " " +
              cert_resp.error;
    return false;
  }
  std::string cert_b64;
  if (!plist_extract_string_or_data(cert_resp.body_string(), "sign-sap-setup-cert", cert_b64)) {
    err_out = "SAP cert plist missing sign-sap-setup-cert";
    return false;
  }
  std::vector<uint8_t> cert_bytes;
  if (!base64_decode(cert_b64, cert_bytes) || cert_bytes.empty()) {
    err_out = "SAP cert base64 decode failed";
    return false;
  }

  uint64_t ctx = 0;
  int32_t rc = fn_sap_init_(&ctx, &hw_);
  if (rc != 0 || ctx == 0) {
    err_out = "CoreFP SAPInit failed rc=" + std::to_string(rc);
    return false;
  }

  std::vector<uint8_t> server_buf = cert_bytes;
  for (int step = 0; step < 3; ++step) {
    uint8_t* out_ptr = nullptr;
    uint32_t out_len = 0;
    uint32_t ret_val = 0;
    rc = fn_sap_exchange_(sap_version, &hw_, ctx, server_buf.data(),
                          static_cast<uint32_t>(server_buf.size()), &out_ptr, &out_len, &ret_val);
    if (rc != 0) {
      if (out_ptr && fn_dispose_storage_) fn_dispose_storage_(out_ptr);
      if (fn_sap_teardown_) (void)fn_sap_teardown_(ctx);
      err_out = "CoreFP SAPExchange failed rc=" + std::to_string(rc) + " step=" + std::to_string(step);
      return false;
    }
    std::vector<uint8_t> client_buf;
    if (out_ptr && out_len > 0) client_buf.assign(out_ptr, out_ptr + out_len);
    if (out_ptr && fn_dispose_storage_) fn_dispose_storage_(out_ptr);

    if (client_buf.empty() && ret_val == 0) {
      sap_ctx_ = ctx;
      sap_version_ = sap_version;
      return true;
    }

    std::string body_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict><key>sign-sap-setup-buffer</key><data>" +
        base64_encode(client_buf) + "</data></dict></plist>";
    std::map<std::string, std::string> post_hdrs = {
        {"User-Agent", kSapUserAgent},
        {"Content-Type", "application/x-apple-plist"},
    };
    HttpResponse ex_resp = tls.post(kSapSetupUrl, post_hdrs, body_xml);
    if (ex_resp.status != 200 || ex_resp.body.empty()) {
      if (fn_sap_teardown_) (void)fn_sap_teardown_(ctx);
      err_out = "SAP setup POST failed status=" + std::to_string(ex_resp.status) + " " +
                ex_resp.error;
      return false;
    }
    std::string srv_b64;
    if (!plist_extract_string_or_data(ex_resp.body_string(), "sign-sap-setup-buffer", srv_b64)) {
      if (fn_sap_teardown_) (void)fn_sap_teardown_(ctx);
      err_out = "SAP setup reply missing sign-sap-setup-buffer";
      return false;
    }
    if (!base64_decode(srv_b64, server_buf) || server_buf.empty()) {
      if (fn_sap_teardown_) (void)fn_sap_teardown_(ctx);
      err_out = "SAP setup reply base64 decode failed";
      return false;
    }
    if (ret_val == 0 && step >= 1) {
      sap_ctx_ = ctx;
      sap_version_ = sap_version;
      return true;
    }
  }

  // Final exchange call with ret_val check.
  uint8_t* out_ptr = nullptr;
  uint32_t out_len = 0;
  uint32_t ret_val = 0;
  rc = fn_sap_exchange_(sap_version, &hw_, ctx, server_buf.data(),
                        static_cast<uint32_t>(server_buf.size()), &out_ptr, &out_len, &ret_val);
  if (out_ptr && fn_dispose_storage_) fn_dispose_storage_(out_ptr);
  if (rc != 0) {
    if (fn_sap_teardown_) (void)fn_sap_teardown_(ctx);
    err_out = "CoreFP final SAPExchange failed rc=" + std::to_string(rc);
    return false;
  }
  sap_ctx_ = ctx;
  sap_version_ = sap_version;
  return true;
}

bool CoreFpBridge::sap_sign(int sap_type, const std::vector<uint8_t>& body, TlsClient& tls,
                            std::vector<uint8_t>& sig_out, std::string& err_out) {
  sig_out.clear();
  std::lock_guard<std::mutex> lock(mu_);
  if (!available_) {
    err_out = "CoreFP unavailable";
    return false;
  }
  // SAP version 200 matches Apple Store Mescal exchange.
  const uint32_t sap_ver = 200;
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (!ensure_sap_session_locked(sap_ver, tls, err_out)) return false;
    uint8_t* sig_ptr = nullptr;
    uint32_t sig_len = 0;
    int32_t rc = 0;
    if (sap_type == 2 && fn_sap_prime_) {
      // action=100 is Apple's prime signature action for FairPlay SAP Prime.
      rc = fn_sap_prime_(sap_ctx_, 100, body.data(), static_cast<uint32_t>(body.size()), &sig_ptr,
                         &sig_len);
    } else {
      rc = fn_sap_sign_(sap_ctx_, body.data(), static_cast<uint32_t>(body.size()), &sig_ptr,
                        &sig_len);
    }
    if (rc == 0 && sig_ptr && sig_len > 0) {
      sig_out.assign(sig_ptr, sig_ptr + sig_len);
      if (fn_dispose_storage_) fn_dispose_storage_(sig_ptr);
      return true;
    }
    if (sig_ptr && fn_dispose_storage_) fn_dispose_storage_(sig_ptr);
    err_out = "CoreFP SAP sign failed rc=" + std::to_string(rc);
    teardown_sap_locked();
  }
  return false;
}

bool CoreFpBridge::sap_verify_prime(const std::vector<uint8_t>& hdr_or_data,
                                    const std::vector<uint8_t>& sig_or_body,
                                    std::string& err_out) {
  std::lock_guard<std::mutex> lock(mu_);
  if (!available_ || !fn_sap_process_resp_ || !sap_ctx_) {
    err_out = "CoreFP prime session unavailable";
    return false;
  }
  int32_t rc = fn_sap_process_resp_(sap_ctx_, hdr_or_data.data(),
                                    static_cast<uint32_t>(hdr_or_data.size()),
                                    sig_or_body.data(),
                                    static_cast<uint32_t>(sig_or_body.size()));
  if (rc != 0) {
    err_out = "CoreFP SAPProcessResponse failed rc=" + std::to_string(rc);
    return false;
  }
  return true;
}

bool CoreFpBridge::ensure_fp_context_locked(const std::vector<uint8_t>* hw_hint,
                                            std::string& err_out) {
  if (!available_ || !fn_fp_init_ctx_ || scinfo_dir_.empty()) {
    err_out = "CoreFP keybag context unavailable";
    return false;
  }
  if (fp_ctx_ != 0 && (!fn_fp_is_valid_ctx_ || fn_fp_is_valid_ctx_(fp_ctx_) != 0)) {
    return true;
  }
  fp_ctx_ = 0;
  (void)mkdir_p(scinfo_dir_, 0700);

  std::string hw_persist_path = scinfo_dir_ + "/../scinfo_hw.bin";

  // Build ordered list of HwInfo candidates. Once persisted, reuse the persisted HwInfo first
  // so SC Info.sidb keys remain consistent across restarts.
  std::vector<std::pair<std::string, HwInfo>> candidates;
  if (fp_hw_ready_) {
    candidates.push_back({"cached", fp_hw_});
  } else {
    std::vector<uint8_t> saved;
    if (read_file_bytes(hw_persist_path, saved, 64) && saved.size() == sizeof(HwInfo)) {
      HwInfo disk{};
      memcpy(&disk, saved.data(), sizeof(HwInfo));
      if (disk.id_length == 6 || disk.id_length == 20) {
        candidates.push_back({"persisted", disk});
      }
    }
  }
  if (hw_hint && (hw_hint->size() == 6 || hw_hint->size() == 20)) {
    HwInfo h{};
    h.id_length = static_cast<uint32_t>(hw_hint->size());
    memcpy(h.id, hw_hint->data(), hw_hint->size());
    candidates.push_back({"hint", h});
  }
  candidates.push_back({"default_hw20", hw_});
  if (fn_fp_get_guid_) {
    HwInfo native{};
    int32_t grc = fn_fp_get_guid_(&native);
    if (grc == 0 && native.id_length > 0 && native.id_length <= 20) {
      candidates.push_back({"native_guid", native});
    }
  }

  int32_t last_rc = -1;
  HwInfo zero_hw{};
  for (const auto& [label, cand] : candidates) {
    const struct {
      const HwInfo* a0;
      const HwInfo* a1;
      const char* mode;
    } variants[] = {
        {&cand, &zero_hw, "hw_zero"},
        {&cand, nullptr, "hw_null"},
        {&cand, &cand, "hw_hw"},
        {nullptr, &cand, "null_hw"},
    };
    for (const auto& v : variants) {
      uint32_t ctx = 0;
      int32_t rc = fn_fp_init_ctx_(v.a0, v.a1, scinfo_dir_.c_str(), &ctx);
      if (rc == 0 && ctx != 0) {
        fp_ctx_ = ctx;
        fp_hw_ = cand;
        fp_hw_ready_ = true;
        (void)write_file_atomic(hw_persist_path, reinterpret_cast<const uint8_t*>(&fp_hw_),
                                sizeof(fp_hw_), 0600);
        fprintf(stderr, "[idroidauthd] CoreFP FairPlayInitContext OK ctx=%u src=%s mode=%s hw_len=%u\n",
                fp_ctx_, label.c_str(), v.mode, fp_hw_.id_length);
        return true;
      }
      fprintf(stderr, "[idroidauthd] CoreFP FairPlayInitContext failed src=%s mode=%s hw_len=%u rc=%d\n",
              label.c_str(), v.mode, cand.id_length, rc);
      last_rc = rc;
    }
  }

  err_out = "CoreFP FairPlayInitContext failed rc=" + std::to_string(last_rc);
  return false;
}

bool CoreFpBridge::generate_kbsync(uint64_t dsid, uint32_t tx_type,
                                   const std::vector<uint8_t>& hw_hint,
                                   std::vector<uint8_t>& out, std::string& err_out) {
  out.clear();
  std::lock_guard<std::mutex> lock(mu_);
  if (!has_keybag()) {
    err_out = "CoreFP keybag unavailable";
    return false;
  }
  const std::vector<uint8_t>* hint_ptr = hw_hint.empty() ? nullptr : &hw_hint;
  if (!ensure_fp_context_locked(hint_ptr, err_out)) return false;

  // Try (ctx, dsid, 0, tx_type) first (standard FairPlayGenerateKeybagRequestWithTransactionType
  // layout: ctx, dsid, flags, txType), then fall back to (ctx, dsid, tx_type, 0) if rejected.
  const struct {
    uint32_t a2;
    uint32_t a3;
    const char* tag;
  } orders[2] = {
      {tx_type, 0, "tx_flags"},
      {0, tx_type, "flags_tx"},
  };

  int32_t last_rc = -1;
  for (const auto& o : orders) {
    uint8_t* ptr = nullptr;
    uint32_t len = 0;
    int32_t rc = fn_fp_kbsync_(fp_ctx_, dsid, o.a2, o.a3, &ptr, &len);
    if (rc == 0 && ptr && len > 0) {
      out.assign(ptr, ptr + len);
      if (fn_dispose_storage_) fn_dispose_storage_(ptr);
      fprintf(stderr, "[idroidauthd] CoreFP kbsync OK tx=%u order=%s len=%u\n", tx_type, o.tag,
              len);
      return true;
    }
    if (ptr && fn_dispose_storage_) fn_dispose_storage_(ptr);
    fprintf(stderr, "[idroidauthd] CoreFP kbsync attempt order=%s tx=%u rc=%d len=%u\n", o.tag,
            tx_type, rc, len);
    last_rc = rc;
    if (tx_type == 0) break;
  }

  err_out = "CoreFP kbsync failed rc=" + std::to_string(last_rc);
  return false;
}

bool CoreFpBridge::import_keybag(const std::vector<uint8_t>& keybag, std::string& err_out) {
  std::lock_guard<std::mutex> lock(mu_);
  if (!has_keybag()) {
    err_out = "CoreFP keybag unavailable";
    return false;
  }
  if (keybag.empty()) {
    err_out = "empty keybag";
    return false;
  }
  if (!ensure_fp_context_locked(nullptr, err_out)) return false;

  void* deleted = nullptr;
  uint32_t deleted_cnt = 0;
  int32_t rc = fn_fp_import_kb_(fp_ctx_, keybag.data(), static_cast<uint32_t>(keybag.size()),
                                &deleted, &deleted_cnt);
  if (deleted && fn_dispose_storage_) fn_dispose_storage_(deleted);
  if (rc != 0) {
    fprintf(stderr, "[idroidauthd] CoreFP importKeybag failed len=%zu rc=%d\n", keybag.size(), rc);
    err_out = "FairPlayImportKeybag rc=" + std::to_string(rc);
    return false;
  }
  fprintf(stderr, "[idroidauthd] CoreFP importKeybag OK len=%zu deleted=%u\n", keybag.size(),
          deleted_cnt);
  return true;
}

void CoreFpBridge::sweep_kbc_sessions_locked(int64_t now_ms) {
  for (auto it = kbc_sessions_.begin(); it != kbc_sessions_.end();) {
    if (now_ms < it->second.last_used_ms || (now_ms - it->second.last_used_ms) >= kKbcSessionTtlMs) {
      if (it->second.handle && fn_kbc_destroy_) (void)fn_kbc_destroy_(it->second.handle);
      it = kbc_sessions_.erase(it);
    } else {
      ++it;
    }
  }
  while (kbc_sessions_.size() >= kMaxKbcSessions) {
    auto oldest = kbc_sessions_.begin();
    for (auto it = kbc_sessions_.begin(); it != kbc_sessions_.end(); ++it) {
      if (it->second.last_used_ms < oldest->second.last_used_ms) oldest = it;
    }
    if (oldest->second.handle && fn_kbc_destroy_) (void)fn_kbc_destroy_(oldest->second.handle);
    kbc_sessions_.erase(oldest);
  }
}

bool CoreFpBridge::kbcrypt_create(const std::vector<uint8_t>& dp_info, uint64_t& session_id_out,
                                  std::string& err_out) {
  session_id_out = 0;
  std::lock_guard<std::mutex> lock(mu_);
  if (!has_kbcrypt()) {
    err_out = "CoreFP KBCrypt unavailable";
    return false;
  }
  if (dp_info.empty()) {
    err_out = "empty dp_info";
    return false;
  }
  if (!ensure_fp_context_locked(nullptr, err_out)) return false;

  int64_t now_ms = monotonic_ms();
  sweep_kbc_sessions_locked(now_ms);

  void* sess = nullptr;
  int32_t rc = fn_kbc_create_(fp_ctx_, dp_info.data(), static_cast<uint32_t>(dp_info.size()),
                              &sess);
  if (rc != 0 || sess == nullptr) {
    fprintf(stderr, "[idroidauthd] CoreFP KBCrypt create failed dp_len=%zu rc=%d\n", dp_info.size(),
            rc);
    err_out = "KBCryptCreate rc=" + std::to_string(rc);
    return false;
  }
  uint64_t sid = next_kbc_id_++;
  if (next_kbc_id_ == 0) next_kbc_id_ = 1;
  kbc_sessions_[sid] = KbcSession{sess, now_ms};
  session_id_out = sid;
  fprintf(stderr, "[idroidauthd] CoreFP KBCrypt create OK sid=%llu dp_len=%zu\n",
          static_cast<unsigned long long>(sid), dp_info.size());
  return true;
}

bool CoreFpBridge::kbcrypt_decrypt(uint64_t session_id, std::vector<uint8_t>& buf,
                                   uint32_t block_size, std::string& err_out) {
  std::lock_guard<std::mutex> lock(mu_);
  if (!has_kbcrypt()) {
    err_out = "CoreFP KBCrypt unavailable";
    return false;
  }
  auto it = kbc_sessions_.find(session_id);
  if (it == kbc_sessions_.end() || !it->second.handle) {
    err_out = "session_not_found";
    return false;
  }
  it->second.last_used_ms = monotonic_ms();
  if (buf.empty()) return true;

  void* sess = it->second.handle;
  if (block_size == 0) {
    int32_t rc = fn_kbc_decrypt_(sess, buf.data(), static_cast<uint32_t>(buf.size()), buf.data(), 0);
    if (rc != 0) {
      fprintf(stderr, "[idroidauthd] CoreFP KBCrypt decrypt(single) sid=%llu len=%zu rc=%d\n",
              static_cast<unsigned long long>(session_id), buf.size(), rc);
      err_out = "KBCryptDecrypt rc=" + std::to_string(rc);
      return false;
    }
    return true;
  }

  size_t off = 0;
  while (off < buf.size()) {
    uint32_t chunk = static_cast<uint32_t>(std::min<size_t>(block_size, buf.size() - off));
    int32_t rc = fn_kbc_decrypt_(sess, buf.data() + off, chunk, buf.data() + off, 0);
    if (rc != 0) {
      fprintf(stderr,
              "[idroidauthd] CoreFP KBCrypt decrypt sid=%llu off=%zu chunk=%u total=%zu rc=%d\n",
              static_cast<unsigned long long>(session_id), off, chunk, buf.size(), rc);
      err_out = "KBCryptDecrypt rc=" + std::to_string(rc) + " off=" + std::to_string(off);
      return false;
    }
    off += chunk;
  }
  return true;
}

bool CoreFpBridge::kbcrypt_destroy(uint64_t session_id) {
  std::lock_guard<std::mutex> lock(mu_);
  auto it = kbc_sessions_.find(session_id);
  if (it == kbc_sessions_.end()) return false;
  if (it->second.handle && fn_kbc_destroy_) {
    (void)fn_kbc_destroy_(it->second.handle);
  }
  kbc_sessions_.erase(it);
  fprintf(stderr, "[idroidauthd] CoreFP KBCrypt destroy OK sid=%llu\n",
          static_cast<unsigned long long>(session_id));
  return true;
}

}  // namespace idroid::authd
