// SPDX-License-Identifier: GPL-3.0-or-later

#include "corefp_bridge.h"
#include "util.h"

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

CoreFpBridge::CoreFpBridge() = default;

CoreFpBridge::~CoreFpBridge() {
  std::lock_guard<std::mutex> lock(mu_);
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
                        const uint8_t hw_id[20], std::string* err_out) {
  std::lock_guard<std::mutex> lock(mu_);
  available_ = false;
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

  if (!fn_sap_init_ || !fn_sap_exchange_ || !fn_sap_sign_) {
    if (err_out) *err_out = "libstoreapi.so missing required SAP symbols";
    return false;
  }

  if (fn_load_lib_) (void)fn_load_lib_(fp_path.c_str());
  if (fn_set_android_id_ && android_id16.size() == 16) {
    (void)fn_set_android_id_(android_id16.c_str(), 16);
  }

  hw_.id_length = 20;
  memcpy(hw_.id, hw_id, 20);
  available_ = true;
  info_ = std::string("libstoreapi+libCoreFP (prime=") + (fn_sap_prime_ ? "yes" : "no") +
          ", adi=" + (h_adi_ ? "yes" : "no") + ")";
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

}  // namespace idroid::authd
