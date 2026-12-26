// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "tls_client.h"

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace idroid::authd {

// Optional bridge directly dlopen()ing Android Apple Music's arm64 native libraries
// (libstoreapi.so + libCoreFP.so + libCoreADI.so) on the Android host (real Bionic arm64,
// no custom ELF loader or x18 trampoline needed).
// Provides SAP Prime (type=2), FairPlay keybag sync/import, and KBCrypt stream decryption
// when installed; cleanly degrades to available() == false when absent or incompatible.
class CoreFpBridge {
 public:
  CoreFpBridge();
  ~CoreFpBridge();
  CoreFpBridge(const CoreFpBridge&) = delete;
  CoreFpBridge& operator=(const CoreFpBridge&) = delete;

  bool init(const std::string& lib_dir, const std::string& android_id16,
            const uint8_t hw_id[20], const std::string& scinfo_dir = {},
            std::string* err_out = nullptr);
  bool available() const { return available_; }
  bool has_prime() const { return available_ && fn_sap_prime_ != nullptr; }
  bool has_keybag() const {
    return available_ && !scinfo_dir_.empty() && fn_fp_init_ctx_ != nullptr &&
           fn_fp_kbsync_ != nullptr && fn_fp_import_kb_ != nullptr;
  }
  bool has_kbcrypt() const {
    return has_keybag() && fn_kbc_create_ != nullptr && fn_kbc_decrypt_ != nullptr &&
           fn_kbc_destroy_ != nullptr;
  }
  const std::string& info() const { return info_; }

  bool sap_sign(int sap_type, const std::vector<uint8_t>& body, TlsClient& tls,
                std::vector<uint8_t>& sig_out, std::string& err_out);
  bool sap_verify_prime(const std::vector<uint8_t>& hdr_or_data,
                        const std::vector<uint8_t>& sig_or_body,
                        std::string& err_out);

  bool generate_kbsync(uint64_t dsid, uint32_t tx_type,
                       const std::vector<uint8_t>& hw_hint,
                       std::vector<uint8_t>& out, std::string& err_out);
  bool import_keybag(const std::vector<uint8_t>& keybag, std::string& err_out);

  bool kbcrypt_create(const std::vector<uint8_t>& dp_info, uint64_t& session_id_out,
                      std::string& err_out);
  bool kbcrypt_decrypt(uint64_t session_id, std::vector<uint8_t>& buf,
                       uint32_t block_size, std::string& err_out);
  bool kbcrypt_destroy(uint64_t session_id);

 private:
  struct HwInfo {
    uint32_t id_length = 0;
    uint8_t id[20] = {};
  };
  static_assert(sizeof(HwInfo) == 24, "FairPlayHWInfo must be 24 bytes");

  struct KbcSession {
    void* handle = nullptr;
    int64_t last_used_ms = 0;
  };

  bool ensure_sap_session_locked(uint32_t sap_version, TlsClient& tls, std::string& err_out);
  void teardown_sap_locked();
  bool ensure_fp_context_locked(const std::vector<uint8_t>* hw_hint, std::string& err_out);
  void sweep_kbc_sessions_locked(int64_t now_ms);

  mutable std::mutex mu_;
  bool available_ = false;
  std::string info_;
  std::string scinfo_dir_;
  HwInfo hw_{};
  HwInfo fp_hw_{};
  bool fp_hw_ready_ = false;

  void* h_cxx_ = nullptr;
  void* h_adi_ = nullptr;
  void* h_corefp_ = nullptr;
  void* h_storeapi_ = nullptr;

  using FnLoadLib = int32_t (*)(const char*);
  using FnSetAndroidID = int32_t (*)(const char*, uint32_t);
  using FnSapInit = int32_t (*)(uint64_t*, const HwInfo*);
  using FnSapExchange = int32_t (*)(uint32_t, const HwInfo*, uint64_t, const uint8_t*, uint32_t,
                                    uint8_t**, uint32_t*, uint32_t*);
  using FnSapSign = int32_t (*)(uint64_t, const uint8_t*, uint32_t, uint8_t**, uint32_t*);
  using FnSapPrime = int32_t (*)(uint64_t, uint32_t, const uint8_t*, uint32_t, uint8_t**, uint32_t*);
  using FnSapProcessResp = int32_t (*)(uint64_t, const uint8_t*, uint32_t, const uint8_t*, uint32_t);
  using FnSapTeardown = int32_t (*)(uint64_t);
  using FnDisposeStorage = void (*)(void*);
  using FnFpGetGuid = int32_t (*)(HwInfo*);
  using FnFpInitCtx = int32_t (*)(const HwInfo*, const HwInfo*, const char*, uint32_t*);
  using FnFpIsValidCtx = uint8_t (*)(uint32_t);
  using FnFpKbsync = int32_t (*)(uint32_t, uint64_t, uint32_t, uint32_t, uint8_t**, uint32_t*);
  using FnFpImportKb = int32_t (*)(uint32_t, const uint8_t*, uint32_t, void**, uint32_t*);
  using FnKbcCreate = int32_t (*)(uint32_t, const uint8_t*, uint32_t, void**);
  using FnKbcDecrypt = int32_t (*)(void*, const uint8_t*, uint32_t, uint8_t*, uint64_t);
  using FnKbcDestroy = int32_t (*)(void*);

  FnLoadLib fn_load_lib_ = nullptr;
  FnSetAndroidID fn_set_android_id_ = nullptr;
  FnSapInit fn_sap_init_ = nullptr;
  FnSapExchange fn_sap_exchange_ = nullptr;
  FnSapSign fn_sap_sign_ = nullptr;
  FnSapPrime fn_sap_prime_ = nullptr;
  FnSapProcessResp fn_sap_process_resp_ = nullptr;
  FnSapTeardown fn_sap_teardown_ = nullptr;
  FnDisposeStorage fn_dispose_storage_ = nullptr;
  FnFpGetGuid fn_fp_get_guid_ = nullptr;
  FnFpInitCtx fn_fp_init_ctx_ = nullptr;
  FnFpIsValidCtx fn_fp_is_valid_ctx_ = nullptr;
  FnFpKbsync fn_fp_kbsync_ = nullptr;
  FnFpImportKb fn_fp_import_kb_ = nullptr;
  FnKbcCreate fn_kbc_create_ = nullptr;
  FnKbcDecrypt fn_kbc_decrypt_ = nullptr;
  FnKbcDestroy fn_kbc_destroy_ = nullptr;

  uint64_t sap_ctx_ = 0;
  uint32_t sap_version_ = 0;
  uint32_t fp_ctx_ = 0;
  std::map<uint64_t, KbcSession> kbc_sessions_;
  uint64_t next_kbc_id_ = 1;
};

}  // namespace idroid::authd
