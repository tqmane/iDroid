// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "tls_client.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace idroid::authd {

// Optional bridge directly dlopen()ing Android Apple Music's arm64 native libraries
// (libstoreapi.so + libCoreFP.so + libCoreADI.so) on the Android host (real Bionic arm64,
// no custom ELF loader or x18 trampoline needed).
// Used primarily for SAP Prime (type=2) and native SAP fallback when installed; cleanly
// degrades to available() == false when absent or incompatible.
class CoreFpBridge {
 public:
  CoreFpBridge();
  ~CoreFpBridge();
  CoreFpBridge(const CoreFpBridge&) = delete;
  CoreFpBridge& operator=(const CoreFpBridge&) = delete;

  bool init(const std::string& lib_dir, const std::string& android_id16,
            const uint8_t hw_id[20], std::string* err_out = nullptr);
  bool available() const { return available_; }
  bool has_prime() const { return available_ && fn_sap_prime_ != nullptr; }
  const std::string& info() const { return info_; }

  bool sap_sign(int sap_type, const std::vector<uint8_t>& body, TlsClient& tls,
                std::vector<uint8_t>& sig_out, std::string& err_out);
  bool sap_verify_prime(const std::vector<uint8_t>& hdr_or_data,
                        const std::vector<uint8_t>& sig_or_body,
                        std::string& err_out);

 private:
  struct HwInfo {
    uint32_t id_length = 0;
    uint8_t id[20] = {};
  };

  bool ensure_sap_session_locked(uint32_t sap_version, TlsClient& tls, std::string& err_out);
  void teardown_sap_locked();

  mutable std::mutex mu_;
  bool available_ = false;
  std::string info_;
  HwInfo hw_{};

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

  FnLoadLib fn_load_lib_ = nullptr;
  FnSetAndroidID fn_set_android_id_ = nullptr;
  FnSapInit fn_sap_init_ = nullptr;
  FnSapExchange fn_sap_exchange_ = nullptr;
  FnSapSign fn_sap_sign_ = nullptr;
  FnSapPrime fn_sap_prime_ = nullptr;
  FnSapProcessResp fn_sap_process_resp_ = nullptr;
  FnSapTeardown fn_sap_teardown_ = nullptr;
  FnDisposeStorage fn_dispose_storage_ = nullptr;

  uint64_t sap_ctx_ = 0;
  uint32_t sap_version_ = 0;
};

}  // namespace idroid::authd
