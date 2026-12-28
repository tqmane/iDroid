// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "corefp_bridge.h"
#include "tls_client.h"

#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace idroid::authd {

struct AuthConfig {
  std::string state_dir;
  std::string serial;
  std::string corefp_dir;
  std::string extra_ca_path;
  std::string fairplay_dir;
  std::string scinfo_dir;
  std::string device_class = "mac";  // "mac" or "ios"
  bool offline = false;
};

struct ApiResponse {
  int status = 200;
  std::string json;
  std::string content_type = "application/json";
};

// Stateful local Apple authentication backend serving GrandSlam ADI, Store V1.5 AMD,
// arbitrary-DSID Store V1 MD, kbsync, and SAP/Mescal (pure-MIT apple-auth + optional CoreFP).
class AuthService {
 public:
  explicit AuthService(AuthConfig cfg);
  bool init(std::string* err_out = nullptr);

  ApiResponse handle_request(const std::string& method,
                             const std::string& target,
                             const std::string& body);

 private:
  struct ProvSlot {
    uint32_t session_id = 0;
    uint64_t dsid = 0;
    int64_t created_ms = 0;
    bool is_store_amd = false;
    std::unique_ptr<apple_auth::ProvisioningSession> session;
  };

  struct TransportSlot {
    std::unique_ptr<apple_auth::AppStoreMacTransport> mac;
    std::unique_ptr<apple_auth::TestFlightTransport> tf;
    bool use_corefp = false;
    uint64_t corefp_sid = 0;
    int64_t last_used_ms = 0;
  };

  struct PendingKbsync {
    uint64_t dsid = 0;
    std::array<uint8_t, 6> hw6{};
    std::array<uint8_t, 52> logical{};
    int64_t created_ms = 0;
  };

  void ensure_identity_locked();
  bool save_meta_locked();
  void load_profiles_locked();
  void load_pending_kbsyncs_locked();
  void save_pending_kbsyncs_locked();
  std::string pending_kbsyncs_path() const { return cfg_.state_dir + "/kbsync_pending.bin"; }
  std::string client_info() const;

  std::string gsa_prof_path() const { return cfg_.state_dir + "/gsa/adi.pb"; }
  std::string store_prof_path() const { return cfg_.state_dir + "/store/adi.pb"; }
  std::string md_prof_path(uint64_t dsid) const {
    return cfg_.state_dir + "/md/" + std::to_string(dsid) + ".pb";
  }

  bool provision_gsa_locked(bool force_reset, std::string* err_out);
  bool provision_store_locked(bool force_reset, std::string* err_out);
  bool ensure_sap_apple_auth_locked(std::string* err_out);
  void sweep_expired_slots_locked(int64_t now_ms);
  void sweep_kbc_slots_locked(int64_t now_ms);

  ApiResponse handle_health();
  ApiResponse handle_gsa_headers(bool force_reprovision);
  ApiResponse handle_store_headers();
  ApiResponse handle_store_erase();
  ApiResponse handle_md_headers(uint64_t dsid);
  ApiResponse handle_md_erase(uint64_t dsid);
  ApiResponse handle_prov_start(uint64_t dsid, bool is_store_amd, const std::string& body);
  ApiResponse handle_prov_finish(uint64_t dsid, bool is_store_amd, uint32_t sid_hint,
                                 const std::string& body);
  ApiResponse handle_kbsync(uint64_t dsid, uint32_t tx_type, const std::string& hw_hex_opt);
  ApiResponse handle_kbsync_import(const std::string& body);
  ApiResponse handle_mescal(const std::string& body);
  ApiResponse handle_fairplay_status();
  ApiResponse handle_kbcrypt_create(const std::string& body);
  ApiResponse handle_kbcrypt_decrypt(uint64_t session_id, uint32_t block_size,
                                     const std::string& body);
  ApiResponse handle_kbcrypt_destroy(uint64_t session_id, const std::string& body);

  AuthConfig cfg_;
  TlsClient tls_;
  CoreFpBridge corefp_;

  mutable std::mutex mu_;
  apple_auth::HardwareId hw_{};
  std::vector<uint8_t> hw6_;
  std::string device_id_;
  std::string local_user_hash_;
  std::string android_id16_;
  std::string routing_info_ = "17106176";
  std::string store_rinfo_ = "17106176";
  std::string provisioned_client_info_;
  std::map<uint64_t, std::string> md_rinfos_;

  std::unique_ptr<apple_auth::Profile> gsa_profile_;
  std::unique_ptr<apple_auth::Profile> store_profile_;
  std::map<uint64_t, std::unique_ptr<apple_auth::Profile>> md_profiles_;
  std::unique_ptr<apple_auth::SapSession> sap_session_;

  std::vector<ProvSlot> prov_slots_;
  uint32_t next_sid_ = 1;
  std::vector<PendingKbsync> pending_kbsyncs_;
  std::map<uint64_t, TransportSlot> kbc_slots_;
  uint64_t next_kbc_slot_id_ = 1;
  int64_t gsa_backoff_until_ms_ = 0;
  int64_t gsa_backoff_delay_ms_ = 2000;
  int64_t store_backoff_until_ms_ = 0;
  int64_t store_backoff_delay_ms_ = 2000;
};

}  // namespace idroid::authd
