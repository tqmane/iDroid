// SPDX-License-Identifier: GPL-3.0-or-later

// What the Apple Credential Manager stand-in answers to the commands that take reading a
// request, apart from the rest of the IOKit emulation so that it can be tested alone
// (tests/host/acmtest.cpp).
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "aks_crypto.h"

namespace idroid::acm {

// Header (4-byte 'DRCS' magic, command byte, 2 reserved bytes, version byte) + 16-byte context id.
constexpr size_t kHeaderSize = 8;
constexpr size_t kContextIdSize = 16;
constexpr size_t kPrefixSize = kHeaderSize + kContextIdSize;

// iOS 27.2.1 LocalAuthenticationCredentialServices: ContextGetData (0x29)
// asks for type 13, the context's encryption seed. A 4-byte length request
// precedes the data request. A zero length makes the client abandon creation
// of a secure buffer. This is random material, not a verified credential.
constexpr size_t kSeedSize = 32;
enum class DataReply { kOther, kInvalid, kMissing, kNoSpace, kRandomError, kOk };

// Shared by guest processes under the IOKit lock. External forms are opaque
// random handles. Only an explicitly exported context may be read by a peer.
// Never persist data or treat a successful data operation as authentication.
class SharedContexts {
  struct Entry {
    int32_t owner;
    uint8_t id[kContextIdSize];
    bool exported;
    bool ready;
    uint8_t empty_types;
    uint8_t bytes[kSeedSize];
  };
  Entry slots[1024]{};

  Entry* find(const void* id) {
    for (auto& e : slots)
      if (e.owner && !memcmp(e.id, id, kContextIdSize)) return &e;
    return nullptr;
  }
  static void clear(Entry& e) {
    aks::crypto::secure_zero(&e, sizeof e);
  }

 public:
  bool create(const uint8_t* id, int32_t owner) {
    static constexpr uint8_t zero[kContextIdSize]{};
    if (owner <= 0 || !memcmp(id, zero, sizeof zero) || find(id)) return false;
    for (auto& e : slots) {
      if (e.owner) continue;
      clear(e);
      memcpy(e.id, id, kContextIdSize);
      e.owner = owner;
      return true;
    }
    return false;
  }
  void release(int32_t owner) {
    for (auto& e : slots)
      if (e.owner == owner) clear(e);
  }
  void remove(const char* request, size_t size, int32_t owner) {
    if (size != kPrefixSize) return;
    auto* e = find(request + kHeaderSize);
    if (e && e->owner == owner) clear(*e);
  }
  bool export_id(const char* request, size_t size, int32_t owner) {
    if (size != kPrefixSize) return false;
    auto* e = find(request + kHeaderSize);
    if (!e || e->owner != owner) return false;
    e->exported = true;
    return true;
  }

  // iOS 27.2.1 LocalAuthentication, ACMContextSetDataEx (0x28):
  // context | type u32 | byte count u32 | bytes | parameter count u32 | parameters.
  // PreBoard on a device without a passcode stores a zero-length secure
  // buffer (type 5 or 7). No support for storing secrets or setting a seed.
  DataReply set_empty(const char* request, size_t size, int32_t owner) {
    if (size < kPrefixSize + 12) return DataReply::kInvalid;
    uint32_t type, length, params;
    memcpy(&type, request + kPrefixSize, 4);
    memcpy(&length, request + kPrefixSize + 4, 4);
    if (length > size - kPrefixSize - 12) return DataReply::kInvalid;
    memcpy(&params, request + kPrefixSize + 8 + length, 4);
    if ((type != 5 && type != 7) || length || params) return DataReply::kOther;
    if (size != kPrefixSize + 12) return DataReply::kInvalid;
    auto* e = find(request + kHeaderSize);
    if (!e || e->owner != owner) return DataReply::kMissing;
    e->empty_types |= 1u << type;
    return DataReply::kOk;
  }

  DataReply read(const char* request, size_t size, uint8_t* out, uint32_t& capacity,
                 bool (*random)(uint8_t*, size_t), int32_t reader) {
    // A header-only GetData probe has no type. Keep its legacy zero-word reply.
    if (size == kHeaderSize) return DataReply::kOther;
    if (size < kPrefixSize + 4) return DataReply::kInvalid;
    uint32_t type;
    memcpy(&type, request + kPrefixSize, 4);
    if (type != 13 && type != 5 && type != 7) return DataReply::kOther;
    if (size != kPrefixSize + 9 || static_cast<uint8_t>(request[kPrefixSize + 4]) > 1 ||
        memcmp(request + kPrefixSize + 5, "\0\0\0\0", 4))
      return DataReply::kInvalid;
    auto* e = find(request + kHeaderSize);
    if (!e || (e->owner != reader && !e->exported)) return DataReply::kMissing;
    if (type != 13 && !(e->empty_types & (1u << type))) return DataReply::kMissing;
    const uint32_t bytes = type == 13 ? static_cast<uint32_t>(kSeedSize) : 0;
    const bool length = request[kPrefixSize + 4] != 0;
    const uint32_t need = length ? 4 : bytes;
    if (capacity < need) return DataReply::kNoSpace;
    if (length) {
      memcpy(out, &bytes, 4);
    } else if (bytes) {
      if (!e->ready && !random(e->bytes, kSeedSize)) {
        aks::crypto::secure_zero(e->bytes, kSeedSize);
        return DataReply::kRandomError;
      }
      e->ready = true;
      memcpy(out, e->bytes, kSeedSize);
    }
    capacity = need;
    return DataReply::kOk;
  }
};

// The size of the answer to the ratchet's "configuration and status": LocalAuthentication
// takes exactly this many bytes, and reads the status from offset 0x100 of them.
constexpr uint32_t kRatchetStateSize = 0x200;

// Protocol version reported to getServerVersion (command 0x16).
constexpr uint8_t kServerVersion = 2;

// Well-known ACM context data and environment variable identifiers.
constexpr uint32_t kDataTypeNonce = 13;
constexpr size_t kNonceSize = 32;
constexpr uint32_t kEnvVarPoolInfo = 69;
constexpr size_t kPoolInfoSize = 28;
constexpr uint16_t kReportedPoolSize = 128;

// The answer to "verify policy" (command 0x03) for a device owner's policy on a device
// with no passcode: not satisfied (the word the library reads as the verdict), then the one
// requirement that would satisfy it, a validated passcode, as the library deserializes it:
// type 1, state 1 (not met), 1 (the two words its own new requirements start with), then 4
// bytes of data, 0. coreauthd (ModuleACM) turns that requirement into its passcode
// mechanism, which finds no passcode set and answers LAErrorPasscodeNotSet (-5): what
// Photos takes to mean there is nothing to ask for.
constexpr uint32_t kUnsatisfiedPasscode[] = {0, 1, 1, 1, 4, 0};

// Satisfied verdict for a context that has received credentials via command 0x05.
constexpr uint32_t kSatisfiedPolicy[] = {1};

enum class LookupResult {
  kNotFound,
  kFound,
  kNoSpace,
};

inline bool extract_context_id(const void* request, size_t size, const uint8_t*& id) {
  if (!request || size < 8 + 16) return false;
  id = static_cast<const uint8_t*>(request) + 8;
  return true;
}

// Parses (ctx_id[16], type u32) at offset 8 (used by command 0x04).
inline bool parse_context_type(const void* request, size_t size, const uint8_t*& ctx_id,
                               uint32_t& type) {
  if (!request || size < 28) return false;
  const auto* in = static_cast<const uint8_t*>(request);
  ctx_id = in + 8;
  memcpy(&type, in + 24, 4);
  return true;
}

// Parses ACMContextGetData (command 0x29): header (8), ctx_id (16), type (u32),
// optional size_only flag byte at offset 28.
inline bool parse_get_data(const void* request, size_t size, const uint8_t*& ctx_id,
                           uint32_t& type, bool& size_only) {
  if (!request || size < 28) return false;
  const auto* in = static_cast<const uint8_t*>(request);
  ctx_id = in + 8;
  memcpy(&type, in + 24, 4);
  size_only = (size >= 29 && in[28] != 0);
  return true;
}

// Encodes the 28-byte (14 x uint16_t LE) pool info returned for environment variable 69
// (read by LocalAuthentication's LACACMPoolsInfo): word[0] = total pool capacity,
// word[1] = non-disposable capacity, word[3] = disposable used, word[4] = non-disposable used.
inline void fill_pool_info(uint8_t out[kPoolInfoSize], uint16_t used_count) {
  memset(out, 0, kPoolInfoSize);
  const uint16_t total = kReportedPoolSize;
  const uint16_t zero = 0;
  memcpy(out + 0 * 2, &total, 2);
  memcpy(out + 1 * 2, &total, 2);
  memcpy(out + 3 * 2, &used_count, 2);
  memcpy(out + 4 * 2, &zero, 2);
}

// Parses ACMContextSetData (command 0x28): header (8), ctx_id (16), type (u32), len (u32),
// data (len bytes), plus optional trailing parameter metadata.
inline bool parse_set_data(const void* request, size_t size, const uint8_t*& ctx_id,
                           uint32_t& type, const uint8_t*& data, uint32_t& len) {
  if (!request || size < 32) return false;
  const auto* in = static_cast<const uint8_t*>(request);
  ctx_id = in + 8;
  memcpy(&type, in + 24, 4);
  memcpy(&len, in + 28, 4);
  if (len > size - 32) return false;
  data = in + 32;
  return true;
}

// Parses ACMContextCopyData (command 0x35): header (8), flags/version (u32), src_id (16),
// dst_id (16), type (u32), trailing u32.
inline bool parse_copy_data(const void* request, size_t size, const uint8_t*& src_id,
                            const uint8_t*& dst_id, uint32_t& type) {
  if (!request || size < 52) return false;
  const auto* in = static_cast<const uint8_t*>(request);
  src_id = in + 12;
  dst_id = in + 28;
  memcpy(&type, in + 44, 4);
  return true;
}

// Parses ACMGetEnvironmentVariable (command 0x19): header (8), var_id (u32).
inline bool parse_env_id(const void* request, size_t size, uint32_t& var_id) {
  if (!request || size < 12) return false;
  memcpy(&var_id, static_cast<const uint8_t*>(request) + 8, 4);
  return true;
}

// Parses ACMSetEnvironmentVariable (command 0x2c): header (8), var_id (u32), version (u32),
// len (u32), two 16-byte access policy/context slots (32), data (len bytes).
inline bool parse_set_env(const void* request, size_t size, uint32_t& var_id,
                          const uint8_t*& data, uint32_t& len) {
  if (!request || size < 52) return false;
  const auto* in = static_cast<const uint8_t*>(request);
  memcpy(&var_id, in + 8, 4);
  memcpy(&len, in + 16, 4);
  if (len > size - 52) return false;
  data = in + 52;
  return true;
}

// Fixed-size table of live authentication contexts and environment variables kept in shared
// memory across processes (coreauthd -> tccd/authd) and guarded by an external shm::Lock.
struct ContextTable {
  static constexpr size_t kCapacity = 64;
  static constexpr size_t kMaxDataItems = 8;
  static constexpr size_t kMaxDataLen = 256;
  static constexpr size_t kMaxEnvVars = 16;
  static constexpr size_t kMaxEnvLen = 128;

  struct DataItem {
    bool used;
    uint32_t type;
    uint32_t len;
    uint8_t bytes[kMaxDataLen];
  };

  struct EnvItem {
    bool used;
    uint32_t var_id;
    uint32_t len;
    uint64_t seq;
    uint8_t bytes[kMaxEnvLen];
  };

  struct Entry {
    bool used;
    bool authenticated;
    uint32_t tracking_number;
    uint64_t seq;
    uint8_t id[16];
    uint8_t nonce[kNonceSize];
    DataItem data[kMaxDataItems];
  };

  uint64_t next_seq;
  uint32_t next_tracking;
  Entry entries[kCapacity];
  EnvItem env[kMaxEnvVars];

  uint32_t create(const uint8_t id[16], const uint8_t nonce_bytes[kNonceSize] = nullptr) {
    if (!id) return 0;
    Entry* slot = find(id);
    if (!slot) {
      slot = &entries[0];
      for (auto& e : entries) {
        if (!e.used) {
          slot = &e;
          break;
        }
        if (e.seq < slot->seq) slot = &e;
      }
    }
    if (++next_tracking == 0) next_tracking = 1;
    slot->used = true;
    slot->authenticated = false;
    slot->tracking_number = next_tracking;
    slot->seq = ++next_seq;
    memcpy(slot->id, id, 16);
    if (nonce_bytes) {
      memcpy(slot->nonce, nonce_bytes, kNonceSize);
    } else {
      for (size_t i = 0; i < kNonceSize; ++i) {
        slot->nonce[i] = static_cast<uint8_t>(
            id[i & 15u] ^ static_cast<uint8_t>(slot->tracking_number + i * 17u) ^ 0x5au);
      }
    }
    memset(slot->data, 0, sizeof slot->data);
    return slot->tracking_number;
  }

  bool lookup(const uint8_t id[16], uint32_t& tracking_out) const {
    tracking_out = 0;
    if (!id) return false;
    for (const auto& e : entries) {
      if (e.used && !memcmp(e.id, id, 16)) {
        tracking_out = e.tracking_number;
        return true;
      }
    }
    return false;
  }

  uint16_t active_count() const {
    uint16_t count = 0;
    for (const auto& e : entries)
      if (e.used) ++count;
    return count;
  }

  void remove(const uint8_t id[16]) {
    if (Entry* e = find(id)) {
      e->used = false;
      e->authenticated = false;
      e->tracking_number = 0;
      e->seq = 0;
      memset(e->id, 0, sizeof e->id);
      memset(e->nonce, 0, sizeof e->nonce);
      memset(e->data, 0, sizeof e->data);
    }
  }

  void set_authenticated(const uint8_t id[16], bool auth) {
    if (!id) return;
    Entry* e = find(id);
    if (!e && auth) {
      create(id);
      e = find(id);
    }
    if (e) {
      e->authenticated = auth;
      e->seq = ++next_seq;
    }
  }

  bool is_authenticated(const uint8_t id[16]) const {
    if (!id) return false;
    for (const auto& e : entries)
      if (e.used && !memcmp(e.id, id, 16)) return e.authenticated;
    return false;
  }

  void set_data(const uint8_t id[16], uint32_t type, const uint8_t* bytes, uint32_t len) {
    if (!id) return;
    Entry* e = find(id);
    if (!e) {
      if (len == 0) return;
      create(id);
      e = find(id);
    }
    e->seq = ++next_seq;
    if (len == 0) {
      for (auto& item : e->data) {
        if (item.used && item.type == type) {
          memset(&item, 0, sizeof item);
          return;
        }
      }
      return;
    }
    if (len > kMaxDataLen || !bytes) return;
    DataItem* slot = nullptr;
    for (auto& item : e->data) {
      if (item.used && item.type == type) {
        slot = &item;
        break;
      }
      if (!slot && !item.used) slot = &item;
    }
    if (!slot) slot = &e->data[0];
    slot->used = true;
    slot->type = type;
    slot->len = len;
    memset(slot->bytes, 0, sizeof slot->bytes);
    memcpy(slot->bytes, bytes, len);
  }

  LookupResult get_data(const uint8_t id[16], uint32_t type, uint8_t* out_buf, size_t out_cap,
                        uint32_t& out_len) const {
    out_len = 0;
    if (!id) return LookupResult::kNotFound;
    for (const auto& e : entries) {
      if (!e.used || memcmp(e.id, id, 16) != 0) continue;
      for (const auto& item : e.data) {
        if (!item.used || item.type != type) continue;
        out_len = item.len;
        if (out_cap < item.len) return LookupResult::kNoSpace;
        if (item.len > 0 && out_buf) memcpy(out_buf, item.bytes, item.len);
        return LookupResult::kFound;
      }
      if (type == kDataTypeNonce) {
        out_len = kNonceSize;
        if (out_cap < kNonceSize) return LookupResult::kNoSpace;
        if (out_buf) memcpy(out_buf, e.nonce, kNonceSize);
        return LookupResult::kFound;
      }
      return LookupResult::kNotFound;
    }
    return LookupResult::kNotFound;
  }

  void copy_data(const uint8_t src_id[16], const uint8_t dst_id[16], uint32_t type) {
    if (!src_id || !dst_id) return;
    for (const auto& e : entries) {
      if (!e.used || memcmp(e.id, src_id, 16) != 0) continue;
      for (const auto& item : e.data) {
        if (!item.used || item.type != type) continue;
        uint8_t tmp[kMaxDataLen];
        const uint32_t len = item.len;
        memcpy(tmp, item.bytes, len);
        set_data(dst_id, type, tmp, len);
        return;
      }
      return;
    }
  }

  void set_env(uint32_t var_id, const uint8_t* bytes, uint32_t len) {
    if (len == 0) {
      for (auto& item : env) {
        if (item.used && item.var_id == var_id) {
          memset(&item, 0, sizeof item);
          return;
        }
      }
      return;
    }
    if (len > kMaxEnvLen || !bytes) return;
    EnvItem* slot = nullptr;
    for (auto& item : env) {
      if (item.used && item.var_id == var_id) {
        slot = &item;
        break;
      }
      if (!item.used) {
        slot = &item;
        break;
      }
      if (!slot || item.seq < slot->seq) slot = &item;
    }
    slot->used = true;
    slot->var_id = var_id;
    slot->len = len;
    slot->seq = ++next_seq;
    memset(slot->bytes, 0, sizeof slot->bytes);
    memcpy(slot->bytes, bytes, len);
  }

  LookupResult get_env(uint32_t var_id, uint8_t* out_buf, size_t out_cap,
                       uint32_t& out_len) const {
    out_len = 0;
    for (const auto& item : env) {
      if (!item.used || item.var_id != var_id) continue;
      out_len = item.len;
      if (out_cap < item.len) return LookupResult::kNoSpace;
      if (item.len > 0 && out_buf) memcpy(out_buf, item.bytes, item.len);
      return LookupResult::kFound;
    }
    return LookupResult::kNotFound;
  }

 private:
  Entry* find(const uint8_t id[16]) {
    if (!id) return nullptr;
    for (auto& e : entries)
      if (e.used && !memcmp(e.id, id, 16)) return &e;
    return nullptr;
  }
};
// Satisfied reply for verify-ACL-constraint (0x0b / 0x20) when the evaluated constraint is
// DER BOOLEAN true (an empty-flag SecAccessControl with no passcode or biometric
// requirement): verdict 1 (satisfied), followed by a 0-byte leaf requirement
// (type 6, state 2 = satisfied, priority 1, data length 0). ACMLib's requirement allocator
// requires 1..10 children on AND/OR types (4/5), so a 0-child AND returns -3 (LAErrorParameter).
constexpr uint32_t kSatisfiedEmpty[] = {1, 6, 2, 1, 0};

// Unsatisfied reply with no satisfiable UI mechanism (used for DER BOOLEAN false constraints):
// verdict 0 (not satisfied), 0-byte leaf requirement with state 1 (not met).
constexpr uint32_t kUnsatisfiedEmpty[] = {0, 6, 1, 1, 0};

// Validates an external-form lookup request (commands 0x12 and 0x25): 8-byte header followed
// by the 16-byte externalized context identifier. Sets `non_zero` when any id byte is non-zero.
inline bool external_form_request(const void* request, size_t size, bool& non_zero) {
  if (!request || size != kPrefixSize) return false;
  const auto* id = static_cast<const uint8_t*>(request) + kHeaderSize;
  uint8_t acc = 0;
  for (size_t i = 0; i < kContextIdSize; ++i) acc |= id[i];
  non_zero = acc != 0;
  return true;
}

enum class AclVerdict {
  kInvalid,
  kSatisfied,
  kUnsatisfiedPasscode,
  kUnsatisfiedDenied,
};

// Minimal check that [data, data + len) is a single complete DER TLV with expected tag.
inline bool exact_der_tlv(const uint8_t* data, size_t len, uint8_t expected_tag) {
  if (!data || len < 2 || data[0] != expected_tag) return false;
  size_t off = 2;
  size_t body = data[1];
  if (body & 0x80) {
    const size_t n = body & 0x7f;
    if (n == 0 || n > 4 || len < 2 + n) return false;
    if (data[2] == 0) return false;  // non-minimal length encoding
    body = 0;
    for (size_t i = 0; i < n; ++i) body = (body << 8) | data[2 + i];
    if (body < 0x80) return false;  // should have used short form
    off = 2 + n;
  }
  return len - off == body;
}

// Verify-ACL-constraint request layout (commands 0x0b and 0x20):
//   header (8) | context (16) | constraint_len (u32) | constraint[constraint_len]
//   [| op_len (u32) | op[op_len]]   (only for command 0x20, VerifyAclConstraintForOperation)
//   | preflight (u8) | max_global_cred_age (u32)
//   | param_count (u32) | param_count * (type u32, len u32, data[len])
//
// Only an explicit DER BOOLEAN true ({0x01, 0x01, 0xff}, or {0x01, 0x01, 0x01} from
// Security's der_encode_boolean) is answered as satisfied. Any structured DER dictionary
// constraint (passcode, biometry, user presence, companion, k-of-n) returns
// kUnsatisfiedPasscode; DER BOOLEAN false returns kUnsatisfiedDenied.
inline AclVerdict verify_acl_constraint(const void* request, size_t size, bool has_operation) {
  if (!request || size < kPrefixSize) return AclVerdict::kInvalid;
  const auto* in = static_cast<const uint8_t*>(request);
  size_t at = kPrefixSize;
  auto word = [&](uint32_t& v) {
    if (size - at < 4) return false;
    memcpy(&v, in + at, 4);
    at += 4;
    return true;
  };

  uint32_t constraint_len = 0;
  if (!word(constraint_len) || constraint_len == 0 || constraint_len > size - at)
    return AclVerdict::kInvalid;
  const uint8_t* constraint = in + at;
  at += constraint_len;

  if (has_operation) {
    uint32_t op_len = 0;
    if (!word(op_len) || op_len > size - at) return AclVerdict::kInvalid;
    at += op_len;
  }

  // preflight (1 byte) + max_global_cred_age (4 bytes)
  if (size - at < 5) return AclVerdict::kInvalid;
  at += 5;

  uint32_t params = 0;
  if (!word(params)) return AclVerdict::kInvalid;
  for (uint32_t i = 0; i < params; ++i) {
    uint32_t type = 0, bytes = 0;
    if (!word(type) || !word(bytes) || bytes > size - at) return AclVerdict::kInvalid;
    at += bytes;
  }
  if (at != size) return AclVerdict::kInvalid;

  if (constraint_len == 3 && constraint[0] == 0x01 && constraint[1] == 0x01) {
    if (constraint[2] == 0xff || constraint[2] == 0x01) return AclVerdict::kSatisfied;
    if (constraint[2] == 0x00) return AclVerdict::kUnsatisfiedDenied;
    return AclVerdict::kInvalid;
  }
  if (exact_der_tlv(constraint, constraint_len, 0x31)) return AclVerdict::kUnsatisfiedPasscode;
  return AclVerdict::kInvalid;
}

// The request: the command header (8 bytes), the context (16), the policy's name and its
// NUL, then flags and parameters. Returns the NUL-terminated policy name, or nullptr if
// missing/unterminated.
inline const char* policy_name(const void* request, size_t size) {
  constexpr size_t kName = 8 + 16;
  if (!request || size <= kName) return nullptr;
  const auto* name = static_cast<const char*>(request) + kName;
  return memchr(name, 0, size - kName) ? name : nullptr;
}

// True where the request holds a name and it is one of the device owner's policies
// (DeviceOwnerAuthentication*, or on macOS also DeviceAdminAuthentication*); other policies
// are not answered here.
inline bool device_owner_policy(const void* request, size_t size, bool allow_admin = false) {
  const char* name = policy_name(request, size);
  if (!name) return false;
  constexpr char kOwnerPrefix[] = "DeviceOwnerAuthentication";
  constexpr char kAdminPrefix[] = "DeviceAdminAuthentication";
  return !strncmp(name, kOwnerPrefix, sizeof kOwnerPrefix - 1) ||
         (allow_admin && !strncmp(name, kAdminPrefix, sizeof kAdminPrefix - 1));
}

// GetEnvironmentVariable (command 0x19): header (8 bytes) followed by the variable's u32
// id. On macOS, SecurityAgent queries variables 16 and 20 at login for preboot/SmartCard
// token credentials; answering them with 4 zero bytes makes SecurityAgent treat "" as a
// paired SmartCard user and poll ctkd for 120 seconds before showing the login window.
// Answering them as absent (kIOReturnNotFound) lets login proceed immediately, while other
// variables keep their 4-byte zero reply.
inline bool absent_env_variable(const void* request, size_t size) {
  if (size < 8 + 4) return false;
  uint32_t id = 0;
  memcpy(&id, static_cast<const uint8_t*>(request) + 8, 4);
  return id == 16 || id == 20;
}

// SEPControl's request: the command header (8 bytes: 'DRCS', 0x33, version), the context
// (16), a parameter count (u32) and that many parameters (type u32, length u32, data), then
// the input's length (u32) and the input. Sets `length` to the number of bytes the answer
// carries after its own length word; false where the request does not hold together.
//
// The one input known here is {1, 2, 0} (three u32): the Stolen Device Protection ratchet's
// configuration and status. All zero is a ratchet that was never started, which is that of
// a device with no passcode. Everything else (such as {1, 1, 0}, the ratchet's reset) is
// answered empty.
inline bool sep_control(const void* request, size_t size, uint32_t& length) {
  const auto* in = static_cast<const uint8_t*>(request);
  size_t at = 8 + 16;
  auto word = [&](uint32_t& v) {
    if (size < 4 || at > size - 4) return false;
    memcpy(&v, in + at, 4);
    at += 4;
    return true;
  };
  uint32_t parameters = 0, input = 0;
  if (!word(parameters)) return false;
  for (uint32_t i = 0; i < parameters; ++i) {
    uint32_t type = 0, bytes = 0;
    if (!word(type) || !word(bytes) || bytes > size - at) return false;
    at += bytes;
  }
  if (!word(input) || input > size - at) return false;
  length = 0;
  if (input == 12) {
    uint32_t code = 0, operation = 0;
    if (!word(code) || !word(operation)) return false;
    if (code == 1 && operation == 2) length = kRatchetStateSize;
  }
  return true;
}

}  // namespace idroid::acm
