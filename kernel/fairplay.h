// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room FairPlay cryptid=1 load-time decryptor for ikernel.
// Decrypts App Store executables, extensions, and dylibs/frameworks strictly inside
// MAP_PRIVATE guest memory when matching per-account credentials live under
// /private/var/idroid/fairplay/. Disk files and original Apple CMS signatures are
// never modified.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace idroid::fairplay {

inline constexpr uint32_t kPageSize = 4096;

enum class CredKind : uint8_t {
  None = 0,
  Raw16 = 1,
  Hex32 = 2,
  Fpsenr1 = 3,
  Fpsenr2 = 4,
};

struct Credential {
  CredKind kind = CredKind::None;
  bool has_selector = false;
  uint32_t user_id = 0;
  uint32_t key_id = 0;
  uint8_t aes_key[16] = {};
  uint8_t whitening[16] = {};
  bool has_custom_decode = false;
  uint8_t input_decode[16 * 256] = {};
};

struct Sinf {
  uint32_t user_id = 0;
  uint32_t key_id = 0;
  uint8_t iviv[16] = {};
  uint8_t name[256] = {};
  size_t name_len = 0;
  size_t name_trim_len = 0;
  uint8_t righ[256] = {};
  size_t righ_len = 0;
  uint8_t priv[624] = {};
  size_t priv_len = 0;
};

struct SupfArch {
  uint32_t cpu_type = 0;
  uint32_t cpu_subtype = 0;
  uint32_t page_count = 0;
  size_t records_offset = 0;
  bool has_sig_sha1 = false;
  uint8_t sig_sha1[20] = {};
};

struct Supf {
  uint8_t variant = 0;  // 3 or 5
  std::vector<SupfArch> archs;
};

// Low-level cryptographic primitives (exposed for unit tests).
void aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                        const uint8_t* in, uint8_t* out, size_t len);
bool aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                        const uint8_t* in, uint8_t* out, size_t len);
void md5(const uint8_t* data, size_t len, uint8_t out[16]);
void sha1(const uint8_t* data, size_t len, uint8_t out[20]);
void sha256(const uint8_t* data, size_t len, uint8_t out[32]);

// FairPlay format helpers (exposed for unit tests).
bool parse_credential(const uint8_t* buf, size_t len, Credential* out);
bool parse_sinf(const uint8_t* buf, size_t len, Sinf* out);
bool derive_work16(const Credential& cred, const Sinf& sinf, uint8_t work16_out[16]);
bool parse_supf(const uint8_t* buf, size_t len, Supf* out);
void page_fold(const uint8_t in[16], uint8_t out[16]);
void derive_page_key(const uint8_t wrapped16[16], uint64_t page_byte_offset,
                     const uint8_t work16[16], uint8_t page_key_out[16]);

// Active decryption session for a single encrypted Mach-O slice.
struct Session {
  uint8_t work16[16] = {};
  uint32_t cryptoff = 0;
  uint32_t cryptsize = 0;
  uint32_t page_count = 0;
  std::vector<uint8_t> records;  // page_count * 32 bytes (wrapped16 + iv16)

  // Decrypts the portion of [buf_file_off, buf_file_off + buf_len) overlapping
  // [cryptoff, cryptoff + cryptsize) in place. Only complete 4 KiB pages are
  // decrypted. Returns number of bytes decrypted (0 if no overlap or out of range).
  size_t decrypt_range(uint8_t* buf, uint64_t buf_file_off, size_t buf_len) const;
};

// Initializes a Session directly from parsed in-memory artifacts (used by unit tests).
bool init_session_from_buffers(const uint8_t* sinf_buf, size_t sinf_len,
                               const uint8_t* supf_buf, size_t supf_len,
                               const std::vector<Credential>& creds,
                               uint32_t cpu_type, uint32_t cpu_subtype,
                               uint32_t cryptoff, uint32_t cryptsize,
                               Session* out);

// Discovers SC_Info/*.sinf + *.supf for host_path and loads matching credentials from
// guest /private/var/idroid/fairplay/. Returns false if absent or key mismatch.
bool open_for_binary(const char* host_path, uint64_t slice_offset,
                     uint32_t cpu_type, uint32_t cpu_subtype,
                     uint32_t cryptoff, uint32_t cryptsize,
                     Session* out);

// Process-local registry of memory ranges already decrypted in MAP_PRIVATE mappings
// (queried by syscall mremap_encrypted).
void clear_decrypted_ranges();
void note_decrypted_range(uint64_t start, uint64_t end);
bool is_decrypted_range(uint64_t addr, uint64_t len);

}  // namespace idroid::fairplay
