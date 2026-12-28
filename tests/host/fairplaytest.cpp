// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit test for kernel/fairplay.cpp (clean-room FairPlay cryptid=1 decryption):
// verifies AES-128, MD5, SHA-1, SHA-256 known-answer vectors, credential parsing,
// synthetic SINF/SUPF round-trip decryption, missing-credential EAUTH fallback, and
// decrypted range tracking for mremap_encrypted.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../../kernel/fairplay.h"

using namespace idroid::fairplay;

static int failures = 0;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static void push_be32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
  v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
  v.push_back(static_cast<uint8_t>(x & 0xFF));
}

static std::vector<uint8_t> make_atom(const char typ[4], const std::vector<uint8_t>& body) {
  std::vector<uint8_t> out;
  push_be32(out, static_cast<uint32_t>(8 + body.size()));
  out.insert(out.end(), typ, typ + 4);
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

int main() {
  // 1. FIPS-197 Appendix B AES-128 ECB test vector.
  const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                           0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  const uint8_t pt[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
                          0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34};
  const uint8_t want_ct[16] = {0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
                               0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32};
  uint8_t got_ct[16] = {};
  aes128_ecb_encrypt(key, pt, got_ct);
  check(memcmp(got_ct, want_ct, 16) == 0, "AES-128 ECB FIPS-197 vector");

  // 2. AES-128 CBC encrypt/decrypt round-trip (in-place).
  const uint8_t iv[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
  std::vector<uint8_t> buf(64, 0xA5);
  for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i * 3 + 7);
  std::vector<uint8_t> ct(buf.size());
  aes128_cbc_encrypt(key, iv, buf.data(), ct.data(), buf.size());
  check(aes128_cbc_decrypt(key, iv, ct.data(), ct.data(), ct.size()) && ct == buf,
        "AES-128 CBC in-place round-trip");

  // 3. RFC 1321 MD5("abc"), FIPS-180-4 SHA-1("abc"), SHA-256("abc").
  const uint8_t md5_want[16] = {0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                                0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72};
  uint8_t md5_got[16] = {};
  md5(reinterpret_cast<const uint8_t*>("abc"), 3, md5_got);
  check(memcmp(md5_got, md5_want, 16) == 0, "MD5('abc')");

  const uint8_t sha1_want[20] = {0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                                 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
  uint8_t sha1_got[20] = {};
  sha1(reinterpret_cast<const uint8_t*>("abc"), 3, sha1_got);
  check(memcmp(sha1_got, sha1_want, 20) == 0, "SHA-1('abc')");

  const uint8_t sha256_want[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                   0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                   0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                   0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
  uint8_t sha256_got[32] = {};
  sha256(reinterpret_cast<const uint8_t*>("abc"), 3, sha256_got);
  check(memcmp(sha256_got, sha256_want, 32) == 0, "SHA-256('abc')");

  // 4. Credential parsing (raw16 and hex32).
  uint8_t raw_cred[16];
  for (int i = 0; i < 16; ++i) raw_cred[i] = static_cast<uint8_t>(0x10 + i);
  Credential c_raw, c_hex;
  check(parse_credential(raw_cred, 16, &c_raw) && c_raw.kind == CredKind::Raw16 &&
            c_raw.aes_key[0] == (0x10 ^ 0x30),
        "parse raw16 credential");
  const char* hex_str = "101112131415161718191a1b1c1d1e1f\n";
  check(parse_credential(reinterpret_cast<const uint8_t*>(hex_str), strlen(hex_str), &c_hex) &&
            c_hex.kind == CredKind::Hex32 &&
            memcmp(c_hex.aes_key, c_raw.aes_key, 16) == 0,
        "parse hex32 credential");

  // 5. Synthetic SINF + SUPF v5 + 4 KiB page encryption & Session::decrypt_range round-trip.
  uint8_t work16[16];
  for (int i = 0; i < 16; ++i) work16[i] = static_cast<uint8_t>(0xC0 + i);
  uint8_t righ[80] = {};
  uint8_t name[256] = {};
  memcpy(name, "TestApp", 7);
  uint8_t iviv[16] = {};
  for (int i = 0; i < 16; ++i) iviv[i] = static_cast<uint8_t>(0x55 + i);

  std::vector<uint8_t> clear_priv;
  clear_priv.insert(clear_priv.end(), {'i', 't', 'u', 'n'});
  clear_priv.resize(16, 0);
  auto push_atom = [&](const char t[4], const uint8_t* d, size_t n) {
    auto a = make_atom(t, std::vector<uint8_t>(d, d + n));
    clear_priv.insert(clear_priv.end(), a.begin(), a.end());
  };
  uint8_t z16[16] = {};
  push_atom("key ", work16, 16);
  push_atom("iviv", z16, 16);
  push_atom("tmpr", z16, 16);
  push_atom("righ", righ, sizeof righ);
  push_atom("name", name, sizeof name);
  // clear_priv is 16 + 24*3 + 88 + 264 = 440 bytes (trailer = 8 zero bytes).
  check(clear_priv.size() == 440, "synthetic clear_priv size == 440");

  std::vector<uint8_t> iv_src;
  iv_src.insert(iv_src.end(), name, name + 7);
  iv_src.insert(iv_src.end(), iviv, iviv + 16);
  uint8_t priv_iv[16] = {};
  md5(iv_src.data(), iv_src.size(), priv_iv);
  std::vector<uint8_t> enc_priv(440, 0);
  aes128_cbc_encrypt(c_raw.aes_key, priv_iv, clear_priv.data(), enc_priv.data(), 432);

  std::vector<uint8_t> schi_body;
  auto add_field = [&](const char t[4], const uint8_t* d, size_t n) {
    auto a = make_atom(t, std::vector<uint8_t>(d, d + n));
    schi_body.insert(schi_body.end(), a.begin(), a.end());
  };
  uint8_t user_be[4] = {0x12, 0x34, 0x56, 0x78};
  uint8_t key_be[4] = {0x00, 0x00, 0x00, 0x02};
  add_field("user", user_be, 4);
  add_field("key ", key_be, 4);
  add_field("iviv", iviv, 16);
  add_field("righ", righ, sizeof righ);
  add_field("name", name, sizeof name);
  add_field("priv", enc_priv.data(), enc_priv.size());
  auto sinf_bytes = make_atom("sinf", make_atom("schi", schi_body));

  // Build SUPF v5 for arm64 (0x0100000C, subtype 0) with 1 page record.
  uint8_t wrapped[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  uint8_t page_iv[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
  std::vector<uint8_t> arch_body;
  push_be32(arch_body, 0x0100000Cu);
  push_be32(arch_body, 0);
  push_be32(arch_body, 1);  // 1 page
  arch_body.insert(arch_body.end(), wrapped, wrapped + 16);
  arch_body.insert(arch_body.end(), page_iv, page_iv + 16);

  std::vector<uint8_t> supf_bytes;
  supf_bytes.push_back(5);  // variant 5
  supf_bytes.push_back(0);
  supf_bytes.push_back(0);
  supf_bytes.push_back(0);
  push_be32(supf_bytes, static_cast<uint32_t>(8 + arch_body.size()));
  push_be32(supf_bytes, 1);  // arch_count
  push_be32(supf_bytes, static_cast<uint32_t>(arch_body.size()));
  supf_bytes.insert(supf_bytes.end(), arch_body.begin(), arch_body.end());

  Session sess;
  check(init_session_from_buffers(sinf_bytes.data(), sinf_bytes.size(),
                                  supf_bytes.data(), supf_bytes.size(),
                                  {c_raw}, 0x0100000Cu, 0, 0x4000, kPageSize, &sess),
        "init_session_from_buffers succeeds with matching cred");

  // Encrypt a 4 KiB page using the derived page key and decrypt it back via Session.
  std::vector<uint8_t> plain_page(kPageSize);
  for (size_t i = 0; i < kPageSize; ++i) plain_page[i] = static_cast<uint8_t>((i * 13 + 5) & 0xFF);
  uint8_t page_key[16] = {}, rel_key[16] = {};
  derive_page_key(wrapped, 0x4000, work16, page_key);
  derive_page_key(wrapped, 0, work16, rel_key);
  check(memcmp(page_key, rel_key, 16) != 0, "file offset changes derived page key");
  std::vector<uint8_t> enc_page(kPageSize);
  aes128_cbc_encrypt(page_key, page_iv, plain_page.data(), enc_page.data(), kPageSize);
  check(sess.decrypt_range(enc_page.data(), 0x4000, kPageSize) == kPageSize &&
            enc_page == plain_page,
        "Session::decrypt_range recovers exact plaintext page");

  // Wrong credential must fail cleanly (ensuring EAUTH fallback).
  Credential wrong_cred = c_raw;
  wrong_cred.aes_key[0] ^= 0xFF;
  Session bad_sess;
  check(!init_session_from_buffers(sinf_bytes.data(), sinf_bytes.size(),
                                   supf_bytes.data(), supf_bytes.size(),
                                   {wrong_cred}, 0x0100000Cu, 0, 0x4000, kPageSize, &bad_sess),
        "wrong credential rejected cleanly");

  // Range tracking.
  clear_decrypted_ranges();
  note_decrypted_range(0x100000, 0x104000);
  check(is_decrypted_range(0x100000, 0x4000) && is_decrypted_range(0x101000, 0x1000) &&
            !is_decrypted_range(0x100000, 0x8000),
        "decrypted range tracking bounds check");

  if (failures) {
    fprintf(stderr, "fairplaytest: %d failed\n", failures);
    return 1;
  }
  printf("fairplaytest: all ok\n");
  return 0;
}
