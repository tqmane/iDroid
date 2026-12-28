// SPDX-License-Identifier: GPL-3.0-or-later

#include "fairplay.h"
#include "log.h"
#include "path.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace idroid::fairplay {

namespace {

// ---- Byte order & secure zero helpers ----

void secure_zero(void* ptr, size_t len) {
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) p[i] = 0;
}

inline uint16_t rd_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline uint32_t rd_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
inline uint32_t rd_le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline void wr_be16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v & 0xFF);
}
inline void wr_be64(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (56 - i * 8)) & 0xFF);
}
inline void wr_le32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFF);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}
inline void wr_be32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
  p[3] = static_cast<uint8_t>(v & 0xFF);
}

// ---- Clean-room FIPS-197 AES-128 ----

constexpr uint8_t kSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

constexpr uint8_t kInvSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
};

constexpr uint8_t kRcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

inline uint8_t xtime(uint8_t x) {
  return static_cast<uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

inline uint8_t gmul(uint8_t a, uint8_t b) {
  uint8_t r = 0;
  for (int i = 0; i < 8; ++i) {
    if (b & 1) r ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return r;
}

void aes128_expand_key(const uint8_t key[16], uint8_t rk[176]) {
  memcpy(rk, key, 16);
  for (int i = 16; i < 176; i += 4) {
    uint8_t t[4] = {rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]};
    if ((i % 16) == 0) {
      uint8_t tmp = t[0];
      t[0] = static_cast<uint8_t>(kSbox[t[1]] ^ kRcon[i / 16]);
      t[1] = kSbox[t[2]];
      t[2] = kSbox[t[3]];
      t[3] = kSbox[tmp];
    }
    for (int j = 0; j < 4; ++j) rk[i + j] = static_cast<uint8_t>(rk[i - 16 + j] ^ t[j]);
  }
}

void aes128_encrypt_block_rk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16];
  for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[i]);
  for (int r = 1; r <= 10; ++r) {
    uint8_t t[16];
    for (int i = 0; i < 16; ++i) t[i] = kSbox[s[i]];
    // ShiftRows
    uint8_t sh[16] = {
        t[0], t[5], t[10], t[15],
        t[4], t[9], t[14], t[3],
        t[8], t[13], t[2], t[7],
        t[12], t[1], t[6], t[11],
    };
    if (r < 10) {
      for (int c = 0; c < 4; ++c) {
        uint8_t a0 = sh[c * 4], a1 = sh[c * 4 + 1], a2 = sh[c * 4 + 2], a3 = sh[c * 4 + 3];
        uint8_t xr = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
        s[c * 4 + 0] = static_cast<uint8_t>(a0 ^ xr ^ xtime(static_cast<uint8_t>(a0 ^ a1)));
        s[c * 4 + 1] = static_cast<uint8_t>(a1 ^ xr ^ xtime(static_cast<uint8_t>(a1 ^ a2)));
        s[c * 4 + 2] = static_cast<uint8_t>(a2 ^ xr ^ xtime(static_cast<uint8_t>(a2 ^ a3)));
        s[c * 4 + 3] = static_cast<uint8_t>(a3 ^ xr ^ xtime(static_cast<uint8_t>(a3 ^ a0)));
      }
    } else {
      memcpy(s, sh, 16);
    }
    const uint8_t* round_k = rk + r * 16;
    for (int i = 0; i < 16; ++i) s[i] ^= round_k[i];
  }
  memcpy(out, s, 16);
}

void aes128_decrypt_block_rk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16];
  for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[160 + i]);
  for (int r = 9; r >= 0; --r) {
    // InvShiftRows
    uint8_t sh[16] = {
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    };
    const uint8_t* round_k = rk + r * 16;
    for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(kInvSbox[sh[i]] ^ round_k[i]);
    if (r > 0) {
      for (int c = 0; c < 4; ++c) {
        uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
        s[c * 4 + 0] = static_cast<uint8_t>(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9));
        s[c * 4 + 1] = static_cast<uint8_t>(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13));
        s[c * 4 + 2] = static_cast<uint8_t>(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11));
        s[c * 4 + 3] = static_cast<uint8_t>(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14));
      }
    }
  }
  memcpy(out, s, 16);
}

// ---- Clean-room RFC 1321 MD5 ----

inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32 - n)); }

void md5_block(uint32_t st[4], const uint8_t blk[64]) {
  static constexpr uint32_t kShift[64] = {
      7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
      5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
      4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
      6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21,
  };
  static constexpr uint32_t kConst[64] = {
      0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
      0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
      0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
      0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
      0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
      0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
      0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
      0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u,
  };
  uint32_t m[16];
  for (int i = 0; i < 16; ++i) m[i] = rd_le32(blk + i * 4);
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
  for (uint32_t i = 0; i < 64; ++i) {
    uint32_t f, g;
    if (i < 16) { f = (b & c) | (~b & d); g = i; }
    else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
    else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
    else { f = c ^ (b | ~d); g = (7 * i) & 15; }
    uint32_t tmp = d;
    d = c;
    c = b;
    b = b + rotl32(a + f + kConst[i] + m[g], kShift[i]);
    a = tmp;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d;
}

// ---- Clean-room FIPS-180-4 SHA-1 & SHA-256 ----

void sha1_block(uint32_t st[5], const uint8_t blk[64]) {
  uint32_t w[80];
  for (int i = 0; i < 16; ++i) w[i] = rd_be32(blk + i * 4);
  for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
  for (int i = 0; i < 80; ++i) {
    uint32_t f, k;
    if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
    else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
    else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
    else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
    uint32_t t = rotl32(a, 5) + f + e + k + w[i];
    e = d; d = c; c = rotl32(b, 30); b = a; a = t;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;
}

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

void sha256_block(uint32_t st[8], const uint8_t blk[64]) {
  static constexpr uint32_t kK[64] = {
      0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
      0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
      0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
      0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
      0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
      0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
      0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
      0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u,
  };
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) w[i] = rd_be32(blk + i * 4);
  for (int i = 16; i < 64; ++i) {
    uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
  uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
  for (int i = 0; i < 64; ++i) {
    uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + S1 + ch + kK[i] + w[i];
    uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d;
  st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

// ---- Credential & SINF/SUPF helpers ----

int hex_nibble(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

void init_identity_decode(uint8_t tbl[16 * 256]) {
  for (unsigned p = 0; p < 16; ++p) {
    for (unsigned v = 0; v < 256; ++v) tbl[p * 256 + v] = static_cast<uint8_t>(v);
  }
}

bool validate_byte_permutations(const uint8_t tbl[16 * 256], bool* is_identity) {
  bool id = true;
  for (unsigned p = 0; p < 16; ++p) {
    bool seen[256] = {};
    for (unsigned v = 0; v < 256; ++v) {
      uint8_t b = tbl[p * 256 + v];
      if (seen[b]) return false;
      seen[b] = true;
      if (b != v) id = false;
    }
  }
  if (is_identity) *is_identity = id;
  return true;
}

struct Atom {
  char type[4];
  size_t start;
  size_t end;
};

bool parse_atoms(const uint8_t* buf, size_t start, size_t end,
                 Atom* out, size_t cap, size_t* count_out) {
  size_t cur = start, cnt = 0;
  while (cur < end) {
    if (end - cur < 8) return false;
    uint32_t sz = rd_be32(buf + cur);
    if (sz < 8 || sz > end - cur || cnt >= cap) return false;
    memcpy(out[cnt].type, buf + cur + 4, 4);
    out[cnt].start = cur + 8;
    out[cnt].end = cur + sz;
    ++cnt;
    cur += sz;
  }
  *count_out = cnt;
  return true;
}

int find_unique_atom(const Atom* atoms, size_t count, const char typ[4]) {
  int found = -1;
  for (size_t i = 0; i < count; ++i) {
    if (memcmp(atoms[i].type, typ, 4) == 0) {
      if (found >= 0) return -2;
      found = static_cast<int>(i);
    }
  }
  return found;
}

bool validate_clear_priv_atoms(const uint8_t* atoms, size_t len,
                               const uint8_t* vis_righ, size_t vis_righ_len,
                               uint8_t work16_out[16]) {
  if (len != 24 + 24 + 24 + 8 + vis_righ_len + 264) return false;
  size_t pos = 0;
  if (rd_be32(atoms + pos) != 24 || memcmp(atoms + pos + 4, "key ", 4) != 0) return false;
  const uint8_t* cand = atoms + pos + 8;
  pos += 24;
  if (rd_be32(atoms + pos) != 24 || memcmp(atoms + pos + 4, "iviv", 4) != 0) return false;
  pos += 24;
  if (rd_be32(atoms + pos) != 24 || memcmp(atoms + pos + 4, "tmpr", 4) != 0) return false;
  pos += 24;
  uint32_t rsz = rd_be32(atoms + pos);
  if (rsz != static_cast<uint32_t>(8 + vis_righ_len) ||
      memcmp(atoms + pos + 4, "righ", 4) != 0 ||
      memcmp(atoms + pos + 8, vis_righ, vis_righ_len) != 0) {
    return false;
  }
  pos += rsz;
  if (rd_be32(atoms + pos) != 264 || memcmp(atoms + pos + 4, "name", 4) != 0) return false;
  memcpy(work16_out, cand, 16);
  return true;
}

bool read_file_vec(const std::string& p, std::vector<uint8_t>& out, size_t max_bytes) {
  out.clear();
  int fd = open(p.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st {};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      static_cast<size_t>(st.st_size) > max_bytes) {
    close(fd);
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out.size()) {
    ssize_t n = read(fd, out.data() + off, out.size() - off);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      out.clear();
      return false;
    }
    off += static_cast<size_t>(n);
  }
  close(fd);
  return true;
}

// Credential cache (refreshed when directory mtime changes).
std::mutex g_cred_mu;
time_t g_cred_dir_mtime = 0;
std::vector<Credential> g_cached_creds;

std::vector<Credential> load_credentials_cached() {
  char host_dir[path::kMax];
  if (path::resolve("/private/var/idroid/fairplay", true, host_dir) != 0) return {};
  struct stat dst {};
  if (stat(host_dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) return {};

  std::lock_guard<std::mutex> lock(g_cred_mu);
  if (dst.st_mtime == g_cred_dir_mtime && !g_cached_creds.empty()) {
    return g_cached_creds;
  }
  g_cached_creds.clear();
  g_cred_dir_mtime = dst.st_mtime;

  DIR* d = opendir(host_dir);
  if (!d) return {};
  struct dirent* ent;
  while ((ent = readdir(d)) != nullptr && g_cached_creds.size() < 32) {
    if (ent->d_name[0] == '.') continue;
    std::string full = std::string(host_dir) + "/" + ent->d_name;
    std::vector<uint8_t> raw;
    if (!read_file_vec(full, raw, 8192)) continue;
    Credential c;
    if (parse_credential(raw.data(), raw.size(), &c)) {
      g_cached_creds.push_back(c);
    }
    secure_zero(raw.data(), raw.size());
  }
  closedir(d);
  return g_cached_creds;
}

// Process-local decrypted range registry for mremap_encrypted.
constexpr size_t kMaxRanges = 128;
struct DecRange {
  uint64_t lo;
  uint64_t hi;
};
DecRange g_ranges[kMaxRanges];
size_t g_range_count = 0;

}  // namespace

// ---- Public crypto primitives ----

void aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[176];
  aes128_expand_key(key, rk);
  aes128_encrypt_block_rk(rk, in, out);
  secure_zero(rk, sizeof rk);
}

void aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                        const uint8_t* in, uint8_t* out, size_t len) {
  uint8_t rk[176];
  aes128_expand_key(key, rk);
  uint8_t prev[16];
  memcpy(prev, iv, 16);
  for (size_t off = 0; off + 16 <= len; off += 16) {
    uint8_t x[16];
    for (int i = 0; i < 16; ++i) x[i] = static_cast<uint8_t>(in[off + i] ^ prev[i]);
    aes128_encrypt_block_rk(rk, x, out + off);
    memcpy(prev, out + off, 16);
  }
  secure_zero(rk, sizeof rk);
  secure_zero(prev, sizeof prev);
}

bool aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                        const uint8_t* in, uint8_t* out, size_t len) {
  if (!key || !iv || !in || !out || len == 0 || (len % 16) != 0) return false;
  uint8_t rk[176];
  aes128_expand_key(key, rk);
  uint8_t prev[16];
  memcpy(prev, iv, 16);
  for (size_t off = 0; off < len; off += 16) {
    uint8_t ct[16];
    memcpy(ct, in + off, 16);  // safe for in-place decryption (in == out)
    uint8_t pt[16];
    aes128_decrypt_block_rk(rk, ct, pt);
    for (int i = 0; i < 16; ++i) out[off + i] = static_cast<uint8_t>(pt[i] ^ prev[i]);
    memcpy(prev, ct, 16);
  }
  secure_zero(rk, sizeof rk);
  secure_zero(prev, sizeof prev);
  return true;
}

void md5(const uint8_t* data, size_t len, uint8_t out[16]) {
  uint32_t st[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
  size_t off = 0;
  while (len - off >= 64) {
    md5_block(st, data + off);
    off += 64;
  }
  uint8_t tail[128] = {};
  size_t rem = len - off;
  if (rem) memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  size_t total = (rem < 56) ? 64 : 128;
  uint64_t bits = static_cast<uint64_t>(len) * 8;
  wr_le32(tail + total - 8, static_cast<uint32_t>(bits & 0xFFFFFFFFu));
  wr_le32(tail + total - 4, static_cast<uint32_t>(bits >> 32));
  md5_block(st, tail);
  if (total == 128) md5_block(st, tail + 64);
  for (int i = 0; i < 4; ++i) wr_le32(out + i * 4, st[i]);
}

void sha1(const uint8_t* data, size_t len, uint8_t out[20]) {
  uint32_t st[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
  size_t off = 0;
  while (len - off >= 64) {
    sha1_block(st, data + off);
    off += 64;
  }
  uint8_t tail[128] = {};
  size_t rem = len - off;
  if (rem) memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  size_t total = (rem < 56) ? 64 : 128;
  wr_be64(tail + total - 8, static_cast<uint64_t>(len) * 8);
  sha1_block(st, tail);
  if (total == 128) sha1_block(st, tail + 64);
  for (int i = 0; i < 5; ++i) wr_be32(out + i * 4, st[i]);
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  uint32_t st[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };
  size_t off = 0;
  while (len - off >= 64) {
    sha256_block(st, data + off);
    off += 64;
  }
  uint8_t tail[128] = {};
  size_t rem = len - off;
  if (rem) memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  size_t total = (rem < 56) ? 64 : 128;
  wr_be64(tail + total - 8, static_cast<uint64_t>(len) * 8);
  sha256_block(st, tail);
  if (total == 128) sha256_block(st, tail + 64);
  for (int i = 0; i < 8; ++i) wr_be32(out + i * 4, st[i]);
}

// ---- Public FairPlay format helpers ----

bool parse_credential(const uint8_t* buf, size_t len, Credential* out) {
  if (!buf || !out || len == 0 || len > 8192) return false;
  *out = Credential{};

  if (len == 4184 && memcmp(buf, "FPSENR2\0", 8) == 0) {
    if (rd_le32(buf + 8) != 2 || rd_le32(buf + 12) != 4184) return false;
    bool is_id = true;
    if (!validate_byte_permutations(buf + 88, &is_id)) return false;
    out->kind = CredKind::Fpsenr2;
    out->has_selector = true;
    out->user_id = rd_le32(buf + 48);
    out->key_id = rd_le32(buf + 52);
    memcpy(out->aes_key, buf + 56, 16);
    memcpy(out->whitening, buf + 72, 16);
    memcpy(out->input_decode, buf + 88, 16 * 256);
    bool wz = true;
    for (int i = 0; i < 16; ++i) if (out->whitening[i] != 0) wz = false;
    out->has_custom_decode = !wz || !is_id;
    return true;
  }

  if (len == 4176 &&
      (memcmp(buf, "FPSENR1\0", 8) == 0 || memcmp(buf, "FPS26A4\0", 8) == 0)) {
    if (rd_le32(buf + 8) != 1 || rd_le32(buf + 12) != 4176) return false;
    bool is_id = true;
    if (!validate_byte_permutations(buf + 80, &is_id)) return false;
    out->kind = CredKind::Fpsenr1;
    memcpy(out->aes_key, buf + 48, 16);
    memcpy(out->whitening, buf + 64, 16);
    memcpy(out->input_decode, buf + 80, 16 * 256);
    bool wz = true;
    for (int i = 0; i < 16; ++i) if (out->whitening[i] != 0) wz = false;
    out->has_custom_decode = !wz || !is_id;
    return true;
  }

  if (len == 16) {
    out->kind = CredKind::Raw16;
    for (int i = 0; i < 16; ++i) out->aes_key[i] = static_cast<uint8_t>(buf[i] ^ 0x30);
    init_identity_decode(out->input_decode);
    return true;
  }

  if (len <= 128) {
    size_t s = 0, e = len;
    while (s < e && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r' || buf[s] == '\n')) ++s;
    while (e > s && (buf[e - 1] == ' ' || buf[e - 1] == '\t' || buf[e - 1] == '\r' || buf[e - 1] == '\n')) --e;
    if (e - s == 32) {
      uint8_t raw[16];
      for (int i = 0; i < 16; ++i) {
        int hi = hex_nibble(buf[s + i * 2]);
        int lo = hex_nibble(buf[s + i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        raw[i] = static_cast<uint8_t>((hi << 4) | lo);
      }
      out->kind = CredKind::Hex32;
      for (int i = 0; i < 16; ++i) out->aes_key[i] = static_cast<uint8_t>(raw[i] ^ 0x30);
      secure_zero(raw, sizeof raw);
      init_identity_decode(out->input_decode);
      return true;
    }
  }
  return false;
}

bool parse_sinf(const uint8_t* buf, size_t len, Sinf* out) {
  if (!buf || !out || len < 16 || len > 1024 * 1024) return false;
  *out = Sinf{};

  Atom roots[4];
  size_t rcnt = 0;
  if (!parse_atoms(buf, 0, len, roots, 4, &rcnt) || rcnt != 1 ||
      memcmp(roots[0].type, "sinf", 4) != 0 || roots[0].end != len) {
    return false;
  }

  Atom outer[16];
  size_t ocnt = 0;
  if (!parse_atoms(buf, roots[0].start, roots[0].end, outer, 16, &ocnt)) return false;
  int i_schi = find_unique_atom(outer, ocnt, "schi");
  if (i_schi < 0) return false;

  Atom fields[24];
  size_t fcnt = 0;
  if (!parse_atoms(buf, outer[i_schi].start, outer[i_schi].end, fields, 24, &fcnt)) return false;
  int i_user = find_unique_atom(fields, fcnt, "user");
  int i_key = find_unique_atom(fields, fcnt, "key ");
  int i_iviv = find_unique_atom(fields, fcnt, "iviv");
  int i_righ = find_unique_atom(fields, fcnt, "righ");
  int i_name = find_unique_atom(fields, fcnt, "name");
  int i_priv = find_unique_atom(fields, fcnt, "priv");
  if (i_user < 0 || i_key < 0 || i_iviv < 0 || i_righ < 0 || i_name < 0 || i_priv < 0) {
    return false;
  }
  if (fields[i_user].end - fields[i_user].start != 4 ||
      fields[i_key].end - fields[i_key].start != 4 ||
      fields[i_iviv].end - fields[i_iviv].start != 16) {
    return false;
  }
  size_t rlen = fields[i_righ].end - fields[i_righ].start;
  size_t nlen = fields[i_name].end - fields[i_name].start;
  size_t plen = fields[i_priv].end - fields[i_priv].start;
  if (rlen < 80 || rlen > 256 || (rlen % 8) != 0 || nlen == 0 || nlen > sizeof out->name ||
      plen != 360 + rlen || plen > sizeof out->priv) {
    return false;
  }
  size_t trailer = plen % 16;
  if (trailer != 0 && trailer != 8) return false;
  for (size_t t = plen - trailer; t < plen; ++t) {
    if (buf[fields[i_priv].start + t] != 0) return false;
  }

  out->user_id = rd_be32(buf + fields[i_user].start);
  out->key_id = rd_be32(buf + fields[i_key].start);
  memcpy(out->iviv, buf + fields[i_iviv].start, 16);
  memcpy(out->righ, buf + fields[i_righ].start, rlen);
  out->righ_len = rlen;
  memcpy(out->name, buf + fields[i_name].start, nlen);
  out->name_len = nlen;
  size_t nt = 0;
  while (nt < nlen && out->name[nt] != 0) ++nt;
  out->name_trim_len = nt;
  memcpy(out->priv, buf + fields[i_priv].start, plen);
  out->priv_len = plen;
  return true;
}

bool derive_work16(const Credential& cred, const Sinf& sinf, uint8_t work16_out[16]) {
  if (cred.kind == CredKind::None || sinf.priv_len < 48 || sinf.priv_len > sizeof sinf.priv) {
    return false;
  }
  size_t trailer = sinf.priv_len % 16;
  if (trailer != 0 && trailer != 8) return false;
  size_t enc_len = sinf.priv_len - trailer;

  uint8_t logical[624] = {};
  uint8_t dec1[624] = {};
  uint8_t work_a[16] = {};
  for (size_t i = 0; i < enc_len; ++i) {
    unsigned pos = static_cast<unsigned>(i & 15);
    uint8_t ext = static_cast<uint8_t>(sinf.priv[i] ^ cred.whitening[pos]);
    logical[i] = cred.input_decode[pos * 256 + ext];
  }
  bool p1_ok = false;
  if (aes128_cbc_decrypt(cred.aes_key, logical, logical + 16, dec1, enc_len - 16)) {
    p1_ok = validate_clear_priv_atoms(dec1, sinf.priv_len - 16, sinf.righ, sinf.righ_len, work_a);
  }

  uint8_t iv_src[256 + 16] = {};
  uint8_t iv[16] = {};
  uint8_t clear2[624] = {};
  uint8_t work_b[16] = {};
  if (sinf.name_trim_len) memcpy(iv_src, sinf.name, sinf.name_trim_len);
  memcpy(iv_src + sinf.name_trim_len, sinf.iviv, 16);
  md5(iv_src, sinf.name_trim_len + 16, iv);

  bool p2_ok = false;
  if (aes128_cbc_decrypt(cred.aes_key, iv, sinf.priv, clear2, enc_len)) {
    if (memcmp(clear2, "itun", 4) == 0 &&
        validate_clear_priv_atoms(clear2 + 16, sinf.priv_len - 16, sinf.righ, sinf.righ_len, work_b)) {
      p2_ok = true;
    }
  }

  bool ok = false;
  if (!cred.has_custom_decode) {
    if (p1_ok && p2_ok && memcmp(work_a, work_b, 16) == 0) {
      memcpy(work16_out, work_a, 16);
      ok = true;
    }
  } else if (p1_ok) {
    memcpy(work16_out, work_a, 16);
    ok = true;
  } else if (p2_ok) {
    memcpy(work16_out, work_b, 16);
    ok = true;
  }

  secure_zero(logical, sizeof logical);
  secure_zero(dec1, sizeof dec1);
  secure_zero(clear2, sizeof clear2);
  secure_zero(work_a, sizeof work_a);
  secure_zero(work_b, sizeof work_b);
  return ok;
}

bool parse_supf(const uint8_t* buf, size_t len, Supf* out) {
  if (!buf || !out || len < 12 || len > 64 * 1024 * 1024) return false;
  *out = Supf{};
  uint8_t variant = buf[0];
  if (variant != 3 && variant != 5) return false;
  uint32_t outer_payload = rd_be32(buf + 4);
  if (outer_payload < 4 || static_cast<uint64_t>(outer_payload) > static_cast<uint64_t>(len) - 8) {
    return false;
  }
  size_t outer_end = 8 + outer_payload;
  uint32_t arch_count = rd_be32(buf + 8);
  if (arch_count == 0 || arch_count > 32) return false;
  out->variant = variant;

  size_t cur = 12;
  for (uint32_t i = 0; i < arch_count; ++i) {
    if (outer_end - cur < 4) return false;
    uint32_t arch_len = rd_be32(buf + cur);
    size_t start = cur + 4;
    if (arch_len > outer_end - start || arch_len < 12) return false;
    size_t end = start + arch_len;
    SupfArch a;
    a.cpu_type = rd_be32(buf + start);
    a.cpu_subtype = rd_be32(buf + start + 4);
    for (const auto& prev : out->archs) {
      if (prev.cpu_type == a.cpu_type && prev.cpu_subtype == a.cpu_subtype) return false;
    }
    size_t payload = start + 8;
    if (variant == 3) {
      if (end - payload < 24) return false;
      memcpy(a.sig_sha1, buf + payload, 20);
      a.has_sig_sha1 = true;
      payload += 20;
    }
    if (end - payload < 4) return false;
    uint32_t pages = rd_be32(buf + payload);
    size_t keys_off = payload + 4;
    if (pages > (64u * 1024u * 1024u) / 32u ||
        static_cast<uint64_t>(pages) * 32ULL != static_cast<uint64_t>(end - keys_off)) {
      return false;
    }
    a.page_count = pages;
    a.records_offset = keys_off;
    out->archs.push_back(a);
    cur = end;
  }
  return cur == outer_end;
}

void page_fold(const uint8_t in[16], uint8_t out[16]) {
  static constexpr uint8_t kPerm[4][8] = {
      {0, 1, 2, 3, 4, 5, 6, 7},
      {2, 1, 0, 3, 4, 7, 6, 5},
      {2, 0, 4, 1, 6, 3, 7, 5},
      {1, 2, 4, 0, 7, 3, 5, 6},
  };
  static constexpr uint32_t kRConst[4] = {0x68547c2eu, 0x7e05e1deu, 0xd495038bu, 0x0ab24addu};
  static constexpr uint8_t kFQuad[4][4] = {
      {0, 1, 2, 3},
      {0, 2, 4, 6},
      {0, 3, 5, 7},
      {4, 5, 6, 7},
  };
  static constexpr uint32_t kFConst[4] = {0x5b7198c7u, 0xeb5de22cu, 0x0f8aa8fau, 0xf6e1bb3fu};

  uint16_t init[8], st[8];
  for (int i = 0; i < 8; ++i) init[i] = st[i] = rd_be16(in + i * 2);
  for (int r = 0; r < 4; ++r) {
    uint16_t nxt[8];
    for (int p = 0; p < 4; ++p) {
      uint32_t sum = static_cast<uint32_t>(st[kPerm[r][p * 2]]) +
                     static_cast<uint32_t>(st[kPerm[r][p * 2 + 1]]);
      uint32_t sq = static_cast<uint32_t>(static_cast<uint64_t>(sum) * sum);
      uint32_t x = sq ^ (sum >> 16) ^ kRConst[p];
      nxt[p * 2] = static_cast<uint16_t>(x & 0xFFFF);
      nxt[p * 2 + 1] = static_cast<uint16_t>(x >> 16);
    }
    memcpy(st, nxt, sizeof st);
  }
  for (int p = 0; p < 4; ++p) {
    uint32_t a = (static_cast<uint32_t>(st[kFQuad[p][1]]) << 16) | st[kFQuad[p][0]];
    uint32_t b = (static_cast<uint32_t>(st[kFQuad[p][3]]) << 16) | st[kFQuad[p][2]];
    uint32_t mixed = a + b;
    uint64_t sq = static_cast<uint64_t>(mixed) * mixed;
    uint32_t x = static_cast<uint32_t>(sq & 0xFFFFFFFFULL) ^ static_cast<uint32_t>(sq >> 32) ^ kFConst[p];
    wr_be16(out + p * 4, static_cast<uint16_t>(init[p * 2] ^ static_cast<uint16_t>(x & 0xFFFF)));
    wr_be16(out + p * 4 + 2, static_cast<uint16_t>(init[p * 2 + 1] ^ static_cast<uint16_t>(x >> 16)));
  }
}

void derive_page_key(const uint8_t wrapped16[16], uint64_t page_byte_offset,
                     const uint8_t work16[16], uint8_t page_key_out[16]) {
  uint8_t rk[176];
  aes128_expand_key(work16, rk);
  uint8_t src[3][16], enc[3][16], off_be[8];
  wr_be64(off_be, page_byte_offset);
  memcpy(src[0], wrapped16 + 8, 8);
  memcpy(src[0] + 8, off_be, 8);
  memcpy(src[1], wrapped16, 16);
  memcpy(src[2], off_be, 8);
  memcpy(src[2] + 8, wrapped16, 8);
  for (int i = 0; i < 3; ++i) aes128_encrypt_block_rk(rk, src[i], enc[i]);
  uint8_t s[16];
  page_fold(enc[0], s);
  for (int i = 0; i < 16; ++i) s[i] ^= enc[1][i];
  page_fold(s, s);
  for (int i = 0; i < 16; ++i) s[i] ^= enc[2][i];
  page_fold(s, page_key_out);
  secure_zero(rk, sizeof rk);
  secure_zero(s, sizeof s);
}

size_t Session::decrypt_range(uint8_t* buf, uint64_t buf_file_off, size_t buf_len) const {
  if (!buf || buf_len == 0 || cryptsize == 0 || page_count == 0) return 0;
  uint64_t c_lo = cryptoff;
  uint64_t c_hi = static_cast<uint64_t>(cryptoff) + cryptsize;
  uint64_t b_lo = buf_file_off;
  uint64_t b_hi = buf_file_off + buf_len;
  uint64_t lo = std::max(c_lo, b_lo);
  uint64_t hi = std::min(c_hi, b_hi);
  if (hi <= lo) return 0;

  uint8_t rk[176];
  aes128_expand_key(work16, rk);
  size_t total = 0;
  uint64_t first_page = (lo - c_lo) / kPageSize;
  uint64_t last_page = (hi - c_lo + kPageSize - 1) / kPageSize;
  if (last_page > page_count) last_page = page_count;

  for (uint64_t p = first_page; p < last_page; ++p) {
    uint64_t page_file_off = c_lo + p * kPageSize;
    if (page_file_off < b_lo || page_file_off + kPageSize > b_hi) continue;
    const uint8_t* rec = records.data() + static_cast<size_t>(p) * 32;
    uint8_t src[3][16], enc[3][16], off_be[8];
    wr_be64(off_be, page_file_off);
    memcpy(src[0], rec + 8, 8);
    memcpy(src[0] + 8, off_be, 8);
    memcpy(src[1], rec, 16);
    memcpy(src[2], off_be, 8);
    memcpy(src[2] + 8, rec, 8);
    for (int i = 0; i < 3; ++i) aes128_encrypt_block_rk(rk, src[i], enc[i]);
    uint8_t s[16], page_key[16];
    page_fold(enc[0], s);
    for (int i = 0; i < 16; ++i) s[i] ^= enc[1][i];
    page_fold(s, s);
    for (int i = 0; i < 16; ++i) s[i] ^= enc[2][i];
    page_fold(s, page_key);

    uint8_t* dst = buf + (page_file_off - b_lo);
    (void)aes128_cbc_decrypt(page_key, rec + 16, dst, dst, kPageSize);
    secure_zero(page_key, sizeof page_key);
    total += kPageSize;
  }
  secure_zero(rk, sizeof rk);
  return total;
}

bool init_session_from_buffers(const uint8_t* sinf_buf, size_t sinf_len,
                               const uint8_t* supf_buf, size_t supf_len,
                               const std::vector<Credential>& creds,
                               uint32_t cpu_type, uint32_t cpu_subtype,
                               uint32_t cryptoff, uint32_t cryptsize,
                               Session* out) {
  if (!out || creds.empty() || !sinf_buf || !supf_buf) return false;
  Sinf sinf;
  if (!parse_sinf(sinf_buf, sinf_len, &sinf)) return false;
  Supf supf;
  if (!parse_supf(supf_buf, supf_len, &supf)) return false;
  const SupfArch* arch = nullptr;
  for (const auto& a : supf.archs) {
    if (a.cpu_type == cpu_type && a.cpu_subtype == cpu_subtype) {
      arch = &a;
      break;
    }
  }
  if (!arch) {
    // Match arm64 base subtype when subtype carries PAC/ABI flags.
    for (const auto& a : supf.archs) {
      if (a.cpu_type == cpu_type && (a.cpu_subtype & 0xFF) == (cpu_subtype & 0xFF)) {
        arch = &a;
        break;
      }
    }
  }
  if (!arch) return false;

  uint32_t need_pages = (cryptsize + kPageSize - 1) / kPageSize;
  if (arch->page_count < need_pages) return false;

  bool matched = false;
  uint8_t work16[16] = {};
  for (int pass = 0; pass < 2 && !matched; ++pass) {
    for (const auto& c : creds) {
      if (pass == 0 && (!c.has_selector || c.user_id != sinf.user_id || c.key_id != sinf.key_id))
        continue;
      if (pass == 1 && c.has_selector) continue;
      if (derive_work16(c, sinf, work16)) {
        matched = true;
        break;
      }
    }
  }
  if (!matched) return false;

  *out = Session{};
  memcpy(out->work16, work16, 16);
  out->cryptoff = cryptoff;
  out->cryptsize = cryptsize;
  out->page_count = arch->page_count;
  size_t rec_bytes = static_cast<size_t>(arch->page_count) * 32;
  out->records.assign(supf_buf + arch->records_offset, supf_buf + arch->records_offset + rec_bytes);
  secure_zero(work16, sizeof work16);
  return true;
}

bool open_for_binary(const char* host_path, uint64_t slice_offset,
                     uint32_t cpu_type, uint32_t cpu_subtype,
                     uint32_t cryptoff, uint32_t cryptsize,
                     Session* out) {
  (void)slice_offset;
  if (!host_path || !*host_path || !out || cryptsize == 0) return false;
  auto creds = load_credentials_cached();
  if (creds.empty()) {
    logf("fairplay: no credentials loaded for %s", host_path);
    return false;
  }

  std::string hp(host_path);
  size_t slash = hp.find_last_of('/');
  if (slash == std::string::npos || slash + 1 >= hp.size()) return false;
  std::string base = hp.substr(slash + 1);
  std::string dir = hp.substr(0, slash);

  // Locate SC_Info/<base>.sinf + <base>.supf inside the bundle or enclosing .app.
  std::vector<std::string> candidates = {dir + "/SC_Info"};
  std::string cur = dir;
  for (int i = 0; i < 4; ++i) {
    size_t p = cur.find_last_of('/');
    if (p == std::string::npos || p == 0) break;
    cur = cur.substr(0, p);
    if (cur.size() > 4 && cur.substr(cur.size() - 4) == ".app") {
      candidates.push_back(cur + "/SC_Info");
      break;
    }
    candidates.push_back(cur + "/SC_Info");
  }

  std::vector<uint8_t> sinf_buf, supf_buf;
  bool found_pair = false;
  for (const auto& sc_dir : candidates) {
    if (read_file_vec(sc_dir + "/" + base + ".sinf", sinf_buf, 1024 * 1024) &&
        read_file_vec(sc_dir + "/" + base + ".supf", supf_buf, 64 * 1024 * 1024)) {
      found_pair = true;
      if (init_session_from_buffers(sinf_buf.data(), sinf_buf.size(),
                                    supf_buf.data(), supf_buf.size(),
                                    creds, cpu_type, cpu_subtype,
                                    cryptoff, cryptsize, out)) {
        return true;
      }
      Sinf sinf;
      if (parse_sinf(sinf_buf.data(), sinf_buf.size(), &sinf)) {
        logf("fairplay: init failed for %s (user=0x%08x key=%u creds=%zu sinf=%zu supf=%zu cpu=0x%x/0x%x off=0x%x size=0x%x)",
             host_path, sinf.user_id, sinf.key_id, creds.size(), sinf_buf.size(), supf_buf.size(),
             cpu_type, cpu_subtype, cryptoff, cryptsize);
      } else {
        logf("fairplay: sinf parse failed for %s (sinf=%zu supf=%zu creds=%zu)",
             host_path, sinf_buf.size(), supf_buf.size(), creds.size());
      }
    }
  }
  if (!found_pair) {
    logf("fairplay: missing SC_Info/%s.{sinf,supf} for %s (creds=%zu)",
         base.c_str(), host_path, creds.size());
  }
  return false;
}

void clear_decrypted_ranges() { g_range_count = 0; }

void note_decrypted_range(uint64_t start, uint64_t end) {
  if (end <= start) return;
  if (g_range_count < kMaxRanges) {
    g_ranges[g_range_count++] = {start, end};
  } else {
    g_ranges[0] = {start, end};
  }
}

bool is_decrypted_range(uint64_t addr, uint64_t len) {
  if (len == 0) return true;
  if (addr > UINT64_MAX - len) return false;
  uint64_t end = addr + len;
  for (size_t i = 0; i < g_range_count; ++i) {
    if (addr >= g_ranges[i].lo && end <= g_ranges[i].hi) return true;
  }
  return false;
}

}  // namespace idroid::fairplay
