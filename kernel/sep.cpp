// SPDX-License-Identifier: GPL-3.0-or-later

#include "sep.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

#include "identity.h"
#include "log.h"
#include "path.h"
#include "shm.h"
#include "vm.h"

namespace idroid {
extern char g_exe_path[1024];
namespace proc {
int32_t self_pid();
}
}

namespace idroid::sep {
namespace {

constexpr int32_t kIOReturnSuccess = 0;
constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2u);
constexpr int32_t kIOReturnNoSpace = static_cast<int32_t>(0xe00002e8u);
constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xe00002c7u);
constexpr uint32_t kLegacyWrappedKeyMagic = 0x574b4449u;  // 'IDKW': pre-vSEP AppleKeyStore envelope

// Verified iPadOS 27.2.1 (24B156) AKSIdentity.State & LockState constants:
//   noPin=0x2 | beenUnlocked=0x4 | seHealthy=0x4000 | seBeenUnlocked=0x8000 => 0xc006
//   LockState.disabled => 3
constexpr uint32_t kAksUnlockedDeviceState = 0xc006u;
constexpr uint32_t kAksLockStateDisabled = 3u;
// macOS has a local login password (unlike passcode-less iOS):
//   beenUnlocked=0x4 | seHealthy=0x4000 | seBeenUnlocked=0x8000 => 0xc004 (noPin cleared)
//   LockState.unlocked => 0 (required by lastatus/pam_aks and LocalAuthentication MechPasscode)
constexpr uint32_t kAksMacUnlockedDeviceState = 0xc004u;
constexpr uint32_t kAksLockStateUnlocked = 0u;

// Shared virtual SEP hardware state (initialized once in PID 1, shared across forks).
struct SepShm {
  uint8_t root_seed[64];
  uint8_t uid_key[32];
  uint8_t gid_key[32];
  uint8_t aks_master[32];
  uint8_t refkey_master[32];
  uint32_t initialized;
  std::atomic<uint32_t> trace_count;
};

SepShm* g_sep = nullptr;
SepShm g_local_fallback_sep = {};

const uint8_t* active_refkey_master() {
  if (g_sep && g_sep->initialized) return g_sep->refkey_master;
  if (g_local_fallback_sep.initialized) return g_local_fallback_sep.refkey_master;
  static const uint8_t kDefaultRefMaster[32] = {
      0x69, 0x44, 0x72, 0x6f, 0x69, 0x64, 0x2d, 0x76,
      0x53, 0x45, 0x50, 0x2d, 0x52, 0x65, 0x66, 0x4b,
      0x65, 0x79, 0x2d, 0x46, 0x61, 0x6c, 0x6c, 0x62,
      0x61, 0x63, 0x6b, 0x2d, 0x53, 0x65, 0x65, 0x64,
  };
  return kDefaultRefMaster;
}

// ---------------------------------------------------------------------------
// Clean-room SHA-256 (FIPS 180-4), HMAC-SHA256, HKDF-SHA256, ANSI X9.63 KDF
// ---------------------------------------------------------------------------
struct Sha256 {
  uint32_t h[8];
  uint64_t len;
  uint8_t buf[64];
  size_t fill;

  static inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

  void init() {
    h[0] = 0x6a09e667u;
    h[1] = 0xbb67ae85u;
    h[2] = 0x3c6ef372u;
    h[3] = 0xa54ff53au;
    h[4] = 0x510e527fu;
    h[5] = 0x9b05688cu;
    h[6] = 0x1f83d9abu;
    h[7] = 0x5be0cd19u;
    len = 0;
    fill = 0;
  }

  void compress(const uint8_t blk[64]) {
    static constexpr uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24) |
             (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(blk[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }

  void update(const void* data, size_t n) {
    const auto* p = static_cast<const uint8_t*>(data);
    len += n;
    if (fill) {
      size_t take = 64 - fill;
      if (n < take) take = n;
      memcpy(buf + fill, p, take);
      fill += take;
      p += take;
      n -= take;
      if (fill == 64) {
        compress(buf);
        fill = 0;
      }
    }
    while (n >= 64) {
      compress(p);
      p += 64;
      n -= 64;
    }
    if (n) {
      memcpy(buf, p, n);
      fill = n;
    }
  }

  void final(uint8_t out[32]) {
    uint64_t bits = len * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero[64] = {};
    if (fill > 56) update(zero, 64 - fill);
    if (fill < 56) update(zero, 56 - fill);
    uint8_t len_be[8];
    for (int i = 0; i < 8; ++i) len_be[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
    update(len_be, 8);
    for (int i = 0; i < 8; ++i) {
      out[i * 4] = static_cast<uint8_t>(h[i] >> 24);
      out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
      out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
      out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
    }
  }
};

void sha256_once(const void* data, size_t n, uint8_t out[32]) {
  Sha256 s;
  s.init();
  if (n) s.update(data, n);
  s.final(out);
}

void hmac_sha256(const uint8_t* key, size_t key_len, const void* msg, size_t msg_len,
                 uint8_t out[32]) {
  uint8_t k[64] = {};
  if (key_len > 64) {
    sha256_once(key, key_len, k);
  } else if (key_len) {
    memcpy(k, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; ++i) {
    ipad[i] = k[i] ^ 0x36u;
    opad[i] = k[i] ^ 0x5cu;
  }
  uint8_t inner[32];
  Sha256 s1;
  s1.init();
  s1.update(ipad, 64);
  if (msg_len) s1.update(msg, msg_len);
  s1.final(inner);

  Sha256 s2;
  s2.init();
  s2.update(opad, 64);
  s2.update(inner, 32);
  s2.final(out);
}

void hkdf_sha256_32(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                    const char* info, uint8_t out[32]) {
  uint8_t prk[32];
  hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
  std::string msg(info);
  msg.push_back(static_cast<char>(1));
  hmac_sha256(prk, 32, msg.data(), msg.size(), out);
}

// ANSI X9.63 KDF with SHA-256 (32-byte output: 16B AES-128 key || 16B GCM IV).
void x963_kdf_sha256_32(const uint8_t shared_x[32], const uint8_t* sinfo_a, size_t sinfo_a_len,
                        const uint8_t* sinfo_b, size_t sinfo_b_len, uint8_t out[32]) {
  static constexpr uint8_t kCounter1[4] = {0, 0, 0, 1};
  Sha256 s;
  s.init();
  s.update(shared_x, 32);
  s.update(kCounter1, 4);
  if (sinfo_a && sinfo_a_len) s.update(sinfo_a, sinfo_a_len);
  if (sinfo_b && sinfo_b_len) s.update(sinfo_b, sinfo_b_len);
  s.final(out);
}

// ---------------------------------------------------------------------------
// Clean-room FIPS 202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256) &
// NIST FIPS 203 ML-KEM-768/1024 (kt = 13, 14) + CRYSTALS-Kyber-768/1024 (kt = 9, 10)
// ---------------------------------------------------------------------------
namespace mlkem {

struct KeccakSponge {
  uint64_t st[25];
  size_t rate;
  size_t pos;

  static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return n ? ((x << n) | (x >> (64u - n))) : x;
  }

  static void permute(uint64_t a[25]) {
    static constexpr uint64_t kRc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static constexpr unsigned kRot[24] = {
        1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
        27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
    };
    static constexpr int kPi[24] = {
        10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1,
    };
    for (int r = 0; r < 24; ++r) {
      uint64_t bc[5];
      for (int i = 0; i < 5; ++i) bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
      for (int i = 0; i < 5; ++i) {
        uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (int j = 0; j < 25; j += 5) a[j + i] ^= t;
      }
      uint64_t t = a[1];
      for (int i = 0; i < 24; ++i) {
        int j = kPi[i];
        uint64_t tmp = a[j];
        a[j] = rotl64(t, kRot[i]);
        t = tmp;
      }
      for (int j = 0; j < 25; j += 5) {
        uint64_t r0 = a[j], r1 = a[j + 1], r2 = a[j + 2], r3 = a[j + 3], r4 = a[j + 4];
        a[j]     ^= (~r1) & r2;
        a[j + 1] ^= (~r2) & r3;
        a[j + 2] ^= (~r3) & r4;
        a[j + 3] ^= (~r4) & r0;
        a[j + 4] ^= (~r0) & r1;
      }
      a[0] ^= kRc[r];
    }
  }

  void init(size_t rate_bytes) {
    memset(st, 0, sizeof st);
    rate = rate_bytes;
    pos = 0;
  }

  void absorb(const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    while (len > 0) {
      st[pos >> 3] ^= static_cast<uint64_t>(*p++) << ((pos & 7u) * 8u);
      ++pos;
      --len;
      if (pos == rate) {
        permute(st);
        pos = 0;
      }
    }
  }

  void pad(uint8_t suffix) {
    st[pos >> 3] ^= static_cast<uint64_t>(suffix) << ((pos & 7u) * 8u);
    st[(rate - 1u) >> 3] ^= 0x80ULL << (((rate - 1u) & 7u) * 8u);
    permute(st);
    pos = 0;
  }

  void squeeze(uint8_t* out, size_t len) {
    while (len > 0) {
      if (pos == rate) {
        permute(st);
        pos = 0;
      }
      *out++ = static_cast<uint8_t>(st[pos >> 3] >> ((pos & 7u) * 8u));
      ++pos;
      --len;
    }
  }
};

void sha3_256(const void* d1, size_t n1, const void* d2, size_t n2, uint8_t out[32]) {
  KeccakSponge k;
  k.init(136);
  if (n1) k.absorb(d1, n1);
  if (n2) k.absorb(d2, n2);
  k.pad(0x06);
  k.squeeze(out, 32);
}

void sha3_512(const void* d1, size_t n1, const void* d2, size_t n2, uint8_t out[64]) {
  KeccakSponge k;
  k.init(72);
  if (n1) k.absorb(d1, n1);
  if (n2) k.absorb(d2, n2);
  k.pad(0x06);
  k.squeeze(out, 64);
}

void shake256_2(const void* d1, size_t n1, const void* d2, size_t n2, uint8_t* out, size_t out_len) {
  KeccakSponge k;
  k.init(136);
  if (n1) k.absorb(d1, n1);
  if (n2) k.absorb(d2, n2);
  k.pad(0x1f);
  k.squeeze(out, out_len);
}

constexpr int32_t kQ = 3329;

// FIPS 203 Appendix A: zetas[k] = 17^BitRev_7(k) mod 3329.
constexpr int16_t kZetas[128] = {
    1,    1729, 2580, 3289, 2642, 630,  1897, 848,  1062, 1919, 193,  797,  2786, 3260, 569,  1746,
    296,  2447, 1339, 1476, 3046, 56,   2240, 1333, 1426, 2094, 535,  2882, 2393, 2879, 1974, 821,
    289,  331,  3253, 1756, 1197, 2304, 2277, 2055, 650,  1977, 2513, 632,  2865, 33,   1320, 1915,
    2319, 1435, 807,  452,  1438, 2868, 1534, 2402, 2647, 2617, 1481, 648,  2474, 3110, 1227, 910,
    17,   2761, 583,  2649, 1637, 723,  2288, 1100, 1409, 2662, 3281, 233,  756,  2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952,  1461, 2687, 939,  2308, 2437, 2388, 733,  2337, 268,  641,
    1584, 2298, 2037, 3220, 375,  2549, 2090, 1645, 1063, 319,  2773, 757,  2099, 561,  2466, 2594,
    2804, 1092, 403,  1026, 1143, 2150, 2775, 886,  1722, 1212, 1874, 1029, 2110, 2935, 885,  2154,
};

struct Poly {
  int16_t c[256];
};

inline int16_t mod_q(int32_t x) {
  int32_t r = x % kQ;
  return static_cast<int16_t>(r < 0 ? r + kQ : r);
}

void ntt(Poly* p) {
  int k = 1;
  for (int len = 128; len >= 2; len >>= 1) {
    for (int start = 0; start < 256; start += 2 * len) {
      const int32_t zeta = kZetas[k++];
      for (int j = start; j < start + len; ++j) {
        int32_t t = (zeta * p->c[j + len]) % kQ;
        p->c[j + len] = mod_q(p->c[j] - t);
        p->c[j] = mod_q(p->c[j] + t);
      }
    }
  }
}

void inv_ntt(Poly* p) {
  int k = 127;
  for (int len = 2; len <= 128; len <<= 1) {
    for (int start = 0; start < 256; start += 2 * len) {
      const int32_t zeta = kZetas[k--];
      for (int j = start; j < start + len; ++j) {
        int32_t t = p->c[j];
        p->c[j] = mod_q(t + p->c[j + len]);
        p->c[j + len] = mod_q(zeta * (static_cast<int32_t>(p->c[j + len]) - t));
      }
    }
  }
  for (int i = 0; i < 256; ++i) p->c[i] = mod_q(static_cast<int32_t>(p->c[i]) * 3303);
}

void mul_ntt_acc(const Poly& a, const Poly& b, Poly* acc) {
  for (int i = 0; i < 128; ++i) {
    int32_t a0 = a.c[2 * i], a1 = a.c[2 * i + 1];
    int32_t b0 = b.c[2 * i], b1 = b.c[2 * i + 1];
    int32_t gamma = kZetas[64 + (i >> 1)];
    if (i & 1) gamma = kQ - gamma;
    int32_t c0 = (a0 * b0 + ((a1 * b1) % kQ) * gamma) % kQ;
    int32_t c1 = (a0 * b1 + a1 * b0) % kQ;
    acc->c[2 * i] = mod_q(acc->c[2 * i] + c0);
    acc->c[2 * i + 1] = mod_q(acc->c[2 * i + 1] + c1);
  }
}

void sample_ntt(const uint8_t rho[32], uint8_t j_col, uint8_t i_row, Poly* out) {
  KeccakSponge xof;
  xof.init(168);  // SHAKE128
  xof.absorb(rho, 32);
  const uint8_t ij[2] = {j_col, i_row};
  xof.absorb(ij, 2);
  xof.pad(0x1f);
  int cnt = 0;
  while (cnt < 256) {
    uint8_t b[3];
    xof.squeeze(b, 3);
    uint16_t d1 = static_cast<uint16_t>(b[0]) | (static_cast<uint16_t>(b[1] & 0x0fu) << 8);
    uint16_t d2 = (static_cast<uint16_t>(b[1]) >> 4) | (static_cast<uint16_t>(b[2]) << 4);
    if (d1 < kQ) out->c[cnt++] = static_cast<int16_t>(d1);
    if (d2 < kQ && cnt < 256) out->c[cnt++] = static_cast<int16_t>(d2);
  }
}

void sample_cbd2(const uint8_t sigma[32], uint8_t nonce, Poly* out) {
  uint8_t buf[128];
  shake256_2(sigma, 32, &nonce, 1, buf, sizeof buf);
  for (int i = 0; i < 32; ++i) {
    uint32_t t = static_cast<uint32_t>(buf[4 * i]) |
                 (static_cast<uint32_t>(buf[4 * i + 1]) << 8) |
                 (static_cast<uint32_t>(buf[4 * i + 2]) << 16) |
                 (static_cast<uint32_t>(buf[4 * i + 3]) << 24);
    uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
    for (int j = 0; j < 8; ++j) {
      int16_t a = static_cast<int16_t>((d >> (4 * j)) & 0x3u);
      int16_t b = static_cast<int16_t>((d >> (4 * j + 2)) & 0x3u);
      out->c[8 * i + j] = mod_q(a - b);
    }
  }
}

void byte_encode_12(const Poly& p, uint8_t out[384]) {
  for (int i = 0; i < 128; ++i) {
    uint16_t c0 = static_cast<uint16_t>(p.c[2 * i]);
    uint16_t c1 = static_cast<uint16_t>(p.c[2 * i + 1]);
    out[3 * i] = static_cast<uint8_t>(c0 & 0xffu);
    out[3 * i + 1] = static_cast<uint8_t>((c0 >> 8) | ((c1 & 0x0fu) << 4));
    out[3 * i + 2] = static_cast<uint8_t>(c1 >> 4);
  }
}

bool byte_decode_12_checked(const uint8_t in[384], Poly* out) {
  for (int i = 0; i < 128; ++i) {
    uint16_t c0 = static_cast<uint16_t>(in[3 * i]) | (static_cast<uint16_t>(in[3 * i + 1] & 0x0fu) << 8);
    uint16_t c1 = (static_cast<uint16_t>(in[3 * i + 1]) >> 4) | (static_cast<uint16_t>(in[3 * i + 2]) << 4);
    if (c0 >= kQ || c1 >= kQ) return false;
    out->c[2 * i] = static_cast<int16_t>(c0);
    out->c[2 * i + 1] = static_cast<int16_t>(c1);
  }
  return true;
}

inline uint16_t compress_d(int16_t x, int d) {
  uint64_t num = (static_cast<uint64_t>(static_cast<uint16_t>(x)) << d) + (kQ / 2);
  return static_cast<uint16_t>((num / kQ) & ((1u << d) - 1u));
}

inline int16_t decompress_d(uint16_t y, int d) {
  uint32_t num = static_cast<uint32_t>(y) * kQ + (1u << (d - 1));
  return static_cast<int16_t>(num >> d);
}

void encode_compressed(const Poly& p, int d, uint8_t* out) {
  uint32_t acc = 0;
  int bits = 0;
  size_t pos = 0;
  for (int i = 0; i < 256; ++i) {
    acc |= static_cast<uint32_t>(compress_d(p.c[i], d)) << bits;
    bits += d;
    while (bits >= 8) {
      out[pos++] = static_cast<uint8_t>(acc & 0xffu);
      acc >>= 8;
      bits -= 8;
    }
  }
}

void decode_decompressed(const uint8_t* in, int d, Poly* out) {
  uint32_t acc = 0;
  int bits = 0;
  size_t pos = 0;
  const uint32_t mask = (1u << d) - 1u;
  for (int i = 0; i < 256; ++i) {
    while (bits < d) {
      acc |= static_cast<uint32_t>(in[pos++]) << bits;
      bits += 8;
    }
    uint16_t y = static_cast<uint16_t>(acc & mask);
    acc >>= d;
    bits -= d;
    out->c[i] = (d == 1) ? static_cast<int16_t>(y ? ((kQ + 1) / 2) : 0) : decompress_d(y, d);
  }
}

struct Params {
  int k;
  int du;
  int dv;
  size_t ek_len;
  size_t ct_len;
  bool is_final_mlkem;  // false: CRYSTALS-Kyber Round 3 (kt=9,10); true: FIPS 203 ML-KEM (kt=13,14)
};

bool params_for_kt(int64_t kt, Params* out) {
  switch (kt) {
    case 9:  *out = {3, 10, 4, 1184, 1088, false}; return true;  // Kyber-768
    case 10: *out = {4, 11, 5, 1568, 1568, false}; return true;  // Kyber-1024
    case 13: *out = {3, 10, 4, 1184, 1088, true};  return true;  // ML-KEM-768
    case 14: *out = {4, 11, 5, 1568, 1568, true};  return true;  // ML-KEM-1024
    default: return false;
  }
}

void kpke_keygen(const Params& pm, const uint8_t d_seed[32], Poly s_hat_out[4], uint8_t* ek_out) {
  uint8_t g_out[64];
  if (pm.is_final_mlkem) {
    const uint8_t k_byte = static_cast<uint8_t>(pm.k);
    sha3_512(d_seed, 32, &k_byte, 1, g_out);
  } else {
    sha3_512(d_seed, 32, nullptr, 0, g_out);
  }
  const uint8_t* rho = g_out;
  const uint8_t* sigma = g_out + 32;

  Poly e_hat[4];
  uint8_t nonce = 0;
  for (int i = 0; i < pm.k; ++i) {
    sample_cbd2(sigma, nonce++, &s_hat_out[i]);
    ntt(&s_hat_out[i]);
  }
  for (int i = 0; i < pm.k; ++i) {
    sample_cbd2(sigma, nonce++, &e_hat[i]);
    ntt(&e_hat[i]);
  }
  for (int i = 0; i < pm.k; ++i) {
    Poly t_hat = e_hat[i];
    for (int j = 0; j < pm.k; ++j) {
      Poly a_ij;
      sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i), &a_ij);
      mul_ntt_acc(a_ij, s_hat_out[j], &t_hat);
    }
    byte_encode_12(t_hat, ek_out + static_cast<size_t>(i) * 384u);
  }
  memcpy(ek_out + static_cast<size_t>(pm.k) * 384u, rho, 32);
}

bool kpke_encrypt(const Params& pm, const uint8_t* ek, const uint8_t m[32],
                  const uint8_t r_coins[32], uint8_t* ct_out) {
  Poly t_hat[4];
  for (int i = 0; i < pm.k; ++i) {
    if (!byte_decode_12_checked(ek + static_cast<size_t>(i) * 384u, &t_hat[i])) return false;
  }
  const uint8_t* rho = ek + static_cast<size_t>(pm.k) * 384u;

  Poly y_hat[4], e1[4], e2;
  uint8_t nonce = 0;
  for (int i = 0; i < pm.k; ++i) {
    sample_cbd2(r_coins, nonce++, &y_hat[i]);
    ntt(&y_hat[i]);
  }
  for (int i = 0; i < pm.k; ++i) sample_cbd2(r_coins, nonce++, &e1[i]);
  sample_cbd2(r_coins, nonce++, &e2);

  const size_t u_poly_bytes = static_cast<size_t>(32 * pm.du);
  for (int i = 0; i < pm.k; ++i) {
    Poly u = {};
    for (int j = 0; j < pm.k; ++j) {
      Poly a_ji;
      sample_ntt(rho, static_cast<uint8_t>(i), static_cast<uint8_t>(j), &a_ji);
      mul_ntt_acc(a_ji, y_hat[j], &u);
    }
    inv_ntt(&u);
    for (int n = 0; n < 256; ++n) u.c[n] = mod_q(u.c[n] + e1[i].c[n]);
    encode_compressed(u, pm.du, ct_out + static_cast<size_t>(i) * u_poly_bytes);
  }

  Poly v = {};
  for (int j = 0; j < pm.k; ++j) mul_ntt_acc(t_hat[j], y_hat[j], &v);
  inv_ntt(&v);
  Poly mu;
  decode_decompressed(m, 1, &mu);
  for (int n = 0; n < 256; ++n) v.c[n] = mod_q(v.c[n] + e2.c[n] + mu.c[n]);
  encode_compressed(v, pm.dv, ct_out + static_cast<size_t>(pm.k) * u_poly_bytes);
  return true;
}

void kpke_decrypt(const Params& pm, const Poly s_hat[4], const uint8_t* ct, uint8_t m_out[32]) {
  const size_t u_poly_bytes = static_cast<size_t>(32 * pm.du);
  Poly su_hat = {};
  for (int i = 0; i < pm.k; ++i) {
    Poly u_i;
    decode_decompressed(ct + static_cast<size_t>(i) * u_poly_bytes, pm.du, &u_i);
    ntt(&u_i);
    mul_ntt_acc(s_hat[i], u_i, &su_hat);
  }
  inv_ntt(&su_hat);
  Poly v;
  decode_decompressed(ct + static_cast<size_t>(pm.k) * u_poly_bytes, pm.dv, &v);
  for (int n = 0; n < 256; ++n) v.c[n] = mod_q(v.c[n] - su_hat.c[n]);
  encode_compressed(v, 1, m_out);
}

bool encapsulate(const Params& pm, const uint8_t* ek, size_t ek_len, const uint8_t m_rand[32],
                 uint8_t shared_k[32], std::vector<uint8_t>* ct_out) {
  if (ek_len != pm.ek_len) return false;
  uint8_t h_ek[32], m_eff[32], kr[64];
  sha3_256(ek, ek_len, nullptr, 0, h_ek);
  if (pm.is_final_mlkem) {
    memcpy(m_eff, m_rand, 32);
  } else {
    sha3_256(m_rand, 32, nullptr, 0, m_eff);
  }
  sha3_512(m_eff, 32, h_ek, 32, kr);
  ct_out->resize(pm.ct_len);
  if (!kpke_encrypt(pm, ek, m_eff, kr + 32, ct_out->data())) return false;
  if (pm.is_final_mlkem) {
    memcpy(shared_k, kr, 32);
  } else {
    uint8_t h_c[32];
    sha3_256(ct_out->data(), ct_out->size(), nullptr, 0, h_c);
    shake256_2(kr, 32, h_c, 32, shared_k, 32);
  }
  return true;
}

bool decapsulate(const Params& pm, const uint8_t d_seed[32], const uint8_t z_seed[32],
                 const uint8_t* ct, size_t ct_len, uint8_t shared_k[32]) {
  if (ct_len != pm.ct_len) return false;
  Poly s_hat[4];
  std::vector<uint8_t> ek(pm.ek_len);
  kpke_keygen(pm, d_seed, s_hat, ek.data());

  uint8_t h_ek[32], m_prime[32], kr_prime[64], k_reject[32];
  sha3_256(ek.data(), ek.size(), nullptr, 0, h_ek);
  kpke_decrypt(pm, s_hat, ct, m_prime);
  sha3_512(m_prime, 32, h_ek, 32, kr_prime);

  std::vector<uint8_t> ct_prime(pm.ct_len);
  if (!kpke_encrypt(pm, ek.data(), m_prime, kr_prime + 32, ct_prime.data())) return false;

  uint8_t diff = 0;
  for (size_t i = 0; i < ct_len; ++i) diff |= (ct[i] ^ ct_prime[i]);
  const uint8_t mask = static_cast<uint8_t>(-(diff != 0));

  if (pm.is_final_mlkem) {
    shake256_2(z_seed, 32, ct, ct_len, k_reject, 32);
    for (int i = 0; i < 32; ++i) shared_k[i] = (kr_prime[i] & ~mask) | (k_reject[i] & mask);
  } else {
    uint8_t h_c[32], k_ok[32];
    sha3_256(ct, ct_len, nullptr, 0, h_c);
    shake256_2(kr_prime, 32, h_c, 32, k_ok, 32);
    shake256_2(z_seed, 32, h_c, 32, k_reject, 32);
    for (int i = 0; i < 32; ++i) shared_k[i] = (k_ok[i] & ~mask) | (k_reject[i] & mask);
  }
  return true;
}

bool params_for_ek_len(size_t ek_len, bool prefer_final, Params* out) {
  if (ek_len == 1184) return params_for_kt(prefer_final ? 13 : 9, out);
  if (ek_len == 1568) return params_for_kt(prefer_final ? 14 : 10, out);
  return false;
}

}  // namespace mlkem

// ---------------------------------------------------------------------------
// Clean-room AES-128 / AES-256 (FIPS 197), RFC 3394 Key Wrap, and AES-GCM
// ---------------------------------------------------------------------------
struct AesCipher {
  uint32_t ek[60];
  uint32_t dk[60];
  int nr = 14;

  static constexpr uint8_t kSbox[256] = {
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

  static constexpr uint8_t kInvSbox[256] = {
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

  static inline uint8_t xtime(uint8_t x) { return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u)); }
  static inline uint8_t mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
      if (b & 1u) r ^= a;
      a = xtime(a);
      b >>= 1;
    }
    return r;
  }

  static inline uint32_t sub_word(uint32_t w) {
    return (static_cast<uint32_t>(kSbox[(w >> 24) & 0xff]) << 24) |
           (static_cast<uint32_t>(kSbox[(w >> 16) & 0xff]) << 16) |
           (static_cast<uint32_t>(kSbox[(w >> 8) & 0xff]) << 8) |
           static_cast<uint32_t>(kSbox[w & 0xff]);
  }

  void set_key(const uint8_t* key, size_t key_bytes) {
    static constexpr uint32_t kRcon[10] = {
        0x01000000u, 0x02000000u, 0x04000000u, 0x08000000u, 0x10000000u,
        0x20000000u, 0x40000000u, 0x80000000u, 0x1b000000u, 0x36000000u};
    const int nk = (key_bytes == 16) ? 4 : 8;
    nr = (nk == 4) ? 10 : 14;
    const int total_words = 4 * (nr + 1);
    for (int i = 0; i < nk; ++i) {
      ek[i] = (static_cast<uint32_t>(key[4 * i]) << 24) |
              (static_cast<uint32_t>(key[4 * i + 1]) << 16) |
              (static_cast<uint32_t>(key[4 * i + 2]) << 8) |
              static_cast<uint32_t>(key[4 * i + 3]);
    }
    for (int i = nk; i < total_words; ++i) {
      uint32_t t = ek[i - 1];
      if ((i % nk) == 0) {
        t = sub_word((t << 8) | (t >> 24)) ^ kRcon[i / nk - 1];
      } else if (nk == 8 && (i % nk) == 4) {
        t = sub_word(t);
      }
      ek[i] = ek[i - nk] ^ t;
    }
    for (int r = 0; r <= nr; ++r) {
      for (int c = 0; c < 4; ++c) dk[r * 4 + c] = ek[(nr - r) * 4 + c];
    }
  }

  static void add_round_key(uint8_t s[16], const uint32_t rk[4]) {
    for (int c = 0; c < 4; ++c) {
      s[4 * c] ^= static_cast<uint8_t>(rk[c] >> 24);
      s[4 * c + 1] ^= static_cast<uint8_t>(rk[c] >> 16);
      s[4 * c + 2] ^= static_cast<uint8_t>(rk[c] >> 8);
      s[4 * c + 3] ^= static_cast<uint8_t>(rk[c]);
    }
  }

  void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_round_key(s, ek);
    for (int r = 1; r <= nr; ++r) {
      for (int i = 0; i < 16; ++i) s[i] = kSbox[s[i]];
      uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      if (r < nr) {
        for (int c = 0; c < 4; ++c) {
          uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          uint8_t ax = a0 ^ a1 ^ a2 ^ a3;
          s[4 * c] ^= ax ^ xtime(a0 ^ a1);
          s[4 * c + 1] ^= ax ^ xtime(a1 ^ a2);
          s[4 * c + 2] ^= ax ^ xtime(a2 ^ a3);
          s[4 * c + 3] ^= ax ^ xtime(a3 ^ a0);
        }
      }
      add_round_key(s, ek + r * 4);
    }
    memcpy(out, s, 16);
  }

  void decrypt_block(const uint8_t in[16], uint8_t out[16]) const {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_round_key(s, dk);
    for (int r = 1; r <= nr; ++r) {
      uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
      for (int i = 0; i < 16; ++i) s[i] = kInvSbox[s[i]];
      add_round_key(s, dk + r * 4);
      if (r < nr) {
        for (int c = 0; c < 4; ++c) {
          uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          s[4 * c] = mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9);
          s[4 * c + 1] = mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13);
          s[4 * c + 2] = mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11);
          s[4 * c + 3] = mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14);
        }
      }
    }
    memcpy(out, s, 16);
  }
};

// RFC 3394 AES-256 Key Wrap (input len must be >= 16 and multiple of 8).
bool aes256_key_wrap(const uint8_t kek[32], const uint8_t iv[8],
                     const uint8_t* pt, size_t pt_len, uint8_t* ct_out) {
  if (pt_len < 16 || (pt_len % 8) != 0) return false;
  const size_t n = pt_len / 8;
  AesCipher aes;
  aes.set_key(kek, 32);
  uint8_t a[8];
  memcpy(a, iv, 8);
  memcpy(ct_out + 8, pt, pt_len);
  uint8_t blk[16], enc[16];
  for (size_t j = 0; j < 6; ++j) {
    for (size_t i = 1; i <= n; ++i) {
      memcpy(blk, a, 8);
      memcpy(blk + 8, ct_out + i * 8, 8);
      aes.encrypt_block(blk, enc);
      uint64_t t = n * j + i;
      for (int k = 0; k < 8; ++k) a[k] = enc[k] ^ static_cast<uint8_t>(t >> (56 - 8 * k));
      memcpy(ct_out + i * 8, enc + 8, 8);
    }
  }
  memcpy(ct_out, a, 8);
  return true;
}

bool aes256_key_unwrap(const uint8_t kek[32], const uint8_t expected_iv[8],
                       const uint8_t* ct, size_t ct_len, uint8_t* pt_out) {
  if (ct_len < 24 || (ct_len % 8) != 0) return false;
  const size_t n = ct_len / 8 - 1;
  AesCipher aes;
  aes.set_key(kek, 32);
  uint8_t a[8];
  memcpy(a, ct, 8);
  memcpy(pt_out, ct + 8, n * 8);
  uint8_t blk[16], dec[16];
  for (int j = 5; j >= 0; --j) {
    for (size_t i = n; i >= 1; --i) {
      uint64_t t = n * static_cast<size_t>(j) + i;
      for (int k = 0; k < 8; ++k) blk[k] = a[k] ^ static_cast<uint8_t>(t >> (56 - 8 * k));
      memcpy(blk + 8, pt_out + (i - 1) * 8, 8);
      aes.decrypt_block(blk, dec);
      memcpy(a, dec, 8);
      memcpy(pt_out + (i - 1) * 8, dec + 8, 8);
    }
  }
  uint8_t diff = 0;
  for (int k = 0; k < 8; ++k) diff |= static_cast<uint8_t>(a[k] ^ expected_iv[k]);
  return diff == 0;
}

// NIST SP 800-38D GHASH multiplication in GF(2^128) (big-endian bit reflection, R = 0xe1 || 0^120).
void ghash_mul(const uint8_t x[16], const uint8_t h[16], uint8_t z_out[16]) {
  uint8_t z[16] = {};
  uint8_t v[16];
  memcpy(v, h, 16);
  for (int i = 0; i < 128; ++i) {
    uint8_t bit = (x[i >> 3] >> (7 - (i & 7))) & 1u;
    uint8_t mask = static_cast<uint8_t>(-static_cast<int8_t>(bit));
    for (int k = 0; k < 16; ++k) z[k] ^= (v[k] & mask);
    uint8_t lsb = v[15] & 1u;
    for (int k = 15; k > 0; --k) v[k] = static_cast<uint8_t>((v[k] >> 1) | ((v[k - 1] & 1u) << 7));
    v[0] >>= 1;
    if (lsb) v[0] ^= 0xe1u;
  }
  memcpy(z_out, z, 16);
}

void ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t* data, size_t len) {
  while (len >= 16) {
    for (int k = 0; k < 16; ++k) y[k] ^= data[k];
    ghash_mul(y, h, y);
    data += 16;
    len -= 16;
  }
  if (len > 0) {
    for (size_t k = 0; k < len; ++k) y[k] ^= data[k];
    ghash_mul(y, h, y);
  }
}

void ghash_compute(const uint8_t h[16], const uint8_t* aad, size_t aad_len,
                   const uint8_t* ct, size_t ct_len, uint8_t out[16]) {
  uint8_t y[16] = {};
  if (aad && aad_len) ghash_update(y, h, aad, aad_len);
  if (ct && ct_len) ghash_update(y, h, ct, ct_len);
  uint8_t lens[16] = {};
  uint64_t abits = static_cast<uint64_t>(aad_len) * 8;
  uint64_t cbits = static_cast<uint64_t>(ct_len) * 8;
  for (int i = 0; i < 8; ++i) {
    lens[i] = static_cast<uint8_t>(abits >> (56 - 8 * i));
    lens[8 + i] = static_cast<uint8_t>(cbits >> (56 - 8 * i));
  }
  for (int k = 0; k < 16; ++k) y[k] ^= lens[k];
  ghash_mul(y, h, out);
}

void gcm_inc32(uint8_t cb[16]) {
  uint32_t c = (static_cast<uint32_t>(cb[12]) << 24) | (static_cast<uint32_t>(cb[13]) << 16) |
               (static_cast<uint32_t>(cb[14]) << 8) | static_cast<uint32_t>(cb[15]);
  ++c;
  cb[12] = static_cast<uint8_t>(c >> 24);
  cb[13] = static_cast<uint8_t>(c >> 16);
  cb[14] = static_cast<uint8_t>(c >> 8);
  cb[15] = static_cast<uint8_t>(c);
}

void gcm_derive_j0(const uint8_t h[16], const uint8_t* iv, size_t iv_len, uint8_t j0[16]) {
  if (iv_len == 12) {
    memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
  } else {
    ghash_compute(h, nullptr, 0, iv, iv_len, j0);
  }
}

void gcm_ctr(const AesCipher& aes, const uint8_t j0[16], const uint8_t* in, size_t len, uint8_t* out) {
  uint8_t cb[16], ks[16];
  memcpy(cb, j0, 16);
  size_t off = 0;
  while (off < len) {
    gcm_inc32(cb);
    aes.encrypt_block(cb, ks);
    size_t take = (len - off < 16) ? (len - off) : 16;
    for (size_t i = 0; i < take; ++i) out[off + i] = in[off + i] ^ ks[i];
    off += take;
  }
}

void aes_gcm_encrypt(const uint8_t* key, size_t key_bytes, const uint8_t* iv, size_t iv_len,
                     const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t pt_len,
                     uint8_t* ct_out, uint8_t tag_out[16]) {
  AesCipher aes;
  aes.set_key(key, key_bytes);
  uint8_t zero[16] = {}, h[16], j0[16], s_j0[16], gh[16];
  aes.encrypt_block(zero, h);
  gcm_derive_j0(h, iv, iv_len, j0);
  if (pt_len) gcm_ctr(aes, j0, pt, pt_len, ct_out);
  ghash_compute(h, aad, aad_len, ct_out, pt_len, gh);
  aes.encrypt_block(j0, s_j0);
  for (int i = 0; i < 16; ++i) tag_out[i] = gh[i] ^ s_j0[i];
}

bool aes_gcm_decrypt(const uint8_t* key, size_t key_bytes, const uint8_t* iv, size_t iv_len,
                     const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t ct_len,
                     const uint8_t tag[16], uint8_t* pt_out) {
  AesCipher aes;
  aes.set_key(key, key_bytes);
  uint8_t zero[16] = {}, h[16], j0[16], s_j0[16], gh[16];
  aes.encrypt_block(zero, h);
  gcm_derive_j0(h, iv, iv_len, j0);
  ghash_compute(h, aad, aad_len, ct, ct_len, gh);
  aes.encrypt_block(j0, s_j0);
  uint8_t diff = 0;
  for (int i = 0; i < 16; ++i) diff |= static_cast<uint8_t>((gh[i] ^ s_j0[i]) ^ tag[i]);
  if (diff != 0) return false;
  if (ct_len) gcm_ctr(aes, j0, ct, ct_len, pt_out);
  return true;
}

// ---------------------------------------------------------------------------
// Clean-room NIST P-256 (secp256r1) Arithmetic, RFC 6090 Compact Points,
// RFC 6979 Deterministic ECDSA, ECDH, and Apple ECIES (AES-128-GCM)
// ---------------------------------------------------------------------------
namespace p256 {

struct U256 {
  uint64_t w[4];  // little-endian limbs: w[0] is least significant 64 bits
};

constexpr U256 kZero = {{0, 0, 0, 0}};
constexpr U256 kOne = {{1, 0, 0, 0}};
constexpr U256 kThree = {{3, 0, 0, 0}};
constexpr U256 kP = {{0xffffffffffffffffULL, 0x00000000ffffffffULL,
                      0x0000000000000000ULL, 0xffffffff00000001ULL}};
constexpr U256 kN = {{0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL,
                      0xffffffffffffffffULL, 0xffffffff00000000ULL}};
constexpr U256 kHalfN = {{0x79dce5617e3192a8ULL, 0xde737d56d38bcf42ULL,
                          0x7fffffffffffffffULL, 0x7fffffff80000000ULL}};
constexpr U256 kB = {{0x3bce3c3e27d2604bULL, 0x651d06b0cc53b0f6ULL,
                      0xb3ebbd55769886bcULL, 0x5ac635d8aa3a93e7ULL}};
constexpr U256 kGx = {{0xf4a13945d898c296ULL, 0x77037d812deb33a0ULL,
                       0xf8bce6e563a440f2ULL, 0x6b17d1f2e12c4247ULL}};
constexpr U256 kGy = {{0xcbb6406837bf51f5ULL, 0x2bce33576b315eceULL,
                       0x8ee7eb4a7c0f9e16ULL, 0x4fe342e2fe1a7f9bULL}};
// (p + 1) / 4 for square root mod p (since p == 3 mod 4).
constexpr U256 kSqrtExp = {{0x0000000000000000ULL, 0x0000000040000000ULL,
                            0x4000000000000000ULL, 0x3fffffffc0000000ULL}};
// p - 2 and n - 2 for Fermat inversion.
constexpr U256 kPm2 = {{0xfffffffffffffffdULL, 0x00000000ffffffffULL,
                        0x0000000000000000ULL, 0xffffffff00000001ULL}};
constexpr U256 kNm2 = {{0xf3b9cac2fc63254fULL, 0xbce6faada7179e84ULL,
                        0xffffffffffffffffULL, 0xffffffff00000000ULL}};

inline bool is_zero(const U256& a) { return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0; }

inline int cmp(const U256& a, const U256& b) {
  for (int i = 3; i >= 0; --i) {
    if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
  }
  return 0;
}

U256 from_be(const uint8_t b[32]) {
  U256 r{};
  for (int i = 0; i < 4; ++i) {
    const uint8_t* p = b + (3 - i) * 8;
    r.w[i] = (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
             (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
             (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
             (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
  }
  return r;
}

void to_be(const U256& a, uint8_t b[32]) {
  for (int i = 0; i < 4; ++i) {
    uint64_t x = a.w[3 - i];
    for (int k = 0; k < 8; ++k) b[i * 8 + k] = static_cast<uint8_t>(x >> (56 - 8 * k));
  }
}

uint64_t raw_add(const U256& a, const U256& b, U256* out) {
  __uint128_t c = 0;
  for (int i = 0; i < 4; ++i) {
    c += static_cast<__uint128_t>(a.w[i]) + b.w[i];
    out->w[i] = static_cast<uint64_t>(c);
    c >>= 64;
  }
  return static_cast<uint64_t>(c);
}

uint64_t raw_sub(const U256& a, const U256& b, U256* out) {
  __uint128_t borrow = 0;
  for (int i = 0; i < 4; ++i) {
    __uint128_t ai = a.w[i];
    __uint128_t bi = static_cast<__uint128_t>(b.w[i]) + borrow;
    if (ai >= bi) {
      out->w[i] = static_cast<uint64_t>(ai - bi);
      borrow = 0;
    } else {
      out->w[i] = static_cast<uint64_t>((static_cast<__uint128_t>(1) << 64) + ai - bi);
      borrow = 1;
    }
  }
  return static_cast<uint64_t>(borrow);
}

U256 mod_add(const U256& a, const U256& b, const U256& m) {
  U256 r;
  uint64_t c = raw_add(a, b, &r);
  if (c || cmp(r, m) >= 0) raw_sub(r, m, &r);
  return r;
}

U256 mod_sub(const U256& a, const U256& b, const U256& m) {
  U256 r;
  if (raw_sub(a, b, &r)) raw_add(r, m, &r);
  return r;
}

U256 mod_neg(const U256& a, const U256& m) {
  return is_zero(a) ? kZero : mod_sub(m, a, m);
}

// Exact 512-bit product modulo m (both inputs < m).
U256 mod_mul(const U256& a, const U256& b, const U256& m) {
  uint64_t prod[8] = {};
  for (int i = 0; i < 4; ++i) {
    __uint128_t carry = 0;
    for (int j = 0; j < 4; ++j) {
      __uint128_t cur = prod[i + j] + static_cast<__uint128_t>(a.w[i]) * b.w[j] + carry;
      prod[i + j] = static_cast<uint64_t>(cur);
      carry = cur >> 64;
    }
    prod[i + 4] = static_cast<uint64_t>(carry);
  }
  U256 rem = {{prod[4], prod[5], prod[6], prod[7]}};
  if (cmp(rem, m) >= 0) raw_sub(rem, m, &rem);
  for (int bit = 255; bit >= 0; --bit) {
    uint64_t in_bit = (prod[bit >> 6] >> (bit & 63)) & 1ULL;
    uint64_t top = rem.w[3] >> 63;
    rem.w[3] = (rem.w[3] << 1) | (rem.w[2] >> 63);
    rem.w[2] = (rem.w[2] << 1) | (rem.w[1] >> 63);
    rem.w[1] = (rem.w[1] << 1) | (rem.w[0] >> 63);
    rem.w[0] = (rem.w[0] << 1) | in_bit;
    if (top || cmp(rem, m) >= 0) raw_sub(rem, m, &rem);
  }
  return rem;
}

U256 mod_sqr(const U256& a, const U256& m) { return mod_mul(a, a, m); }

U256 mod_pow(U256 base, const U256& exp, const U256& m) {
  U256 res = kOne;
  for (int i = 0; i < 256; ++i) {
    if ((exp.w[i >> 6] >> (i & 63)) & 1ULL) res = mod_mul(res, base, m);
    base = mod_sqr(base, m);
  }
  return res;
}

U256 fp_inv(const U256& a) { return mod_pow(a, kPm2, kP); }
U256 fn_inv(const U256& a) { return mod_pow(a, kNm2, kN); }

struct JacPoint {
  U256 x, y, z;
  bool inf;
};

JacPoint point_double(const JacPoint& P) {
  if (P.inf || is_zero(P.y)) return {kZero, kZero, kZero, true};
  // Short Weierstrass a = -3 Jacobian doubling ( Cohen-Miyaji-Ono ).
  U256 z2 = mod_sqr(P.z, kP);
  U256 x_m_z2 = mod_sub(P.x, z2, kP);
  U256 x_p_z2 = mod_add(P.x, z2, kP);
  U256 t = mod_mul(x_m_z2, x_p_z2, kP);
  U256 m = mod_add(mod_add(t, t, kP), t, kP);  // 3 * (X - Z^2)(X + Z^2)
  U256 y2 = mod_sqr(P.y, kP);
  U256 xy2 = mod_mul(P.x, y2, kP);
  U256 s = mod_add(xy2, xy2, kP);
  s = mod_add(s, s, kP);  // 4 * X * Y^2
  U256 x3 = mod_sub(mod_sqr(m, kP), mod_add(s, s, kP), kP);
  U256 y4 = mod_sqr(y2, kP);
  U256 y4_8 = mod_add(y4, y4, kP);
  y4_8 = mod_add(y4_8, y4_8, kP);
  y4_8 = mod_add(y4_8, y4_8, kP);  // 8 * Y^4
  U256 y3 = mod_sub(mod_mul(m, mod_sub(s, x3, kP), kP), y4_8, kP);
  U256 yz = mod_mul(P.y, P.z, kP);
  U256 z3 = mod_add(yz, yz, kP);
  return {x3, y3, z3, false};
}

JacPoint point_add_mixed(const JacPoint& P, const U256& qx, const U256& qy) {
  if (P.inf) return {qx, qy, kOne, false};
  U256 z1z1 = mod_sqr(P.z, kP);
  U256 u2 = mod_mul(qx, z1z1, kP);
  U256 s2 = mod_mul(qy, mod_mul(P.z, z1z1, kP), kP);
  if (cmp(P.x, u2) == 0) {
    if (cmp(P.y, s2) == 0) return point_double(P);
    return {kZero, kZero, kZero, true};
  }
  U256 h = mod_sub(u2, P.x, kP);
  U256 hh = mod_sqr(h, kP);
  U256 hhh = mod_mul(h, hh, kP);
  U256 r = mod_sub(s2, P.y, kP);
  U256 v = mod_mul(P.x, hh, kP);
  U256 x3 = mod_sub(mod_sub(mod_sqr(r, kP), hhh, kP), mod_add(v, v, kP), kP);
  U256 y3 = mod_sub(mod_mul(r, mod_sub(v, x3, kP), kP), mod_mul(P.y, hhh, kP), kP);
  U256 z3 = mod_mul(P.z, h, kP);
  return {x3, y3, z3, false};
}

bool scalar_mul(const U256& k, const U256& px, const U256& py, U256* out_x, U256* out_y) {
  if (is_zero(k)) return false;
  JacPoint R = {kZero, kZero, kZero, true};
  for (int bit = 255; bit >= 0; --bit) {
    R = point_double(R);
    if ((k.w[bit >> 6] >> (bit & 63)) & 1ULL) {
      R = point_add_mixed(R, px, py);
    }
  }
  if (R.inf || is_zero(R.z)) return false;
  U256 zi = fp_inv(R.z);
  U256 zi2 = mod_sqr(zi, kP);
  U256 zi3 = mod_mul(zi2, zi, kP);
  *out_x = mod_mul(R.x, zi2, kP);
  *out_y = mod_mul(R.y, zi3, kP);
  return true;
}

bool is_on_curve(const U256& x, const U256& y) {
  if (cmp(x, kP) >= 0 || cmp(y, kP) >= 0) return false;
  U256 lhs = mod_sqr(y, kP);
  U256 x3 = mod_mul(mod_sqr(x, kP), x, kP);
  U256 three_x = mod_mul(kThree, x, kP);
  U256 rhs = mod_add(mod_sub(x3, three_x, kP), kB, kP);
  return cmp(lhs, rhs) == 0;
}

// Reduce arbitrary 256-bit digest/seed into [1, n-1].
U256 reduce_mod_n(const uint8_t bytes[32]) {
  U256 v = from_be(bytes);
  if (cmp(v, kN) >= 0) raw_sub(v, kN, &v);
  return v;
}

void derive_scalar_from_seed(const uint8_t seed[32], U256* d_out) {
  uint8_t cur[32];
  memcpy(cur, seed, 32);
  for (int attempt = 0; attempt < 16; ++attempt) {
    U256 d = reduce_mod_n(cur);
    if (!is_zero(d)) {
      *d_out = d;
      return;
    }
    sha256_once(cur, 32, cur);
  }
  *d_out = kOne;
}

// Verified libcorecrypto _ccec_compact_transform_key (0x01d38c8ed8..0x01d38c8f2c):
// normalize private scalar d in [1, n-1] so Q = d*G has y <= p - y (RFC 6090 compact form).
void normalize_compact_keypair(U256* d_io, U256* qx_out, U256* qy_out) {
  U256 qx{}, qy{};
  scalar_mul(*d_io, kGx, kGy, &qx, &qy);
  U256 neg_y = mod_neg(qy, kP);
  if (cmp(qy, neg_y) > 0) {
    qy = neg_y;
    *d_io = mod_sub(kN, *d_io, kN);
  }
  *qx_out = qx;
  *qy_out = qy;
}

// Import 65-byte X9.63 (04||X||Y), 33-byte SEC1 (02/03||X), or 32-byte RFC 6090 compact (X, low Y).
bool import_public_key(const uint8_t* pub, size_t len, U256* x_out, U256* y_out) {
  if (len == 65 && pub[0] == 0x04) {
    U256 x = from_be(pub + 1);
    U256 y = from_be(pub + 33);
    if (!is_on_curve(x, y)) return false;
    *x_out = x;
    *y_out = y;
    return true;
  }
  if (len == 32 || (len == 33 && (pub[0] == 0x02 || pub[0] == 0x03))) {
    const uint8_t* xb = (len == 32) ? pub : (pub + 1);
    U256 x = from_be(xb);
    if (cmp(x, kP) >= 0) return false;
    U256 x3 = mod_mul(mod_sqr(x, kP), x, kP);
    U256 rhs = mod_add(mod_sub(x3, mod_mul(kThree, x, kP), kP), kB, kP);
    U256 y = mod_pow(rhs, kSqrtExp, kP);
    if (cmp(mod_sqr(y, kP), rhs) != 0) return false;
    U256 neg_y = mod_neg(y, kP);
    if (len == 32) {
      // RFC 6090 / _ccec_compact_import_pub: choose min(y, p - y).
      if (cmp(y, neg_y) > 0) y = neg_y;
    } else {
      uint64_t want_odd = (pub[0] == 0x03) ? 1ULL : 0ULL;
      if ((y.w[0] & 1ULL) != want_odd) y = neg_y;
    }
    *x_out = x;
    *y_out = y;
    return true;
  }
  return false;
}

void export_uncompressed(const U256& x, const U256& y, uint8_t out65[65]) {
  out65[0] = 0x04;
  to_be(x, out65 + 1);
  to_be(y, out65 + 33);
}

// Encode big-endian 32-byte positive integer as minimal ASN.1 DER INTEGER (tag 0x02).
void append_der_uint256(const U256& val, std::vector<uint8_t>& out) {
  uint8_t be[32];
  to_be(val, be);
  size_t first = 0;
  while (first < 31 && be[first] == 0) ++first;
  bool need_pad = (be[first] & 0x80u) != 0;
  size_t len = (32 - first) + (need_pad ? 1 : 0);
  out.push_back(0x02);
  out.push_back(static_cast<uint8_t>(len));
  if (need_pad) out.push_back(0x00);
  out.insert(out.end(), be + first, be + 32);
}

// RFC 6979 deterministic ECDSA-P256 signature -> DER SEQUENCE { INTEGER r, INTEGER s }.
bool ecdsa_sign_der(const U256& d, const uint8_t* digest, size_t digest_len,
                    std::vector<uint8_t>& sig_der_out) {
  if (is_zero(d) || cmp(d, kN) >= 0) return false;
  uint8_t h1[32] = {};
  if (digest_len >= 32) {
    memcpy(h1, digest, 32);  // FIPS 186-4 leftmost 256 bits
  } else if (digest_len > 0) {
    memcpy(h1 + (32 - digest_len), digest, digest_len);
  }
  U256 z = reduce_mod_n(h1);
  uint8_t x_be[32], z_be[32];
  to_be(d, x_be);
  to_be(z, z_be);

  // RFC 6979 Section 3.2 (HMAC-SHA256).
  uint8_t v[32], k_hmac[32];
  memset(v, 0x01, 32);
  memset(k_hmac, 0x00, 32);
  uint8_t msg[32 + 1 + 32 + 32];
  memcpy(msg, v, 32);
  msg[32] = 0x00;
  memcpy(msg + 33, x_be, 32);
  memcpy(msg + 65, z_be, 32);
  hmac_sha256(k_hmac, 32, msg, sizeof msg, k_hmac);
  hmac_sha256(k_hmac, 32, v, 32, v);
  memcpy(msg, v, 32);
  msg[32] = 0x01;
  hmac_sha256(k_hmac, 32, msg, sizeof msg, k_hmac);
  hmac_sha256(k_hmac, 32, v, 32, v);

  for (int iter = 0; iter < 32; ++iter) {
    hmac_sha256(k_hmac, 32, v, 32, v);
    U256 k = from_be(v);
    if (!is_zero(k) && cmp(k, kN) < 0) {
      U256 rx{}, ry{};
      if (scalar_mul(k, kGx, kGy, &rx, &ry)) {
        U256 r = rx;
        if (cmp(r, kN) >= 0) raw_sub(r, kN, &r);
        if (!is_zero(r)) {
          U256 kinv = fn_inv(k);
          U256 rd = mod_mul(r, d, kN);
          U256 s = mod_mul(kinv, mod_add(z, rd, kN), kN);
          if (!is_zero(s)) {
            if (cmp(s, kHalfN) > 0) s = mod_sub(kN, s, kN);  // canonical low-S
            std::vector<uint8_t> body;
            body.reserve(70);
            append_der_uint256(r, body);
            append_der_uint256(s, body);
            sig_der_out.clear();
            sig_der_out.reserve(2 + body.size());
            sig_der_out.push_back(0x30);
            sig_der_out.push_back(static_cast<uint8_t>(body.size()));
            sig_der_out.insert(sig_der_out.end(), body.begin(), body.end());
            return true;
          }
        }
      }
    }
    uint8_t retry[33];
    memcpy(retry, v, 32);
    retry[32] = 0x00;
    hmac_sha256(k_hmac, 32, retry, 33, k_hmac);
    hmac_sha256(k_hmac, 32, v, 32, v);
  }
  return false;
}

}  // namespace p256

// ---------------------------------------------------------------------------
// ASN.1 DER Helpers (AppleKeyStore ccder property list sets & TLVs)
// ---------------------------------------------------------------------------
void aks_class_kek(uint32_t cls_id, uint8_t kek[32], uint8_t iv[8]) {
  char info[32];
  snprintf(info, sizeof info, "aks-class-%u", cls_id);
  const uint8_t* master = (g_sep && g_sep->initialized)
                              ? g_sep->aks_master
                              : (g_local_fallback_sep.initialized ? g_local_fallback_sep.aks_master : nullptr);
  static const uint8_t kFallback[32] = {0x49, 0x44, 0x52, 0x4f, 0x49, 0x44};
  hkdf_sha256_32(reinterpret_cast<const uint8_t*>("iDroid-AKS-KEK"), 14,
                 master ? master : kFallback, 32, info, kek);
  iv[0] = 0xa6; iv[1] = 0xa6; iv[2] = 0xa6; iv[3] = 0xa6;
  iv[4] = static_cast<uint8_t>(cls_id >> 24);
  iv[5] = static_cast<uint8_t>(cls_id >> 16);
  iv[6] = static_cast<uint8_t>(cls_id >> 8);
  iv[7] = static_cast<uint8_t>(cls_id);
}

bool read_der_tlv(const uint8_t* p, size_t end, size_t* pos, uint8_t* tag,
                  const uint8_t** val, size_t* vlen) {
  if (*pos + 2 > end) return false;
  *tag = p[(*pos)++];
  uint8_t l0 = p[(*pos)++];
  size_t len = 0;
  if ((l0 & 0x80u) == 0) {
    len = l0;
  } else {
    unsigned n = l0 & 0x7fu;
    if (n == 0 || n > 4 || *pos + n > end) return false;
    for (unsigned i = 0; i < n; ++i) len = (len << 8) | p[(*pos)++];
  }
  if (*pos + len > end) return false;
  *val = p + *pos;
  *vlen = len;
  *pos += len;
  return true;
}

void append_der_len(size_t len, std::vector<uint8_t>& out) {
  if (len < 0x80u) {
    out.push_back(static_cast<uint8_t>(len));
  } else if (len <= 0xffu) {
    out.push_back(0x81u);
    out.push_back(static_cast<uint8_t>(len));
  } else if (len <= 0xffffu) {
    out.push_back(0x82u);
    out.push_back(static_cast<uint8_t>(len >> 8));
    out.push_back(static_cast<uint8_t>(len));
  } else if (len <= 0xffffffu) {
    out.push_back(0x83u);
    out.push_back(static_cast<uint8_t>(len >> 16));
    out.push_back(static_cast<uint8_t>(len >> 8));
    out.push_back(static_cast<uint8_t>(len));
  } else {
    out.push_back(0x84u);
    out.push_back(static_cast<uint8_t>(len >> 24));
    out.push_back(static_cast<uint8_t>(len >> 16));
    out.push_back(static_cast<uint8_t>(len >> 8));
    out.push_back(static_cast<uint8_t>(len));
  }
}

void append_der_tlv(uint8_t tag, const uint8_t* data, size_t len, std::vector<uint8_t>& out) {
  out.push_back(tag);
  append_der_len(len, out);
  if (len && data) out.insert(out.end(), data, data + len);
}

std::vector<uint8_t> wrap_der_tlv(uint8_t tag, const uint8_t* data, size_t len) {
  std::vector<uint8_t> out;
  out.reserve(6 + len);
  append_der_tlv(tag, data, len, out);
  return out;
}

void append_der_int64(int64_t v, std::vector<uint8_t>& out) {
  uint8_t be[8];
  uint64_t u = static_cast<uint64_t>(v);
  for (int i = 0; i < 8; ++i) be[i] = static_cast<uint8_t>(u >> (56 - 8 * i));
  size_t first = 0;
  if (v >= 0) {
    while (first < 7 && be[first] == 0x00 && (be[first + 1] & 0x80u) == 0) ++first;
  } else {
    while (first < 7 && be[first] == 0xff && (be[first + 1] & 0x80u) != 0) ++first;
  }
  append_der_tlv(0x02, be + first, 8 - first, out);
}

std::vector<uint8_t> make_der_kv_raw(const char* key, const std::vector<uint8_t>& val_tlv) {
  std::vector<uint8_t> body;
  const size_t klen = strlen(key);
  body.reserve(2 + klen + val_tlv.size());
  append_der_tlv(0x0c, reinterpret_cast<const uint8_t*>(key), klen, body);
  body.insert(body.end(), val_tlv.begin(), val_tlv.end());
  return wrap_der_tlv(0x30, body.data(), body.size());
}

std::vector<uint8_t> make_der_kv_int(const char* key, int64_t v) {
  std::vector<uint8_t> iv;
  append_der_int64(v, iv);
  return make_der_kv_raw(key, iv);
}

std::vector<uint8_t> make_der_kv_bytes(const char* key, const uint8_t* data, size_t len) {
  return make_der_kv_raw(key, wrap_der_tlv(0x04, data, len));
}

// Canonicalize ASN.1 DER SET elements in ascending lexicographical byte order per X.690 11.6.
std::vector<uint8_t> make_der_set(std::vector<std::vector<uint8_t>> elems) {
  std::sort(elems.begin(), elems.end());
  size_t total = 0;
  for (const auto& e : elems) total += e.size();
  std::vector<uint8_t> body;
  body.reserve(total);
  for (const auto& e : elems) body.insert(body.end(), e.begin(), e.end());
  return wrap_der_tlv(0x31, body.data(), body.size());
}

struct DerField {
  std::string key;
  uint8_t vtag = 0;
  const uint8_t* val = nullptr;
  size_t vlen = 0;
  const uint8_t* raw_tlv = nullptr;
  size_t raw_tlv_len = 0;
};

bool parse_der_set(const uint8_t* data, size_t len, std::vector<DerField>* fields_out) {
  fields_out->clear();
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* body = nullptr;
  size_t blen = 0;
  if (!read_der_tlv(data, len, &pos, &tag, &body, &blen) || tag != 0x31) return false;
  size_t bpos = 0;
  while (bpos < blen) {
    uint8_t stag = 0;
    const uint8_t* seq = nullptr;
    size_t slen = 0;
    if (!read_der_tlv(body, blen, &bpos, &stag, &seq, &slen) || stag != 0x30) return false;
    size_t spos = 0;
    uint8_t ktag = 0, vtag = 0;
    const uint8_t* kv = nullptr;
    const uint8_t* vv = nullptr;
    size_t klen = 0, vlen = 0;
    if (!read_der_tlv(seq, slen, &spos, &ktag, &kv, &klen)) return false;
    const size_t v_tlv_start = spos;
    if (!read_der_tlv(seq, slen, &spos, &vtag, &vv, &vlen)) return false;
    DerField f;
    if (ktag == 0x0c || ktag == 0x13 || ktag == 0x16) {
      f.key.assign(reinterpret_cast<const char*>(kv), klen);
    } else if (ktag == 0x02 && klen > 0 && klen <= 4) {
      int64_t num = 0;
      for (size_t i = 0; i < klen; ++i) num = (num << 8) | kv[i];
      char buf[24];
      snprintf(buf, sizeof buf, "#%lld", static_cast<long long>(num));
      f.key = buf;
    }
    f.vtag = vtag;
    f.val = vv;
    f.vlen = vlen;
    f.raw_tlv = seq + v_tlv_start;
    f.raw_tlv_len = spos - v_tlv_start;
    fields_out->push_back(std::move(f));
  }
  return true;
}

const DerField* find_field(const std::vector<DerField>& fields, const char* key) {
  for (const auto& f : fields) {
    if (f.key == key) return &f;
  }
  return nullptr;
}

bool field_int64(const std::vector<DerField>& fields, const char* key, int64_t* out) {
  const DerField* f = find_field(fields, key);
  if (!f || f->vtag != 0x02 || f->vlen == 0 || f->vlen > 8) return false;
  int64_t v = (f->val[0] & 0x80u) ? -1 : 0;
  for (size_t i = 0; i < f->vlen; ++i) v = (static_cast<uint64_t>(v) << 8) | f->val[i];
  *out = v;
  return true;
}

bool field_string(const std::vector<DerField>& fields, const char* key, std::string* out) {
  const DerField* f = find_field(fields, key);
  if (!f || (f->vtag != 0x0c && f->vtag != 0x04 && f->vtag != 0x13 && f->vtag != 0x16)) return false;
  out->assign(reinterpret_cast<const char*>(f->val), f->vlen);
  return true;
}

std::string summarize_der_set(const std::string& raw) {
  if (raw.empty()) return "{}";
  std::vector<DerField> fields;
  if (!parse_der_set(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), &fields))
    return "(non-SET)";
  std::string out = "{";
  bool first = true;
  for (const auto& f : fields) {
    if (!first) out += ", ";
    first = false;
    out += f.key;
    out += "=";
    if (f.vtag == 0x0c || f.vtag == 0x13 || f.vtag == 0x16) {
      out += "\"";
      out.append(reinterpret_cast<const char*>(f.val), f.vlen);
      out += "\"";
    } else if (f.vtag == 0x02 && f.vlen > 0 && f.vlen <= 8) {
      int64_t num = (f.val[0] & 0x80u) ? -1 : 0;
      for (size_t i = 0; i < f.vlen; ++i) num = (static_cast<uint64_t>(num) << 8) | f.val[i];
      char nb[32];
      snprintf(nb, sizeof nb, "%lld", static_cast<long long>(num));
      out += nb;
    } else if (f.vtag == 0x01 && f.vlen == 1) {
      out += f.val[0] ? "true" : "false";
    } else {
      char nb[32];
      snprintf(nb, sizeof nb, "<tag=0x%02x len=%zu>", f.vtag, f.vlen);
      out += nb;
    }
  }
  out += "}";
  return out;
}

bool fill_random(uint8_t* buf, size_t n) {
  size_t done = 0;
  while (done < n) {
    ssize_t r = getrandom(buf + done, n - done, 0);
    if (r > 0) {
      done += static_cast<size_t>(r);
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (done < n) {
      ssize_t rr = read(fd, buf + done, n - done);
      if (rr <= 0) break;
      done += static_cast<size_t>(rr);
    }
    close(fd);
    return done == n;
  }
  return true;
}

const char* prog_base(const char* p) {
  const char* s = strrchr(p, '/');
  return s ? s + 1 : p;
}

bool write_output(const uint8_t* data, size_t len, uint32_t* inband_out, uint64_t ool_addr,
                  uint64_t ool_out, uint64_t* ool_written, std::vector<uint8_t>& obytes,
                  int32_t* ret_out) {
  if (ool_addr && ool_out) {
    if (len > ool_out) {
      *ret_out = kIOReturnNoSpace;
      return true;
    }
    if (!vm::range_in_guest(ool_addr, len)) {
      *ret_out = kIOReturnBadArgument;
      return true;
    }
    if (len) memcpy(reinterpret_cast<void*>(ool_addr), data, len);
    *ool_written = len;
    *inband_out = 0;
    *ret_out = kIOReturnSuccess;
    return true;
  }
  if (*inband_out < len) {
    *ret_out = kIOReturnNoSpace;
    return true;
  }
  *inband_out = static_cast<uint32_t>(len);
  obytes.assign(data, data + len);
  *ret_out = kIOReturnSuccess;
  return true;
}

// ---------------------------------------------------------------------------
// Virtual SEP RefKey & SystemKey Operations (sel = 43 _aks_operation)
// ---------------------------------------------------------------------------
struct RefKeyMaterial {
  int64_t bc = 6;       // keyclass
  int64_t kt = 1;       // key type: 1..3/6 = symmetric, 4/5/7/8 = NIST P-256, 9/10 = Kyber, 13/14 = ML-KEM
  uint8_t kid[16] = {};
  uint8_t raw[32] = {}; // 32-byte symmetric key, P-256 private scalar d, or KEM seed d
  uint8_t compact_pub[32] = {};
  std::vector<uint8_t> kem_pub;
  bool has_pub = false;
};

void derive_refkey_wrap_key(const uint8_t kid[16], int64_t bc, int64_t kt,
                            uint8_t kek_out[32], uint8_t aad_out[24]) {
  memcpy(aad_out, kid, 16);
  uint32_t bc32 = static_cast<uint32_t>(bc);
  uint32_t kt32 = static_cast<uint32_t>(kt);
  for (int i = 0; i < 4; ++i) {
    aad_out[16 + i] = static_cast<uint8_t>(bc32 >> (24 - 8 * i));
    aad_out[20 + i] = static_cast<uint8_t>(kt32 >> (24 - 8 * i));
  }
  hmac_sha256(active_refkey_master(), 32, aad_out, 24, kek_out);
}

bool create_ref_key(int64_t bc, int64_t req_kt, const DerField* ed_field,
                    RefKeyMaterial* mat_out, std::vector<uint8_t>* outer_rk_set_out) {
  RefKeyMaterial m;
  m.bc = bc;
  // securityd ks_crypt (0x1001aa1a4) passes kt = 0 for default symmetric wrap RefKeys.
  // Reject non-P256 / post-quantum ML-KEM (Kyber768/1024, kt >= 9) types so AKSRefKey
  // returns a recoverable error instead of an empty/32B pubkey that trips try! in MessageProtection.
  m.kt = (req_kt == 0) ? 1 : req_kt;
  const bool is_p256 = (m.kt == 4 || m.kt == 5 || m.kt == 7 || m.kt == 8);
  const bool is_sym = (m.kt == 1 || m.kt == 2 || m.kt == 3 || m.kt == 6);
  mlkem::Params kem_pm{};
  const bool is_kem = mlkem::params_for_kt(m.kt, &kem_pm);
  if (!is_p256 && !is_sym && !is_kem) return false;
  uint8_t seed[32];
  if (!fill_random(m.kid, 16) || !fill_random(seed, 32)) return false;

  if (is_p256) {
    p256::U256 d{}, qx{}, qy{};
    p256::derive_scalar_from_seed(seed, &d);
    p256::normalize_compact_keypair(&d, &qx, &qy);
    p256::to_be(d, m.raw);
    p256::to_be(qx, m.compact_pub);
    m.has_pub = true;
  } else if (is_kem) {
    memcpy(m.raw, seed, 32);
    mlkem::Poly s_unused[4];
    m.kem_pub.resize(kem_pm.ek_len);
    mlkem::kpke_keygen(kem_pm, m.raw, s_unused, m.kem_pub.data());
    m.has_pub = true;
  } else {
    memcpy(m.raw, seed, 32);
    m.has_pub = false;
  }

  uint8_t kek[32], aad[24], iv[12];
  if (!fill_random(iv, 12)) return false;
  derive_refkey_wrap_key(m.kid, m.bc, m.kt, kek, aad);
  uint8_t wk[12 + 32 + 16];
  memcpy(wk, iv, 12);
  aes_gcm_encrypt(kek, 32, iv, 12, aad, 24, m.raw, 32, wk + 12, wk + 44);

  std::vector<std::vector<uint8_t>> inner_elems;
  inner_elems.push_back(make_der_kv_int("bc", m.bc));
  inner_elems.push_back(make_der_kv_int("kt", m.kt));
  inner_elems.push_back(make_der_kv_int("kv", 1));
  inner_elems.push_back(make_der_kv_bytes("kid", m.kid, 16));
  inner_elems.push_back(make_der_kv_bytes("wk", wk, sizeof wk));
  if (!m.kem_pub.empty()) {
    // Verified AppleKeyStore aks_ref_key_get_public_key: returns 'pub' bytes directly for KEM types
    // (1184B for Kyber-768 / ML-KEM-768, 1568B for Kyber-1024 / ML-KEM-1024).
    inner_elems.push_back(make_der_kv_bytes("pub", m.kem_pub.data(), m.kem_pub.size()));
  } else if (m.has_pub) {
    // Verified AppleKeyStore +0x367c: P-256 'pub' MUST be 32-byte RFC 6090 compact X.
    inner_elems.push_back(make_der_kv_bytes("pub", m.compact_pub, 32));
  }
  if (ed_field && ed_field->vlen > 0) {
    inner_elems.push_back(make_der_kv_bytes("ed", ed_field->val, ed_field->vlen));
  }
  std::vector<uint8_t> inner_set = make_der_set(std::move(inner_elems));
  *outer_rk_set_out = make_der_set({make_der_kv_raw("rk", inner_set)});
  if (mat_out) *mat_out = m;
  return true;
}

bool unwrap_ref_key_set(const std::vector<DerField>& rk_fields, RefKeyMaterial* mat_out) {
  const DerField* kid_f = find_field(rk_fields, "kid");
  const DerField* wk_f = find_field(rk_fields, "wk");
  if (!kid_f || !wk_f || kid_f->vlen != 16 || wk_f->vlen != (12 + 32 + 16)) return false;

  RefKeyMaterial m;
  if (!field_int64(rk_fields, "bc", &m.bc)) m.bc = 6;
  if (!field_int64(rk_fields, "kt", &m.kt)) m.kt = 1;
  memcpy(m.kid, kid_f->val, 16);

  uint8_t kek[32], aad[24];
  derive_refkey_wrap_key(m.kid, m.bc, m.kt, kek, aad);
  if (!aes_gcm_decrypt(kek, 32, wk_f->val, 12, aad, 24,
                       wk_f->val + 12, 32, wk_f->val + 44, m.raw)) {
    return false;
  }
  const DerField* pub_f = find_field(rk_fields, "pub");
  if (pub_f && pub_f->vlen == 32) {
    memcpy(m.compact_pub, pub_f->val, 32);
    m.has_pub = true;
  } else if (pub_f && (pub_f->vlen == 1184 || pub_f->vlen == 1568)) {
    m.kem_pub.assign(pub_f->val, pub_f->val + pub_f->vlen);
    m.has_pub = true;
  }
  *mat_out = m;
  return true;
}

bool extract_ref_key(const std::vector<DerField>& req_fields, RefKeyMaterial* mat_out) {
  const DerField* rk_f = find_field(req_fields, "rk");
  if (!rk_f) return false;
  std::vector<DerField> sub;
  if (rk_f->vtag == 0x31) {
    if (!parse_der_set(rk_f->raw_tlv, rk_f->raw_tlv_len, &sub)) return false;
  } else if (rk_f->vtag == 0x04) {
    if (!parse_der_set(rk_f->val, rk_f->vlen, &sub)) return false;
  } else {
    return false;
  }
  if (unwrap_ref_key_set(sub, mat_out)) return true;
  // Also accept an outer {'rk': inner_set} envelope if caller passed the whole 'oc' blob.
  const DerField* inner = find_field(sub, "rk");
  if (!inner) return false;
  std::vector<DerField> inner_fields;
  if (inner->vtag == 0x31 && parse_der_set(inner->raw_tlv, inner->raw_tlv_len, &inner_fields))
    return unwrap_ref_key_set(inner_fields, mat_out);
  if (inner->vtag == 0x04 && parse_der_set(inner->val, inner->vlen, &inner_fields))
    return unwrap_ref_key_set(inner_fields, mat_out);
  return false;
}

// Unwrap an optional single DER OCTET STRING (0x04) wrapper if present and exact-length.
void unwrap_optional_octet_string(const uint8_t* in, size_t in_len,
                                  const uint8_t** out_ptr, size_t* out_len) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* val = nullptr;
  size_t vlen = 0;
  if (read_der_tlv(in, in_len, &pos, &tag, &val, &vlen) && pos == in_len && tag == 0x04) {
    *out_ptr = val;
    *out_len = vlen;
    return;
  }
  *out_ptr = in;
  *out_len = in_len;
}

void derive_refkey_sym_aead_key(const RefKeyMaterial& m, uint8_t key_out[32]) {
  if (m.kt == 4 || m.kt == 5 || m.kt == 7 || m.kt == 8) {
    hkdf_sha256_32(m.kid, 16, m.raw, 32, "iDroid-vSEP-EC-SymWrap", key_out);
  } else {
    memcpy(key_out, m.raw, 32);
  }
}

bool refkey_sym_encrypt_tlv(const RefKeyMaterial& m, const uint8_t* pt, size_t pt_len,
                            std::vector<uint8_t>* tlv_out) {
  uint8_t key[32], iv[12];
  if (!fill_random(iv, 12)) return false;
  derive_refkey_sym_aead_key(m, key);
  std::vector<uint8_t> blob(12 + pt_len + 16);
  memcpy(blob.data(), iv, 12);
  aes_gcm_encrypt(key, 32, iv, 12, nullptr, 0, pt, pt_len,
                  blob.data() + 12, blob.data() + 12 + pt_len);
  *tlv_out = wrap_der_tlv(0x04, blob.data(), blob.size());
  return true;
}

bool refkey_sym_decrypt_tlv(const RefKeyMaterial& m, const DerField& d_field,
                            std::vector<uint8_t>* tlv_out) {
  uint8_t key[32];
  derive_refkey_sym_aead_key(m, key);

  // Support DER SET {'pd', 'tag', ['iv']} as well as OCTET STRING <12B_iv || ct || 16B_tag>.
  if (d_field.vtag == 0x31) {
    std::vector<DerField> sub;
    if (!parse_der_set(d_field.raw_tlv, d_field.raw_tlv_len, &sub)) return false;
    const DerField* pd = find_field(sub, "pd");
    const DerField* tag = find_field(sub, "tag");
    const DerField* iv = find_field(sub, "iv");
    if (!pd || !tag || tag->vlen != 16) return false;
    static constexpr uint8_t kZeroIv[12] = {};
    const uint8_t* iv_p = (iv && iv->vlen > 0) ? iv->val : kZeroIv;
    const size_t iv_l = (iv && iv->vlen > 0) ? iv->vlen : 12;
    std::vector<uint8_t> pt(pd->vlen);
    if (!aes_gcm_decrypt(key, 32, iv_p, iv_l, nullptr, 0, pd->val, pd->vlen, tag->val, pt.data()))
      return false;
    *tlv_out = wrap_der_tlv(0x04, pt.data(), pt.size());
    return true;
  }

  const uint8_t* blob = nullptr;
  size_t blen = 0;
  unwrap_optional_octet_string(d_field.val, d_field.vlen, &blob, &blen);
  if (blen < 12 + 16) return false;
  const size_t ct_len = blen - 28;
  std::vector<uint8_t> pt(ct_len);
  if (!aes_gcm_decrypt(key, 32, blob, 12, nullptr, 0,
                       blob + 12, ct_len, blob + 12 + ct_len, pt.data())) {
    return false;
  }
  *tlv_out = wrap_der_tlv(0x04, pt.data(), pt.size());
  return true;
}

// Apple SEP ECIES (kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM):
// Wire format: 65B uncompressed ephemeral pubkey (04||X||Y) || AES-128-GCM ct || 16B tag.
bool ecies_encrypt_raw(const uint8_t* peer_pub, size_t peer_pub_len,
                       const uint8_t* pt, size_t pt_len,
                       const uint8_t* sinfo1, size_t sinfo1_len,
                       const uint8_t* sinfo2, size_t sinfo2_len,
                       std::vector<uint8_t>* out) {
  p256::U256 px{}, py{};
  if (!p256::import_public_key(peer_pub, peer_pub_len, &px, &py)) return false;
  uint8_t seed[32];
  if (!fill_random(seed, 32)) return false;
  p256::U256 eph_d{}, eph_x{}, eph_y{}, sx{}, sy{};
  p256::derive_scalar_from_seed(seed, &eph_d);
  if (!p256::scalar_mul(eph_d, p256::kGx, p256::kGy, &eph_x, &eph_y)) return false;
  if (!p256::scalar_mul(eph_d, px, py, &sx, &sy)) return false;

  uint8_t eph_pub[65], shared_x[32], kdf[32];
  p256::export_uncompressed(eph_x, eph_y, eph_pub);
  p256::to_be(sx, shared_x);
  x963_kdf_sha256_32(shared_x, eph_pub, 65, sinfo1, sinfo1_len, kdf);

  out->resize(65 + pt_len + 16);
  memcpy(out->data(), eph_pub, 65);
  aes_gcm_encrypt(kdf, 16, kdf + 16, 16, sinfo2, sinfo2_len,
                  pt, pt_len, out->data() + 65, out->data() + 65 + pt_len);
  return true;
}

bool ecies_decrypt_raw(const p256::U256& priv_d,
                       const uint8_t* msg, size_t msg_len,
                       const uint8_t* sinfo1, size_t sinfo1_len,
                       const uint8_t* sinfo2, size_t sinfo2_len,
                       std::vector<uint8_t>* pt_out) {
  if (msg_len < 65 + 16) return false;
  p256::U256 ex{}, ey{}, sx{}, sy{};
  if (!p256::import_public_key(msg, 65, &ex, &ey)) return false;
  if (!p256::scalar_mul(priv_d, ex, ey, &sx, &sy)) return false;

  uint8_t shared_x[32], kdf[32];
  p256::to_be(sx, shared_x);
  const size_t ct_len = msg_len - 65 - 16;
  const uint8_t* ct = msg + 65;
  const uint8_t* tag = msg + 65 + ct_len;
  pt_out->resize(ct_len);

  // 1) CofactorVariableIV (SEP default: eph_pub_65 || SharedInfo1 -> 16B key + 16B IV).
  x963_kdf_sha256_32(shared_x, msg, 65, sinfo1, sinfo1_len, kdf);
  if (aes_gcm_decrypt(kdf, 16, kdf + 16, 16, sinfo2, sinfo2_len, ct, ct_len, tag, pt_out->data()))
    return true;

  // 2) StandardVariableIV (SharedInfo1 only -> 16B key + 16B IV).
  x963_kdf_sha256_32(shared_x, sinfo1, sinfo1_len, nullptr, 0, kdf);
  if (aes_gcm_decrypt(kdf, 16, kdf + 16, 16, sinfo2, sinfo2_len, ct, ct_len, tag, pt_out->data()))
    return true;

  // 3) Standard 16-byte all-zero IV fallback.
  static constexpr uint8_t kZeroIv16[16] = {};
  if (aes_gcm_decrypt(kdf, 16, kZeroIv16, 16, sinfo2, sinfo2_len, ct, ct_len, tag, pt_out->data()))
    return true;

  return false;
}

void extract_ecies_params(const std::vector<DerField>& req_fields,
                          const uint8_t** in_s1, size_t* in_s1_len,
                          const uint8_t** in_s2, size_t* in_s2_len,
                          const uint8_t** out_s1, size_t* out_s1_len,
                          const uint8_t** out_s2, size_t* out_s2_len) {
  *in_s1 = *in_s2 = *out_s1 = *out_s2 = nullptr;
  *in_s1_len = *in_s2_len = *out_s1_len = *out_s2_len = 0;
  // aks_params encodes integer keys 10..13 inside key 'p' (or top-level).
  const std::vector<DerField>* bag = &req_fields;
  std::vector<DerField> p_sub;
  const DerField* pf = find_field(req_fields, "p");
  if (pf && pf->vtag == 0x31 && parse_der_set(pf->raw_tlv, pf->raw_tlv_len, &p_sub)) {
    bag = &p_sub;
  }
  if (const DerField* f = find_field(*bag, "#10")) { *in_s1 = f->val; *in_s1_len = f->vlen; }
  if (const DerField* f = find_field(*bag, "#11")) { *in_s2 = f->val; *in_s2_len = f->vlen; }
  if (const DerField* f = find_field(*bag, "#12")) { *out_s1 = f->val; *out_s1_len = f->vlen; }
  if (const DerField* f = find_field(*bag, "#13")) { *out_s2 = f->val; *out_s2_len = f->vlen; }
}

void derive_system_key(int64_t skt, int64_t skg, p256::U256* d_out,
                       p256::U256* qx_out, p256::U256* qy_out) {
  char info[64];
  int n = snprintf(info, sizeof info, "iDroid-vSEP-SysKey-%lld-%lld",
                   static_cast<long long>(skt), static_cast<long long>(skg));
  uint8_t seed[32];
  hmac_sha256(active_refkey_master(), 32, info, static_cast<size_t>(n > 0 ? n : 0), seed);
  p256::derive_scalar_from_seed(seed, d_out);
  p256::scalar_mul(*d_out, p256::kGx, p256::kGy, qx_out, qy_out);
}

bool handle_aks_operation(const std::string& inband, std::vector<uint8_t>* out_bytes) {
  static constexpr uint8_t kEmptySet[] = {0x31, 0x00};
  std::vector<DerField> fields;
  if (inband.empty() ||
      !parse_der_set(reinterpret_cast<const uint8_t*>(inband.data()), inband.size(), &fields)) {
    out_bytes->assign(kEmptySet, kEmptySet + sizeof kEmptySet);
    return true;
  }
  std::string op;
  if (!field_string(fields, "o", &op)) {
    out_bytes->assign(kEmptySet, kEmptySet + sizeof kEmptySet);
    return true;
  }

  // 1) 'oc': _aks_ref_key_create
  if (op == "oc") {
    int64_t bc = 6, kt = 1;
    field_int64(fields, "bc", &bc);
    field_int64(fields, "kt", &kt);
    return create_ref_key(bc, kt, find_field(fields, "ed"), nullptr, out_bytes);
  }

  // 2) 'osgn': _aks_ref_key_sign -> ASN.1 OCTET STRING (0x04) wrapping DER ECDSA sig
  if (op == "osgn") {
    RefKeyMaterial m;
    const DerField* df = find_field(fields, "d");
    if (!df || !extract_ref_key(fields, &m)) return false;
    p256::U256 d = p256::from_be(m.raw);
    std::vector<uint8_t> sig_der;
    if (!p256::ecdsa_sign_der(d, df->val, df->vlen, sig_der)) return false;
    *out_bytes = wrap_der_tlv(0x04, sig_der.data(), sig_der.size());
    return true;
  }

  // 3) 'ock': _aks_ref_key_compute_key -> ASN.1 OCTET STRING (0x04 0x20 <32B shared_X>)
  if (op == "ock") {
    RefKeyMaterial m;
    const DerField* pf = find_field(fields, "pub");
    if (!pf) pf = find_field(fields, "d");
    if (!pf || !extract_ref_key(fields, &m)) return false;
    const uint8_t* pub_bytes = nullptr;
    size_t pub_len = 0;
    unwrap_optional_octet_string(pf->val, pf->vlen, &pub_bytes, &pub_len);
    p256::U256 px{}, py{}, sx{}, sy{};
    if (!p256::import_public_key(pub_bytes, pub_len, &px, &py)) return false;
    p256::U256 d = p256::from_be(m.raw);
    if (!p256::scalar_mul(d, px, py, &sx, &sy)) return false;
    uint8_t shared_x[32];
    p256::to_be(sx, shared_x);
    *out_bytes = wrap_der_tlv(0x04, shared_x, 32);
    return true;
  }

  // 4) 'oe' / 'ow': _aks_ref_key_encrypt / _aks_ref_key_wrap -> ASN.1 OCTET STRING (0x04)
  if (op == "oe" || op == "ow") {
    RefKeyMaterial m;
    const DerField* df = find_field(fields, "d");
    if (!df || !extract_ref_key(fields, &m)) return false;
    return refkey_sym_encrypt_tlv(m, df->val, df->vlen, out_bytes);
  }

  // 5) 'od' / 'ouw': _aks_ref_key_decrypt / _aks_ref_key_unwrap -> ASN.1 OCTET STRING (0x04)
  if (op == "od" || op == "ouw") {
    RefKeyMaterial m;
    const DerField* df = find_field(fields, "d");
    if (!df || !extract_ref_key(fields, &m)) return false;
    return refkey_sym_decrypt_tlv(m, *df, out_bytes);
  }

  // 6) 'ocwe' / 'ocww': create_and_encrypt / create_and_wrap -> SEQUENCE { OCTET_STRING(rk), OCTET_STRING(tlv) }
  if (op == "ocwe" || op == "ocww") {
    int64_t bc = 6, kt = 1;
    field_int64(fields, "bc", &bc);
    field_int64(fields, "kt", &kt);
    const DerField* df = find_field(fields, "d");
    if (!df) return false;
    RefKeyMaterial m;
    std::vector<uint8_t> rk_set, enc_tlv;
    if (!create_ref_key(bc, kt, find_field(fields, "ed"), &m, &rk_set)) return false;
    if (!refkey_sym_encrypt_tlv(m, df->val, df->vlen, &enc_tlv)) return false;
    std::vector<uint8_t> seq_body;
    append_der_tlv(0x04, rk_set.data(), rk_set.size(), seq_body);
    append_der_tlv(0x04, enc_tlv.data(), enc_tlv.size(), seq_body);
    *out_bytes = wrap_der_tlv(0x30, seq_body.data(), seq_body.size());
    return true;
  }

  // 7) 'oece' / 'oecd' / 'oect': ECIES encrypt / decrypt / transcode -> RAW bytes (no 0x04 wrapper)
  if (op == "oece" || op == "oecd" || op == "oect") {
    const DerField* df = find_field(fields, "d");
    if (!df) return false;
    const uint8_t *in_s1, *in_s2, *out_s1, *out_s2;
    size_t in_s1_len, in_s2_len, out_s1_len, out_s2_len;
    extract_ecies_params(fields, &in_s1, &in_s1_len, &in_s2, &in_s2_len,
                         &out_s1, &out_s1_len, &out_s2, &out_s2_len);
    if (op == "oece") {
      const DerField* pf = find_field(fields, "pub");
      uint8_t fallback_pub[32];
      const uint8_t* pub_ptr = nullptr;
      size_t pub_len = 0;
      if (pf && pf->vlen > 0) {
        unwrap_optional_octet_string(pf->val, pf->vlen, &pub_ptr, &pub_len);
      } else {
        RefKeyMaterial m;
        if (!extract_ref_key(fields, &m) || !m.has_pub) return false;
        memcpy(fallback_pub, m.compact_pub, 32);
        pub_ptr = fallback_pub;
        pub_len = 32;
      }
      return ecies_encrypt_raw(pub_ptr, pub_len, df->val, df->vlen,
                               in_s1, in_s1_len, in_s2, in_s2_len, out_bytes);
    }
    RefKeyMaterial m;
    if (!extract_ref_key(fields, &m)) return false;
    p256::U256 priv_d = p256::from_be(m.raw);
    if (op == "oecd") {
      return ecies_decrypt_raw(priv_d, df->val, df->vlen,
                               in_s1, in_s1_len, in_s2, in_s2_len, out_bytes);
    }
    // 'oect' (recryptData:attributes:error:): decrypt with 'rk', re-encrypt to 'pub'.
    const DerField* pf = find_field(fields, "pub");
    if (!pf || pf->vlen == 0) return false;
    const uint8_t* pub_ptr = nullptr;
    size_t pub_len = 0;
    unwrap_optional_octet_string(pf->val, pf->vlen, &pub_ptr, &pub_len);
    std::vector<uint8_t> pt;
    if (!ecies_decrypt_raw(priv_d, df->val, df->vlen,
                           in_s1, in_s1_len, in_s2, in_s2_len, &pt)) {
      return false;
    }
    return ecies_encrypt_raw(pub_ptr, pub_len, pt.data(), pt.size(),
                             out_s1, out_s1_len, out_s2, out_s2_len, out_bytes);
  }

  // 8) 'oskgp' / 'osks' / 'skck': System Key operations -> RAW bytes (no 0x04 wrapper!)
  if (op == "oskgp" || op == "osks" || op == "skck") {
    int64_t skt = 1, skg = 0;
    field_int64(fields, "skt", &skt);
    field_int64(fields, "skg", &skg);
    p256::U256 d{}, qx{}, qy{};
    derive_system_key(skt, skg, &d, &qx, &qy);
    if (op == "oskgp") {
      out_bytes->resize(65);
      p256::export_uncompressed(qx, qy, out_bytes->data());
      return true;
    }
    const DerField* df = find_field(fields, "d");
    if (!df && op == "skck") df = find_field(fields, "pub");
    if (!df) return false;
    if (op == "osks") {
      return p256::ecdsa_sign_der(d, df->val, df->vlen, *out_bytes);
    }
    // 'skck'
    const uint8_t* pub_ptr = nullptr;
    size_t pub_len = 0;
    unwrap_optional_octet_string(df->val, df->vlen, &pub_ptr, &pub_len);
    p256::U256 px{}, py{}, sx{}, sy{};
    if (!p256::import_public_key(pub_ptr, pub_len, &px, &py)) return false;
    if (!p256::scalar_mul(d, px, py, &sx, &sy)) return false;
    out_bytes->resize(32);
    p256::to_be(sx, out_bytes->data());
    return true;
  }

  // 9) 'ogss': SIK / system key collection status -> DER SET {'ss': 1}
  if (op == "ogss") {
    *out_bytes = make_der_set({make_der_kv_int("ss", 1)});
    return true;
  }

  // 10) Attestation & certification ops ('oa', 'osa', 'oga', 'oska', 'oskc', 'osc')
  if (op == "oa" || op == "osa" || op == "oga" || op == "oska" || op == "oskc" || op == "osc") {
    p256::U256 d{}, qx{}, qy{};
    derive_system_key(2, 0, &d, &qx, &qy);
    uint8_t digest[32];
    sha256_once(inband.data(), inband.size(), digest);
    std::vector<uint8_t> sig_der;
    if (!p256::ecdsa_sign_der(d, digest, 32, sig_der)) return false;
    *out_bytes = wrap_der_tlv(0x04, sig_der.data(), sig_der.size());
    return true;
  }

  // 10b) 'okd' / 'oke': Post-quantum KEM decapsulate / encapsulate (Kyber-768/1024 & ML-KEM-768/1024).
  // Verified TKLocalSEPRefKey.mm & AppleKeyStore_03.mm:
  //   - 'okd' (aks_ref_key_decapsulate) returns RAW 32-byte shared secret K (no 0x04 TLV wrapper).
  //   - 'oke' (aks_ref_key_encapsulate) returns DER SET {'ock': OCTET_STRING(K, 32), 'd': OCTET_STRING(c)}.
  if (op == "okd") {
    RefKeyMaterial m;
    const DerField* df = find_field(fields, "d");
    mlkem::Params pm{};
    if (!df || !extract_ref_key(fields, &m) || !mlkem::params_for_kt(m.kt, &pm)) return false;
    const uint8_t* ct_ptr = nullptr;
    size_t ct_len = 0;
    unwrap_optional_octet_string(df->val, df->vlen, &ct_ptr, &ct_len);
    if (ct_len != pm.ct_len) return false;
    uint8_t z_seed[32], z_msg[24];
    memcpy(z_msg, "idroid-z", 8);
    memcpy(z_msg + 8, m.kid, 16);
    hmac_sha256(active_refkey_master(), 32, z_msg, sizeof z_msg, z_seed);
    out_bytes->resize(32);
    return mlkem::decapsulate(pm, m.raw, z_seed, ct_ptr, ct_len, out_bytes->data());
  }
  if (op == "oke") {
    int64_t kt = 0;
    const bool has_kt = field_int64(fields, "kt", &kt);
    const DerField* pf = find_field(fields, "pub");
    if (!pf) pf = find_field(fields, "d");
    std::vector<uint8_t> rk_pub;
    const uint8_t* ek_ptr = nullptr;
    size_t ek_len = 0;
    if (pf && pf->vlen > 0) {
      unwrap_optional_octet_string(pf->val, pf->vlen, &ek_ptr, &ek_len);
    } else {
      RefKeyMaterial m;
      if (!extract_ref_key(fields, &m) || m.kem_pub.empty()) return false;
      if (!has_kt) kt = m.kt;
      rk_pub = std::move(m.kem_pub);
      ek_ptr = rk_pub.data();
      ek_len = rk_pub.size();
    }
    mlkem::Params pm{};
    if (has_kt || kt != 0) {
      if (!mlkem::params_for_kt(kt, &pm)) return false;
    } else if (!mlkem::params_for_ek_len(ek_len, true, &pm)) {
      return false;
    }
    uint8_t m_rand[32], shared_k[32];
    if (!fill_random(m_rand, 32)) return false;
    std::vector<uint8_t> ct;
    if (!mlkem::encapsulate(pm, ek_ptr, ek_len, m_rand, shared_k, &ct)) return false;
    *out_bytes = make_der_set({
        make_der_kv_bytes("d", ct.data(), ct.size()),
        make_der_kv_bytes("ock", shared_k, 32),
    });
    return true;
  }

  // 11) Lifecycle no-ops ('odel', 'osko', 'ovk', 'oiko', etc.) -> empty DER SET {0x31, 0x00}
  out_bytes->assign(kEmptySet, kEmptySet + sizeof kEmptySet);
  return true;
}

void derive_all_from_seed(SepShm* target, const uint8_t* uuid_bytes, size_t uuid_len,
                          const char* machine, const char* board) {
  hkdf_sha256_32(uuid_bytes, uuid_len, target->root_seed, sizeof target->root_seed,
                 "iDroid-vSEP-UID-v1", target->uid_key);
  hkdf_sha256_32(reinterpret_cast<const uint8_t*>(machine), strlen(machine),
                 reinterpret_cast<const uint8_t*>(board), strlen(board),
                 "iDroid-vSEP-GID-v1", target->gid_key);
  hkdf_sha256_32(uuid_bytes, uuid_len, target->root_seed, sizeof target->root_seed,
                 "iDroid-vSEP-AKS-v1", target->aks_master);
  hkdf_sha256_32(uuid_bytes, uuid_len, target->root_seed, sizeof target->root_seed,
                 "iDroid-vSEP-RefKey-v1", target->refkey_master);
  target->initialized = 1;
}

}  // namespace

void init_for_test(const uint8_t seed[64]) {
  static const uint8_t kTestUuid[16] = {
      0x97, 0x8f, 0x6d, 0xe3, 0xc2, 0x53, 0x47, 0xc3,
      0x99, 0x33, 0xfb, 0xb4, 0x50, 0xbf, 0x8d, 0x84};
  memcpy(g_local_fallback_sep.root_seed, seed, 64);
  derive_all_from_seed(&g_local_fallback_sep, kTestUuid, sizeof kTestUuid, "iPad14,5", "J620AP");
}

void init() {
  if (g_sep) return;
  g_sep = shm::make<SepShm>();
  if (!g_sep) return;

  char hbuf[path::kMax];
  bool loaded = false;
  if (path::resolve("/private/var/idroid/sep.key", true, hbuf) == 0) {
    int fd = open(hbuf, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      uint8_t tmp[64];
      if (read(fd, tmp, sizeof tmp) == sizeof tmp) {
        memcpy(g_sep->root_seed, tmp, sizeof tmp);
        loaded = true;
      }
      close(fd);
    }
    if (!loaded) {
      if (fill_random(g_sep->root_seed, sizeof g_sep->root_seed)) {
        char dir[path::kMax];
        if (path::resolve("/private/var/idroid", true, dir) == 0) mkdir(dir, 0755);
        std::string tmp_path = std::string(hbuf) + ".tmp";
        int wfd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (wfd >= 0) {
          if (write(wfd, g_sep->root_seed, sizeof g_sep->root_seed) == sizeof g_sep->root_seed) {
            close(wfd);
            chmod(tmp_path.c_str(), 0600);
            rename(tmp_path.c_str(), hbuf);
            loaded = true;
          } else {
            close(wfd);
            unlink(tmp_path.c_str());
          }
        }
      }
    }
  }

  const auto& id = identity::get();
  const auto& sb = identity::smbios();
  derive_all_from_seed(g_sep, sb.uuid_bytes, sizeof sb.uuid_bytes, id.machine, id.board);

  logf("ikernel: vSEP initialized (%s persisted=%d uid=%02x%02x%02x%02x..)",
       id.machine, loaded ? 1 : 0,
       g_sep->uid_key[0], g_sep->uid_key[1], g_sep->uid_key[2], g_sep->uid_key[3]);
}

bool is_initialized() {
  return (g_sep && g_sep->initialized) || g_local_fallback_sep.initialized;
}

bool is_traced_daemon(const char* exe_path) {
  const char* prog = prog_base(exe_path);
  return !strcmp(prog, "absd") || !strcmp(prog, "adid") ||
         !strncmp(prog, "fairplay", 8) || !strcmp(prog, "mobileactivationd");
}

bool aks_method(uint32_t conn_type, uint32_t selector, const std::vector<uint64_t>& scalars,
                const std::string& inband, uint32_t scalar_out, uint32_t* inband_out,
                uint64_t ool_addr, uint64_t ool_out, uint64_t* ool_written,
                std::vector<uint64_t>& oscal, std::vector<uint8_t>& obytes, int32_t* ret_out) {
  *ret_out = kIOReturnSuccess;
  switch (selector) {
    case 0:  // AppleKeyStoreUserClient::open
      *inband_out = 0;
      *ool_written = 0;
      return true;

    case 7:  // aks_get_lock_state(handle) -> AKSIdentity.State
      if (scalar_out >= 1)
        oscal[0] = identity::mac() ? kAksMacUnlockedDeviceState : kAksUnlockedDeviceState;
      *inband_out = 0;
      *ool_written = 0;
      return true;

    case 10: {  // aks_wrap_key(key, class, handle) -> wrapped key (+8B), class
      if (inband.empty() || inband.size() > 64) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      const uint32_t cls_id = scalars.size() > 1 ? static_cast<uint32_t>(scalars[1]) : 0;
      const size_t out_len = 8 + inband.size();
      if (*inband_out < out_len) {
        *ret_out = kIOReturnNoSpace;
        return true;
      }
      obytes.resize(out_len);
      if (inband.size() >= 16 && (inband.size() % 8) == 0) {
        uint8_t kek[32], iv[8];
        aks_class_kek(cls_id, kek, iv);
        if (!aes256_key_wrap(kek, iv, reinterpret_cast<const uint8_t*>(inband.data()),
                             inband.size(), obytes.data())) {
          *ret_out = kIOReturnBadArgument;
          return true;
        }
      } else {
        uint32_t env[2] = {kLegacyWrappedKeyMagic, cls_id};
        memcpy(obytes.data(), env, 8);
        memcpy(obytes.data() + 8, inband.data(), inband.size());
      }
      *inband_out = static_cast<uint32_t>(out_len);
      *ool_written = 0;
      if (scalar_out >= 1) oscal[0] = cls_id;
      return true;
    }

    case 11: {  // aks_unwrap_key(wrapped, class, handle) -> key
      if (inband.size() <= 8) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      const uint32_t cls_wanted = scalars.size() > 1 ? static_cast<uint32_t>(scalars[1]) : 0;
      const size_t pt_len = inband.size() - 8;
      if (*inband_out < pt_len) {
        *ret_out = kIOReturnNoSpace;
        return true;
      }
      uint32_t env[2] = {};
      memcpy(env, inband.data(), 8);
      if (env[0] == kLegacyWrappedKeyMagic) {
        if (env[1] != cls_wanted) {
          *ret_out = kIOReturnBadArgument;
          return true;
        }
        *inband_out = static_cast<uint32_t>(pt_len);
        *ool_written = 0;
        obytes.assign(inband.begin() + 8, inband.end());
        return true;
      }
      if (inband.size() >= 24 && (inband.size() % 8) == 0) {
        uint8_t kek[32], iv[8];
        aks_class_kek(cls_wanted, kek, iv);
        std::vector<uint8_t> pt(pt_len);
        if (aes256_key_unwrap(kek, iv, reinterpret_cast<const uint8_t*>(inband.data()),
                              inband.size(), pt.data())) {
          *inband_out = static_cast<uint32_t>(pt_len);
          *ool_written = 0;
          obytes = std::move(pt);
          return true;
        }
      }
      *ret_out = kIOReturnBadArgument;
      return true;
    }

    case 14:   // aks_get_system() -> device keybag handle (0)
    case 107:  // aks_get_lock_mode / system handle query -> 0
      if (scalar_out >= 1) oscal[0] = 0;
      *inband_out = 0;
      *ool_written = 0;
      return true;

    case 17:    // _aks_get_device_state(handle) -> DER SET {"sls": 3, "ss": 0xc006}
    case 35: {  // _aks_get_extended_device_state(handle) -> DER SET {"sls": 3, "ss": 0xc006}
      // Verified AppleKeyStore _get_device_state (+0x16c4..+0x1820): decodes 'ss' into out->state
      // (checked by MKBDeviceUnlockedSinceBoot / CoreCDP SignInValidateCDP) and 'sls' into out->lock_state.
      static constexpr uint8_t kUnlockedState[] = {
          0x31, 21,
          0x30, 8, 0x0c, 3, 's', 'l', 's', 0x02, 1, kAksLockStateDisabled,
          0x30, 9, 0x0c, 2, 's', 's', 0x02, 3, 0x00, 0xc0, 0x06,
      };
      static constexpr uint8_t kMacUnlockedState[] = {
          0x31, 21,
          0x30, 8, 0x0c, 3, 's', 'l', 's', 0x02, 1, kAksLockStateUnlocked,
          0x30, 9, 0x0c, 2, 's', 's', 0x02, 3, 0x00, 0xc0, 0x04,
      };
      static_assert(sizeof kMacUnlockedState == sizeof kUnlockedState);
      if (scalars.size() != 1 || !inband.empty() || scalar_out != 0) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      return write_output(identity::mac() ? kMacUnlockedState : kUnlockedState,
                          sizeof kUnlockedState, inband_out, ool_addr, ool_out,
                          ool_written, obytes, ret_out);
    }

    case 26:  // aks_assert_hold(handle, type, timeout)
    case 27:  // aks_assert_drop(handle, type)
      *inband_out = 0;
      *ool_written = 0;
      return true;

    case 31: {  // _aks_get_configuration(handle) -> DER SET {"bd": 0, "cf": 0, "gp": 0, "mua": 10}
      // Verified AppleKeyStore _aks_get_configuration (+0x45a0..+0x471c).
      static constexpr uint8_t kConfig[] = {
          0x31, 37,
          0x30, 7, 0x0c, 2, 'b', 'd', 0x02, 1, 0,
          0x30, 7, 0x0c, 2, 'c', 'f', 0x02, 1, 0,
          0x30, 7, 0x0c, 2, 'g', 'p', 0x02, 1, 0,
          0x30, 8, 0x0c, 3, 'm', 'u', 'a', 0x02, 1, 10,
      };
      if (scalars.size() != 1 || !inband.empty() || scalar_out != 0) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      return write_output(kConfig, sizeof kConfig, inband_out, ool_addr, ool_out, ool_written,
                          obytes, ret_out);
    }

    case 43: {  // _aks_operation(handle, DER SET)
      if (log_on(Log::kMissing)) {
        std::string summary = summarize_der_set(inband);
        logf("ikernel: vSEP AppleKeyStore(%s pid %d) sel=43(aks_op) handle=%lld der=%s ool_out=%llu",
             prog_base(g_exe_path), proc::self_pid(),
             scalars.empty() ? 0LL : static_cast<long long>(scalars[0]),
             summary.c_str(), static_cast<unsigned long long>(ool_out));
      }
      std::vector<uint8_t> out;
      if (!handle_aks_operation(inband, &out)) {
        *inband_out = 0;
        *ool_written = 0;
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      return write_output(out.data(), out.size(), inband_out, ool_addr, ool_out, ool_written,
                          obytes, ret_out);
    }

    case 0x96:  // aks_get_dsme_key: no physical SEP DSME key exists in iDroid. Returning 0 bytes
                // with kIOReturnSuccess causes MobileAssetDaemon's DecryptFileAtURL to pass a NULL
                // AAByteStream into AAByteStreamProcess and SIGSEGV in libAppleArchive.dylib.
      *inband_out = 0;
      *ool_written = 0;
      obytes.clear();
      *ret_out = kIOReturnUnsupported;
      return true;

    default: {
      if (log_on(Log::kMissing)) {
        char hex[193] = {};
        size_t n = inband.size() < 64 ? inband.size() : 64;
        for (size_t i = 0; i < n; ++i)
          snprintf(hex + i * 3, 4, "%02x ", static_cast<unsigned char>(inband[i]));
        uint64_t s0 = scalars.size() > 0 ? scalars[0] : 0;
        uint64_t s1 = scalars.size() > 1 ? scalars[1] : 0;
        logf("ikernel: vSEP AppleKeyStore(%s pid %d) type=%u sel=%u sc_in=%zu(0x%llx,0x%llx) in=%zu sc_out=%u out=%u ool_out=%llu hex=[%s]",
             prog_base(g_exe_path), proc::self_pid(), conn_type, selector, scalars.size(),
             static_cast<unsigned long long>(s0), static_cast<unsigned long long>(s1),
             inband.size(), scalar_out, *inband_out,
             static_cast<unsigned long long>(ool_out), hex);
      }
      *inband_out = 0;
      *ool_written = 0;
      return true;
    }
  }
}

bool fairplay_or_sep_method(const std::string& cls, uint32_t conn_type, uint32_t selector,
                            const std::vector<uint64_t>& scalars, const std::string& inband,
                            uint32_t scalar_out, uint32_t* inband_out, uint64_t ool_addr,
                            uint64_t ool_out, uint64_t* ool_written,
                            std::vector<uint64_t>& oscal, std::vector<uint8_t>& obytes,
                            int32_t* ret_out) {
  *ret_out = kIOReturnSuccess;
  (void)oscal;
  (void)ool_addr;
  *ool_written = 0;

  const uint32_t cap = inband_out ? *inband_out : 0;
  const bool is_fp = (cls == "com_apple_driver_FairPlayIOKit" ||
                      cls == "AvpFairPlay" || cls == "AvpFairPlayDriver");

  if (is_fp) {
    if (selector <= 5) {
      uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
      if (log_on(Log::kMissing) || cnt < 32) {
        logf("ikernel: vSEP %s(%s pid %d) sel=%u in=%zu out=%u -> ok(0)",
             cls.c_str(), prog_base(g_exe_path), proc::self_pid(), selector, inband.size(), cap);
      }
      if (inband_out) *inband_out = 0;
      obytes.clear();
      return true;
    }
    if (selector == 26 && cap >= 4) {
      // DeviceType query: return software/device type word + model identifier if caller provided 16B.
      const uint32_t dev_type = 1u;
      if (cap >= 16) {
        obytes.assign(16, 0);
        memcpy(obytes.data(), &dev_type, 4);
        const char* m = identity::get().machine;
        size_t ml = m ? strlen(m) : 0;
        if (ml > 12) ml = 12;
        if (ml) memcpy(obytes.data() + 4, m, ml);
        *inband_out = 16;
      } else {
        obytes.resize(4);
        memcpy(obytes.data(), &dev_type, 4);
        *inband_out = 4;
      }
      uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
      if (log_on(Log::kMissing) || cnt < 32) {
        logf("ikernel: vSEP %s(%s pid %d) sel=26 in=%zu out=%u -> ok(%u)",
             cls.c_str(), prog_base(g_exe_path), proc::self_pid(), inband.size(), cap, *inband_out);
      }
      return true;
    }
    if (selector == 7 && cap >= 32) {
      // KeySeed derivation backed by the persisted vSEP UID key.
      const uint8_t* key = (g_sep && g_sep->initialized) ? g_sep->uid_key : active_refkey_master();
      const char* def_lbl = "fp-keyseed";
      const void* lbl = inband.empty() ? static_cast<const void*>(def_lbl) : static_cast<const void*>(inband.data());
      const size_t llen = inband.empty() ? 10 : inband.size();
      obytes.assign(32, 0);
      hmac_sha256(key, 32, lbl, llen, obytes.data());
      *inband_out = 32;
      uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
      if (log_on(Log::kMissing) || cnt < 32) {
        logf("ikernel: vSEP %s(%s pid %d) sel=7 in=%zu out=%u -> ok(32)",
             cls.c_str(), prog_base(g_exe_path), proc::self_pid(), inband.size(), cap);
      }
      return true;
    }
    if (selector == 40) {
      // Hardware SEP FairPlay RPC is not available without a physical FairPlay enclave.
      uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
      if (log_on(Log::kMissing) || cnt < 8) {
        logf("ikernel: vSEP %s(%s pid %d) sel=40 in=%zu out=%u -> kIOReturnUnsupported",
             cls.c_str(), prog_base(g_exe_path), proc::self_pid(), inband.size(), cap);
      }
      if (inband_out) *inband_out = 0;
      obytes.clear();
      *ret_out = kIOReturnUnsupported;
      return true;
    }
  }

  uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
  if (log_on(Log::kMissing) || cnt < 32) {
    char hex[193] = {};
    size_t n = inband.size() < 64 ? inband.size() : 64;
    for (size_t i = 0; i < n; ++i)
      snprintf(hex + i * 3, 4, "%02x ", static_cast<unsigned char>(inband[i]));
    uint64_t s0 = scalars.size() > 0 ? scalars[0] : 0;
    uint64_t s1 = scalars.size() > 1 ? scalars[1] : 0;
    logf("ikernel: vSEP %s(%s pid %d) type=%u sel=%u sc_in=%zu(0x%llx,0x%llx) in=%zu sc_out=%u out=%u ool_out=%llu hex=[%s]",
         cls.c_str(), prog_base(g_exe_path), proc::self_pid(), conn_type, selector,
         scalars.size(), static_cast<unsigned long long>(s0), static_cast<unsigned long long>(s1),
         inband.size(), scalar_out, cap, static_cast<unsigned long long>(ool_out), hex);
  }
  if (inband_out) *inband_out = 0;
  obytes.clear();
  return true;
}

}  // namespace idroid::sep
