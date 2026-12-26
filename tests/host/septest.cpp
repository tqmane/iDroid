// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit test for ikernel's virtual Secure Enclave Processor (kernel/sep.cpp).
// Verifies 24B156 AppleKeyStore device-state DER invariants ('ss': 0xc006, 'sls': 3),
// RFC 3394 class-key wrap/unwrap, RefKey creation ('oc' with kt=0/1/4/5 and 32-byte
// RFC 6090 compact P-256 public keys), symmetric AES-256-GCM wrap/unwrap & encrypt/decrypt
// ('ow'/'ouw', 'oe'/'od', 'ocwe'/'ocww'), RFC 6979 ECDSA-P256 signing ('osgn' with
// independent P-256 signature verification), ECDH ('ock' across compact & X9.63 keys),
// ECIES ('oece'/'oecd'/'oect'), and SEP system keys ('oskgp'/'osks'/'skck').
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../../kernel/identity.h"
#include "../../kernel/log.h"
#include "../../kernel/path.h"
#include "../../kernel/sep.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {
char g_exe_path[1024] = "/data/local/tmp/idroid/septest";
static bool g_test_mac = false;

namespace identity {
bool mac() { return g_test_mac; }
const Identity& get() {
  static Identity i{};
  return i;
}
const Smbios& smbios() {
  static Smbios s{};
  return s;
}
}  // namespace identity

namespace proc {
int32_t self_pid() { return 42; }
}  // namespace proc

namespace path {
int resolve(const char*, bool, char*) { return -1; }
}  // namespace path

namespace shm {
void* alloc(size_t, size_t) { return nullptr; }
}  // namespace shm
}  // namespace idroid

namespace {

void check(bool ok, const char* msg) {
  if (!ok) {
    fprintf(stderr, "septest FAILED: %s\n", msg);
    std::exit(1);
  }
}

// Independent minimal DER helpers for constructing requests and inspecting replies.
void put_len(size_t n, std::vector<uint8_t>& out) {
  if (n < 0x80) {
    out.push_back(static_cast<uint8_t>(n));
  } else if (n <= 0xff) {
    out.push_back(0x81);
    out.push_back(static_cast<uint8_t>(n));
  } else {
    out.push_back(0x82);
    out.push_back(static_cast<uint8_t>(n >> 8));
    out.push_back(static_cast<uint8_t>(n));
  }
}

std::vector<uint8_t> tlv(uint8_t tag, const void* p, size_t n) {
  std::vector<uint8_t> out;
  out.push_back(tag);
  put_len(n, out);
  if (n && p) {
    const auto* b = static_cast<const uint8_t*>(p);
    out.insert(out.end(), b, b + n);
  }
  return out;
}

std::vector<uint8_t> der_int(int64_t v) {
  uint8_t be[8];
  uint64_t u = static_cast<uint64_t>(v);
  for (int i = 0; i < 8; ++i) be[i] = static_cast<uint8_t>(u >> (56 - 8 * i));
  size_t s = 0;
  if (v >= 0) {
    while (s < 7 && be[s] == 0 && (be[s + 1] & 0x80u) == 0) ++s;
  } else {
    while (s < 7 && be[s] == 0xff && (be[s + 1] & 0x80u) != 0) ++s;
  }
  return tlv(0x02, be + s, 8 - s);
}

std::vector<uint8_t> kv_raw(const char* k, const std::vector<uint8_t>& v_tlv) {
  auto kt = tlv(0x0c, k, strlen(k));
  kt.insert(kt.end(), v_tlv.begin(), v_tlv.end());
  return tlv(0x30, kt.data(), kt.size());
}

std::vector<uint8_t> kv_str(const char* k, const char* s) {
  return kv_raw(k, tlv(0x0c, s, strlen(s)));
}

std::vector<uint8_t> kv_int(const char* k, int64_t v) {
  return kv_raw(k, der_int(v));
}

std::vector<uint8_t> kv_oct(const char* k, const void* p, size_t n) {
  return kv_raw(k, tlv(0x04, p, n));
}

std::string make_set_str(std::vector<std::vector<uint8_t>> items) {
  std::sort(items.begin(), items.end());
  std::vector<uint8_t> body;
  for (const auto& it : items) body.insert(body.end(), it.begin(), it.end());
  auto s = tlv(0x31, body.data(), body.size());
  return std::string(reinterpret_cast<const char*>(s.data()), s.size());
}

bool next_tlv(const uint8_t* p, size_t end, size_t* pos, uint8_t* tag,
              const uint8_t** val, size_t* vlen) {
  if (*pos + 2 > end) return false;
  *tag = p[(*pos)++];
  uint8_t l0 = p[(*pos)++];
  size_t len = 0;
  if ((l0 & 0x80u) == 0) {
    len = l0;
  } else {
    unsigned nb = l0 & 0x7fu;
    if (nb == 0 || nb > 4 || *pos + nb > end) return false;
    for (unsigned i = 0; i < nb; ++i) len = (len << 8) | p[(*pos)++];
  }
  if (*pos + len > end) return false;
  *val = p + *pos;
  *vlen = len;
  *pos += len;
  return true;
}

bool find_in_set(const std::vector<uint8_t>& set_bytes, const char* want_key,
                 uint8_t* vtag_out, std::vector<uint8_t>* val_out,
                 std::vector<uint8_t>* raw_tlv_out = nullptr) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* body = nullptr;
  size_t blen = 0;
  if (!next_tlv(set_bytes.data(), set_bytes.size(), &pos, &tag, &body, &blen) || tag != 0x31)
    return false;
  size_t bpos = 0;
  while (bpos < blen) {
    uint8_t stag = 0;
    const uint8_t* seq = nullptr;
    size_t slen = 0;
    if (!next_tlv(body, blen, &bpos, &stag, &seq, &slen) || stag != 0x30) return false;
    size_t spos = 0;
    uint8_t ktag = 0, vtag = 0;
    const uint8_t *kv = nullptr, *vv = nullptr;
    size_t klen = 0, vlen = 0;
    if (!next_tlv(seq, slen, &spos, &ktag, &kv, &klen)) return false;
    size_t vstart = spos;
    if (!next_tlv(seq, slen, &spos, &vtag, &vv, &vlen)) return false;
    if (klen == strlen(want_key) && memcmp(kv, want_key, klen) == 0) {
      if (vtag_out) *vtag_out = vtag;
      if (val_out) val_out->assign(vv, vv + vlen);
      if (raw_tlv_out) raw_tlv_out->assign(seq + vstart, seq + spos);
      return true;
    }
  }
  return false;
}

int64_t decode_int_val(const std::vector<uint8_t>& v) {
  check(!v.empty() && v.size() <= 8, "integer byte length");
  int64_t r = (v[0] & 0x80u) ? -1 : 0;
  for (uint8_t b : v) r = (static_cast<uint64_t>(r) << 8) | b;
  return r;
}

std::vector<uint8_t> unwrap_04(const std::vector<uint8_t>& raw) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* val = nullptr;
  size_t vlen = 0;
  check(next_tlv(raw.data(), raw.size(), &pos, &tag, &val, &vlen), "unwrap_04 TLV");
  check(tag == 0x04 && pos == raw.size(), "unwrap_04 exact 0x04");
  return std::vector<uint8_t>(val, val + vlen);
}

std::vector<uint8_t> call_aks_op(const std::string& req_der) {
  uint32_t inband_out = 4096;
  uint64_t ool_written = 99;
  std::vector<uint64_t> oscal;
  std::vector<uint8_t> obytes(4096);
  int32_t ret = -1;
  bool handled = idroid::sep::aks_method(0, 43, {0}, req_der, 0, &inband_out,
                                         0, 0, &ool_written, oscal, obytes, &ret);
  check(handled && ret == 0, "aks_method sel=43 success");
  check(inband_out == obytes.size(), "inband_out matches obytes.size()");
  return obytes;
}

// Independent standalone 256-bit P-256 ECDSA verifier to verify vSEP's signatures mathematically.
struct Big256 {
  uint64_t w[4];
};
constexpr Big256 kP = {{0xffffffffffffffffULL, 0x00000000ffffffffULL, 0ULL, 0xffffffff00000001ULL}};
constexpr Big256 kN = {{0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL, 0xffffffffffffffffULL, 0xffffffff00000000ULL}};
constexpr Big256 kB = {{0x3bce3c3e27d2604bULL, 0x651d06b0cc53b0f6ULL, 0xb3ebbd55769886bcULL, 0x5ac635d8aa3a93e7ULL}};
constexpr Big256 kGx = {{0xf4a13945d898c296ULL, 0x77037d812deb33a0ULL, 0xf8bce6e563a440f2ULL, 0x6b17d1f2e12c4247ULL}};
constexpr Big256 kGy = {{0xcbb6406837bf51f5ULL, 0x2bce33576b315eceULL, 0x8ee7eb4a7c0f9e16ULL, 0x4fe342e2fe1a7f9bULL}};

int bcmp256(const Big256& a, const Big256& b) {
  for (int i = 3; i >= 0; --i) if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
  return 0;
}
bool bzero256(const Big256& a) { return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0; }
Big256 bfrom_be(const uint8_t* p, size_t n) {
  uint8_t buf[32] = {};
  check(n <= 33, "DER int <= 33 bytes");
  if (n == 33) {
    check(p[0] == 0, "33-byte DER int leading zero");
    memcpy(buf, p + 1, 32);
  } else {
    memcpy(buf + (32 - n), p, n);
  }
  Big256 r{};
  for (int i = 0; i < 4; ++i) {
    const uint8_t* q = buf + (3 - i) * 8;
    r.w[i] = (uint64_t(q[0]) << 56) | (uint64_t(q[1]) << 48) | (uint64_t(q[2]) << 40) | (uint64_t(q[3]) << 32) |
             (uint64_t(q[4]) << 24) | (uint64_t(q[5]) << 16) | (uint64_t(q[6]) << 8) | uint64_t(q[7]);
  }
  return r;
}
uint64_t badd(const Big256& a, const Big256& b, Big256* o) {
  __uint128_t c = 0;
  for (int i = 0; i < 4; ++i) { c += __uint128_t(a.w[i]) + b.w[i]; o->w[i] = uint64_t(c); c >>= 64; }
  return uint64_t(c);
}
uint64_t bsub(const Big256& a, const Big256& b, Big256* o) {
  __uint128_t br = 0;
  for (int i = 0; i < 4; ++i) {
    __uint128_t ai = a.w[i], bi = __uint128_t(b.w[i]) + br;
    if (ai >= bi) { o->w[i] = uint64_t(ai - bi); br = 0; }
    else { o->w[i] = uint64_t((__uint128_t(1) << 64) + ai - bi); br = 1; }
  }
  return uint64_t(br);
}
Big256 bmod_add(const Big256& a, const Big256& b, const Big256& m) {
  Big256 r; if (badd(a, b, &r) || bcmp256(r, m) >= 0) bsub(r, m, &r); return r;
}
Big256 bmod_sub(const Big256& a, const Big256& b, const Big256& m) {
  Big256 r; if (bsub(a, b, &r)) badd(r, m, &r); return r;
}
Big256 bmod_mul(const Big256& a, const Big256& b, const Big256& m) {
  uint64_t p[8] = {};
  for (int i = 0; i < 4; ++i) {
    __uint128_t c = 0;
    for (int j = 0; j < 4; ++j) {
      __uint128_t t = p[i + j] + __uint128_t(a.w[i]) * b.w[j] + c;
      p[i + j] = uint64_t(t); c = t >> 64;
    }
    p[i + 4] = uint64_t(c);
  }
  Big256 rem = {{p[4], p[5], p[6], p[7]}};
  if (bcmp256(rem, m) >= 0) bsub(rem, m, &rem);
  for (int bit = 255; bit >= 0; --bit) {
    uint64_t inb = (p[bit >> 6] >> (bit & 63)) & 1ULL;
    uint64_t top = rem.w[3] >> 63;
    rem.w[3] = (rem.w[3] << 1) | (rem.w[2] >> 63);
    rem.w[2] = (rem.w[2] << 1) | (rem.w[1] >> 63);
    rem.w[1] = (rem.w[1] << 1) | (rem.w[0] >> 63);
    rem.w[0] = (rem.w[0] << 1) | inb;
    if (top || bcmp256(rem, m) >= 0) bsub(rem, m, &rem);
  }
  return rem;
}
Big256 bmod_pow(Big256 base, const Big256& e, const Big256& m) {
  Big256 r = {{1, 0, 0, 0}};
  for (int i = 0; i < 256; ++i) {
    if ((e.w[i >> 6] >> (i & 63)) & 1ULL) r = bmod_mul(r, base, m);
    base = bmod_mul(base, base, m);
  }
  return r;
}
Big256 bmod_inv(const Big256& a, const Big256& m) {
  Big256 two = {{2, 0, 0, 0}}, mm2;
  bsub(m, two, &mm2);
  return bmod_pow(a, mm2, m);
}

struct AffPt { Big256 x, y; bool inf; };
AffPt aff_add(const AffPt& P, const AffPt& Q) {
  if (P.inf) return Q;
  if (Q.inf) return P;
  if (bcmp256(P.x, Q.x) == 0) {
    if (bcmp256(P.y, Q.y) != 0 || bzero256(P.y)) return {{{0,0,0,0}}, {{0,0,0,0}}, true};
    Big256 three = {{3, 0, 0, 0}}, two = {{2, 0, 0, 0}};
    Big256 num = bmod_sub(bmod_mul(three, bmod_mul(P.x, P.x, kP), kP), three, kP);
    Big256 den = bmod_inv(bmod_mul(two, P.y, kP), kP);
    Big256 lam = bmod_mul(num, den, kP);
    Big256 rx = bmod_sub(bmod_mul(lam, lam, kP), bmod_add(P.x, P.x, kP), kP);
    Big256 ry = bmod_sub(bmod_mul(lam, bmod_sub(P.x, rx, kP), kP), P.y, kP);
    return {rx, ry, false};
  }
  Big256 lam = bmod_mul(bmod_sub(Q.y, P.y, kP), bmod_inv(bmod_sub(Q.x, P.x, kP), kP), kP);
  Big256 rx = bmod_sub(bmod_sub(bmod_mul(lam, lam, kP), P.x, kP), Q.x, kP);
  Big256 ry = bmod_sub(bmod_mul(lam, bmod_sub(P.x, rx, kP), kP), P.y, kP);
  return {rx, ry, false};
}
AffPt aff_mul(const Big256& k, const AffPt& P) {
  AffPt R = {{{0,0,0,0}}, {{0,0,0,0}}, true};
  AffPt A = P;
  for (int i = 0; i < 256; ++i) {
    if ((k.w[i >> 6] >> (i & 63)) & 1ULL) R = aff_add(R, A);
    A = aff_add(A, A);
  }
  return R;
}

AffPt decompress_compact32(const uint8_t x_be[32]) {
  Big256 x = bfrom_be(x_be, 32);
  Big256 three = {{3, 0, 0, 0}};
  Big256 rhs = bmod_add(bmod_sub(bmod_mul(bmod_mul(x, x, kP), x, kP), bmod_mul(three, x, kP), kP), kB, kP);
  Big256 exp = {{0ULL, 0x0000000040000000ULL, 0x4000000000000000ULL, 0x3fffffffc0000000ULL}};
  Big256 y = bmod_pow(rhs, exp, kP);
  check(bcmp256(bmod_mul(y, y, kP), rhs) == 0, "compact X lies on P-256");
  Big256 ny = bmod_sub(kP, y, kP);
  if (bcmp256(y, ny) > 0) y = ny;
  return {x, y, false};
}

bool verify_ecdsa_der(const AffPt& Q, const uint8_t digest[32], const std::vector<uint8_t>& sig_der) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* seq = nullptr;
  size_t slen = 0;
  if (!next_tlv(sig_der.data(), sig_der.size(), &pos, &tag, &seq, &slen) || tag != 0x30 || pos != sig_der.size())
    return false;
  size_t spos = 0;
  uint8_t rtag = 0, stag = 0;
  const uint8_t *rv = nullptr, *sv = nullptr;
  size_t rlen = 0, slen2 = 0;
  if (!next_tlv(seq, slen, &spos, &rtag, &rv, &rlen) || rtag != 0x02) return false;
  if (!next_tlv(seq, slen, &spos, &stag, &sv, &slen2) || stag != 0x02 || spos != slen) return false;
  Big256 r = bfrom_be(rv, rlen);
  Big256 s = bfrom_be(sv, slen2);
  if (bzero256(r) || bcmp256(r, kN) >= 0 || bzero256(s) || bcmp256(s, kN) >= 0) return false;
  // Canonical low-S check (s <= n/2).
  Big256 half_n = {{0x79dce5617e3192a8ULL, 0xde737d56d38bcf42ULL, 0x7fffffffffffffffULL, 0x7fffffff80000000ULL}};
  check(bcmp256(s, half_n) <= 0, "ECDSA canonical low-S");
  Big256 z = bfrom_be(digest, 32);
  if (bcmp256(z, kN) >= 0) bsub(z, kN, &z);
  Big256 w = bmod_inv(s, kN);
  Big256 u1 = bmod_mul(z, w, kN);
  Big256 u2 = bmod_mul(r, w, kN);
  AffPt G = {kGx, kGy, false};
  AffPt R = aff_add(aff_mul(u1, G), aff_mul(u2, Q));
  if (R.inf) return false;
  Big256 rx = R.x;
  if (bcmp256(rx, kN) >= 0) bsub(rx, kN, &rx);
  return bcmp256(rx, r) == 0;
}

}  // namespace

int main() {
  uint8_t seed[64];
  for (int i = 0; i < 64; ++i) seed[i] = static_cast<uint8_t>(0xa5u ^ (i * 13u));
  idroid::sep::init_for_test(seed);

  // 1) Device state & lock state selectors (sel=7, sel=17, sel=26/27, sel=31, sel=35, default).
  {
    uint32_t inband_out = 128;
    uint64_t ool_written = 77;
    std::vector<uint64_t> oscal(1);
    std::vector<uint8_t> obytes(128);
    int32_t ret = -1;
    check(idroid::sep::aks_method(0, 7, {0}, "", 1, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=7");
    check(ret == 0 && oscal[0] == 0xc006 && inband_out == 0 && ool_written == 0, "sel=7 returns 0xc006 and zeros inband_out");

    for (uint32_t sel : {17u, 35u}) {
      inband_out = 256;
      obytes.resize(256);
      check(idroid::sep::aks_method(0, sel, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=17/35");
      check(ret == 0 && inband_out == obytes.size(), "sel=17/35 ret");
      std::vector<uint8_t> ss_val, sls_val;
      uint8_t vtag = 0;
      check(find_in_set(obytes, "ss", &vtag, &ss_val) && vtag == 0x02, "sel=17/35 has 'ss'");
      check(decode_int_val(ss_val) == 0xc006, "sel=17/35 'ss' == +0xc006 (positive unlocked state)");
      check(find_in_set(obytes, "sls", &vtag, &sls_val) && vtag == 0x02, "sel=17/35 has 'sls'");
      check(decode_int_val(sls_val) == 3, "sel=17/35 'sls' == 3");
      check(!find_in_set(obytes, "lks", nullptr, nullptr), "sel=17/35 no bogus 'lks'");
    }

    // macOS mode: unlocked (sls=0) and noPin cleared (ss=0xc004).
    idroid::g_test_mac = true;
    inband_out = 128;
    obytes.resize(128);
    check(idroid::sep::aks_method(0, 7, {0}, "", 1, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "mac sel=7");
    check(ret == 0 && oscal[0] == 0xc004 && inband_out == 0 && ool_written == 0, "mac sel=7 returns 0xc004");
    for (uint32_t sel : {17u, 35u}) {
      inband_out = 256;
      obytes.resize(256);
      check(idroid::sep::aks_method(0, sel, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "mac sel=17/35");
      check(ret == 0 && inband_out == obytes.size(), "mac sel=17/35 ret");
      std::vector<uint8_t> ss_val, sls_val;
      uint8_t vtag = 0;
      check(find_in_set(obytes, "ss", &vtag, &ss_val) && vtag == 0x02, "mac sel=17/35 has 'ss'");
      check(decode_int_val(ss_val) == 0xc004, "mac sel=17/35 'ss' == +0xc004");
      check(find_in_set(obytes, "sls", &vtag, &sls_val) && vtag == 0x02, "mac sel=17/35 has 'sls'");
      check(decode_int_val(sls_val) == 0, "mac sel=17/35 'sls' == 0");
    }
    idroid::g_test_mac = false;

    inband_out = 256;
    check(idroid::sep::aks_method(0, 31, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=31");
    std::vector<uint8_t> mua_val;
    check(ret == 0 && find_in_set(obytes, "mua", nullptr, &mua_val) && decode_int_val(mua_val) == 10, "sel=31 mua=10");

    inband_out = 256;
    check(idroid::sep::aks_method(0, 26, {0, 1, 30}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=26");
    check(ret == 0 && inband_out == 0, "sel=26 zeros inband_out");
    inband_out = 256;
    ool_written = 123;
    obytes = {1, 2, 3};
    check(idroid::sep::aks_method(0, 0x96, {0}, "", 0, &inband_out, 0, 0x4000, &ool_written,
                                  oscal, obytes, &ret), "sel=0x96 handled");
    check(ret == static_cast<int32_t>(0xe00002c7u) && inband_out == 0 && ool_written == 0 &&
              obytes.empty(),
          "sel=0x96 returns kIOReturnUnsupported with empty output");
    inband_out = 256;
    check(idroid::sep::aks_method(0, 999, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "default sel");
    check(ret == 0 && inband_out == 0 && ool_written == 0, "default zeros inband_out");
  }

  // 2) securityd symmetric RefKey flow ('oc' with kt=0 -> 'ow' -> 'ouw', plus 'oe'/'od' & 'ocww').
  {
    auto oc_out = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 0)}));
    std::vector<uint8_t> rk_raw, kt_val;
    check(find_in_set(oc_out, "rk", nullptr, nullptr, &rk_raw), "kt=0 oc has rk");
    check(find_in_set(rk_raw, "kt", nullptr, &kt_val) && decode_int_val(kt_val) == 1, "kt=0 normalized to kt=1");

    const char* secret = "iDroid-Keychain-Item-Key-32Bytes";
    auto wrapped_tlv = call_aks_op(make_set_str({
        kv_str("o", "ow"),
        kv_raw("rk", rk_raw),
        kv_oct("d", secret, 32),
    }));
    auto wrapped_payload = unwrap_04(wrapped_tlv);
    check(wrapped_payload.size() == 12 + 32 + 16, "AES-256-GCM wrapped payload len");

    auto unwrapped_tlv = call_aks_op(make_set_str({
        kv_str("o", "ouw"),
        kv_raw("rk", rk_raw),
        kv_oct("d", wrapped_tlv.data(), wrapped_tlv.size()),
    }));
    auto pt = unwrap_04(unwrapped_tlv);
    check(pt.size() == 32 && memcmp(pt.data(), secret, 32) == 0, "ow -> ouw round-trip");

    // 'ocww' returns SEQUENCE { OCTET_STRING(outer_rk_set), OCTET_STRING(wrapped_tlv) }.
    auto ocww = call_aks_op(make_set_str({
        kv_str("o", "ocww"),
        kv_int("bc", 6),
        kv_int("kt", 1),
        kv_oct("d", secret, 32),
    }));
    size_t pos = 0;
    uint8_t tag = 0;
    const uint8_t* seq = nullptr;
    size_t slen = 0;
    check(next_tlv(ocww.data(), ocww.size(), &pos, &tag, &seq, &slen) && tag == 0x30 && pos == ocww.size(), "ocww SEQUENCE");
    size_t spos = 0;
    uint8_t t1 = 0, t2 = 0;
    const uint8_t *v1 = nullptr, *v2 = nullptr;
    size_t l1 = 0, l2 = 0;
    check(next_tlv(seq, slen, &spos, &t1, &v1, &l1) && t1 == 0x04, "ocww elem1");
    check(next_tlv(seq, slen, &spos, &t2, &v2, &l2) && t2 == 0x04 && spos == slen, "ocww elem2");
    auto ocww_pt = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ouw"),
        kv_oct("rk", v1, l1),
        kv_oct("d", v2, l2),
    })));
    check(ocww_pt.size() == 32 && memcmp(ocww_pt.data(), secret, 32) == 0, "ocww -> ouw round-trip");
  }

  // 3) Asymmetric P-256 RefKey ('oc' kt=4): verify 32-byte RFC 6090 compact 'pub', low-Y scalar
  //    normalization across 8 random keys, ECDSA ('osgn'), ECDH ('ock'), and ECIES ('oece'/'oecd'/'oect').
  for (int round = 0; round < 8; ++round) {
    auto oc_a = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 4)}));
    auto oc_b = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 5)}));
    std::vector<uint8_t> rka, rkb, pub_a, pub_b;
    check(find_in_set(oc_a, "rk", nullptr, nullptr, &rka), "rka");
    check(find_in_set(oc_b, "rk", nullptr, nullptr, &rkb), "rkb");
    check(find_in_set(rka, "pub", nullptr, &pub_a) && pub_a.size() == 32, "32-byte compact pub_a");
    check(find_in_set(rkb, "pub", nullptr, &pub_b) && pub_b.size() == 32, "32-byte compact pub_b");

    // Decompress compact 32-byte X using low-Y rule (_ccec_compact_import_pub) and verify ECDSA!
    AffPt Qa = decompress_compact32(pub_a.data());
    uint8_t digest[32];
    for (int i = 0; i < 32; ++i) digest[i] = static_cast<uint8_t>((round * 37) ^ (i * 19 + 7));
    auto sig_tlv = call_aks_op(make_set_str({
        kv_str("o", "osgn"),
        kv_raw("rk", rka),
        kv_oct("d", digest, 32),
    }));
    auto sig_der = unwrap_04(sig_tlv);
    check(verify_ecdsa_der(Qa, digest, sig_der), "ECDSA signature verifies against compact-imported Q_a!");

    // ECDH commutativity: ock(rk_a, compact_pub_b) == ock(rk_b, uncompressed65_pub_a).
    uint8_t pub_a_65[65];
    pub_a_65[0] = 0x04;
    memcpy(pub_a_65 + 1, pub_a.data(), 32);
    for (int i = 0; i < 4; ++i) {
      uint64_t w = Qa.y.w[3 - i];
      for (int k = 0; k < 8; ++k) pub_a_65[33 + i * 8 + k] = static_cast<uint8_t>(w >> (56 - 8 * k));
    }
    auto sh_ab = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ock"),
        kv_raw("rk", rka),
        kv_oct("pub", pub_b.data(), 32),
    })));
    auto sh_ba = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ock"),
        kv_raw("rk", rkb),
        kv_oct("pub", pub_a_65, 65),
    })));
    check(sh_ab.size() == 32 && sh_ab == sh_ba, "ECDH shared_X matches between compact and 65-byte X9.63");

    if (round == 0) {
      // ECIES encrypt -> recrypt ('oect') -> decrypt ('oecd'), verifying raw unwrapped outputs!
      const char* msg = "Octagon & CoreCDP Escrow Record Payload";
      const size_t msg_len = strlen(msg);
      auto ct_a = call_aks_op(make_set_str({
          kv_str("o", "oece"),
          kv_oct("pub", pub_a_65, 65),
          kv_oct("d", msg, msg_len),
      }));
      check(ct_a.size() == 65 + msg_len + 16 && ct_a[0] == 0x04, "oece raw 65+N+16 format");

      auto ct_b = call_aks_op(make_set_str({
          kv_str("o", "oect"),
          kv_raw("rk", rka),
          kv_oct("pub", pub_b.data(), 32),
          kv_oct("d", ct_a.data(), ct_a.size()),
      }));
      check(ct_b.size() == 65 + msg_len + 16 && ct_b[0] == 0x04, "oect raw 65+N+16 format");

      auto dec_b = call_aks_op(make_set_str({
          kv_str("o", "oecd"),
          kv_raw("rk", rkb),
          kv_oct("d", ct_b.data(), ct_b.size()),
      }));
      check(dec_b.size() == msg_len && memcmp(dec_b.data(), msg, msg_len) == 0, "oece -> oect -> oecd round-trip");
    }
  }

  // 4) SEP System Key operations ('oskgp', 'osks', 'skck'): verify raw unwrapped outputs.
  {
    auto sys_pub = call_aks_op(make_set_str({
        kv_str("o", "oskgp"),
        kv_int("skt", 3),
        kv_int("skg", 0),
    }));
    check(sys_pub.size() == 65 && sys_pub[0] == 0x04, "oskgp raw 65-byte uncompressed key");
    AffPt Qsys = {bfrom_be(sys_pub.data() + 1, 32), bfrom_be(sys_pub.data() + 33, 32), false};

    uint8_t digest[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    auto sys_sig = call_aks_op(make_set_str({
        kv_str("o", "osks"),
        kv_int("skt", 3),
        kv_int("skg", 0),
        kv_oct("d", digest, 32),
    }));
    check(!sys_sig.empty() && sys_sig[0] == 0x30, "osks raw DER SEQUENCE (no 0x04 wrapper)");
    check(verify_ecdsa_der(Qsys, digest, sys_sig), "osks ECDSA verifies against oskgp public key");

    auto peer_oc = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 4)}));
    std::vector<uint8_t> peer_rk, peer_pub;
    check(find_in_set(peer_oc, "rk", nullptr, nullptr, &peer_rk), "peer_rk");
    check(find_in_set(peer_rk, "pub", nullptr, &peer_pub) && peer_pub.size() == 32, "peer_pub");

    // Verified aks_full.bin +0x57348: 'skck' passes peer pubkey under key 'd'.
    auto sk_shared = call_aks_op(make_set_str({
        kv_str("o", "skck"),
        kv_int("skt", 3),
        kv_int("skg", 0),
        kv_oct("d", peer_pub.data(), 32),
    }));
    check(sk_shared.size() == 32, "skck raw 32-byte shared_X (no 0x04 wrapper)");
    auto rk_shared = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ock"),
        kv_raw("rk", peer_rk),
        kv_oct("pub", sys_pub.data(), 65),
    })));
    check(sk_shared == rk_shared, "skck matches peer RefKey ock");
  }

  // 5) Post-quantum CRYSTALS-Kyber (kt = 9, 10) & NIST FIPS 203 ML-KEM (kt = 13, 14):
  //    verify encapsulation key sizes (1184B / 1568B), 12-bit coefficient < 3329 modulus check,
  //    'oke' -> 'okd' round-trip (raw 32-byte shared secret), implicit rejection on tampered
  //    ciphertext, and clean kIOReturnBadArgument on unsupported kt (11, 12, 15, -1).
  {
    struct KemCase {
      int64_t kt;
      size_t ek_len;
      size_t ct_len;
    };
    const KemCase cases[] = {
        {9, 1184, 1088},   // Kyber-768 (MessageProtection ratchet)
        {10, 1568, 1568},  // Kyber-1024 (identityservicesd PQ3 registration key)
        {13, 1184, 1088},  // ML-KEM-768 (CryptoKit / TKSEPKey)
        {14, 1568, 1568},  // ML-KEM-1024 (CryptoKit / TKSEPKey)
    };
    constexpr int32_t kBadArg = static_cast<int32_t>(0xe00002c2);

    for (const auto& tc : cases) {
      auto oc = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", tc.kt)}));
      std::vector<uint8_t> rk, ek;
      check(find_in_set(oc, "rk", nullptr, nullptr, &rk), "KEM oc returns 'rk'");
      check(find_in_set(rk, "pub", nullptr, &ek) && ek.size() == tc.ek_len,
            "KEM 'pub' matches exact FIPS 203 encapsulation key length");

      // Every 12-bit polynomial coefficient in t_hat (first ek_len - 32 bytes) must be < 3329.
      bool coeffs_valid = true;
      for (size_t off = 0; off + 3 <= tc.ek_len - 32; off += 3) {
        uint16_t c0 = uint16_t(ek[off]) | (uint16_t(ek[off + 1] & 0x0fu) << 8);
        uint16_t c1 = (uint16_t(ek[off + 1]) >> 4) | (uint16_t(ek[off + 2]) << 4);
        if (c0 >= 3329 || c1 >= 3329) coeffs_valid = false;
      }
      check(coeffs_valid, "KEM encapsulation key passes FIPS 203 < 3329 modulus check");

      auto oke = call_aks_op(make_set_str({
          kv_str("o", "oke"),
          kv_int("kt", tc.kt),
          kv_oct("pub", ek.data(), ek.size()),
      }));
      std::vector<uint8_t> ct, k_enc;
      check(find_in_set(oke, "d", nullptr, &ct) && ct.size() == tc.ct_len, "oke ciphertext length");
      check(find_in_set(oke, "ock", nullptr, &k_enc) && k_enc.size() == 32, "oke 32-byte shared secret");

      auto k_dec = call_aks_op(make_set_str({
          kv_str("o", "okd"),
          kv_raw("rk", rk),
          kv_oct("d", ct.data(), ct.size()),
      }));
      check(k_dec.size() == 32 && k_dec == k_enc,
            "okd returns RAW 32-byte shared secret matching oke");

      // Tampering with ciphertext triggers deterministic FIPS 203 implicit rejection (K_rej != K_enc).
      std::vector<uint8_t> bad_ct = ct;
      bad_ct[bad_ct.size() / 2] ^= 0x55u;
      auto k_rej1 = call_aks_op(make_set_str({
          kv_str("o", "okd"),
          kv_raw("rk", rk),
          kv_oct("d", bad_ct.data(), bad_ct.size()),
      }));
      auto k_rej2 = call_aks_op(make_set_str({
          kv_str("o", "okd"),
          kv_raw("rk", rk),
          kv_oct("d", bad_ct.data(), bad_ct.size()),
      }));
      check(k_rej1.size() == 32 && k_rej1 != k_enc && k_rej1 == k_rej2,
            "tampered KEM ciphertext triggers deterministic implicit rejection");

      // Out-of-range 12-bit coefficient in ek (0xfff = 4095 >= 3329) must be rejected by oke.
      std::vector<uint8_t> bad_ek = ek;
      bad_ek[0] = 0xff;
      bad_ek[1] = 0xff;
      bad_ek[2] = 0xff;
      uint32_t inband_out = 4096;
      uint64_t ool_written = 0;
      std::vector<uint64_t> oscal;
      std::vector<uint8_t> obytes(4096);
      int32_t ret = 0;
      const std::string bad_oke = make_set_str({
          kv_str("o", "oke"),
          kv_int("kt", tc.kt),
          kv_oct("pub", bad_ek.data(), bad_ek.size()),
      });
      check(idroid::sep::aks_method(0, 43, {0}, bad_oke, 0, &inband_out,
                                    0, 0, &ool_written, oscal, obytes, &ret) &&
                ret == kBadArg,
            "oke rejects non-canonical >= 3329 encapsulation key coefficient");
    }

    for (int64_t bad_kt : {11LL, 12LL, 15LL, 16LL, -1LL}) {
      uint32_t inband_out = 4096;
      uint64_t ool_written = 0;
      std::vector<uint64_t> oscal;
      std::vector<uint8_t> obytes(4096);
      int32_t ret = 0;
      const std::string req = make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", bad_kt)});
      bool handled = idroid::sep::aks_method(0, 43, {0}, req, 0, &inband_out,
                                             0, 0, &ool_written, oscal, obytes, &ret);
      check(handled && ret == kBadArg, "unknown kt rejected cleanly");
    }
  }

  printf("septest: all virtual SEP tests passed\n");
  return 0;
}
