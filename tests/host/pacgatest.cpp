// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the PACGA stubs (kernel/pacga.h). A core without FEAT_PAuth traps on each
// PACGA; ikernel rewrites a trapping site to a B into a stub that calls a SipHash routine.
// The stub must give Xd the same keyed code as the SIGILL handler (pacga::code), with the
// key ikernel holds, and leave every other register, the flags, the stack pointer and the
// caller's red zone as they were.
//
// The test runs the code it emits (arm64 only: scripts/test-host.sh runs it on the device).
// A harness emitted beside the stub loads x0-x30 (but x18) and NZCV from a table, runs the
// rewritten site and stores them all back, with SP and the 128 bytes below it.
//   scripts/test-host.sh
#include <sys/mman.h>
#include <unistd.h>

#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>

#include "../../kernel/cssc_stub.h"
#include "../../kernel/pacga.h"

using namespace idroid;

static int failures;

static void expect(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  }
}

// PACGA Xd, Xn, Xm|SP
static uint32_t pacga_insn(uint32_t d, uint32_t n, uint32_t m) { return 0x9ac03000u | m << 16 | n << 5 | d; }

// SipHash-2-4's own test vector: the 16 bytes 00..0f with the key 00..0f.
static void known_answer() {
  const uint64_t key[2] = {0x0706050403020100ull, 0x0f0e0d0c0b0a0908ull};
  expect(pacga::code(key, 0x0706050403020100ull, 0x0f0e0d0c0b0a0908ull) == 0x3f2acc7f00000000ull,
         "SipHash-2-4 test vector (16 bytes)");
  printf("ok known answer\n");
}

static uint32_t enc_ctz(bool sf, uint32_t rd, uint32_t rn) {
  return (sf ? 0xdac01800u : 0x5ac01800u) | (rn << 5) | rd;
}
static uint32_t enc_cnt(bool sf, uint32_t rd, uint32_t rn) {
  return (sf ? 0xdac01c00u : 0x5ac01c00u) | (rn << 5) | rd;
}
static uint32_t enc_abs(bool sf, uint32_t rd, uint32_t rn) {
  return (sf ? 0xdac02000u : 0x5ac02000u) | (rn << 5) | rd;
}
static uint32_t enc_minmax_reg(bool sf, uint32_t op, uint32_t rd, uint32_t rn, uint32_t rm) {
  return (sf ? 0x9ac06000u : 0x1ac06000u) | (rm << 16) | (op << 10) | (rn << 5) | rd;
}
static uint32_t enc_minmax_imm(bool sf, uint32_t op, uint32_t rd, uint32_t rn, uint8_t imm8) {
  return (sf ? 0x91c00000u : 0x11c00000u) | (op << 18) | (uint32_t{imm8} << 10) | (rn << 5) | rd;
}

static uint64_t expected_cssc(uint32_t insn, uint64_t a, uint64_t b) {
  const bool sf = (insn >> 31) != 0;
  const uint64_t av = sf ? a : static_cast<uint32_t>(a);
  const uint64_t bv = sf ? b : static_cast<uint32_t>(b);
  const uint32_t unary = insn & 0x7ffffc00u;
  if (unary == 0x5ac01800u) {
    return sf ? static_cast<uint64_t>(std::countr_zero(av))
              : static_cast<uint64_t>(std::countr_zero(static_cast<uint32_t>(av)));
  }
  if (unary == 0x5ac01c00u) {
    return sf ? static_cast<uint64_t>(std::popcount(av))
              : static_cast<uint64_t>(std::popcount(static_cast<uint32_t>(av)));
  }
  if (unary == 0x5ac02000u) {
    if (sf) return static_cast<int64_t>(av) < 0 ? (0ull - av) : av;
    const uint32_t a32 = static_cast<uint32_t>(av);
    return static_cast<int32_t>(a32) < 0 ? static_cast<uint32_t>(0u - a32) : a32;
  }
  if ((insn & 0x7fe0f000u) == 0x1ac06000u) {
    const uint32_t op = (insn >> 10) & 3u;
    if (sf) {
      if (op == 0) return static_cast<int64_t>(av) > static_cast<int64_t>(bv) ? av : bv;
      if (op == 1) return av > bv ? av : bv;
      if (op == 2) return static_cast<int64_t>(av) < static_cast<int64_t>(bv) ? av : bv;
      return av < bv ? av : bv;
    }
    const uint32_t a32 = static_cast<uint32_t>(av), b32 = static_cast<uint32_t>(bv);
    if (op == 0) return static_cast<int32_t>(a32) > static_cast<int32_t>(b32) ? a32 : b32;
    if (op == 1) return a32 > b32 ? a32 : b32;
    if (op == 2) return static_cast<int32_t>(a32) < static_cast<int32_t>(b32) ? a32 : b32;
    return a32 < b32 ? a32 : b32;
  }
  const uint32_t op = (insn >> 18) & 3u;
  const uint8_t imm8 = static_cast<uint8_t>((insn >> 10) & 0xffu);
  if (sf) {
    const int64_t simm = static_cast<int8_t>(imm8);
    if (op == 0) return static_cast<int64_t>(av) > simm ? av : static_cast<uint64_t>(simm);
    if (op == 1) return av > imm8 ? av : imm8;
    if (op == 2) return static_cast<int64_t>(av) < simm ? av : static_cast<uint64_t>(simm);
    return av < imm8 ? av : imm8;
  }
  const uint32_t a32 = static_cast<uint32_t>(av);
  const int32_t simm = static_cast<int8_t>(imm8);
  if (op == 0) return static_cast<int32_t>(a32) > simm ? a32 : static_cast<uint32_t>(simm);
  if (op == 1) return a32 > imm8 ? a32 : imm8;
  if (op == 2) return static_cast<int32_t>(a32) < simm ? a32 : static_cast<uint32_t>(simm);
  return a32 < imm8 ? a32 : imm8;
}

static void cssc_encoding_and_reach() {
  uint32_t stub[cssc_stub::kMaxStubBytes / 4];
  const uint64_t at = 0x188168000ull;
  expect(cssc_stub::is_cssc(enc_ctz(true, 0, 1)), "CTZ X recognized");
  expect(cssc_stub::is_cssc(enc_cnt(false, 2, 3)), "CNT W recognized");
  expect(cssc_stub::is_cssc(enc_abs(true, 4, 4)), "ABS X recognized");
  expect(cssc_stub::is_cssc(enc_minmax_reg(true, 0, 0, 1, 2)), "SMAX reg recognized");
  expect(cssc_stub::is_cssc(enc_minmax_imm(false, 3, 5, 6, 0xff)), "UMIN imm8 recognized");
  expect(!cssc_stub::is_cssc(enc_minmax_imm(true, 4, 0, 1, 0)), "imm8 opc=4 rejected");
  expect(!cssc_stub::is_cssc(0xd503201fu), "NOP rejected as CSSC");
  expect(cssc_stub::emit_stub(stub, at, at + 0x10, enc_ctz(true, 0, 1)) != 0, "CSSC in reach");
  expect(cssc_stub::emit_stub(stub, at, at + 0x8000100ull, enc_ctz(true, 0, 1)) == 0,
         "CSSC out of reach");
  expect(cssc_stub::emit_stub(stub, at, at + 0x10, 0xd503201fu) == 0, "CSSC rejects NOP");
  printf("ok cssc encoding & reach\n");
}

#if defined(__aarch64__)
// ---- the harness's instructions ----------------------------------------------------------
static uint32_t stp(uint32_t t, uint32_t t2, uint32_t n, int off) {
  return 0xa9000000u | (static_cast<uint32_t>(off / 8) & 0x7f) << 15 | t2 << 10 | n << 5 | t;
}
static uint32_t ldp(uint32_t t, uint32_t t2, uint32_t n, int off) { return stp(t, t2, n, off) | 1u << 22; }
static uint32_t str(uint32_t t, uint32_t n, uint32_t off) { return 0xf9000000u | (off / 8) << 10 | n << 5 | t; }
static uint32_t ldr(uint32_t t, uint32_t n, uint32_t off) { return str(t, n, off) | 1u << 22; }

// The table the harness reads and writes, in 64-bit words.
enum : int { kSpAfter = 31, kNzcv = 32, kSpAtSite = 33, kRedZone = 40, kCanary = 56, kTable = 64 };
constexpr uint32_t kFrame = 128;  // x19-x30, the table's address, two words of scratch

// The registers the harness loads: all of x1-x30 but x18 (the platform's), then x0.
static void load_or_store(uint32_t* w, size_t& n, bool store, uint32_t first) {
  for (uint32_t r = first; r <= 30; ++r) {
    if (r == 18) continue;
    if (r + 1 <= 30 && r + 1 != 18) {
      w[n++] = store ? stp(r, r + 1, 0, 8 * r) : ldp(r, r + 1, 0, 8 * r);
      ++r;
    } else {
      w[n++] = store ? str(r, 0, 8 * r) : ldr(r, 0, 8 * r);
    }
  }
}

// Emits `void run(uint64_t* table)` at w: returns the index of its PACGA site.
static size_t emit_harness(uint32_t* w, size_t& n, uint32_t site_insn) {
  w[n++] = 0xd10003ffu | kFrame << 10;  // sub sp, sp, #kFrame
  for (uint32_t r = 19; r <= 29; r += 2) w[n++] = stp(r, r + 1, 31, 8 * (r - 19));
  w[n++] = str(0, 31, 96);
  w[n++] = 0x910003e1u;                  // mov x1, sp
  w[n++] = str(1, 0, 8 * kSpAtSite);
  // The red zone below SP gets the canary.
  w[n++] = ldr(1, 0, 8 * kCanary);
  for (int off = -16; off >= -128; off -= 16) w[n++] = stp(1, 1, 31, off);
  w[n++] = ldr(1, 0, 8 * kNzcv);
  w[n++] = 0xd51b4201u;                  // msr nzcv, x1
  load_or_store(w, n, false, 1);
  w[n++] = ldr(0, 0, 0);
  const size_t site = n;
  w[n++] = site_insn;
  // Back: x0 and x1 to the scratch above the table's address, then everything to the table.
  w[n++] = stp(0, 1, 31, 112);
  w[n++] = ldr(0, 31, 96);
  load_or_store(w, n, true, 2);
  w[n++] = ldp(2, 3, 31, 112);
  w[n++] = stp(2, 3, 0, 0);
  w[n++] = 0x910003e2u;                  // mov x2, sp
  w[n++] = str(2, 0, 8 * kSpAfter);
  w[n++] = 0xd53b4202u;                  // mrs x2, nzcv
  w[n++] = str(2, 0, 8 * kNzcv);
  for (int i = 0; i < 8; ++i) {
    w[n++] = ldp(2, 3, 31, -16 * (i + 1));
    w[n++] = stp(2, 3, 0, 8 * (kRedZone + 2 * i));
  }
  for (uint32_t r = 19; r <= 29; r += 2) w[n++] = ldp(r, r + 1, 31, 8 * (r - 19));
  w[n++] = 0x910003ffu | kFrame << 10;  // add sp, sp, #kFrame
  w[n++] = 0xd65f03c0u;                  // ret
  return site;
}

// The code: the routine at 0, the stub at kStubAt, the harness at kHarnessAt.
constexpr size_t kCodeBytes = 0x4000, kStubAt = 0x1000, kHarnessAt = 0x2000;
static uint8_t* g_code;
static uint64_t g_key[2];

static bool writable(bool on) {
  if (mprotect(g_code, kCodeBytes, on ? PROT_READ | PROT_WRITE : PROT_READ | PROT_EXEC) != 0) {
    perror("mprotect");
    return false;
  }
  if (!on) __builtin___clear_cache(reinterpret_cast<char*>(g_code), reinterpret_cast<char*>(g_code + kCodeBytes));
  return true;
}

static void routine_matches() {
  std::mt19937_64 rng(1);
  const auto routine = reinterpret_cast<uint64_t (*)(uint64_t, uint64_t)>(g_code + pacga::kRoutineEntry);
  bool ok = true;
  for (int i = 0; i < 20000 && ok; ++i) {
    const uint64_t p = rng(), m = i & 1 ? rng() : rng() & 0xffff;
    ok = routine(p, m) == pacga::code(g_key, p, m);
  }
  expect(ok, "the routine's code is pacga::code's");
  // It reads the key where ikernel keeps it, at each call.
  const uint64_t before = routine(0x180001234, 0x42);
  g_key[1] ^= 1;
  const uint64_t after = routine(0x180001234, 0x42);
  expect(after != before && after == pacga::code(g_key, 0x180001234, 0x42), "the routine follows the key");
  g_key[1] ^= 1;
  printf("ok routine\n");
}

// One PACGA Xd, Xn, Xm through its stub. Returns false on a mismatch (reported).
static bool run_case(uint32_t rd, uint32_t rn, uint32_t rm, std::mt19937_64& rng) {
  const uint32_t insn = pacga_insn(rd, rn, rm);
  if (!writable(true)) return false;
  auto* harness = reinterpret_cast<uint32_t*>(g_code + kHarnessAt);
  size_t n = 0;
  const size_t site_index = emit_harness(harness, n, insn);
  const uint64_t site = reinterpret_cast<uint64_t>(harness + site_index);
  const uint64_t stub_at = reinterpret_cast<uint64_t>(g_code + kStubAt);
  uint32_t stub[pacga::kStubBytes / 4];
  const size_t size = pacga::emit_stub(stub, stub_at, reinterpret_cast<uint64_t>(g_code) + pacga::kRoutineEntry, site, insn);
  if (!size || size > pacga::kStubBytes) {
    fprintf(stderr, "FAIL stub for pacga x%u, x%u, x%u: size %zu\n", rd, rn, rm, size);
    ++failures;
    return false;
  }
  memcpy(g_code + kStubAt, stub, size);
  if (!pacga::encode_b(site, stub_at, &harness[site_index])) return false;
  if (!writable(false)) return false;

  uint64_t in[kTable], out[kTable];
  for (auto& v : in) v = rng();
  in[kNzcv] = (rng() & 0xf) << 28;
  memcpy(out, in, sizeof in);
  reinterpret_cast<void (*)(uint64_t*)>(g_code + kHarnessAt)(out);

  const uint64_t sp = out[kSpAtSite];
  bool ok = true;
  char what[128];
  const auto check = [&](bool good, const char* fmt, unsigned a) {
    if (good) return;
    snprintf(what, sizeof what, fmt, a);
    fprintf(stderr, "FAIL pacga x%u, x%u, x%u: %s\n", rd, rn, rm, what);
    ++failures;
    ok = false;
  };
  for (unsigned r = 0; r <= 30; ++r) {
    if (r == 18) continue;
    if (r == rd) continue;
    check(out[r] == in[r], "x%u changed", r);
  }
  if (rd != 31) {
    const uint64_t pointer = rn == 31 ? 0 : in[rn];
    const uint64_t modifier = rm == 31 ? sp : in[rm];
    check(out[rd] == pacga::code(g_key, pointer, modifier), "x%u is not the code", rd);
  }
  check(out[kNzcv] == in[kNzcv], "NZCV changed (%u)", 0);
  check(out[kSpAfter] == sp, "SP changed (%u)", 0);
  for (int i = 0; i < 16; ++i) check(out[kRedZone + i] == in[kCanary], "red zone word %u changed", i);
  return ok;
}

static void stubs() {
  std::mt19937_64 rng(2);
  int cases = 0, bad = 0;
  // Every Xd with Xn and Xm among the registers the stub saves, the others, XZR and SP.
  const uint32_t operands[] = {0, 1, 2, 5, 7, 8, 15, 16, 17, 19, 29, 30, 31};
  for (uint32_t rd = 0; rd <= 31; ++rd) {
    if (rd == 18) continue;
    for (uint32_t rn : operands)
      for (uint32_t rm : operands) bad += !run_case(rd, rn, rm, rng), ++cases;
  }
  for (int i = 0; i < 2000; ++i) {
    uint32_t r[3];
    for (auto& x : r) do x = rng() & 31; while (x == 18);
    bad += !run_case(r[0], r[1], r[2], rng), ++cases;
  }
  expect(bad == 0, "stubs");
  printf("ok %d stubs\n", cases);
}

// Dedicated Q0-preserving wrapper around emit_harness: saves/checks q0 in table[kQ0..kQ0+1].
enum : int { kQ0 = 58 };

static size_t emit_cssc_harness(uint32_t* w, size_t& n, uint32_t site_insn) {
  w[n++] = 0xd10003ffu | kFrame << 10;  // sub sp, sp, #kFrame
  for (uint32_t r = 19; r <= 29; r += 2) w[n++] = stp(r, r + 1, 31, 8 * (r - 19));
  w[n++] = str(0, 31, 96);
  w[n++] = 0x910003e1u;                  // mov x1, sp
  w[n++] = str(1, 0, 8 * kSpAtSite);
  w[n++] = ldr(1, 0, 8 * kCanary);
  for (int off = -16; off >= -128; off -= 16) w[n++] = stp(1, 1, 31, off);
  w[n++] = 0x3dc00000u | ((8 * kQ0 / 16) << 10);  // ldr q0, [x0, #8*kQ0]
  w[n++] = ldr(1, 0, 8 * kNzcv);
  w[n++] = 0xd51b4201u;                  // msr nzcv, x1
  load_or_store(w, n, false, 1);
  w[n++] = ldr(0, 0, 0);
  const size_t site = n;
  w[n++] = site_insn;
  w[n++] = stp(0, 1, 31, 112);
  w[n++] = ldr(0, 31, 96);
  load_or_store(w, n, true, 2);
  w[n++] = ldp(2, 3, 31, 112);
  w[n++] = stp(2, 3, 0, 0);
  w[n++] = 0x3d800000u | ((8 * kQ0 / 16) << 10);  // str q0, [x0, #8*kQ0]
  w[n++] = 0x910003e2u;                  // mov x2, sp
  w[n++] = str(2, 0, 8 * kSpAfter);
  w[n++] = 0xd53b4202u;                  // mrs x2, nzcv
  w[n++] = str(2, 0, 8 * kNzcv);
  for (int i = 0; i < 8; ++i) {
    w[n++] = ldp(2, 3, 31, -16 * (i + 1));
    w[n++] = stp(2, 3, 0, 8 * (kRedZone + 2 * i));
  }
  for (uint32_t r = 19; r <= 29; r += 2) w[n++] = ldp(r, r + 1, 31, 8 * (r - 19));
  w[n++] = 0x910003ffu | kFrame << 10;  // add sp, sp, #kFrame
  w[n++] = 0xd65f03c0u;                  // ret
  return site;
}

static bool run_cssc_case(uint32_t insn, uint64_t val_a, uint64_t val_b, uint64_t nzcv,
                          std::mt19937_64& rng) {
  if (!writable(true)) return false;
  auto* harness = reinterpret_cast<uint32_t*>(g_code + kHarnessAt);
  size_t n = 0;
  const size_t site_index = emit_cssc_harness(harness, n, insn);
  const uint64_t site = reinterpret_cast<uint64_t>(harness + site_index);
  const uint64_t stub_at = reinterpret_cast<uint64_t>(g_code + kStubAt);
  uint32_t stub[cssc_stub::kMaxStubBytes / 4];
  const size_t size = cssc_stub::emit_stub(stub, stub_at, site, insn);
  if (!size || size > cssc_stub::kMaxStubBytes) {
    fprintf(stderr, "FAIL cssc stub %#x: size %zu\n", insn, size);
    ++failures;
    return false;
  }
  memcpy(g_code + kStubAt, stub, size);
  if (!pacga::encode_b(site, stub_at, &harness[site_index])) return false;
  if (!writable(false)) return false;

  const uint32_t rd = insn & 31u;
  const uint32_t rn = (insn >> 5) & 31u;
  const bool is_reg_mm = (insn & 0x7fe0f000u) == 0x1ac06000u;
  const uint32_t rm = (insn >> 16) & 31u;

  uint64_t in[kTable], out[kTable];
  for (auto& v : in) v = rng();
  if (rn != 31) in[rn] = val_a;
  if (is_reg_mm && rm != 31) in[rm] = (rn == rm) ? val_a : val_b;
  in[kNzcv] = nzcv;
  memcpy(out, in, sizeof in);
  reinterpret_cast<void (*)(uint64_t*)>(g_code + kHarnessAt)(out);

  const uint64_t sp = out[kSpAtSite];
  const uint64_t a = rn == 31 ? 0 : in[rn];
  const uint64_t b = (is_reg_mm && rm != 31) ? in[rm] : 0;
  bool ok = true;
  auto check = [&](bool good, const char* what, unsigned x = 0) {
    if (good) return;
    fprintf(stderr, "FAIL cssc %#x (a=%#llx b=%#llx): %s %u\n", insn,
            (unsigned long long)a, (unsigned long long)b, what, x);
    ++failures;
    ok = false;
  };
  for (unsigned r = 0; r <= 30; ++r) {
    if (r == 18 || r == rd) continue;
    check(out[r] == in[r], "gpr changed", r);
  }
  if (rd != 31) check(out[rd] == expected_cssc(insn, a, b), "wrong result for rd", rd);
  check(out[kQ0] == in[kQ0] && out[kQ0 + 1] == in[kQ0 + 1], "Q0 changed");
  check(out[kNzcv] == in[kNzcv], "NZCV changed");
  check(out[kSpAfter] == sp, "SP changed");
  for (int i = 0; i < 16; ++i) check(out[kRedZone + i] == in[kCanary], "red zone changed", i);
  return ok;
}

static void cssc_stubs() {
  std::mt19937_64 rng(7);
  const uint32_t regs[] = {0, 1, 9, 10, 11, 12, 16, 17, 30, 31};
  const uint64_t vals[] = {
      0ull, 1ull, 0x7fffffffull, 0x80000000ull, 0xffffffffull,
      0x7fffffffffffffffull, 0x8000000000000000ull, 0xffffffffffffffffull,
      0xaaaaaaaaaaaaaaaaull, 0x5555555555555555ull,
  };
  const uint8_t imms[] = {0, 1, 127, 128, 255};
  int cases = 0, bad = 0;
  for (bool sf : {false, true}) {
    for (uint32_t rd : regs) {
      for (uint32_t rn : {0u, 9u, 16u, 31u}) {
        const uint64_t v = vals[cases % (sizeof vals / sizeof vals[0])];
        const uint64_t nzcv = (static_cast<uint64_t>(cases) & 0xfu) << 28;
        bad += !run_cssc_case(enc_ctz(sf, rd, rn), v, 0, nzcv, rng), ++cases;
        bad += !run_cssc_case(enc_cnt(sf, rd, rn), v, 0, nzcv, rng), ++cases;
        bad += !run_cssc_case(enc_abs(sf, rd, rn), v, 0, nzcv, rng), ++cases;
        // Also explicitly test rd == rn and boundary values for ABS/CTZ/CNT.
        if (rd == rn && rd != 31) {
          for (uint64_t bv : {0ull, 0x80000000ull, 0x8000000000000000ull, ~0ull}) {
            bad += !run_cssc_case(enc_abs(sf, rd, rn), bv, 0, 0xf0000000ull, rng), ++cases;
            bad += !run_cssc_case(enc_ctz(sf, rd, rn), bv, 0, 0xf0000000ull, rng), ++cases;
            bad += !run_cssc_case(enc_cnt(sf, rd, rn), bv, 0, 0xf0000000ull, rng), ++cases;
          }
        }
        for (uint32_t op = 0; op < 4; ++op) {
          for (uint8_t imm8 : imms) {
            const uint64_t av = vals[(cases + imm8) % (sizeof vals / sizeof vals[0])];
            bad += !run_cssc_case(enc_minmax_imm(sf, op, rd, rn, imm8), av, 0, nzcv, rng), ++cases;
          }
        }
      }
      for (uint32_t op = 0; op < 4; ++op) {
        const uint32_t pairs[][2] = {{0, 1}, {9, 10}, {11, 12}, {16, 17}, {rd, rd}, {31, 9}, {9, 31}, {31, 31}};
        for (const auto& pr : pairs) {
          const uint64_t va = vals[cases % (sizeof vals / sizeof vals[0])];
          const uint64_t vb = vals[(cases + 3) % (sizeof vals / sizeof vals[0])];
          const uint64_t nzcv = (static_cast<uint64_t>(cases) & 0xfu) << 28;
          bad += !run_cssc_case(enc_minmax_reg(sf, op, rd, pr[0], pr[1]), va, vb, nzcv, rng), ++cases;
        }
      }
    }
  }
  // Signed overflow boundary checks for SMAX/SMIN (INT64_MIN vs INT64_MAX, INT32_MIN vs INT32_MAX).
  bad += !run_cssc_case(enc_minmax_reg(true, 0, 2, 0, 1), 0x8000000000000000ull, 0x7fffffffffffffffull, 0x50000000ull, rng), ++cases;
  bad += !run_cssc_case(enc_minmax_reg(true, 2, 2, 0, 1), 0x8000000000000000ull, 0x7fffffffffffffffull, 0xa0000000ull, rng), ++cases;
  bad += !run_cssc_case(enc_minmax_reg(true, 0, 2, 0, 1), 0x7fffffffffffffffull, 0x8000000000000000ull, 0xf0000000ull, rng), ++cases;
  bad += !run_cssc_case(enc_minmax_reg(false, 0, 2, 0, 1), 0x80000000ull, 0x7fffffffull, 0x50000000ull, rng), ++cases;
  bad += !run_cssc_case(enc_minmax_reg(false, 2, 2, 0, 1), 0x80000000ull, 0x7fffffffull, 0xa0000000ull, rng), ++cases;
  expect(bad == 0, "cssc stubs");
  printf("ok %d cssc stubs\n", cases);
}

#endif  // __aarch64__

static void reach() {
  uint32_t stub[pacga::kStubBytes / 4];
  const uint32_t insn = pacga_insn(0, 1, 2);
  const uint64_t at = 0x188168000;
  expect(pacga::emit_stub(stub, at, at - 0x7f00000, at + 0x10, insn) != 0, "routine in reach");
  expect(pacga::emit_stub(stub, at, at + pacga::kRoutineEntry, at - 0x7f00000, insn) != 0, "site in reach");
  expect(pacga::emit_stub(stub, at, at - 0x8000100, at + 0x10, insn) == 0, "routine out of reach");
  expect(pacga::emit_stub(stub, at, at + pacga::kRoutineEntry, at + 0x8000100, insn) == 0, "site out of reach");
  uint32_t b;
  expect(pacga::encode_b(at, at - 0x8000000, &b) && b == 0x16000000u, "B at -128 MiB");
  uint64_t decoded = 0;
  expect(pacga::decode_b(at, b, &decoded) && decoded == at - 0x8000000, "decode B at -128 MiB");
  expect(pacga::encode_b(at, at + 0x7fffffc, &b), "B at +128 MiB - 4");
  expect(pacga::decode_b(at, b, &decoded) && decoded == at + 0x7fffffc, "decode B at +128 MiB - 4");
  expect(!pacga::encode_b(at, at + 0x8000000, &b), "no B at +128 MiB");
  expect(!pacga::decode_b(at, 0xd503201fu, &decoded), "decode rejects NOP");
  expect(!pacga::decode_b(at, 0x94000001u, &decoded), "decode rejects BL");
  expect(pacga::is_pacga(0x9ac23020u) && !pacga::is_pacga(0x9ac23420u), "PACGA's encoding");
  // SoftPacga UDF #(1<<15 | m<<10 | n<<5 | d) decodes back to PACGA Xd, Xn, Xm|SP.
  expect(pacga::is_soft_pacga(0x8000u | (2u << 10) | (1u << 5) | 0u), "SoftPacga UDF recognized");
  expect(!pacga::is_soft_pacga(0x0000u) && !pacga::is_soft_pacga(0x9ac23020u), "non-SoftPacga rejected");
  expect(pacga::decode_soft_pacga(0x8000u | (2u << 10) | (1u << 5) | 0u) == pacga_insn(0, 1, 2),
         "decode SoftPacga x0, x1, x2");
  expect(pacga::decode_soft_pacga(0x8000u | (31u << 10) | (31u << 5) | 31u) == pacga_insn(31, 31, 31),
         "decode SoftPacga xzr, xzr, sp");
  expect(pacga::decode_soft_pacga(pacga_insn(4, 5, 6)) == pacga_insn(4, 5, 6),
         "decode passes raw PACGA through");
  expect(pacga::emit_stub(stub, at, at + pacga::kRoutineEntry, at + 0x10,
                          pacga::decode_soft_pacga(0x8000u | (31u << 10) | (1u << 5) | 0u)) != 0,
         "emit_stub accepts decoded SoftPacga");
  printf("ok reach\n");
}

static void region_bounds_and_branch() {
  // 512 KiB region at a realistic high virtual address (r.hi >> r.used).
  pacga::Region regions[2];
  regions[0].lo = 0x188168000ull;
  regions[0].hi = regions[0].lo + 0x80000ull;
  regions[0].used.store(pacga::kRoutineBytes, std::memory_order_relaxed);
  regions[1].lo = 0x190000000ull;
  regions[1].hi = regions[1].lo + 0x80000ull;
  regions[1].used.store(pacga::kRoutineBytes, std::memory_order_relaxed);

  const uint64_t site = 0x180400000ull;
  const uint32_t insn = pacga_insn(0, 1, 2);
  uint32_t stub[pacga::kStubBytes / 4], branch = 0;

  // Before any stub is published, a branch to the first stub slot is not yet recognized.
  const uint64_t first_at = regions[0].lo + pacga::kRoutineBytes;
  expect(pacga::encode_b(site, first_at, &branch), "encode branch to first stub");
  expect(!pacga::is_stub_branch(site, branch, regions, 2), "unpublished stub rejected");

  // Fill region 0 until exhausted: 640 + 7700 * 68 = 524240, leaving 48 < kStubBytes (72).
  int filled = 0;
  uint64_t used = 0;
  while (pacga::region_has_room(regions[0], pacga::kStubBytes, &used)) {
    const uint64_t at = regions[0].lo + used;
    const size_t size = pacga::emit_stub(stub, at, regions[0].lo + pacga::kRoutineEntry, site, insn);
    expect(size > 0 && pacga::region_has_room(regions[0], size), "emitted stub fits");
    regions[0].used.store(used + size, std::memory_order_release);
    ++filled;
  }
  expect(filled == 7700, "512 KiB region fits 7700 ordinary 68-byte stubs");
  const uint64_t final_used = regions[0].used.load(std::memory_order_relaxed);
  expect(final_used == 524240 && regions[0].lo + final_used <= regions[0].hi, "region never overflows");
  expect(!pacga::region_has_room(regions[0], pacga::kStubBytes), "exhausted region refuses next stub");
  expect(pacga::region_has_room(regions[1], pacga::kStubBytes), "second region still has room");

  // Delayed SIGILL handler observing a site rewritten by another thread:
  expect(pacga::is_stub_branch(site, branch, regions, 2), "published stub branch recognized");
  uint32_t to_routine = 0, past_used = 0, outside = 0;
  expect(pacga::encode_b(site, regions[0].lo + pacga::kRoutineEntry, &to_routine), "encode to routine");
  expect(!pacga::is_stub_branch(site, to_routine, regions, 2), "branch into routine rejected");
  expect(pacga::encode_b(site, regions[0].lo + final_used, &past_used), "encode past used");
  expect(!pacga::is_stub_branch(site, past_used, regions, 2), "branch past published stubs rejected");
  expect(pacga::encode_b(site, regions[0].hi + 4, &outside), "encode outside region");
  expect(!pacga::is_stub_branch(site, outside, regions, 2), "branch outside region rejected");
  expect(!pacga::is_stub_branch(site, insn, regions, 2), "non-branch instruction rejected");
  printf("ok region bounds & concurrent branch (%d stubs to exhaustion)\n", filled);
}

int main() {
  known_answer();
  reach();
  region_bounds_and_branch();
  cssc_encoding_and_reach();
#if defined(__aarch64__)
  g_code = static_cast<uint8_t*>(mmap(nullptr, kCodeBytes, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  if (g_code == MAP_FAILED) {
    perror("mmap");
    return 1;
  }
  std::mt19937_64 rng(3);
  g_key[0] = rng();
  g_key[1] = rng();
  if (pacga::emit_routine(g_code, g_key) > pacga::kRoutineBytes) {
    fprintf(stderr, "FAIL routine size\n");
    return 1;
  }
  if (!writable(false)) return 1;
  routine_matches();
  stubs();
  cssc_stubs();
#else
  printf("skip: the stubs run on arm64 only\n");
#endif
  if (failures) {
    fprintf(stderr, "pacgatest: %d failures\n", failures);
    return 1;
  }
  printf("pacgatest: all passed\n");
  return 0;
}
