// SPDX-License-Identifier: GPL-3.0-or-later

// Zero-signal stubs for FEAT_CSSC instructions (CTZ, CNT, ABS, SMAX/UMAX/SMIN/UMIN
// register and immediate) on hosts without HWCAP2_CSSC.
//
// Like kernel/pacga.h, this header depends on nothing else in the kernel except
// pacga::encode_b, so tests/host/pacgatest.cpp executes the emitted code directly.
#pragma once

#include <cstddef>
#include <cstdint>

#include "pacga.h"

namespace idroid::cssc_stub {

// Longest stub is SMAX/UMAX/SMIN/UMIN (imm8): 10 instructions (40 bytes).
constexpr size_t kMaxStubBytes = 48;

inline bool is_cssc(uint32_t insn) {
  const uint32_t unary = insn & 0x7ffffc00u;
  if (unary == 0x5ac01800u || unary == 0x5ac01c00u || unary == 0x5ac02000u) return true;
  if ((insn & 0x7fe0f000u) == 0x1ac06000u) return true;  // SMAX/UMAX/SMIN/UMIN (reg)
  if ((insn & 0x7fc00000u) == 0x11c00000u) return ((insn >> 18) & 0xfu) <= 3u;
  return false;
}

namespace detail {

constexpr uint32_t kSp = 31;
constexpr uint32_t kZr = 31;
// 128-byte AArch64 red zone plus 16 bytes of 16-byte-aligned scratch.
constexpr uint32_t kFrame = 144;

inline uint32_t sub_sp(uint32_t imm) { return 0xd10003ffu | (imm << 10); }
inline uint32_t add_sp(uint32_t imm) { return 0x910003ffu | (imm << 10); }
inline uint32_t str_x_sp0(uint32_t t) { return 0xf90003e0u | t; }
inline uint32_t ldr_x_sp0(uint32_t t) { return 0xf94003e0u | t; }
inline uint32_t stp_x_sp0(uint32_t t1, uint32_t t2) { return 0xa90003e0u | (t2 << 10) | t1; }
inline uint32_t ldp_x_sp0(uint32_t t1, uint32_t t2) { return 0xa94003e0u | (t2 << 10) | t1; }
inline uint32_t str_q0_sp0() { return 0x3d8003e0u; }  // str q0, [sp, #0]
inline uint32_t ldr_q0_sp0() { return 0x3dc003e0u; }  // ldr q0, [sp, #0]
inline uint32_t mrs_nzcv(uint32_t t) { return 0xd53b4200u | t; }
inline uint32_t msr_nzcv(uint32_t t) { return 0xd51b4200u | t; }

inline uint32_t pick_tmp(uint32_t a, uint32_t b, uint32_t c, uint32_t d = 31) {
  for (uint32_t r : {9u, 10u, 11u, 12u}) {
    if (r != a && r != b && r != c && r != d) return r;
  }
  return 9u;
}

inline uint32_t cond_for_op(uint32_t op) {
  // 0: SMAX (gt), 1: UMAX (hi), 2: SMIN (lt), 3: UMIN (lo)
  static constexpr uint32_t kCond[4] = {0xcu, 0x8u, 0xbu, 0x3u};
  return kCond[op & 3u];
}

inline uint32_t cmp_reg(bool sf, uint32_t rn, uint32_t rm) {
  return (sf ? 0xeb00001fu : 0x6b00001fu) | (rm << 16) | (rn << 5);
}

inline uint32_t csel(bool sf, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t cond) {
  return (sf ? 0x9a800000u : 0x1a800000u) | (rm << 16) | (cond << 12) | (rn << 5) | rd;
}

inline uint32_t mov_imm8(bool sf, uint32_t rd, uint32_t op, uint8_t imm8) {
  if (op == 0 || op == 2) {  // SMAX/SMIN: signed 8-bit immediate
    const int32_t simm = static_cast<int8_t>(imm8);
    if (simm < 0) {
      const uint32_t inv = static_cast<uint32_t>(~simm) & 0xffffu;
      return (sf ? 0x92800000u : 0x12800000u) | (inv << 5) | rd;  // MOVN
    }
  }
  return (sf ? 0xd2800000u : 0x52800000u) | (static_cast<uint32_t>(imm8) << 5) | rd;  // MOVZ
}

}  // namespace detail

// Emits a stub at `at` replacing CSSC `insn` at `site`, preserving all other GPRs,
// Q0, NZCV, SP, and the 128-byte red zone. Returns stub byte size, or 0 on failure
// (unsupported encoding or branch target out of ±128 MiB reach).
inline size_t emit_stub(uint32_t* out, uint64_t at, uint64_t site, uint32_t insn) {
  using namespace detail;
  if (!is_cssc(insn)) return 0;

  const bool sf = (insn >> 31) != 0;
  const uint32_t rd = insn & 31u;
  const uint32_t rn = (insn >> 5) & 31u;
  size_t n = 0;

  // CSSC writes to WZR/XZR are pure no-ops that never update flags.
  if (rd != kZr) {
    const uint32_t unary = insn & 0x7ffffc00u;
    if (unary == 0x5ac01800u) {  // CTZ: RBIT + CLZ
      out[n++] = (sf ? 0xdac00000u : 0x5ac00000u) | (rn << 5) | rd;
      out[n++] = (sf ? 0xdac01000u : 0x5ac01000u) | (rd << 5) | rd;
    } else if (unary == 0x5ac01c00u) {  // CNT: save Q0, FMOV -> CNT.8B -> UADDLV.H -> FMOV, restore Q0
      out[n++] = sub_sp(kFrame);
      out[n++] = str_q0_sp0();
      out[n++] = (sf ? 0x9e670000u : 0x1e270000u) | (rn << 5);  // fmov d0/s0, Xn/Wn
      out[n++] = 0x0e205800u;                                   // cnt v0.8b, v0.8b
      out[n++] = 0x2e303800u;                                   // uaddlv h0, v0.8b
      out[n++] = (sf ? 0x9e660000u : 0x1e260000u) | rd;         // fmov Xd/Wd, d0/s0
      out[n++] = ldr_q0_sp0();
      out[n++] = add_sp(kFrame);
    } else if (unary == 0x5ac02000u) {  // ABS: (Rn ^ (Rn >> shift)) - (Rn >> shift)
      const uint32_t eor_asr = (sf ? 0xca80fc00u : 0x4a807c00u) | (rn << 16) | (rn << 5);
      const uint32_t sub_asr = (sf ? 0xcb80fc00u : 0x4b807c00u) | (rn << 16) | rd;
      if (rd != rn) {
        out[n++] = eor_asr | rd;
        out[n++] = sub_asr | (rd << 5);
      } else {
        const uint32_t tmp = pick_tmp(rd, rn, kSp);
        out[n++] = sub_sp(kFrame);
        out[n++] = str_x_sp0(tmp);
        out[n++] = eor_asr | tmp;
        out[n++] = sub_asr | (tmp << 5);
        out[n++] = ldr_x_sp0(tmp);
        out[n++] = add_sp(kFrame);
      }
    } else if ((insn & 0x7fe0f000u) == 0x1ac06000u) {  // SMAX/UMAX/SMIN/UMIN (reg)
      const uint32_t rm = (insn >> 16) & 31u;
      const uint32_t op = (insn >> 10) & 3u;
      const uint32_t tmp = pick_tmp(rd, rn, rm);
      out[n++] = sub_sp(kFrame);
      out[n++] = str_x_sp0(tmp);
      out[n++] = mrs_nzcv(tmp);
      out[n++] = cmp_reg(sf, rn, rm);
      out[n++] = csel(sf, rd, rn, rm, cond_for_op(op));
      out[n++] = msr_nzcv(tmp);
      out[n++] = ldr_x_sp0(tmp);
      out[n++] = add_sp(kFrame);
    } else {  // SMAX/UMAX/SMIN/UMIN (imm8)
      const uint32_t op = (insn >> 18) & 3u;
      const uint8_t imm8 = static_cast<uint8_t>((insn >> 10) & 0xffu);
      const uint32_t tmp = pick_tmp(rd, rn, kSp);
      const uint32_t tmp2 = pick_tmp(rd, rn, tmp);
      out[n++] = sub_sp(kFrame);
      out[n++] = stp_x_sp0(tmp, tmp2);
      out[n++] = mrs_nzcv(tmp);
      out[n++] = mov_imm8(sf, tmp2, op, imm8);
      out[n++] = cmp_reg(sf, rn, tmp2);
      out[n++] = csel(sf, rd, rn, tmp2, cond_for_op(op));
      out[n++] = msr_nzcv(tmp);
      out[n++] = ldp_x_sp0(tmp, tmp2);
      out[n++] = add_sp(kFrame);
    }
  }

  if (!pacga::encode_b(at + n * 4, site + 4, &out[n])) return 0;
  ++n;
  const size_t bytes = n * 4;
  return bytes <= kMaxStubBytes ? bytes : 0;
}

}  // namespace idroid::cssc_stub
