#pragma once

// Internal helpers shared by the dc_arm translation units (arm64_decode.cpp
// formatting helpers stay file-local; this header carries what the lifter
// and backend need). Not part of the public interface — see arm64.hpp for
// the decode/format/lift API.
//
// IR register-id conventions (match the arm64Arch() descriptor in
// src/arch.cpp and the doc comment in include/dc/arch.hpp):
//   x0..x30 -> ids 1..31, xzr -> 32, sp -> 33, v0..v31 -> 0x4000..0x401F.
//   NZCV flag pseudo-registers: N=0x600, Z=0x601, C=0x602, V=0x603 —
//   NOT members of ArchInfo::regs; they sit in the same pseudo range x64
//   uses for EFLAGS (0x600..0x604) and clear of the CSE-temp (0x1000+)
//   and SSA-split (>=0x2000) ranges.
//
// Decode-field -> IR-id helpers (the raw 5-bit fields in arm64::Insn keep
// architectural numbering 0..31; field 31 means different registers in
// different contexts):
//   * data-processing operand (Rt/Rn/Rm, pair regs): 31 = XZR -> reads
//     yield Imm(0), writes are dropped. xreg()/spReg() in arm64.hpp map
//     the field; the lifter additionally special-cases 31.
//   * load/store base + pair base: 31 = SP (id 33).
//   * BR/BLR/RET Rn: 31 = X30/LR (id 31).

#include "dc/arm64.hpp"

#include <cstdint>

namespace dc {
namespace arm64 {

// NZCV pseudo-register ids (see file header).
constexpr uint32_t kFlagN = 0x600;
constexpr uint32_t kFlagZ = 0x601;
constexpr uint32_t kFlagC = 0x602;
constexpr uint32_t kFlagV = 0x603;

// Syscall pseudo-number base for system/exception instructions the v1
// lifter does not model (svc/hvc/smc/brk/hlt/dcps/msr/mrs/hint/barriers/
// daif/eret/drps and anything decode rejects downstream). Numbers are
//   kScArmBase + op*0x10000 + (imm & 0xffff)
// so every Op gets a distinct, aux-carrying marker; they are opaque side
// effects that no pass may delete (same contract as x64's
// kUnsupportedSyscall).
constexpr uint32_t kScArmBase = 0x8000;

// Intrinsic id for the operations the IR cannot express directly:
// bit-reverse, sub-word byte reverses (rev16/rev32/rev at either width),
// clz/cls at either width, and the register-controlled ror. Emitted as
// dc_intrinsic_<id>(operand, selector) where selector packs
// (subop << 8) | width — see arm64_lift.cpp for the table. Chosen clear
// of x64's intrinsic ids (1 = mulh64s).
constexpr uint32_t kIntrinsicA64 = 0x200;

// Syscall pseudo-number for one decoded system/exception instruction.
inline uint32_t sysScNum(const Insn& in) {
    return kScArmBase + static_cast<uint32_t>(in.op) * 0x10000u +
           static_cast<uint32_t>(in.imm & 0xffff);
}

}  // namespace arm64
}  // namespace dc
