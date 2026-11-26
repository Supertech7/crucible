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

// ---- AdvSIMD vector model -------------------------------------------------
// Every v register (0x4000+n) holds a 128-bit bit-pattern value: element 0
// in the low bits (x86 SIMD model — Extract/Concat lanes). Q=0 (64-bit)
// vector forms use only the low 64 bits. Scalar FP ops reinterpret the low
// 32/64 bits as float/double.
//
// Lane helpers (used by the lifter; declared here so decode/disasm can
// share the arrangement naming):
//   vecEszBits(size)  -> 8/16/32/64 element width in bits
//   vecLanes(Q,size)  -> element count (Q?128:64)/esize
//   vecArrange(Q,size)-> "16b"/"8h"/"4s"/"2d" or "8b"/"4h"/"2s"/"1d"
//   vecNarrowArrange  -> arrangement for the NARROW half of widen/narrow ops
// Scalar-FP bit-cast helpers (lifter): fpElem() reads the low element as a
// float/double value; packFp() stores an FP result back as a bit pattern.

inline int vecEszBits(uint32_t size) { return 8 << (size & 3); }
inline int vecLanes(bool Q, uint32_t size) {
    return ((Q ? 128 : 64) / vecEszBits(size));
}
// Arrangement suffix for a (Q, esize) pair: element count + letter.
inline const char* vecArrange(bool Q, uint32_t size) {
    static const char* kQ[4] = {"16b", "8h", "4s", "2d"};
    static const char* kN[4] = {"8b", "4h", "2s", "1d"};
    return (Q ? kQ : kN)[size & 3];
}
// Narrow-side arrangement for widen/narrow ops: element size is HALF the
// `size` field's esize (size-1), lane count doubles.
inline const char* vecNarrowArrange(bool Q, uint32_t size) {
    // dst esize = 8<<size; src esize = 8<<(size-1); for size==0 the narrow
    // side is .16b/.8b regardless (handled by callers passing explicit).
    return vecArrange(Q, size ? size - 1 : 0);
}

// Vector intrinsic sub-op selectors (packed into the trailing Imm arg of
// kIntrinsicA64 calls; the emitter prints the call literally). Selector =
// (sub << 8) | (esizeCode << 4) | flags, where flags bit0 = Q.
// These cover operations with no direct IR lane expression: saturating
// arithmetic, pairwise/reductions, table lookup, indexed inserts, FP
// estimate ops, dot products.
enum VecIntr : uint32_t {
    kVecSqadd = 0, kVecUqadd, kVecSqsub, kVecUqsub,
    kVecSqshl, kVecUqshl, kVecSqshlu, kVecSqrshl, kVecUqrshl,
    kVecSqshrun, kVecSqrshrun, kVecSqxtun, kVecSqxtn, kVecUqxtn,
    kVecSqdmulh, kVecSqrdmulh, kVecSqrdmlah, kVecSqrdmlsh,
    kVecSqdmlal, kVecSqdmlsl, kVecSqdmull,
    kVecAddlp, kVecSadalp, kVecUadalp, kVecAddlv, kVecSmaxv, kVecSminv,
    kVecUmaxv, kVecUminv, kVecFmaxv, kVecFminv, kVecFmaxnmv, kVecFminnmv,
    kVecTbl, kVecTbx, kVecExt, kVecIns, kVecUmov, kVecSmov,
    kVecFrecps, kVecFrsqrts, kVecFacge, kVecFacgt, kVecFaddp, kVecFmaxp,
    kVecFminp, kVecFmaxnmp, kVecFminnmp, kVecFabd,
    kVecFcvtInt, kVecScvtf, kVecUcvtf, kVecFcvtzs, kVecFcvtzu,
    kVecFcvtas, kVecFcvtau, kVecFcvtn, kVecFcvtn2, kVecFcvtl,
    kVecFcvtns, kVecFcvtnu, kVecFcvtms, kVecFcvtmu, kVecFcvtps, kVecFcvtpu,
    kVecFcvtzsV, kVecFcvtzuV, kVecScvtfV, kVecUcvtfV,
    kVecFmlaIdx, kVecFmlsIdx, kVecFmulIdx, kVecFmulxIdx, kVecFaddIdx,
    kVecFsubIdx, kVecFabdIdx,
    kVecCount
};

inline uint32_t vecSel(uint32_t sub, uint32_t esizeCode, bool Q,
                       uint32_t extra = 0) {
    return (sub << 12) | (esizeCode << 8) | (extra << 4) | (Q ? 1u : 0u);
}

// Syscall pseudo-number for one decoded system/exception instruction.
inline uint32_t sysScNum(const Insn& in) {
    return kScArmBase + static_cast<uint32_t>(in.op) * 0x10000u +
           static_cast<uint32_t>(in.imm & 0xffff);
}

}  // namespace arm64
}  // namespace dc
