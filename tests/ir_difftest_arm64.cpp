// Translation-validation pilot: lifted-IR vs machine-code differential
// for AArch64 (the ARM64 sibling of tests/ir_difftest_rv64.cpp).
//
// For every function symbol in an AArch64 ELF64 fixture this tool:
//   1. lifts the function to IR with buildFunction() over an
//      ImageProgramView (BinaryImage::load + ImageProgramView). The lift
//      goes through the dc_arch arm64 backend (decode -> liftDecoded),
//      so what is checked is exactly what the AArch64 lifter emits,
//      raw per-instruction — no decompiler passes run,
//   2. checks the IR stays inside a supported fragment. Scalar FP is
//      in-fragment: v-register destinations are admitted only for
//      scalar-FP value trees (FImm/Fma/FP binops+unops, kIntrinsicA64
//      scalar selectors, fpSize 4/8 loads and stores), evaluated by a
//      wide-value port of Arm64Emu::evalWide/evalIntrinsic that keeps
//      only the low u64 of each v register (scalar FP writes keep the
//      high word zero, so the low word is the complete compared
//      state). Vector/SIMD producers stay rejected. The fragment is
//      integer-only but WIDER than RV64's in one
//      respect: 64-bit Imm/Reg/Bin/Un values plus the IR v2 width nodes
//      (Extract/ZeroExt/SignExt/Concat — `extr` and the partial-register
//      merges lower through them), Select, Load exprs of width 1/2/4/8,
//      non-atomic unmasked Store stmts of width 1/2/4/8, and
//      Jump/CondJump/Return/Fall terminators plus IndirectJump, TailCall
//      and Call stmts (bl/blr x30: args arrive in x0..x7 = IR ids 1..8,
//      link register x30 = insnPc + 4),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker. Integer expressions are evaluated by a local 64-bit
//      evaluator mirroring Arm64Emu::evalExpr's node set and op tables
//      (A64 SDIV/UDIV by zero produce 0 — defined, no traps). Load
//      leaves resolve through a flat byte memory model replicating
//      Arm64Emu::read/write (byte-granular, cross-region, permissive —
//      no writability, no wrap limit),
//   4. compares the result against the machine code on identical inputs —
//      the architectural scalar state: x0..x30/xzr/sp plus NZCV and the
//      lifter scratch slots. The machine side is dc::Arm64Emu
//      (src/arm64_interp.cpp): fetch -> arm64Backend().decode ->
//      liftDecoded -> interpret, stepped directly so the
//      halt/fault/budget/syscall/unsupported classes stay distinct.
//      For memory-touching functions each case runs on a FRESH Arm64Emu
//      mapped from the same region list the IR FlatMem64 mirrors, and
//      post-run memory is diffed region-by-region against the IR side's
//      memory.
//
// This catches LIFT bugs exactly like the RV64 pilot: wrong operand
// order, wrong BinOp selection, sign/zero-extension slips (including
// the W-form Extract/SignExt/ZeroExt lowering and Concat joins),
// branch-condition inversion, wrong register destination, NZCV flag
// mistakes. It does NOT validate the decompiler passes and cannot see
// functions outside the supported fragment (reported as coverage, not
// failures).
//
// Known honest gaps (same shape as the RV64 harness):
//   * Functions needing > IR_BUDGET block visits or > EMU_BUDGET machine
//     steps on both sides are counted as consistent non-termination;
//     one-sided budget exhaustion is a failure.
//   * The 64-bit evaluator is this port's own implementation of the
//     AArch64 semantics. A bug shared between it and Arm64Emu's
//     evaluator would cancel out; the two are independent
//     implementations. The evaluator core itself is shared with the
//     rv64 port through tests/ir_difftest_eval64.hpp (traits carry the
//     per-arch deltas).
//   * The A64 lifter stamps only Terminator::insnAddr, while Stmt::Call
//     needs insnAddr + 4 for the x30 link value and fault attribution
//     wants the producing insn's pc — buildStmtPc re-decodes each
//     block's instruction stream to recover per-stmt pcs.
//   * IndirectJump whose evaluated target is neither a block start of
//     the current function nor the entry of another supported function
//     cannot be followed; those cases are counted "skipped (foreign
//     target)". TailCall targets and direct (Imm-callee) Call targets
//     are resolved statically via the same greatest-fixpoint supported-
//     set computation as RV64; non-Imm Call callees are dynamic and
//     resolve per case.
//   * Call depth is bounded (kMaxCallDepth = 16 frames); deeper nesting
//     is "skipped (unevaluable)".
//   * Exclusive/CAS/LSE atomics arrive as Stmt::Syscall (not Store) and
//     are rejected by the scan — coverage gaps, not failures.
//   * Memory: each memory-touching case runs both sides on a fresh copy
//     of the image's initial memory (segments + zeroed stack). Unmapped
//     accesses fault on both sides and are counted consistent; when the
//     faulting node's insn pc is known the machine's fault pc must
//     equal it. Post-run memory is diffed only when both sides stopped
//     cleanly.
//
// Usage: dc_ir_difftest_arm64 <fixture.elf> [--cases N] [--seed S]
//        [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/arch_backend.hpp"  // arm64Backend() self-registration
#include "dc/arm64.hpp"
#include "dc/arm64_interp.hpp"
#include "dc/cfg.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"

#include "ir_difftest_eval64.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace {

using dc::Addr;
using dc::ArchId;
using dc::BasicBlock;
using dc::BinOp;
using dc::ElfSymbol;
using dc::Expr;
using dc::ExprPtr;
using dc::Function;
using dc::Stmt;
using dc::StmtKind;
using dc::TermKind;
using dc::Terminator;
using dc::UnOp;

// Shared 64-bit evaluator/driver core (tests/ir_difftest_eval64.hpp).
using dtd64::CallFrame;
using dtd64::Env;
using dtd64::EvalR;
using dtd64::FlatMem64;
using dtd64::IrFuncTabBase;
using dtd64::IrOutcome;
using dtd64::IrResult;
using dtd64::kMaxCallDepth;
using dtd64::maskBits;
using dtd64::MachOut;
using dtd64::mapEmuRegions;
using dtd64::memoriesEqual;
using dtd64::RegionSpec;
using dtd64::sext;
using dtd64::Stats;

// AAPCS64: integer args arrive in x0..x7 = IR ids 1..8; the link
// register is x30 = id 31, sp = id 33, xzr = id 32.
constexpr int kNArgs = 8;
constexpr uint32_t kX0 = 1;      // IR id of architectural x0
constexpr uint32_t kXR = 31;     // IR id of x30 (link register)
constexpr uint32_t kSP = 33;     // IR id of sp
constexpr uint32_t kXZR = 32;    // IR id of xzr (writes dropped)
// Same calibration as the RV64 harness: one emulator step ~= one
// lifted machine instruction; the IR walker charges ~one unit per
// lifted stmt/terminator evaluation.
constexpr uint64_t kEmuBudget = 4000000;
constexpr uint64_t kIrBudget = 4000000;
constexpr uint64_t kEmuBudgetRetry = 16000000;
// Lifter scratch pseudo-register ids (arm64_lift.cpp kArmTmp/kArmTmp2 —
// keep in sync with arm64Common.hpp).
constexpr uint32_t kArmTmp = 0x1000;
constexpr uint32_t kArmTmp2 = 0x1001;
// NZCV pseudo-register ids (arm64Common.hpp kFlagN/Z/C/V).
constexpr uint32_t kFlagBase = 0x600;
// Vector-register id window — scalar env cannot model 128-bit v state.
constexpr uint32_t kVRegLo = 0x4000;
constexpr uint32_t kVRegHi = 0x4020;
constexpr Addr kHaltPc = dc::kArm64HaltPc;

// ---------------------------------------------------------------------------
// Supported-fragment scan
// ---------------------------------------------------------------------------

bool binOpSupported(BinOp op) {
    switch (op) {
        case BinOp::Add: case BinOp::Sub: case BinOp::Mul:
        case BinOp::MulH: case BinOp::MulHSU: case BinOp::MulHU:
        case BinOp::Div: case BinOp::DivU: case BinOp::Rem: case BinOp::RemU:
        case BinOp::And: case BinOp::Or: case BinOp::Xor:
        case BinOp::Shl: case BinOp::Shr: case BinOp::Sar:
        case BinOp::Eq: case BinOp::Ne:
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
            return true;
        default:
            // FP binops (FAddS..FLeD) plus everything the integer
            // fragment never produces (Clmul*): the env models v
            // registers by their low u64 and the FP evaluators below
            // mirror Arm64Emu bit-for-bit, so FP binops are admitted.
            return dc::isFpBinOp(op);
    }
}

bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop:
        case UnOp::Rev8:
            return true;
        // Scalar FP unary ops — exactly the set Arm64Emu::evalFpUn
        // implements (fsqrt/fclass/fcvt*/fmov bit-moves); evalFpUn64
        // below is a port of it.
        case UnOp::FSqrtS: case UnOp::FSqrtD:
        case UnOp::FClassS: case UnOp::FClassD:
        case UnOp::FCvtSD: case UnOp::FCvtDS:
        case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtDW: case UnOp::FCvtDWU:
        case UnOp::FCvtWS: case UnOp::FCvtWUS:
        case UnOp::FCvtWD: case UnOp::FCvtWUD:
        case UnOp::FMvXW: case UnOp::FMvWX:
            return true;
        default:
            // FTruncD/FCeilD/FFloorD/FRoundD and the packed-lane
            // fcvt ops stay vector-intrinsic territory — the scalar
            // fixture never produces them.
            return false;
    }
}

bool exprSupported(const ExprPtr& e);
bool intrinsicSupported(const ExprPtr& e);

// FP loads carry fpSize 4 (ldr s) or 8 (ldr d); the width equals
// fpSize for every scalar FP load the lifter emits (ldr q -> width
// 16 is still rejected). Integer loads keep fpSize == 0.
bool loadExprSupported(const Expr& e) {
    const bool fpLoad =
        (e.fpSize == 4 || e.fpSize == 8) && e.width == e.fpSize;
    return (e.fpSize == 0 || fpLoad) &&
           (e.width == 1 || e.width == 2 || e.width == 4 || e.width == 8) &&
           exprSupported(e.lhs);
}

bool exprSupported(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
            return true;
        case Expr::Kind::Reg:
            // Any register id: the env models v0..v31 as their low
            // u64 (Arm64Emu::reg(0x4000+n) returns vregs_[n][0]);
            // scalar FP writes keep the high word zero, so the low
            // word is the complete compared state. Unknown ids read
            // 0 on both sides.
            return true;
        case Expr::Kind::FImm:
            // Scalar FP immediate — the decoder expands imm8 to the
            // full IEEE pattern; evaluated as raw bits.
            return true;
        case Expr::Kind::Bin:
            return binOpSupported(e->binOp) && exprSupported(e->lhs) &&
                   exprSupported(e->rhs);
        case Expr::Kind::Un:
            return unOpSupported(e->unOp) && exprSupported(e->lhs);
        case Expr::Kind::Select:
            return exprSupported(e->lhs) && exprSupported(e->rhs) &&
                   exprSupported(e->selElse);
        case Expr::Kind::Load:
            return loadExprSupported(*e);
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            // IR v2 width nodes the W-form ops lower through
            // (sext32/zext32 of the low word) plus tbz/tbnz bit tests
            // and the int->FP convert operands. Arm64Emu::evalExpr /
            // evalWide implement all three.
            return exprSupported(e->lhs);
        case Expr::Kind::Concat:
            // hi:lo join — produced by vector/pair lowering; kept in
            // the fragment because Arm64Emu::evalExpr implements it
            // (low-64 result) and the scalar fixture may emit it via
            // select/pair paths. Both halves must be supported.
            return exprSupported(e->lhs) && exprSupported(e->rhs);
        case Expr::Kind::Fma:
            // Scalar FP fused multiply-add (fmaOp, width 4=S/8=D).
            // Only scalar FP producers emit it — v-register dsts are
            // gated separately by assignValueWhy/fpValOk.
            return (e->width == 0 || e->width == 4 || e->width == 8) &&
                   exprSupported(e->lhs) && exprSupported(e->rhs) &&
                   exprSupported(e->selElse);
        case Expr::Kind::Intrinsic: {
            // kIntrinsicA64 scalar subset (fabs/frint/fjcvtzs/mov64/
            // FP-cvt details/crc32/scalar 1-src ops). Vector selectors
            // (sel >= 0x1000) are rejected inside intrinsicSupported.
            if (!intrinsicSupported(e)) return false;
            for (const auto& a : e->args)
                if (!exprSupported(a)) return false;
            return true;
        }
        default:
            return false;  // Ssa/Opaque/Flag
    }
}

// ---------------------------------------------------------------------------
// Scalar-FP expression support.
//
// The env models each v register as its low u64 (Arm64Emu::reg returns
// vregs_[n][0]); scalar FP producers keep the high word zero, so the
// low word is the complete compared state. Everything below is a port
// of the corresponding Arm64Emu scalar-FP evaluator (src/
// arm64_interp.cpp) so the IR walker and the machine agree
// bit-for-bit, NaN canonicalization included.
// ---------------------------------------------------------------------------

// FP -> integer conversion with ARM rounding modes — port of
// Arm64Emu's fpToInt: rm 0=nearest(ties-even) 1=+inf 2=-inf 3=zero
// 4=nearest(ties-away) 6/7=round-to-odd (approximated as nearest).
// NaN -> 0; out-of-range saturates.
template <typename IT>
IT fpToInt64(double d, unsigned rm) {
    if (std::isnan(d)) return IT{0};
    double r;
    switch (rm & 7) {
        case 1: r = std::ceil(d); break;
        case 2: r = std::floor(d); break;
        case 3: r = std::trunc(d); break;
        case 4: {
            const double t = std::trunc(d);
            r = (std::fabs(d - t) >= 0.5)
                    ? std::copysign(std::fabs(t) + 1.0, d) : t;
            break;
        }
        default: r = std::nearbyint(d); break;
    }
    if constexpr (std::is_signed<IT>::value) {
        if (r >= static_cast<double>(std::numeric_limits<IT>::max()))
            return std::numeric_limits<IT>::max();
        if (r <= static_cast<double>(std::numeric_limits<IT>::lowest()))
            return std::numeric_limits<IT>::lowest();
    } else {
        if (r >= static_cast<double>(std::numeric_limits<IT>::max()))
            return std::numeric_limits<IT>::max();
        if (r <= 0.0) return IT{0};
    }
    return static_cast<IT>(r);
}

uint64_t clzN64(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    if (v == 0) return bits;
    unsigned n = 0;
    while (!((v >> (bits - 1 - n)) & 1)) ++n;
    return n;
}
uint64_t clsN64(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    const uint64_t y = v ^ ((v << 1) & maskBits(bits));
    return y ? clzN64(y, bits) : (bits ? bits - 1 : 0);
}

// Reflected CRC — port of Arm64Emu's crc32Update.
uint32_t crc32Update64(uint32_t crc, uint64_t data, unsigned nbytes,
                       uint32_t poly) {
    for (unsigned i = 0; i < nbytes; ++i) {
        crc ^= static_cast<uint32_t>(data >> (8 * i)) & 0xffu;
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ (poly & (0u - (crc & 1u)));
    }
    return crc;
}

// Port of Arm64Emu::evalFpUn — scalar FP unary ops on raw bit
// patterns. Returns false for ops outside the scalar set.
bool evalFpUn64(UnOp op, uint64_t v, uint64_t& out) {
    switch (op) {
        case UnOp::FSqrtS:
            out = static_cast<uint64_t>(dc::fp::sqrtBits(
                static_cast<int64_t>(v & 0xffffffffull), 4));
            return true;
        case UnOp::FSqrtD:
            out = static_cast<uint64_t>(dc::fp::sqrtBits(
                static_cast<int64_t>(v), 8));
            return true;
        case UnOp::FClassS:
            out = static_cast<uint64_t>(dc::fp::classBits(
                static_cast<int64_t>(v & 0xffffffffull), 4));
            return true;
        case UnOp::FClassD:
            out = static_cast<uint64_t>(dc::fp::classBits(
                static_cast<int64_t>(v), 8));
            return true;
        case UnOp::FCvtSD: {
            const double d = dc::fp::bitsToDouble(
                static_cast<int64_t>(v), 8);
            out = static_cast<uint64_t>(dc::fp::doubleToBits(d, 4));
            return true;
        }
        case UnOp::FCvtDS: {
            const double d = dc::fp::bitsToDouble(
                static_cast<int64_t>(v), 4);
            out = static_cast<uint64_t>(dc::fp::doubleToBits(d, 8));
            return true;
        }
        case UnOp::FCvtSW: case UnOp::FCvtSWU: {
            const double d = (op == UnOp::FCvtSWU)
                ? static_cast<double>(static_cast<uint32_t>(v))
                : static_cast<double>(static_cast<int32_t>(v));
            out = static_cast<uint64_t>(dc::fp::doubleToBits(d, 4));
            return true;
        }
        case UnOp::FCvtDW: case UnOp::FCvtDWU: {
            const double d = (op == UnOp::FCvtDWU)
                ? static_cast<double>(static_cast<uint32_t>(v))
                : static_cast<double>(static_cast<int32_t>(v));
            out = static_cast<uint64_t>(dc::fp::doubleToBits(d, 8));
            return true;
        }
        case UnOp::FMvXW: case UnOp::FMvWX:
            out = v & 0xffffffffull;
            return true;
        case UnOp::FCvtWS: case UnOp::FCvtWUS: {
            const double d = dc::fp::bitsToDouble(
                static_cast<int64_t>(v), 4);
            out = static_cast<uint64_t>((op == UnOp::FCvtWUS)
                ? fpToInt64<uint32_t>(d, 3)
                : static_cast<uint32_t>(fpToInt64<int32_t>(d, 3)));
            return true;
        }
        case UnOp::FCvtWD: case UnOp::FCvtWUD: {
            const double d = dc::fp::bitsToDouble(
                static_cast<int64_t>(v), 8);
            out = static_cast<uint64_t>((op == UnOp::FCvtWUD)
                ? fpToInt64<uint32_t>(d, 3)
                : static_cast<uint32_t>(fpToInt64<int32_t>(d, 3)));
            return true;
        }
        default:
            return false;
    }
}

// Port of Arm64Emu::evalFpCvtDetail — kIntrinsicA64 packed FP
// convert detail: bit0 intIs64, bit1 toFp, bit2 uns, bits[3:5] rm,
// bits[6:7] fp width (0=S,1=D), bit10 fixed-point.
bool evalFpCvtDetail64(uint64_t detail, uint64_t src, uint64_t fbits,
                        bool hasFbits, uint64_t& out) {
    const bool intIs64 = (detail & 0x1) != 0;
    const bool toFp = (detail & 0x2) != 0;
    const bool uns = (detail & 0x4) != 0;
    const unsigned rm = static_cast<unsigned>((detail >> 3) & 7);
    const unsigned fpw = static_cast<unsigned>((detail >> 6) & 3);
    const bool fixed = (detail & 0x400) != 0;
    const unsigned sw = intIs64 ? 64 : 32;
    const uint32_t fw = (fpw == 1) ? 8 : 4;
    const int fb = (fixed && hasFbits && fbits < 64)
                       ? static_cast<int>(fbits) : 0;
    if (toFp) {
        double d;
        if (sw == 64) {
            d = uns ? static_cast<double>(src)
                    : static_cast<double>(static_cast<int64_t>(src));
        } else {
            d = uns ? static_cast<double>(static_cast<uint32_t>(src))
                    : static_cast<double>(static_cast<int32_t>(src));
        }
        if (fb) d = std::ldexp(d, -fb);
        out = static_cast<uint64_t>(dc::fp::doubleToBits(d, fw));
        return true;
    }
    double d = dc::fp::bitsToDouble(static_cast<int64_t>(src), fw);
    if (fb) d = std::ldexp(d, fb);
    if (std::isnan(d)) { out = 0; return true; }
    if (sw == 64) {
        double r;
        switch (rm) {
            case 1: r = std::ceil(d); break;
            case 2: r = std::floor(d); break;
            case 3: r = std::trunc(d); break;
            case 4: {
                const double t = std::trunc(d);
                r = (std::fabs(d - t) >= 0.5)
                        ? std::copysign(std::fabs(t) + 1.0, d) : t;
                break;
            }
            default: r = std::nearbyint(d); break;
        }
        if (uns) {
            if (r <= 0.0) { out = 0; return true; }
            if (r >= 18446744073709551615.0) {
                out = ~uint64_t{0}; return true;
            }
            out = static_cast<uint64_t>(r);
        } else {
            if (r >= 9223372036854775807.0) {
                out = static_cast<uint64_t>(INT64_MAX); return true;
            }
            if (r <= -9223372036854775808.0) {
                out = static_cast<uint64_t>(INT64_MIN); return true;
            }
            out = static_cast<uint64_t>(static_cast<int64_t>(r));
        }
        return true;
    }
    out = uns ? static_cast<uint64_t>(fpToInt64<uint32_t>(d, rm))
              : static_cast<uint64_t>(static_cast<uint32_t>(
                    fpToInt64<int32_t>(d, rm)));
    return true;
}

// Port of Arm64Emu's exprNatBits — natural bit width of an expr in
// the wide evaluator (v-window regs are 128, FP binops their lane
// width, etc.). Only the scalar-relevant subset is reachable through
// fpValOk, but the table is ported verbatim for fidelity.
unsigned exprNatBits64(const ExprPtr& e) {
    if (!e) return 64;
    switch (e->kind) {
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
        case Expr::Kind::Load:
            return e->width ? e->width * 8 : 64;
        case Expr::Kind::Extract:
            return e->bits ? e->bits : 64;
        case Expr::Kind::Concat:
            if (e->bits) return e->bits;
            return std::min<unsigned>(
                256, exprNatBits64(e->lhs) + exprNatBits64(e->rhs));
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return e->bits ? e->bits : 64;
        case Expr::Kind::Select:
            return std::max(exprNatBits64(e->rhs),
                            exprNatBits64(e->selElse));
        case Expr::Kind::Flag:
            return 1;
        case Expr::Kind::Reg:
            return (e->reg >= kVRegLo && e->reg < kVRegHi) ? 128 : 64;
        case Expr::Kind::Bin:
            if (dc::isFpBinOp(e->binOp))
                return dc::fpBinWidth(e->binOp) * 8;
            if (e->binOp == BinOp::MulH || e->binOp == BinOp::MulHSU ||
                e->binOp == BinOp::MulHU)
                return 64;
            if (e->binOp == BinOp::Shl || e->binOp == BinOp::Shr ||
                e->binOp == BinOp::Sar)
                return std::min<unsigned>(
                    256, exprNatBits64(e->lhs));
            return std::min<unsigned>(
                256, std::max(exprNatBits64(e->lhs),
                              exprNatBits64(e->rhs)));
        case Expr::Kind::Un: {
            const unsigned sw = exprNatBits64(e->lhs);
            switch (e->unOp) {
                case UnOp::FCvtSH: case UnOp::FCvtSB:
                case UnOp::FCvtSD: case UnOp::FCvtSW:
                case UnOp::FCvtSWU: case UnOp::FCvtWS:
                case UnOp::FCvtWUS: case UnOp::FCvtTO:
                    return 32;
                case UnOp::FCvtHS: case UnOp::FCvtBS:
                    return 16;
                case UnOp::FCvtDS: case UnOp::FCvtDW:
                case UnOp::FCvtDWU: case UnOp::FCvtWD:
                case UnOp::FCvtWUD: case UnOp::FSqrtD:
                    return 64;
                case UnOp::FSqrtS: case UnOp::FClassS:
                case UnOp::FClassD: case UnOp::FMvXW:
                case UnOp::FMvWX:
                    return 32;
                default:
                    return std::min<unsigned>(sw, 256);
            }
        }
        default:
            return 64;
    }
}

// Port of Arm64Emu's unResBits — scalar UnOp result width given
// operand width sw (<= 64).
unsigned unResBits64(UnOp op, unsigned sw) {
    switch (op) {
        case UnOp::FCvtSH: case UnOp::FCvtSB:
        case UnOp::FCvtSD: case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtWS: case UnOp::FCvtWUS: case UnOp::FCvtTO:
            return 32;
        case UnOp::FCvtHS: case UnOp::FCvtBS:
            return 16;
        case UnOp::FCvtDS: case UnOp::FCvtDW: case UnOp::FCvtDWU:
        case UnOp::FCvtWD: case UnOp::FCvtWUD: case UnOp::FSqrtD:
            return 64;
        case UnOp::FSqrtS: case UnOp::FClassS: case UnOp::FClassD:
        case UnOp::FMvXW: case UnOp::FMvWX:
            return 32;
        default:
            return sw;
    }
}

// True for the UnOps Arm64Emu::evalWide's kFpUn table routes to
// evalFpUn (the scalar-FP unary set).
bool fpUnOpOk(UnOp op) {
    switch (op) {
        case UnOp::FSqrtS: case UnOp::FSqrtD:
        case UnOp::FClassS: case UnOp::FClassD:
        case UnOp::FCvtSD: case UnOp::FCvtDS:
        case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtDW: case UnOp::FCvtDWU:
        case UnOp::FCvtWS: case UnOp::FCvtWUS:
        case UnOp::FCvtWD: case UnOp::FCvtWUD:
        case UnOp::FMvXW: case UnOp::FMvWX:
            return true;
        default:
            return false;
    }
}

// Mirrors Arm64Emu::evalIntrinsic's acceptance exactly — every
// selector form the machine can evaluate is admitted, every rejected
// form stays rejected (vector selectors sel >= 0x1000 included).
bool intrinsicSupported(const ExprPtr& e) {
    if (e->kind != Expr::Kind::Intrinsic || e->args.empty())
        return false;
    const ExprPtr& selE = e->args.back();
    if (selE->kind != Expr::Kind::Imm) return false;
    const uint64_t sel = static_cast<uint64_t>(selE->imm);
    if (sel >= 0x1000) return false;                    // vector
    if ((sel & 0xff00) == 0x700)
        return e->args.size() >= 3;                     // crc32
    if (sel == 0x100 || sel == 0x300) return true;      // mov64
    if (sel & 0x100) return false;
    // Fixed-point FP cvt: {src, Imm(detail), Imm(fbits)} with
    // detail bit10 set — otherwise fall through like the machine.
    if (e->args.size() >= 3 &&
        e->args[1]->kind == Expr::Kind::Imm &&
        e->args[2]->kind == Expr::Kind::Imm &&
        (static_cast<uint64_t>(e->args[1]->imm) & 0x400))
        return true;
    if (sel & 0x800) return true;                       // cvt detail
    if (sel <= 39 && e->args.size() >= 2) {             // scalar 1-src
        const unsigned sub = static_cast<unsigned>(sel >> 1);
        if (sub == 6 && e->args.size() < 3) return false;  // ror amt
        return true;
    }
    if (sel < 0x400 && e->args.size() >= 2) return true;   // cvt fallback
    return false;
}

// Simple integer leaf shapes that appear as int->FP convert / mov64
// sources: plain regs/imms and width wrappers around them (the
// lifter emits zext32(dreg) for W sources). Evaluated through
// evalFpVal64, which implements exactly these node kinds.
bool fpSrcOk(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 32) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
            return true;
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return e->bits && e->bits <= 64 && fpSrcOk(e->lhs, depth + 1);
        case Expr::Kind::Extract:
            // W-form operands lower through Extract(reg,0,32) inside
            // zext32/sext32. Only slices fully inside the tracked low
            // u64 are admitted — mirrors Arm64Emu::evalExprDepth's
            // Extract fast path (loBit + width <= 64).
            return e->bits && e->bits <= 64 &&
                   static_cast<unsigned>(e->loBit) + e->bits <= 64 &&
                   fpSrcOk(e->lhs, depth + 1);
        default:
            return false;
    }
}

// Value-tree predicate for Assign dsts inside the v-register window:
// admits exactly the expr shapes evalFpVal64 (below) can evaluate —
// scalar FP producers only. Vector/SIMD value trees (Concat/Extract/
// wide Loads, sel >= 0x1000 intrinsics, packed-lane unops) stay
// rejected so coverage remains honest.
bool fpValOk(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::FImm:
        case Expr::Kind::Reg:
            return true;
        case Expr::Kind::Load:
            // Scalar FP/SIMD load into a v reg: fpSize 4/8, width ==
            // fpSize (the lifter's ldr s/d and ldp/stp element loads).
            return (e->fpSize == 4 || e->fpSize == 8) &&
                   e->width == e->fpSize && exprSupported(e->lhs);
        case Expr::Kind::Select:
            return exprSupported(e->lhs) &&
                   fpValOk(e->rhs, depth + 1) &&
                   fpValOk(e->selElse, depth + 1);
        case Expr::Kind::Bin:
            if (dc::isFpBinOp(e->binOp))
                return fpValOk(e->lhs, depth + 1) &&
                       fpValOk(e->rhs, depth + 1);
            // fneg lowers to Xor(v, sign-bit Imm); And/Or appear in
            // masked selects the scalar fragment can still produce.
            if (e->binOp == BinOp::And || e->binOp == BinOp::Or ||
                e->binOp == BinOp::Xor)
                return fpValOk(e->lhs, depth + 1) &&
                       fpValOk(e->rhs, depth + 1);
            return false;
        case Expr::Kind::Un:
            return fpUnOpOk(e->unOp) &&
                   (fpValOk(e->lhs, depth + 1) ||
                    fpSrcOk(e->lhs, depth + 1));
        case Expr::Kind::Fma:
            return (e->width == 4 || e->width == 8) &&
                   fpValOk(e->lhs, depth + 1) &&
                   fpValOk(e->rhs, depth + 1) &&
                   fpValOk(e->selElse, depth + 1);
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return e->bits && e->bits <= 64 &&
                   (fpValOk(e->lhs, depth + 1) ||
                    fpSrcOk(e->lhs, depth + 1));
        case Expr::Kind::Intrinsic:
            // Scalar kIntrinsicA64 producers only — the wide-eval
            // fallback for vector intrinsics is rejected by
            // intrinsicSupported (sel >= 0x1000).
            return intrinsicSupported(e);
        default:
            return false;
    }
}

// Scan hooks for the shared scanSupportedImpl (ir_difftest_eval64.hpp).
// v-register Assign dsts are admitted only for scalar-FP value trees
// (assignValueWhy -> fpValOk); everything else the old hook rejected
// stays rejected. Call arg exprs still feed usesMemory.
struct Arm64Scan : dtd64::ScanHooksBase {
    static bool exprOk(const ExprPtr& e) { return exprSupported(e); }
    static const char* assignDstWhy(uint32_t) {
        // Every dst id is now potentially meaningful: v-window ids
        // are validated against the value shape by assignValueWhy.
        return nullptr;
    }
    static const char* assignValueWhy(const Stmt& s) {
        if (s.dst >= kVRegLo && s.dst < kVRegHi &&
            !fpValOk(s.value))
            return "stmt Assign to v register with non-scalar-FP value";
        return nullptr;
    }
    // Scalar FP stores: ldr/str s (fpSize=width=4) and d
    // (fpSize=width=8), plus the ldp/stp element stores the lifter
    // splits into per-element stmts.
    static bool storeFpOk(const Stmt& s) {
        return s.fpSize != 0 && s.fpSize == s.width &&
               (s.fpSize == 4 || s.fpSize == 8);
    }
    // Every Syscall marker is machine-executable: the Exclusive/Cas/
    // Atomic pseudo-number markers are single-hart NOPs (the real
    // load/store stmts already ran — Arm64Emu::execInsn), and every
    // other system/exception marker stops the run (-3 ->
    // IrOutcome::Syscall). The runIr side distinguishes them by
    // decoding the pseudo-number back to its Op.
    static bool syscallOk(const Stmt&) { return true; }
};

// ---------------------------------------------------------------------------
// 64-bit expression evaluation.
//
// The evaluator core (evalBin64/evalExpr64 node set) is shared with the
// rv64 port via dtd64::evalExpr64Impl; Arm64EvalTr carries the AArch64
// semantics: SDIV/UDIV by zero produce 0, reg() never faults (unknown
// ids read 0), Rev8 is implemented, loads take width from `width ?: 8`
// and mask the raw bytes when not signExtending, Extract evaluates its
// operand BEFORE the loBit >= 64 early-out and handles windows
// crossing bit 63, and Concat joins hi:lo keeping the low 64 bits.
// ---------------------------------------------------------------------------

// Forward declaration — defined after Arm64EvalTr (it recurses
// through dtd64::evalExpr64Impl<Arm64EvalTr> for intrinsic args).
template <typename Mem>
EvalR evalIntrinsicImpl(const ExprPtr& e, const Env& env, const Mem* mem,
                        uint64_t& out, int depth);

struct Arm64EvalTr {
    static constexpr uint64_t kDivZero = 0;

    // kIntrinsicA64 scalar subset — evaluated by evalIntrinsicImpl
    // below (port of Arm64Emu::evalIntrinsic + evalFpCvtDetail).
    // Reached through dtd64::evalExpr64Impl's SFINAE dispatch.
    template <typename Mem>
    static EvalR evalIntrinsic(const ExprPtr& e, const Env& env,
                               const Mem* mem, uint64_t& out, int depth) {
        return evalIntrinsicImpl(e, env, mem, out, depth);
    }

    static bool regFaults(uint32_t) {
        // reg(id) on the machine side never faults: unknown ids read 0,
        // id 32 (xzr) reads 0, ids in the v window read the low v word
        // (rejected by the scan — unreachable here).
        return false;
    }

    static bool unOpExtra(UnOp op, uint64_t a, uint64_t& out) {
        if (op == UnOp::Rev8) {
#if defined(_MSC_VER)
            out = _byteswap_uint64(a);
#else
            out = __builtin_bswap64(a);
#endif
            return true;
        }
        // Scalar FP unary ops — mirrors Arm64Emu::evalExpr's
        // evalFpUn fallback for FP->int destinations (fcvtzs etc.).
        return evalFpUn64(op, a, out);
    }

    static uint32_t loadWidth(const Expr& e) {
        return e.width ? e.width : 8;
    }

    static void loadPost(const Expr& e, uint32_t w, uint64_t raw,
                         uint64_t& out) {
        // Mirror Arm64Emu: signExt sign-extends from w*8 bits;
        // otherwise the raw bytes are already masked to w*8.
        if (e.signExt && w * 8 < 64)
            out = static_cast<uint64_t>(sext(raw, w * 8));
        else if (w * 8 < 64)
            out = raw & maskBits(w * 8);
        else
            out = raw;
    }

    static EvalR evalExtract(const ExprPtr& e, const Env& env,
                             const FlatMem64* mem, uint64_t& out,
                             int depth) {
        // Scalar sources only reach here through the low-64 view;
        // for loBit + width crossing bit 63 the machine's wide
        // evaluator yields the same low word as the scalar formula
        // (upper limbs are zero for scalar producers).
        const unsigned ew = e->bits ? e->bits : 64;
        if (e->loBit >= 64) { out = 0; return EvalR::Ok; }
        uint64_t v;
        const EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->lhs, env, mem, v, depth + 1);
        if (r != EvalR::Ok) return r;
        if (e->loBit + ew > 64) {
            // Window crosses bit 63: result is v >> loBit (the
            // bits above 63 are zero in the scalar container).
            out = v >> e->loBit;
        } else {
            out = (v >> e->loBit) & maskBits(ew);
        }
        return EvalR::Ok;
    }

    // Concat hi:lo join — mirrors Arm64Emu::evalExpr's Concat case:
    // only the low 64 bits are representable in the scalar container.
    static EvalR evalConcat(const ExprPtr& e, const Env& env,
                            const FlatMem64* mem, uint64_t& out,
                            int depth) {
        uint64_t hi = 0, lo = 0;
        EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->lhs, env, mem, hi, depth + 1);
        if (r != EvalR::Ok) return r;
        r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->rhs, env, mem, lo, depth + 1);
        if (r != EvalR::Ok) return r;
        unsigned loW = e->rhs->bits ? e->rhs->bits : 64;
        if (!e->rhs->bits && e->bits && e->bits < 128)
            loW = e->bits / 2;    // best-effort split of total width
        if (loW >= 64) {
            out = lo;
        } else {
            out = ((hi & maskBits(64 - loW)) << loW) |
                  (lo & maskBits(loW));
        }
        return EvalR::Ok;
    }
};

EvalR evalExpr64(const ExprPtr& e, const Env& env,
                 const FlatMem64* mem, uint64_t& out, int depth = 0) {
    return dtd64::evalExpr64Impl<Arm64EvalTr>(e, env, mem, out, depth);
}

// ---------------------------------------------------------------------------
// kIntrinsicA64 scalar-subset evaluation — port of
// Arm64Emu::evalIntrinsic + evalFpCvtDetail. Intrinsic ARGUMENTS are
// evaluated through the scalar 64-bit evaluator, exactly like the
// machine's evalExprDepth calls inside evalIntrinsic.
// ---------------------------------------------------------------------------

template <typename Mem>
EvalR evalIntrinsicImpl(const ExprPtr& e, const Env& env, const Mem* mem,
                        uint64_t& out, int depth) {
    if (e->args.empty() || depth > 64) return EvalR::Uneval;
    const ExprPtr& selE = e->args.back();
    if (selE->kind != Expr::Kind::Imm) return EvalR::Uneval;
    const uint64_t sel = static_cast<uint64_t>(selE->imm);
    if (sel >= 0x1000) return EvalR::Uneval;   // vector — scan rejects

    // CRC32 family: selector high byte == 7.
    if ((sel & 0xff00) == 0x700) {
        const uint32_t idx = static_cast<uint32_t>(sel & 0xff);
        if (idx > 7 || e->args.size() < 3) return EvalR::Uneval;
        uint64_t acc = 0, data = 0;
        EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->args[0], env, mem, acc, depth + 1);
        if (r != EvalR::Ok) return r;
        r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->args[1], env, mem, data, depth + 1);
        if (r != EvalR::Ok) return r;
        static const unsigned kBytes[4] = {1, 2, 4, 8};
        const unsigned nb = kBytes[idx & 3];
        const uint32_t crc = crc32Update64(
            static_cast<uint32_t>(acc), data, nb,
            idx >= 4 ? 0x82f63b78u : 0xedb88320u);
        out = crc;
        return EvalR::Ok;
    }

    // 64-bit fmov bit-move: detail = 0x100 (FP->GP) / 0x300 (GP->FP).
    if (sel == 0x100 || sel == 0x300) {
        return dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->args[0], env, mem, out, depth + 1);
    }
    if (sel & 0x100) return EvalR::Uneval;

    // Fixed-point FP cvt: {src, Imm(detail), Imm(fbits)}.
    if (e->args.size() >= 3 &&
        e->args[1]->kind == Expr::Kind::Imm &&
        e->args[2]->kind == Expr::Kind::Imm) {
        const uint64_t detail =
            static_cast<uint64_t>(e->args[1]->imm);
        const uint64_t fbits =
            static_cast<uint64_t>(e->args[2]->imm);
        if (detail & 0x400) {
            uint64_t src = 0;
            EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
                e->args[0], env, mem, src, depth + 1);
            if (r != EvalR::Ok) return r;
            evalFpCvtDetail64(detail, src, fbits, true, out);
            return EvalR::Ok;
        }
        // Not a cvt — fall through to scalar handling like the
        // machine does (sel stays = last arg = fbits).
    }

    // FP cvt detail: bit11 marker set by the lifter's FpCvt fallback.
    if (sel & 0x800) {
        uint64_t src = 0;
        EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->args[0], env, mem, src, depth + 1);
        if (r != EvalR::Ok) return r;
        evalFpCvtDetail64(sel, src, 0, false, out);
        return EvalR::Ok;
    }

    // Scalar selectors (sub<<1)|is64 occupy sel <= 39.
    if (sel <= 39 && e->args.size() >= 2) {
        const bool is64 = (sel & 1) != 0;
        const unsigned sub = static_cast<unsigned>(sel >> 1);
        uint64_t v = 0;
        EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->args[0], env, mem, v, depth + 1);
        if (r != EvalR::Ok) return r;
        const unsigned w = is64 ? 64 : 32;
        const uint64_t wmask = maskBits(w);
        switch (sub) {
            case 0: {   // rbit
                uint64_t rr = 0;
                const uint64_t x = v & wmask;
                for (unsigned i = 0; i < w; ++i)
                    rr = (rr << 1) | ((x >> i) & 1);
                out = rr & wmask;
                return EvalR::Ok;
            }
            case 1: {   // rev16
                uint64_t rr = 0;
                for (unsigned i = 0; i < w; i += 16) {
                    const uint64_t h = (v >> i) & 0xffffull;
                    rr |= (((h & 0xff) << 8) | (h >> 8)) << i;
                }
                out = rr & wmask;
                return EvalR::Ok;
            }
            case 2: {   // rev32
                uint64_t rr = 0;
                for (unsigned i = 0; i < w; i += 32) {
                    uint64_t t = (v >> i) & 0xffffffffull;
                    t = ((t & 0xff) << 24) | ((t & 0xff00) << 8) |
                        ((t >> 8) & 0xff00) | ((t >> 24) & 0xff);
                    rr |= t << i;
                }
                out = rr & wmask;
                return EvalR::Ok;
            }
            case 3: {   // rev
                const uint64_t x = v & wmask;
                uint64_t rr = 0;
                for (unsigned i = 0; i < w; i += 8)
                    rr = (rr << 8) | ((x >> i) & 0xff);
                out = rr & wmask;
                return EvalR::Ok;
            }
            case 4:
                out = clzN64(v & wmask, w);
                return EvalR::Ok;
            case 5:
                out = clsN64(v & wmask, w);
                return EvalR::Ok;
            case 6: {   // ror (register amount in args[1])
                if (e->args.size() < 3) return EvalR::Uneval;
                uint64_t amt = 0;
                r = dtd64::evalExpr64Impl<Arm64EvalTr>(
                    e->args[1], env, mem, amt, depth + 1);
                if (r != EvalR::Ok) return r;
                amt &= (w - 1);
                const uint64_t x = v & wmask;
                out = amt == 0 ? x
                               : ((x >> amt) | (x << (w - amt))) & wmask;
                return EvalR::Ok;
            }
            case 7:     // fabs
                out = v & (is64 ? ~0x8000000000000000ull
                                : ~0x80000000ull);
                return EvalR::Ok;
            case 19: {  // fjcvtzs: JS double -> int32, toward zero
                const double d = dc::fp::bitsToDouble(
                    static_cast<int64_t>(v), 8);
                out = static_cast<uint64_t>(static_cast<uint32_t>(
                    fpToInt64<int32_t>(d, 3)));
                return EvalR::Ok;
            }
            default:
                break;
        }
        // frint family: sub 8..18 -> variant 0..10.
        if (sub >= 8 && sub <= 18) {
            const uint32_t fw = is64 ? 8 : 4;
            const double d = dc::fp::bitsToDouble(
                static_cast<int64_t>(v), fw);
            double rr;
            switch (sub - 8) {
                case 0: case 6: rr = std::nearbyint(d); break;
                case 1: rr = std::ceil(d); break;
                case 2: rr = std::floor(d); break;
                case 3: rr = std::trunc(d); break;
                case 4: case 5: {
                    const double t = std::trunc(d);
                    rr = (std::fabs(d - t) >= 0.5)
                            ? std::copysign(std::fabs(t) + 1.0, d) : t;
                    break;
                }
                default: rr = std::nearbyint(d); break;
            }
            out = static_cast<uint64_t>(dc::fp::doubleToBits(rr, fw));
            return EvalR::Ok;
        }
        return EvalR::Uneval;
    }

    // Non-fixed FP cvt detail (sel in [0x28, 0x400)).
    if (sel < 0x400 && e->args.size() >= 2) {
        uint64_t src = 0;
        EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
            e->args[0], env, mem, src, depth + 1);
        if (r != EvalR::Ok) return r;
        evalFpCvtDetail64(sel, src, 0, false, out);
        return EvalR::Ok;
    }
    return EvalR::Uneval;
}

// ---------------------------------------------------------------------------
// Wide-value (v-register low u64) expression evaluation — mirrors
// Arm64Emu::evalWide's w[0] result for the scalar-FP expr shapes
// fpValOk admits. Operand widths come from exprNatBits64 /
// unResBits64 exactly like the machine.
// ---------------------------------------------------------------------------

template <typename Mem>
EvalR evalFpVal64(const ExprPtr& e, const Env& env, const Mem* mem,
                  uint64_t& out, int depth = 0) {
    if (!e || depth > 64) return EvalR::Uneval;
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::FImm:
            out = static_cast<uint64_t>(e->imm);
            return EvalR::Ok;
        case Expr::Kind::Reg: {
            const auto it = env.find(e->reg);
            out = it == env.end() ? 0ull : it->second;
            return EvalR::Ok;
        }
        case Expr::Kind::Load:
            // Machine evalWide Load: scalar addr eval + masked read —
            // identical to the shared evaluator's Load case.
            return dtd64::evalExpr64Impl<Arm64EvalTr>(e, env, mem, out,
                                                      depth + 1);
        case Expr::Kind::Select: {
            // Condition is an integer flag tree (all leaves 64-bit
            // naturals), so the scalar evaluator's 0/1 result equals
            // the machine's any-limb test.
            uint64_t cv;
            EvalR r = dtd64::evalExpr64Impl<Arm64EvalTr>(
                e->lhs, env, mem, cv, depth + 1);
            if (r != EvalR::Ok) return r;
            return evalFpVal64<Mem>(cv != 0 ? e->rhs : e->selElse,
                                    env, mem, out, depth + 1);
        }
        case Expr::Kind::Bin: {
            if (dc::isFpBinOp(e->binOp)) {
                uint64_t a, b, rr;
                EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, a, depth + 1);
                if (r != EvalR::Ok) return r;
                r = evalFpVal64<Mem>(e->rhs, env, mem, b, depth + 1);
                if (r != EvalR::Ok) return r;
                if (!dtd64::evalFpBin64Impl(e->binOp, a, b, rr))
                    return EvalR::Uneval;
                out = rr & maskBits(dc::fpBinWidth(e->binOp) * 8);
                return EvalR::Ok;
            }
            if (e->binOp == BinOp::And || e->binOp == BinOp::Or ||
                e->binOp == BinOp::Xor) {
                uint64_t a, b;
                EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, a, depth + 1);
                if (r != EvalR::Ok) return r;
                r = evalFpVal64<Mem>(e->rhs, env, mem, b, depth + 1);
                if (r != EvalR::Ok) return r;
                const unsigned na = exprNatBits64(e->lhs);
                const unsigned nb = exprNatBits64(e->rhs);
                // Machine: na>64||nb>64 -> unmasked 256-bit bitwise
                // (w[0] = raw op); else wideBinInt at ow bits.
                unsigned ow = std::max(na, nb);
                if (ow == 0 || ow > 64) ow = 64;
                const uint64_t m = maskBits(ow);
                switch (e->binOp) {
                    case BinOp::And: out = (a & b) & m; break;
                    case BinOp::Or:  out = (a | b) & m; break;
                    default:         out = (a ^ b) & m; break;
                }
                return EvalR::Ok;
            }
            return EvalR::Uneval;
        }
        case Expr::Kind::Un: {
            // Machine evalWide Un: FP unops take c[0] raw and mask the
            // result to unResBits(op, sw); sw = min(64, natBits(src)).
            uint64_t c;
            EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned sw = std::min<unsigned>(
                64, std::max<unsigned>(1, exprNatBits64(e->lhs)));
            const unsigned rw = unResBits64(e->unOp, sw);
            uint64_t rr;
            if (!evalFpUn64(e->unOp, c, rr)) return EvalR::Uneval;
            out = rr & maskBits(rw);
            return EvalR::Ok;
        }
        case Expr::Kind::Fma: {
            uint64_t a, b, c;
            EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, a, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalFpVal64<Mem>(e->rhs, env, mem, b, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalFpVal64<Mem>(e->selElse, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = e->width ? e->width : 8;
            out = static_cast<uint64_t>(dc::fp::fmaBits(
                e->fmaOp, w, static_cast<int64_t>(a),
                static_cast<int64_t>(b), static_cast<int64_t>(c))) &
                  maskBits(w * 8);
            return EvalR::Ok;
        }
        case Expr::Kind::Extract: {
            // Low-limb slice only — fpSrcOk admits just
            // loBit + bits <= 64, where the machine's evalWide
            // result equals the scalar low-word extract.
            uint64_t c;
            EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned n = e->bits ? e->bits : 64;
            out = n >= 64 ? c : ((c >> e->loBit) & maskBits(n));
            return EvalR::Ok;
        }
        case Expr::Kind::ZeroExt: {
            uint64_t c;
            EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned bits = e->bits ? e->bits : 64;
            out = bits >= 64 ? c : (c & maskBits(bits));
            return EvalR::Ok;
        }
        case Expr::Kind::SignExt: {
            uint64_t c;
            EvalR r = evalFpVal64<Mem>(e->lhs, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned sw = exprNatBits64(e->lhs);
            const unsigned tw = e->bits ? e->bits : 64;
            // Mirror evalWide SignExt on the low limb: sign-extend
            // from sw to tw when the sign bit is set; widths past 64
            // only touch upper limbs (env-invisible) except that a
            // sign extension reaching into w[0] still applies.
            uint64_t v = c;
            if (sw > 0 && sw < 64 && tw > sw) {
                if (((v >> (sw - 1)) & 1) != 0) {
                    const unsigned hi = tw < 64 ? tw : 64;
                    if (sw < hi) v |= maskBits(hi) & ~maskBits(sw);
                }
            } else if (sw == 64 && tw > 64 &&
                       ((v >> 63) & 1) != 0) {
                // Sign bit at 63 extends into upper limbs only —
                // w[0] unchanged.
            }
            out = tw >= 64 ? v : (v & maskBits(tw));
            return EvalR::Ok;
        }
        case Expr::Kind::Intrinsic:
            // Machine evalWide Intrinsic -> evalIntrinsic(e, out[0]):
            // scalar subset, args evaluated with the scalar evaluator.
            return Arm64EvalTr::evalIntrinsic<Mem>(e, env, mem, out,
                                                   depth + 1);
        default:
            return EvalR::Uneval;
    }
}

// ---------------------------------------------------------------------------
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint) — same contract as the RV64 harness, plus stmtPc: the
// per-stmt instruction address recovered by re-decoding each block's
// A64 stream (the arm64 lifter only stamps terminator.insnAddr, while
// Stmt::Call needs insnAddr + 4 for the x30 link value).
struct IrFuncTab : IrFuncTabBase {
    // stmtPc[fn][block][stmt] -> insn pc; 0 = unknown (block failed
    // reconstruction — any Call inside reports Unevaluable).
    std::vector<std::vector<std::vector<Addr>>> stmtPc;
    // stmtAlignMode[fn][block][stmt]: Arm64Emu::execInsn alignment
    // precheck class for the producing instruction — 0 = none,
    // 1 = per-access natural alignment (Cas/Atomic/stxr), 2 =
    // exclusive-load minimum-address pair check (ldxr/ldxp).
    // stmtAlignW carries the required width for mode 2 (pair element
    // count * element bytes; unused for mode 1). Meaningful only at
    // the first stmt of each instruction group.
    std::vector<std::vector<std::vector<uint8_t>>> stmtAlignMode;
    std::vector<std::vector<std::vector<uint32_t>>> stmtAlignW;
    // stmtKeep[fn][block][stmt]: scalar-FP width mask the machine's
    // execStmt applies to v-register writes (Arm64Emu keeps
    // insn.invert ? 64 : 32 bits for FpMoveImm/FpArith/FpFma/
    // FpCondSel/FpCvt, per-opc rules for FpUnary, 128 = unmasked).
    // Only meaningful at the first stmt of each instruction group;
    // 128 = no mask (also the default when the map is absent).
    std::vector<std::vector<std::vector<uint8_t>>> stmtKeep;
};

// Re-decode one block's instruction stream and stamp every stmt with
// its producing instruction's pc. The arm64 lifter does not write
// Stmt::insnAddr (only Terminator::insnAddr), but Stmt::Call's link
// value is insnPc + 4 — this map supplies it. Returns false (leaving
// the block's vector empty) on any decode/lift inconsistency; such a
// block can still run — only Call stmts degrade to Unevaluable.
bool buildStmtPc(const dc::ImageProgramView& view, const Function& fn,
                 std::vector<std::vector<Addr>>& out,
                 std::vector<std::vector<uint8_t>>* outMode,
                 std::vector<std::vector<uint32_t>>* outW,
                 std::vector<std::vector<uint8_t>>* outKeep = nullptr) {
    out.assign(fn.blocks.size(), {});
    if (outMode) outMode->assign(fn.blocks.size(), {});
    if (outW) outW->assign(fn.blocks.size(), {});
    if (outKeep) outKeep->assign(fn.blocks.size(), {});
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        const BasicBlock& b = fn.blocks[bi];
        auto& dst = out[bi];
        dst.assign(b.stmts.size(), 0);
        std::vector<uint8_t> dmode;
        std::vector<uint32_t> dw;
        std::vector<uint8_t> dkeep;
        if (outMode) {
            dmode.assign(b.stmts.size(), 0);
            (*outMode)[bi] = std::move(dmode);
        }
        if (outW) {
            dw.assign(b.stmts.size(), 0);
            (*outW)[bi] = std::move(dw);
        }
        if (outKeep) {
            dkeep.assign(b.stmts.size(), 128);
            (*outKeep)[bi] = std::move(dkeep);
        }
        Addr pc = b.start;
        size_t si = 0;
        bool ok = true;
        while (si < b.stmts.size()) {
            if (pc >= b.end) { ok = false; break; }
            auto bytes = view.view(pc, 4);
            if (!bytes || bytes->size() < 4) { ok = false; break; }
            uint32_t word = 0;
            for (int i = 0; i < 4; ++i)
                word |= static_cast<uint32_t>((*bytes)[i]) << (8 * i);
            dc::arm64::Insn insn;
            if (!dc::arm64::decodeInsn(pc, word, insn).ok) {
                ok = false;
                break;
            }
            const dc::LiftedInsn li = dc::arm64::liftInsn(insn);
            if (li.stmts.size() > b.stmts.size() - si) {
                ok = false;
                break;
            }
            // Alignment precheck class — mirrors Arm64Emu::execInsn's
            // alignCheck block: Cas/Atomic (and exclusive stores) get
            // the per-access natural-alignment check; exclusive loads
            // get the minimum-address check against the pair width.
            uint8_t amode = 0;
            uint32_t aw = 0;
            if (insn.op == dc::arm64::Op::Cas ||
                insn.op == dc::arm64::Op::Atomic) {
                amode = 1;
            } else if (insn.op == dc::arm64::Op::Exclusive) {
                if (insn.isLoad && insn.aux != 6 && insn.aux != 7) {
                    amode = 2;
                    const uint32_t elemW = uint32_t{1} << insn.size;
                    aw = insn.isPair ? elemW * 2 : elemW;
                } else {
                    amode = 1;
                }
            }
            // Scalar-FP keep mask — mirrors execStmt's switch verbatim
            // (only keep < 128 masks the low word; 64 keeps all 64
            // bits, 32 truncates to single precision).
            uint8_t keep = 128;
            switch (insn.op) {
                case dc::arm64::Op::FpMoveImm:
                case dc::arm64::Op::FpArith:
                case dc::arm64::Op::FpFma:
                case dc::arm64::Op::FpCondSel:
                    keep = insn.invert ? 64 : 32;
                    break;
                case dc::arm64::Op::FpUnary:
                    if (insn.opc == 4) keep = 32;
                    else if (insn.opc == 5) keep = 64;
                    else keep = insn.invert ? 64 : 32;
                    break;
                case dc::arm64::Op::FpCvt:
                    keep = insn.invert ? 64 : 32;
                    break;
                default:
                    break;
            }
            for (size_t j = 0; j < li.stmts.size(); ++j) {
                dst[si + j] = pc;
                if (outMode) (*outMode)[bi][si + j] = amode;
                if (outW) (*outW)[bi][si + j] = aw;
                if (outKeep) (*outKeep)[bi][si + j] = keep;
            }
            si += li.stmts.size();
            if (li.term.kind != TermKind::Fall) {
                // Terminator instruction: must be the block's last.
                if (si != b.stmts.size()) ok = false;
                break;
            }
            pc += 4;
        }
        if (si != b.stmts.size()) ok = false;
        if (!ok) {
            dst.clear();   // unknown — Calls here go Unevaluable
            if (outMode) (*outMode)[bi].clear();
            if (outW) (*outW)[bi].clear();
            if (outKeep) (*outKeep)[bi].clear();
        }
    }
    return true;
}

IrResult runIr(const IrFuncTab& tab, int fi,
               Env& env, uint64_t budget,
               FlatMem64* mem) {
    IrResult r;
    std::vector<CallFrame> frames;
    int curFn = fi;
    const Function* fn = tab.fns[curFn];
    const std::unordered_map<Addr, int>* blockAt = &tab.blockAt[curFn];
    int cur = fn->entry;
    size_t si = 0;  // next stmt index inside the current block
    uint64_t steps = 0;
    const auto stmtPcOf = [&](int f, int b, size_t s) -> Addr {
        if (f < 0 || f >= static_cast<int>(tab.stmtPc.size())) return 0;
        const auto& fb = tab.stmtPc[static_cast<size_t>(f)];
        if (b < 0 || b >= static_cast<int>(fb.size())) return 0;
        const auto& bb = fb[static_cast<size_t>(b)];
        return s < bb.size() ? bb[s] : 0;
    };
    const auto alignModeOf = [&](int f, int b, size_t s) -> uint8_t {
        if (f < 0 || f >= static_cast<int>(tab.stmtAlignMode.size()))
            return 0;
        const auto& fb = tab.stmtAlignMode[static_cast<size_t>(f)];
        if (b < 0 || b >= static_cast<int>(fb.size())) return 0;
        const auto& bb = fb[static_cast<size_t>(b)];
        return s < bb.size() ? bb[s] : 0;
    };
    const auto alignWOf = [&](int f, int b, size_t s) -> uint32_t {
        if (f < 0 || f >= static_cast<int>(tab.stmtAlignW.size()))
            return 0;
        const auto& fb = tab.stmtAlignW[static_cast<size_t>(f)];
        if (b < 0 || b >= static_cast<int>(fb.size())) return 0;
        const auto& bb = fb[static_cast<size_t>(b)];
        return s < bb.size() ? bb[s] : 0;
    };
    const auto keepOf = [&](int f, int b, size_t s) -> uint8_t {
        if (f < 0 || f >= static_cast<int>(tab.stmtKeep.size()))
            return 128;
        const auto& fb = tab.stmtKeep[static_cast<size_t>(f)];
        if (b < 0 || b >= static_cast<int>(fb.size())) return 128;
        const auto& bb = fb[static_cast<size_t>(b)];
        return s < bb.size() ? bb[s] : 128;
    };
    const auto faultAt = [&](Addr a) {
        r.faultAddr = a;
        r.outcome = IrOutcome::Fault;
        return r;
    };
    // Arm64Emu::execInsn alignment precheck, replicated for one
    // instruction's stmt group [si, ge): mode 1 = every Load/Store
    // node's address must be naturally aligned to its width; mode 2 =
    // the minimum Load address must be aligned to reqW (exclusive
    // pair loads). Leading pure Assigns to the lifter scratch regs
    // are primed first (the machine evaluates them into regs_ before
    // checking — a failed eval just stops priming). Address eval
    // failures skip that check, exactly like the machine's
    // evalExprDepth == false path; real faults surface when the
    // stmt itself executes. Returns false when r was finalized
    // (misaligned -> data fault at the insn pc).
    const auto alignPrecheck = [&](const BasicBlock& blk, size_t lo,
                                   size_t ge, uint8_t mode,
                                   uint32_t reqW, Addr pc) -> bool {
        for (size_t j = lo; j < ge; ++j) {
            const Stmt& s = blk.stmts[j];
            if (s.kind == StmtKind::Assign && s.value &&
                (s.dst == kArmTmp || s.dst == kArmTmp2) &&
                !dtd64::exprHasLoad(s.value)) {
                uint64_t v;
                const EvalR er = evalExpr64(s.value, env, mem, v);
                if (er != EvalR::Ok) break;
                env[s.dst] = v;
            } else {
                break;
            }
        }
        bool misaligned = false;
        uint64_t baseAddr = ~0ull;
        std::vector<ExprPtr> wl;
        for (size_t j = lo; j < ge && !misaligned; ++j) {
            const Stmt& s = blk.stmts[j];
            if (s.kind == StmtKind::Assign && s.value) {
                wl.push_back(s.value);
            } else if (s.kind == StmtKind::Store) {
                wl.push_back(s.addr);
                if (s.value) wl.push_back(s.value);
                uint64_t a = 0;
                const uint32_t w = s.width ? s.width : 8;
                if (w >= 1 && w <= 8) {
                    const EvalR er = evalExpr64(s.addr, env, mem, a);
                    if (er == EvalR::Ok && (a % w) != 0)
                        misaligned = true;
                }
            }
            while (!wl.empty() && !misaligned) {
                const ExprPtr e = std::move(wl.back());
                wl.pop_back();
                if (!e) continue;
                if (e->kind == Expr::Kind::Load) {
                    uint64_t a = 0;
                    const uint32_t w = e->width ? e->width : 8;
                    if (w >= 1 && w <= 8) {
                        const EvalR er = evalExpr64(e->lhs, env, mem, a);
                        if (er == EvalR::Ok) {
                            if (mode == 2) {
                                if (a < baseAddr) baseAddr = a;
                            } else if ((a % w) != 0) {
                                misaligned = true;
                            }
                        }
                    }
                }
                wl.push_back(e->lhs);
                wl.push_back(e->rhs);
                wl.push_back(e->selElse);
                for (const auto& arg : e->args) wl.push_back(arg);
            }
        }
        if (!misaligned && mode == 2 && baseAddr != ~0ull &&
            (baseAddr % reqW) != 0)
            misaligned = true;
        if (misaligned) {
            faultAt(pc);
            return false;
        }
        return true;
    };
    // Execute one stmt. Returns true to keep iterating the block;
    // false means `r` was finalized OR a Call switched to a callee
    // (switchedFn distinguishes the two — the callee's first block
    // runs next with si == 0).
    auto execOne = [&](const Stmt& s, size_t idx,
                       bool& switchedFn) -> bool {
        switchedFn = false;
        // Per-stmt insn pc (arm64 stmts do not carry insnAddr; the
        // stmtPc map recovered it). 0 = unknown.
        const Addr sa = stmtPcOf(curFn, cur, idx);
        const Addr faultPc = sa ? sa : s.insnAddr;
        if (s.kind == StmtKind::Store) {
            // Fragment scan guarantees: non-atomic, unmasked,
            // fpSize == 0, width in {1,2,4,8}.
            uint64_t addr;
            const EvalR ra = evalExpr64(s.addr, env, mem, addr);
            if (ra == EvalR::Fault) { faultAt(faultPc); return false; }
            if (ra == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            uint64_t v;
            const EvalR rv = evalExpr64(s.value, env, mem, v);
            if (rv == EvalR::Fault) { faultAt(faultPc); return false; }
            if (rv == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            if (!mem || !mem->write(addr, s.width, v)) {
                faultAt(faultPc);
                return false;
            }
            return true;  // stores define no register
        }
        if (s.kind == StmtKind::Call) {
            // bl / blr x30 lifted as a mid-block stmt: the args are
            // the AAPCS64 x0..x7 registers (already in place — the
            // lifter emits them as Reg reads, so writing them back is
            // an identity), resolve the callee to a supported entry,
            // write x30 = insnPc + 4, push the caller frame, and
            // interpret the callee on the shared env/memory. A
            // conditional call skips everything when cond == 0.
            if (s.cond) {
                uint64_t cv;
                const EvalR ec = evalExpr64(s.cond, env, mem, cv);
                if (ec == EvalR::Fault) { faultAt(faultPc); return false; }
                if (ec == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return false;
                }
                if (cv == 0) return true;
            }
            if (s.args.size() > 8) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            for (size_t ai = 0; ai < s.args.size(); ++ai) {
                uint64_t av;
                const EvalR ea = evalExpr64(s.args[ai], env, mem, av);
                if (ea == EvalR::Fault) { faultAt(faultPc); return false; }
                if (ea == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return false;
                }
                env[kX0 + ai] = av;
            }
            uint64_t tv;
            const EvalR et = evalExpr64(s.callee, env, mem, tv);
            if (et == EvalR::Fault) { faultAt(faultPc); return false; }
            if (et == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            // A64 branch targets are used raw — pc = target, no
            // alignment mask (unlike RV64's jalr & ~1).
            const Addr tgt = tv;
            const auto cit = tab.entryAt.find(tgt);
            if (cit == tab.entryAt.end()) {
                r.outcome = s.callee->kind == Expr::Kind::Imm
                                ? IrOutcome::NavError
                                : IrOutcome::ForeignTarget;
                return false;
            }
            // Link value = insnPc + 4 (A64 instructions are always 4
            // bytes). The arm64 lifter does not stamp stmt insnAddr,
            // so the pc comes from the stmtPc map; a missing entry
            // means the block could not be replayed.
            if (sa == 0) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            const Addr retAddr = sa + 4;
            if (frames.size() >= kMaxCallDepth) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            env[kXR] = retAddr;
            frames.push_back(CallFrame{curFn, cur, idx + 1, retAddr});
            curFn = cit->second;
            fn = tab.fns[curFn];
            blockAt = &tab.blockAt[curFn];
            cur = fn->entry;
            si = 0;
            switchedFn = true;
            return false;  // caller suspended; callee runs next
        }
        if (s.kind == StmtKind::Syscall) {
            // Exclusive/CAS/LSE-atomic markers encode
            // kScArmBase + op*0x10000 + imm16 — single-hart NOPs on
            // the machine (the real load/store stmts already ran).
            // Every other marker is an exception/system/trap: the
            // machine stops the run (-3) with state at the marker.
            const uint32_t op =
                s.syscallNum >= 0x8000
                    ? (s.syscallNum - 0x8000) >> 16
                    : 0;
            const bool atomicMark =
                op == static_cast<uint32_t>(dc::arm64::Op::Exclusive) ||
                op == static_cast<uint32_t>(dc::arm64::Op::Cas) ||
                op == static_cast<uint32_t>(dc::arm64::Op::Atomic);
            if (atomicMark) return true;
            const auto it = env.find(kX0);
            r.retval = it == env.end() ? 0ull : it->second;
            r.outcome = IrOutcome::Syscall;
            return false;
        }
        {
            uint64_t v;
            EvalR er;
            // Assigns into the v-register window evaluate through the
            // wide-value view (mirrors execStmt's evalWide path) and
            // take the producing insn's scalar-FP keep mask.
            if (s.dst >= kVRegLo && s.dst < kVRegHi) {
                er = evalFpVal64<FlatMem64>(s.value, env, mem, v);
                if (er == EvalR::Ok) {
                    const uint8_t keep = keepOf(curFn, cur, idx);
                    if (keep < 128) {
                        const uint64_t m =
                            keep >= 64 ? ~0ull : maskBits(keep);
                        v &= m;
                    }
                }
            } else {
                er = evalExpr64(s.value, env, mem, v);
            }
            if (er == EvalR::Fault) { faultAt(faultPc); return false; }
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            // xzr (id 32) is architecturally hard-wired: the lifter
            // never emits dst == 32, but drop the write anyway to
            // mirror Arm64Emu::setReg.
            if (s.dst != kXZR) env[s.dst] = v;
        }
        return true;
    };

    for (;;) {
        const BasicBlock& b = fn->blocks[static_cast<size_t>(cur)];
        const Terminator& term = b.term;
        bool switchedFn = false;
        for (; si < b.stmts.size(); ++si) {
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            // Instruction-group boundary: the arm64 lifter emits all
            // of an insn's stmts contiguously under one stmtPc. At the
            // first stmt of a group whose insn needs the machine's
            // alignment precheck (Exclusive/Cas/Atomic), run the
            // equivalent check before any of the group's stmts.
            const Addr curPc = stmtPcOf(curFn, cur, si);
            const bool grpStart =
                si == 0 || stmtPcOf(curFn, cur, si - 1) != curPc;
            if (grpStart) {
                const uint8_t am = alignModeOf(curFn, cur, si);
                if (am != 0) {
                    size_t ge = si + 1;
                    while (ge < b.stmts.size() &&
                           stmtPcOf(curFn, cur, ge) == curPc)
                        ++ge;
                    if (!alignPrecheck(b, si, ge, am,
                                       alignWOf(curFn, cur, si),
                                       curPc))
                        return r;
                }
            }
            if (!execOne(b.stmts[si], si, switchedFn)) {
                if (!switchedFn) return r;
                break;   // Call transferred to the callee
            }
        }
        if (switchedFn) continue;  // run the callee's first block
        si = 0;  // every terminator edge enters a new block at stmt 0
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        // IndirectJump target evaluation — A64 order: the terminator
        // runs AFTER every stmt of the block (Arm64Emu::stepExec
        // executes all stmts, then the terminator). For `blr xN` the
        // `x30 = pc + 4` assign already ran; no emitted targetExpr
        // reads id 31, so post-stmt evaluation is exact. A conditional
        // indirect (`if (cond) goto *t`) evaluates the target only
        // when the condition holds — mirroring the machine, which
        // skips targetExpr entirely on a false cond.
        uint64_t indTarget = 0;
        bool indTook = false;
        if (term.kind == TermKind::IndirectJump) {
            bool take = true;
            if (term.cond) {
                uint64_t cv;
                const EvalR er = evalExpr64(term.cond, env, mem, cv);
                if (er == EvalR::Fault) return faultAt(term.insnAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                take = cv != 0;
            }
            if (take) {
                const EvalR et = evalExpr64(term.targetExpr, env, mem,
                                            indTarget);
                if (et == EvalR::Fault) return faultAt(term.insnAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                indTook = true;
            }
        }
        switch (term.kind) {
            case TermKind::Return: {
                // Materialize a folded return value into x0 — env is
                // shared with the caller, so it lands exactly where the
                // machine leaves it.
                if (term.retVal) {
                    uint64_t rv;
                    const EvalR er =
                        evalExpr64(term.retVal, env, mem, rv);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    env[kX0] = rv;
                }
                if (frames.empty()) {
                    const auto it = env.find(kX0);
                    r.retval = it == env.end() ? 0ull : it->second;
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                // Nested return: the machine's `ret` jumps to x30. It
                // must equal the link the Call wrote — a callee that
                // clobbered x30 without restoring sends control
                // somewhere the IR cannot follow.
                const CallFrame fr = frames.back();
                frames.pop_back();
                const auto rit = env.find(kXR);
                const uint64_t lr = rit == env.end() ? 0ull : rit->second;
                if (lr != fr.retAddr) {
                    r.outcome = IrOutcome::ForeignTarget;
                    return r;
                }
                curFn = fr.fn;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fr.block;
                si = fr.stmt;   // resume AFTER the Call stmt
                break;
            }
            case TermKind::Jump: {
                const auto it = blockAt->find(term.target);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::CondJump: {
                uint64_t cv;
                const EvalR er = evalExpr64(term.cond, env, mem, cv);
                if (er == EvalR::Fault) return faultAt(term.insnAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr tgt = cv != 0 ? term.target : term.fallthrough;
                const auto it = blockAt->find(tgt);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::IndirectJump: {
                // pc = target raw — no alignment mask. Out of this
                // function: followable only when it is the entry of
                // another supported function (an indirect tail call).
                const Addr tgtAddr = indTook ? indTarget : term.fallthrough;
                const auto it = blockAt->find(tgtAddr);
                if (it != blockAt->end()) {
                    cur = it->second;
                    break;
                }
                const auto fit = tab.entryAt.find(tgtAddr);
                if (fit != tab.entryAt.end()) {
                    curFn = fit->second;
                    fn = tab.fns[curFn];
                    blockAt = &tab.blockAt[curFn];
                    cur = fn->entry;
                    break;
                }
                r.outcome = IrOutcome::ForeignTarget;
                return r;
            }
            case TermKind::TailCall: {
                // Direct jump to another function (b). The scan-time
                // fixpoint guarantees term.target names a supported
                // entry; missing here is an IR/table inconsistency.
                const auto it = tab.entryAt.find(term.target);
                if (it == tab.entryAt.end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                curFn = it->second;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fn->entry;
                break;
            }
            case TermKind::Fall: {
                if (b.succ.empty()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = b.succ.front();
                break;
            }
            default:
                r.outcome = IrOutcome::NavError;
                return r;
        }
    }
}

// Prime env exactly like Arm64Emu::reset(): all registers read as 0
// (absent map entries), x30 = kArm64HaltPc, sp = stack top, args in
// x0..x7 (ids 1..8). NZCV/scratch slots stay absent (= 0), matching
// reset()'s cleared regs_.
void primeEnv(Env& env, const std::vector<uint64_t>& args, Addr sp) {
    env.clear();
    env[kXR] = kHaltPc;
    env[kSP] = sp;
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        env[kX0 + i] = args[i];
}

// ---------------------------------------------------------------------------
// Machine side.
//
// Arm64Emu is stepped directly (not via run()) so the stop classes stay
// distinct — run() folds -1 (fault) and -2 (budget) into one `faulted`
// flag, which the budget-retry logic needs separated. reset() primes
// regs/pc/steps exactly like run(); memory regions persist across runs
// (same caveat as Emulator::reset — callers use a fresh emu for
// memory-touching cases).
// ---------------------------------------------------------------------------

MachOut runMachineArm64(dc::Arm64Emu& emu, Addr entry,
                        const std::vector<uint64_t>& args,
                        uint64_t budget) {
    emu.reset(entry, args);
    MachOut r;
    for (;;) {
        const int rc = emu.step(budget);
        if (rc == 0) continue;
        r.ok = rc == 1;
        r.faulted = rc == -1;
        r.syscall = rc == -3;
        r.unsupported = rc == -4;
        r.budgetOut = rc == -2;
        r.retval = emu.reg(kX0);
        r.pc = emu.pc();
        r.steps = emu.steps();
        return r;
    }
}

// Compare the IR env against the machine register file. The compared
// set is the architectural scalar state: x0..x30 (ids 1..31), xzr (32 —
// both sides read 0), sp (33), NZCV (0x600..0x603), the kArmTmp/kArmTmp2
// scratch slots (0x1000/0x1001), the v0..v31 low words (0x4000..0x401F —
// scalar FP keeps the high word zero, so the low word is the complete
// compared state), plus any stray env key outside that set.
bool regFileMatch(const Env& env, const dc::Arm64Emu& emu,
                  uint32_t* badId = nullptr, uint64_t* irV = nullptr,
                  uint64_t* emuV = nullptr) {
    auto chk = [&](uint32_t id) -> bool {
        const auto it = env.find(id);
        const uint64_t iv = it == env.end() ? 0ull : it->second;
        const uint64_t ev = emu.reg(id);
        if (iv != ev) {
            if (badId) { *badId = id; *irV = iv; *emuV = ev; }
            return false;
        }
        return true;
    };
    auto inFixed = [](uint32_t id) {
        return (id >= 1 && id <= 33) ||
               (id >= kFlagBase && id < kFlagBase + 4) ||
               (id >= kVRegLo && id < kVRegHi) ||
               id == kArmTmp || id == kArmTmp2;
    };
    for (uint32_t id = 1; id <= 33; ++id)
        if (!chk(id)) return false;
    for (uint32_t id = kFlagBase; id < kFlagBase + 4; ++id)
        if (!chk(id)) return false;
    for (uint32_t id = kVRegLo; id < kVRegHi; ++id)
        if (!chk(id)) return false;
    if (!chk(kArmTmp) || !chk(kArmTmp2)) return false;
    for (const auto& kv : env) {
        if (!inFixed(kv.first) && !chk(kv.first)) return false;
    }
    return true;
}

// Human-readable register name for mismatch dumps.
const char* regName(uint32_t id, char* buf, size_t n) {
    if (id >= 1 && id <= 30) {
        std::snprintf(buf, n, "x%u", id - 1);
    } else if (id == 31) {
        std::snprintf(buf, n, "x30/lr");
    } else if (id == 32) {
        std::snprintf(buf, n, "xzr");
    } else if (id == 33) {
        std::snprintf(buf, n, "sp");
    } else if (id >= kFlagBase && id < kFlagBase + 4) {
        static const char* kFlagNames[] = {"N", "Z", "C", "V"};
        std::snprintf(buf, n, "nzcv.%s",
                      kFlagNames[id - kFlagBase]);
    } else if (id == kArmTmp) {
        std::snprintf(buf, n, "tmp");
    } else if (id == kArmTmp2) {
        std::snprintf(buf, n, "tmp2");
    } else if (id >= kVRegLo && id < kVRegHi) {
        std::snprintf(buf, n, "v%u", id - kVRegLo);
    } else {
        std::snprintf(buf, n, "r%u", id);
    }
    return buf;
}

// Dump every differing register between env and emu (bounded output).
void dumpRegDiffs(const Env& env, const dc::Arm64Emu& emu,
                  int maxLines) {
    int shown = 0;
    auto dump = [&](uint32_t id) {
        if (shown >= maxLines) return;
        const auto it = env.find(id);
        const uint64_t iv = it == env.end() ? 0ull : it->second;
        const uint64_t ev = emu.reg(id);
        if (iv == ev) return;
        char nb[32];
        std::fprintf(stderr, "    %-8s ir=0x%016llx emu=0x%016llx\n",
                     regName(id, nb, sizeof(nb)),
                     static_cast<unsigned long long>(iv),
                     static_cast<unsigned long long>(ev));
        ++shown;
    };
    for (uint32_t id = 1; id <= 33; ++id) dump(id);
    for (uint32_t id = kFlagBase; id < kFlagBase + 4; ++id) dump(id);
    for (uint32_t id = kVRegLo; id < kVRegHi; ++id) dump(id);
    dump(kArmTmp);
    dump(kArmTmp2);
    for (const auto& kv : env)
        if (!((kv.first >= 1 && kv.first <= 33) ||
              (kv.first >= kFlagBase && kv.first < kFlagBase + 4) ||
              (kv.first >= kVRegLo && kv.first < kVRegHi) ||
              kv.first == kArmTmp || kv.first == kArmTmp2))
            dump(kv.first);
}

// ---------------------------------------------------------------------------
// Driver config — plugs this port into the shared dtd64 driver.
// ---------------------------------------------------------------------------

struct Arm64Cfg {
    using Emu = dc::Arm64Emu;
    using Mem = FlatMem64;
    using Tab = IrFuncTab;

    static constexpr const char* kTag = "ir_difftest_arm64";
    static constexpr const char* kArchName = "AArch64";
    static constexpr ArchId kArch = ArchId::AARCH64;
    static constexpr uint32_t kSeed = 0x1DEAF001;
    static constexpr Addr kStackPad = 16;   // AAPCS64 16-byte alignment
    static constexpr Addr kSpAdj = 0;
    static constexpr int kNArgs = 8;
    static constexpr uint64_t kEmuBudget = 4000000;
    static constexpr uint64_t kIrBudget = 4000000;
    static constexpr uint64_t kEmuBudgetRetry = 16000000;
    static constexpr const char* kTraceArg = "x0";
    static constexpr const char* kRetWhy = "x0 mismatch";
    static constexpr const char* kMOTag = "x0";
    static constexpr const char* kNoMemWarn =
        "no memory template; load/store functions will be skipped";

    static void ensureBackend() {
        // Pull in the AArch64 backend: its TU carries the static
        // registerArchBackend(AARCH64) object that backendFor()
        // consults in buildFunction (same pattern as imagepipe.cpp's
        // explicit call).
        (void)dc::arm64Backend();
    }

    static const char* scan(const Function& fn, bool& usesMemory,
                            std::vector<Addr>* tailTargets,
                            bool* hasIndirect,
                            std::vector<Addr>* callTargets,
                            bool* hasDynCall) {
        return dtd64::scanSupportedImpl<Arm64Scan>(
            fn, usesMemory, tailTargets, hasIndirect, callTargets,
            hasDynCall);
    }

    static IrResult evalIr(const Tab& tab, int fi, Env& env,
                           uint64_t budget, Mem* mem) {
        return runIr(tab, fi, env, budget, mem);
    }

    static MachOut runMachine(Emu& emu, Addr entry,
                              const std::vector<uint64_t>& args,
                              uint64_t budget) {
        return runMachineArm64(emu, entry, args, budget);
    }

    static void primeEnvCase(Env& env, const std::vector<uint64_t>& args,
                             Addr sp, Mem*) {
        primeEnv(env, args, sp);
    }

    static void makeArgs(int i, bool bounded, std::mt19937& rng,
                         std::vector<uint64_t>& args) {
        dtd64::genArgsBasic(i, bounded, rng, args);
    }

    static bool regsMatch(const Env& env, const Emu& emu) {
        return regFileMatch(env, emu);
    }

    static void dumpDiffs(const Env& env, const Emu& emu) {
        dumpRegDiffs(env, emu, 24);
    }

    static void computeMemNeed(std::vector<dtd64::LiftedFn>& lifted,
                               const std::vector<char>& supported,
                               const std::unordered_map<Addr, int>&
                                   liftIndex) {
        dtd64::memNeedFixpointImpl(lifted, supported, liftIndex);
    }

    static bool tabAddPre(dtd64::LiftedFn&, Tab&, const Mem*) {
        return true;
    }

    static void tabAddPost(dtd64::LiftedFn& lf, Tab& tab,
                           const dc::ImageProgramView& view) {
        tab.stmtPc.emplace_back();
        tab.stmtAlignMode.emplace_back();
        tab.stmtAlignW.emplace_back();
        tab.stmtKeep.emplace_back();
        buildStmtPc(view, lf.fn, tab.stmtPc.back(),
                    &tab.stmtAlignMode.back(), &tab.stmtAlignW.back(),
                    &tab.stmtKeep.back());
    }

    static const char* phase4Skip(const dtd64::LiftedFn& lf,
                                  bool memTemplOk, int) {
        return lf.memNeed && !memTemplOk ? "no memory template" : nullptr;
    }

    static const Mem* caseMemTempl(const dtd64::LiftedFn& lf,
                                   bool memTemplOk, const Mem& t) {
        return memTemplOk && lf.memNeed ? &t : nullptr;
    }
};

}  // namespace

int main(int argc, char** argv) {
    return dtd64::difftestMainImpl<Arm64Cfg>(argc, argv);
}
