// AArch64 (A64) IR-v2 lifter (dc_arm backend, Phase A).
//
// Coverage mirrors arm64_decode.cpp: every decoded Op is lifted; decode
// rejects FP/SIMD and unallocated encodings before they reach here.
//
// Modeling notes:
//   * All GPR values are 64-bit Expr nodes. W-form (is64=false) results
//     are zero-extended low-32 (`res32`); W-form operands are read as
//     zext32(reg) so stray high bits never leak. Register field 31 is
//     XZR in data contexts (reads -> Imm 0, writes dropped) and SP in
//     base contexts.
//   * NZCV are pseudo-registers kFlagN/Z/C/V (0x600..0x603) holding 0/1.
//     Flag-setting ops (adds/subs/ands/logical-N, ccmp/ccmn, adcs/sbcs)
//     assign all four. N/Z are exact; C/V are computed from the operand
//     sign/zero bits (carry via unsigned-compare identities). For
//     adc/sbc the carry-in participates in the result and the C flag
//     (exact carry-chain), but V ignores the carry-in — documented
//     approximation, matching the IR's 2-operand FlagOp limits.
//   * Conditional ops (b.cond/csel/ccmp/cbnz/tbz...) evaluate the
//     condition code against the NZCV pseudo-registers.
//   * Branches: b -> Jump, bl -> Call (args = x0..x7 per AAPCS64),
//     br/blr/ret -> IndirectJump/Call/Return. cbz/cbnz/tbz/tbnz and
//     b.cond -> CondJump.
//   * Loads/stores cover every decoded AddrMode/PairMode including
//     writeback (post/pre-index update the base register). prfm and the
//     nop hint produce no statements.
//   * Linux svc #0 uses the modeled syscall boundary (x8 nr, x0..x5
//     args, x0 result). Other exception/privileged-system instructions
//     (hvc/smc/brk/hlt/dcps/barriers/daif/eret/drps, unknown msr/mrs)
//     become opaque Syscall markers (kScArmBase plus the stable public
//     op/payload encoding in dc/ir.hpp) so they are never silently
//     deleted; unknown mrs additionally defines
//     Rd as Opaque. User-visible system registers with program-visible
//     dataflow (TPIDR/TPIDR2/FPCR/FPSR/cache-or-feature ids/GCSPR) use
//     the volatile CSR-state channel instead. The HINT space is silent:
//     PAC/BTI/chkfeat affect runtime hardening only, not algorithmic
//     dataflow.
//   * Bit-reverse/byte-reverse/clz/cls/register-ror have no IR node;
//     they emit kIntrinsicA64 with a packed (subop,width) selector.
//
// Known IR limitation (inherited, documented in rv64_lift.cpp): Imm
// constants are int64; 64-bit masks with bit63 set print/behave as
// negative — the bit pattern is preserved.

#include "arm64_common.hpp"
#include "dc/arm64_simd_tables.hpp"

#include "dc/arch.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace dc {
namespace arm64 {
namespace {

// Intrinsic selector sub-ops (packed as subop<<8 | width-in-bits/32? —
// see emit: selector = subop * 2 + (is64 ? 1 : 0)).
enum IntrSel : uint32_t {
    kSelRbit = 0, kSelRev16 = 1, kSelRev32 = 2, kSelRev = 3,
    kSelClz = 4, kSelCls = 5, kSelRor = 6,
    kSelA64Fabs = 7,   // scalar fabs (no FP bit-op in IR)
    // 8..18 = frint family (sub = 8 + variant 0..10)
    kSelA64Frint = 8,
    kSelA64Jcvtzs = 19,  // fjcvtzs w <- d
};

uint32_t sel(uint32_t sub, bool is64) { return (sub << 1) | (is64 ? 1u : 0u); }

// ---- AdvSIMD vector model -------------------------------------------------
// v registers (0x4000+n) hold 128-bit bit-pattern values built from
// Extract/Concat lanes (x86 SIMD model). Q (in.is64) selects 128 vs 64
// bits; only the low (Q?128:64) bits are meaningful. Lane 0 is the least
// significant element. Ops with no lane-wise IR expression emit a
// kIntrinsicA64 call whose trailing Imm is vecSel(sub, esizeCode, Q, extra).

ExprPtr vreg(uint32_t n) { return Expr::makeReg(0x4000u + n); }
ExprPtr immE(int64_t v) { return Expr::makeImm(v); }
// Element i (0 = least significant) of a vector value, `eb` bits wide.
ExprPtr vLane(const ExprPtr& v, int i, int eb) {
    return Expr::makeExtract(v, i * eb, eb);
}
// eb-bit zero lane.
ExprPtr vZero(int eb) {
    return Expr::makeZeroExt(Expr::makeImm(0), static_cast<uint32_t>(eb));
}
// Best-effort width of a uniform lane expression. This mirrors the
// natural-width reasoning needed by vector evaluation without treating
// legacy Imm/Reg/Bin `bits` metadata as authoritative. Integer binops
// inherit a known operand width: lane constants are often immediate nodes
// because width-carrying wrappers intentionally constant-fold.
unsigned vLaneExprWidth(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 24) return 0;
    switch (e->kind) {
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return e->bits;
        case Expr::Kind::Load:
            return e->width ? e->width * 8 : 0;
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return e->width ? e->width * 8 : 0;
        case Expr::Kind::Select: {
            const unsigned a = vLaneExprWidth(e->rhs, depth + 1);
            const unsigned b = vLaneExprWidth(e->selElse, depth + 1);
            if (a == 0) return b;
            if (b == 0) return a;
            return std::max(a, b);
        }
        case Expr::Kind::Bin: {
            if (isFpBinOp(e->binOp)) return fpBinWidth(e->binOp) * 8;
            const unsigned a = vLaneExprWidth(e->lhs, depth + 1);
            if (e->binOp == BinOp::Shl || e->binOp == BinOp::Shr ||
                e->binOp == BinOp::Sar)
                return a;
            const unsigned b = vLaneExprWidth(e->rhs, depth + 1);
            if (a == 0) return b;
            if (b == 0) return a;
            return std::max(a, b);
        }
        case Expr::Kind::Un:
            switch (e->unOp) {
                case UnOp::FCvtSH: case UnOp::FCvtSB:
                case UnOp::FCvtSD: case UnOp::FCvtSW:
                case UnOp::FCvtSWU: case UnOp::FCvtWS:
                case UnOp::FCvtWUS: case UnOp::FCvtTO:
                case UnOp::FSqrtS: case UnOp::FClassS:
                case UnOp::FClassD: case UnOp::FMvXW:
                case UnOp::FMvWX:
                    return 32;
                case UnOp::FCvtHS: case UnOp::FCvtBS:
                    return 16;
                case UnOp::FCvtDS: case UnOp::FCvtDW:
                case UnOp::FCvtDWU: case UnOp::FCvtWD:
                case UnOp::FCvtWUD: case UnOp::FSqrtD:
                    return 64;
                default:
                    return vLaneExprWidth(e->lhs, depth + 1);
            }
        case Expr::Kind::Concat:
            return (e->concatHiBits != 0 && e->concatLoBits != 0)
                       ? static_cast<unsigned>(e->concatHiBits) +
                             static_cast<unsigned>(e->concatLoBits)
                       : 0;
        default:
            return 0;
    }
}

// Join per-lane exprs (element 0 first) into one vector value. Lane widths
// are semantic Concat layout: the high operand of every nested Concat is
// the accumulated upper subvector, so its width grows by one lane at each
// step. Width-carrying immediate wrappers intentionally fold away in the
// IR factories, making these explicit widths necessary for constant lanes.
ExprPtr vJoin(std::vector<ExprPtr> lanes, int laneBits = 0) {
    if (laneBits == 0 && !lanes.empty()) {
        const unsigned w = vLaneExprWidth(lanes.front());
        bool uniform = w != 0;
        for (const auto& lane : lanes)
            uniform = uniform && vLaneExprWidth(lane) == w;
        if (uniform) laneBits = static_cast<int>(w);
    }
    ExprPtr acc;
    uint32_t accBits = 0;
    for (size_t i = lanes.size(); i-- > 0;) {
        if (!acc) {
            acc = std::move(lanes[i]);
            accBits = static_cast<uint32_t>(laneBits);
        } else if (laneBits != 0 && accBits != 0 &&
                   accBits + static_cast<uint32_t>(laneBits) <= 0xffff) {
            acc = Expr::makeConcat(std::move(acc), std::move(lanes[i]),
                                   accBits,
                                   static_cast<uint32_t>(laneBits));
            accBits += static_cast<uint32_t>(laneBits);
        } else {
            acc = Expr::makeConcat(std::move(acc), std::move(lanes[i]));
            accBits = 0;
        }
    }
    return acc ? acc : immE(0);
}
// all-ones mask of `eb` bits (for compare/select lanes).
ExprPtr vOnes(int eb) {
    // Exact-value lane constant as a bare Imm: the makeZeroExt constant
    // fold masks Imm operands to their legacy 32-bit tag, so the zext form
    // can neither carry the lane width nor even represent all-ones values
    // above 32 bits. Lane width is carried structurally by the explicit
    // vJoin laneBits metadata at every construction site instead.
    if (eb >= 64) return immE(-1ll);
    return immE(static_cast<int64_t>((1ull << eb) - 1));
}
// `eb`-bit constant (zero-extended so lane ops keep lane width).
ExprPtr vImm(uint64_t v, int eb) {
    if (eb >= 64) return immE(static_cast<int64_t>(v));
    return Expr::makeZeroExt(immE(static_cast<int64_t>(v)),
                             static_cast<uint32_t>(eb));
}
// Signed/unsigned lane compare -> 0/1, then select mask.
ExprPtr vCmpLane(BinOp cop, const ExprPtr& a, const ExprPtr& b, int eb,
                 bool wantMask) {
    ExprPtr c = Expr::makeBin(cop, a, b);
    if (!wantMask) return c;
    return Expr::makeSelect(std::move(c), vOnes(eb), vZero(eb));
}
// Broadcast lane `idx` of `v` (eb bits) across `n` lanes.
ExprPtr vDup(const ExprPtr& v, int idx, int eb, int n) {
    ExprPtr lane = vLane(v, idx, eb);
    std::vector<ExprPtr> ls;
    for (int i = 0; i < n; ++i) ls.push_back(Expr::makeExtract(lane, 0, eb));
    return vJoin(std::move(ls), eb);
}

// Emit one vector intrinsic: args = source regs/values followed by the
// packed vecSel() selector. Used for every op without a lane-wise IR form.
void vIntr(LiftedInsn& out, uint32_t rd, std::vector<ExprPtr> args,
           uint32_t sub, uint32_t eszCode, bool Q, uint32_t extra = 0) {
    args.push_back(immE(vecSel(sub, eszCode, Q, extra)));
    out.stmts.push_back(
        Stmt::makeAssign(0x4000u + rd, Expr::makeIntrinsic(kIntrinsicA64,
                                                         std::move(args))));
}

// ---- AdvSIMD structure load/store -----------------------------------------
// Lane-wise modeling: elements are `eszBits`-wide lanes; a register holds
// vecLanes(Q,esz) of them (64-bit container when Q=0). Multi-register
// forms touch registers (rd+i) mod 32, matching the architecture.
//   aux bit0 = interleaved, bit1 = single structure, bit2 = broadcast,
//   bit3 = post-index immediate; mode = UImm or PostIndex.
void liftVecLdst(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t esz = in.size;
    const int eszBits = 8 << esz;
    const int eb = eszBits / 8;                 // element bytes
    const uint32_t nreg = in.opc;
    const bool inter = (in.aux & 1) != 0;
    const bool single = (in.aux & 2) != 0;
    const bool bcast = (in.aux & 4) != 0;
    const bool postImm = (in.aux & 8) != 0;
    const bool wb =
        (in.mode == static_cast<uint8_t>(AddrMode::PostIndex));
    const int lanes = vecLanes(Q, esz);
    const int vecBytes = Q ? 16 : 8;

    const ExprPtr addrE = Expr::makeReg(in.rn == 31 ? 33u : in.rn + 1u);
    const auto addrAt = [&](int64_t off) -> ExprPtr {
        if (off == 0) return addrE;
        return Expr::makeBin(BinOp::Add, addrE, immE(off));
    };
    const auto vregAt = [&](uint32_t i) {
        return Expr::makeReg(0x4000u + ((in.rd + i) & 31));
    };
    // Load `bytes` (8 or 16) little-endian into a vector value.
    const auto loadVec = [&](const ExprPtr& a, int bytes) -> ExprPtr {
        if (bytes == 8) return Expr::makeLoad(a, 8, false, 0);
        ExprPtr lo = Expr::makeLoad(a, 8, false, 0);
        ExprPtr hi = Expr::makeLoad(
            Expr::makeBin(BinOp::Add, a, immE(8)), 8, false, 0);
        return Expr::makeConcat(std::move(hi), std::move(lo));
    };
    const auto storeVec = [&](const ExprPtr& a, const ExprPtr& v,
                              int bytes) {
        out.stmts.push_back(Stmt::makeStore(
            a, Expr::makeExtract(v, 0, 64), 8, 0));
        if (bytes == 16) {
            out.stmts.push_back(Stmt::makeStore(
                Expr::makeBin(BinOp::Add, a, immE(8)),
                Expr::makeExtract(v, 64, 64), 8, 0));
        }
    };

    if (in.isLoad) {
        if (bcast) {
            // Each register = one esize element broadcast to all lanes.
            for (uint32_t i = 0; i < nreg; ++i) {
                ExprPtr e = Expr::makeLoad(addrAt(i * eb), eb, false, 0);
                std::vector<ExprPtr> ls;
                for (int j = 0; j < lanes; ++j) ls.push_back(e);
                out.stmts.push_back(Stmt::makeAssign(
                    0x4000u + ((in.rd + i) & 31), vJoin(std::move(ls))));
            }
        } else if (single) {
            // Lane `imm2` of each register gets one element; ALL other
            // bits of the full 128-bit register are preserved — for Q=0
            // the upper 64 bits survive too (verified vs Unicorn).
            const int lane = static_cast<int>(in.imm2);
            const int total = 128;
            for (uint32_t i = 0; i < nreg; ++i) {
                ExprPtr e = Expr::makeLoad(addrAt(i * eb), eb, false, 0);
                const ExprPtr old = vregAt(i);
                ExprPtr res = std::move(e);   // eszBits wide
                const int hiBit = (lane + 1) * eszBits;
                if (hiBit < total) {
                    ExprPtr hi = Expr::makeExtract(
                        old, hiBit, total - hiBit);
                    res = Expr::makeConcat(std::move(hi), std::move(res));
                }
                if (lane > 0) {
                    ExprPtr lo = Expr::makeExtract(old, 0, lane * eszBits);
                    res = Expr::makeConcat(std::move(res), std::move(lo));
                }
                out.stmts.push_back(Stmt::makeAssign(
                    0x4000u + ((in.rd + i) & 31), std::move(res)));
            }
        } else if (inter) {
            // Interleaved: register i lane j <- element (j*nreg + i).
            for (uint32_t i = 0; i < nreg; ++i) {
                std::vector<ExprPtr> ls;
                for (int j = 0; j < lanes; ++j) {
                    ls.push_back(Expr::makeLoad(
                        addrAt(static_cast<int64_t>(j * nreg + i) * eb),
                        eb, false, 0));
                }
                out.stmts.push_back(Stmt::makeAssign(
                    0x4000u + ((in.rd + i) & 31), vJoin(std::move(ls))));
            }
        } else {
            // Contiguous: each register is a vecBytes block.
            for (uint32_t i = 0; i < nreg; ++i) {
                out.stmts.push_back(Stmt::makeAssign(
                    0x4000u + ((in.rd + i) & 31),
                    loadVec(addrAt(i * vecBytes), vecBytes)));
            }
        }
    } else {
        if (single) {
            const int lane = static_cast<int>(in.imm2);
            for (uint32_t i = 0; i < nreg; ++i) {
                out.stmts.push_back(Stmt::makeStore(
                    addrAt(i * eb), vLane(vregAt(i), lane, eszBits), eb, 0));
            }
        } else if (inter) {
            for (uint32_t i = 0; i < nreg; ++i) {
                for (int j = 0; j < lanes; ++j) {
                    out.stmts.push_back(Stmt::makeStore(
                        addrAt(static_cast<int64_t>(j * nreg + i) * eb),
                        vLane(vregAt(i), j, eszBits), eb, 0));
                }
            }
        } else {
            for (uint32_t i = 0; i < nreg; ++i)
                storeVec(addrAt(i * vecBytes), vregAt(i), vecBytes);
        }
    }

    // Post-index writeback: base += imm (byte count) or Xm.
    if (wb) {
        ExprPtr delta = postImm ? immE(in.imm)
                                : Expr::makeReg(in.rm + 1u);
        out.stmts.push_back(Stmt::makeAssign(
            in.rn == 31 ? 33u : in.rn + 1u,
            Expr::makeBin(BinOp::Add, addrE, std::move(delta))));
    }
}

// Lane-wise three-same: returns true if handled without intrinsic.
bool vecThreeSameLane(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t sz = in.size;
    const uint32_t opc = in.opc;
    const char* mn = kVecTSName[U][sz][opc];
    if (!mn || !*mn) return false;
    const int esz = 8 << sz;                    // element bits
    const int lanes = vecLanes(Q, sz);
    const ExprPtr va = vreg(in.rn), vb = vreg(in.rm);
    auto lanesOf = [&](const ExprPtr& v) {
        std::vector<ExprPtr> r;
        for (int i = 0; i < lanes; ++i) r.push_back(vLane(v, i, esz));
        return r;
    };
    std::vector<ExprPtr> la = lanesOf(va), lb = lanesOf(vb), lr;
    BinOp bop = BinOp::Add;
    // Compare predicate chosen directly at classify time (was a copU code +
    // switch: MSVC /O2 lowered that switch to an unchecked jump table whose
    // index was loaded with a QWORD stack load — the slot's upper dword was
    // never written on the dword-store paths and picked up stale stack data
    // from prior liftInsn frames, producing a wild jump-table index).
    bool isCmp = false; BinOp cop = BinOp::Eq; bool isCmtst = false;
    bool logical = false; int lOp = 0;          // 0 and 1 orr 2 eor 3 bic-ish
    bool fp = false; bool isD = false;
    bool isMinMax = false; bool wantMax = false; bool wantS = true;
    bool isMul = false, isMla = false, isMls = false;
    bool isSat = false, satAdd = true, satSgn = true;  // sq*/uq* add/sub
    bool isPairwise = false;                            // addp
    // classify
    std::string m(mn);
    if (m == "sqadd" || m == "uqadd" || m == "sqsub" || m == "uqsub") {
        isSat = true;
        satAdd = (m == "sqadd" || m == "uqadd");
        satSgn = (m == "sqadd" || m == "sqsub");
    } else if (m == "addp") {
        isPairwise = true;
    } else if (m == "add" || m == "sub" || m == "and" || m == "orr" ||
               m == "eor" || m == "bic" || m == "orn") {
        if (m == "add") bop = BinOp::Add;
        else if (m == "sub") bop = BinOp::Sub;
        else { logical = true;
               lOp = m == "and" ? 0 : m == "orr" ? 1 : m == "eor" ? 2 :
                    m == "bic" ? 3 : 4; }   // 4 = orn
    } else if (m == "mul") { isMul = true; }
    else if (m == "mla") { isMla = true; } else if (m == "mls") { isMls = true; }
    else if (m == "cmgt" || m == "cmge" || m == "cmhi" || m == "cmhs" ||
             m == "cmeq" || m == "cmtst") {
        isCmp = true;
        if (m == "cmgt") cop = BinOp::Gt;
        else if (m == "cmge") cop = BinOp::Ge;
        else if (m == "cmhi") cop = BinOp::GtU;
        else if (m == "cmhs") cop = BinOp::GeU;
        else if (m == "cmeq") cop = BinOp::Eq;
        else { cop = BinOp::Ne; isCmtst = true; }  // cmtst ~ ne-of-and
        wantS = (U == 0);   // U=0 signed cmps, U=1 unsigned (approx)
    }
    else if (m == "smax" || m == "smin" || m == "umax" || m == "umin") {
        isMinMax = true; wantMax = (m == "smax" || m == "umax");
        wantS = (m == "smax" || m == "smin");
    }
    else if (m == "fadd" || m == "fsub" || m == "fmul" || m == "fdiv" ||
             m == "fmax" || m == "fmin" || m == "fmaxnm" || m == "fminnm") {
        fp = true; isD = (sz & 1) != 0;
        if (!(Q || !isD)) return false;         // .1d invalid
        if (isD && !Q) return false;
    }
    else if (m == "fmla" || m == "fmls") { fp = true; isD = (sz & 1) != 0;
        if (isD && !Q) return false; }
    else return false;                          // -> intrinsic fallback

    // Logical three-same ops are byte-wise regardless of the size field.
    if (logical) {
        const int beb = 8;
        const int bl = Q ? 16 : 8;
        auto blanes = [&](const ExprPtr& v) {
            std::vector<ExprPtr> r;
            for (int i = 0; i < bl; ++i) r.push_back(vLane(v, i, beb));
            return r;
        };
        la = blanes(va); lb = blanes(vb);
        for (int i = 0; i < bl; ++i) {
            ExprPtr a = la[i], b = lb[i], r;
            if (lOp == 3 || lOp == 4) {
                ExprPtr nb = Expr::makeUn(UnOp::BitNot, std::move(b));
                r = Expr::makeBin(lOp == 3 ? BinOp::And : BinOp::Or, a,
                                  std::move(nb));
            } else {
                r = Expr::makeBin(lOp == 0 ? BinOp::And : lOp == 1 ? BinOp::Or
                         : BinOp::Xor, a, b);
            }
            lr.push_back(std::move(r));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr), beb)));
        return true;
    }

    if (fp) {
        const int fes = isD ? 64 : 32;
        const int fl = (Q ? 128 : 64) / fes;
        auto flanes = [&](const ExprPtr& v) {
            std::vector<ExprPtr> r;
            for (int i = 0; i < fl; ++i) r.push_back(vLane(v, i, fes));
            return r;
        };
        std::vector<ExprPtr> x = flanes(va), y = flanes(vb), z;
        BinOp fb = BinOp::FAddD;
        if (m == "fadd") fb = isD ? BinOp::FAddD : BinOp::FAddS;
        else if (m == "fsub") fb = isD ? BinOp::FSubD : BinOp::FSubS;
        else if (m == "fmul") fb = isD ? BinOp::FMulD : BinOp::FMulS;
        else if (m == "fdiv") fb = isD ? BinOp::FDivD : BinOp::FDivS;
        else if (m == "fmax") fb = isD ? BinOp::FMaxD : BinOp::FMaxS;
        else if (m == "fmin") fb = isD ? BinOp::FMinD : BinOp::FMinS;
        else if (m == "fmaxnm" || m == "fminnm") fb = isD ? BinOp::FMaxD : BinOp::FMaxS; // approx
        if (m == "fmla" || m == "fmls") {
            // fmla/fmls accumulate into the destination vd (read old vd).
            const ExprPtr vd = vreg(in.rd);
            std::vector<ExprPtr> acc;
            for (int i = 0; i < fl; ++i) acc.push_back(vLane(vd, i, fes));
            for (int i = 0; i < fl; ++i) {
                ExprPtr p = Expr::makeBin(isD ? BinOp::FMulD : BinOp::FMulS,
                                          x[i], y[i]);
                z.push_back(m == "fmla"
                    ? Expr::makeBin(isD ? BinOp::FAddD : BinOp::FAddS, acc[i], p)
                    : Expr::makeBin(isD ? BinOp::FSubD : BinOp::FSubS, acc[i], p));
            }
        } else {
            for (int i = 0; i < fl; ++i)
                z.push_back(Expr::makeBin(fb, x[i], y[i]));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(z), fes)));
        return true;
    }

    if (isPairwise) {
        // addp: dst = pairwise sums of Vn (low half) then Vm (high half).
        const int half = lanes / 2;
        std::vector<ExprPtr> pr;
        for (int i = 0; i < lanes; ++i) {
            const bool hi = (i >= half);
            const int base = hi ? 2 * (i - half) : 2 * i;
            const ExprPtr& src = hi ? vb : va;
            pr.push_back(Expr::makeBin(
                BinOp::Add, vLane(src, base, esz),
                vLane(src, base + 1, esz)));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(pr), esz)));
        return true;
    }

    for (int i = 0; i < lanes; ++i) {
        ExprPtr a = la[i], b = lb[i], r;
        if (logical) {
            if (lOp == 3 || lOp == 4) {           // bic / orn: ~b
                ExprPtr nb = Expr::makeUn(UnOp::BitNot, std::move(b));
                r = Expr::makeBin(lOp == 3 ? BinOp::And : BinOp::Or,
                                  a, std::move(nb));
            } else {
                r = Expr::makeBin(lOp == 0 ? BinOp::And : lOp == 1 ? BinOp::Or
                         : BinOp::Xor, a, b);
            }
        } else if (isCmp) {
            if (isCmtst) {
                ExprPtr t = Expr::makeBin(BinOp::And, a, b);
                r = Expr::makeSelect(Expr::makeBin(BinOp::Ne, t, vZero(esz)),
                                     vOnes(esz), vZero(esz));
            } else {
                r = vCmpLane(cop, a, b, esz, true);
            }
        } else if (isMinMax) {
            // smax/smin/umax/umin: Select(a CMP b, a, b).
            BinOp c = wantMax ? (wantS ? BinOp::Gt : BinOp::GtU)
                              : (wantS ? BinOp::Lt : BinOp::LtU);
            ExprPtr cond = Expr::makeBin(c, a, b);
            r = Expr::makeSelect(cond, a, b);
        } else if (isMul) {
            r = Expr::makeBin(BinOp::Mul, a, b);
        } else if (isSat) {
            // sqadd/uqadd/sqsub/uqsub: wrapped lane op selected against the
            // saturation bound by the carry/overflow flag of the same op.
            ExprPtr sum = Expr::makeBin(satAdd ? BinOp::Add : BinOp::Sub,
                                        a, b);
            const uint64_t laneMask =
                (esz >= 64) ? ~0ull : ((1ull << esz) - 1);
            if (satSgn) {
                ExprPtr ovf = Expr::makeFlag(
                    satAdd ? FlagOp::OverflowAdd : FlagOp::OverflowSub,
                    a, b);
                // On overflow the result is MIN/MAX by the sign of `a`
                // (overflow requires operands of like sign for add, and
                // the differing-sign case for sub).
                ExprPtr neg = Expr::makeBin(BinOp::Lt, a, vZero(esz));
                const uint64_t sMin = uint64_t{1} << (esz - 1);
                ExprPtr sat = Expr::makeSelect(
                    std::move(neg), vImm(sMin, esz),
                    vImm(sMin - 1, esz));
                r = Expr::makeSelect(std::move(ovf), std::move(sat),
                                     std::move(sum));
            } else {
                ExprPtr cf = Expr::makeFlag(
                    satAdd ? FlagOp::CarryAdd : FlagOp::CarrySub, a, b);
                // Unsigned add saturates UP to all-ones on carry-out;
                // unsigned sub saturates DOWN to zero on borrow.
                ExprPtr sat = satAdd ? vImm(laneMask, esz) : vImm(0, esz);
                r = Expr::makeSelect(std::move(cf), std::move(sat),
                                     std::move(sum));
            }
        } else if (isMla || isMls) {
            // mla/mls accumulate into vd (read old vd lane).
            ExprPtr acc = vLane(vreg(in.rd), i, esz);
            ExprPtr p = Expr::makeBin(BinOp::Mul, a, b);
            r = isMla ? Expr::makeBin(BinOp::Add, acc, p)
                      : Expr::makeBin(BinOp::Sub, acc, p);
        } else {
            r = Expr::makeBin(bop, a, b);
        }
        lr.push_back(std::move(r));
    }
    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                         vJoin(std::move(lr), esz)));
    return true;
}

// ---- Lane-wise '01111' group lifts ----------------------------------------
// VecModImm: movi/mvni/orr/bic/fmov/movi-d all compute a per-lane constant,
// so they lower to splat (or old-dst OP constant) with no intrinsic.
bool vecModImmLane(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t cmode = in.opc;
    const bool msl = (in.aux & 2) != 0;
    const uint64_t byte = static_cast<uint64_t>(in.imm) & 0xff;
    const uint32_t esz = in.size;               // 0=b 1=h 2=s 3=d/2d
    const int eb = 8 << esz;

    // Per-lane constant C (eb bits).
    uint64_t C = 0;
    if (cmode == 15) {
        // fmov: VFPExpandImm-style expansion to fp16/fp32/fp64 bits.
        const uint32_t b = static_cast<uint32_t>(byte & 0xff);
        const uint32_t sign = (b >> 7) & 1;
        const uint32_t e = (b >> 4) & 7;
        const uint32_t f = b & 15;
        const uint32_t em1 = (e + 4) & 7;        // exp - (bias-3)
        if (esz == 1)      // fp16: bias 15, 10-bit frac
            C = (uint64_t(sign) << 15) |
                (uint64_t(12 + em1) << 10) | (uint64_t(f) << 6);
        else if (esz == 2) // fp32
            C = (uint64_t(sign) << 31) |
                (uint64_t(124 + em1) << 23) | (uint64_t(f) << 19);
        else               // fp64: bias 1023, 52-bit frac
            C = (uint64_t(sign) << 63) |
                (uint64_t(1020 + em1) << 52) | (uint64_t(f) << 48);
    } else if (U && cmode == 14) {
        // movi d / movi .2d: bit j of the byte -> byte j of the lane = 0xff.
        for (uint32_t j = 0; j < 8; ++j)
            if ((byte >> j) & 1) C |= 0xffull << (8 * j);
    } else {
        const uint64_t sh = static_cast<uint64_t>(in.imm2);
        if (msl) {
            // (byte << s) | low-s-ones, s = 8 or 16.
            C = (byte << sh) | ((1ull << sh) - 1);
        } else {
            C = byte << sh;
        }
        C &= (eb >= 64) ? ~0ull : ((1ull << eb) - 1);
    }

    // Mnemonic class (same rules as vecDisasm).
    std::string mn;
    if (cmode == 15) mn = "fmov";
    else if (cmode == 14) mn = "movi";
    else if (cmode >= 12) mn = U ? "mvni" : "movi";
    else if (cmode & 1) mn = U ? "bic" : "orr";
    else mn = U ? "mvni" : "movi";

    const bool scalarD = (U && cmode == 14 && !Q);
    const int lanes = scalarD ? 1 : vecLanes(Q, esz);
    const uint64_t laneMask =
        (eb >= 64) ? ~0ull : ((1ull << eb) - 1);
    const ExprPtr immC = vImm(C & laneMask, eb);
    const ExprPtr vd = vreg(in.rd);
    std::vector<ExprPtr> lr;
    for (int i = 0; i < lanes; ++i) {
        ExprPtr r;
        if (mn == "orr") {
            r = Expr::makeBin(BinOp::Or, vLane(vd, i, eb), immC);
        } else if (mn == "bic") {
            ExprPtr nc = vImm((~C) & laneMask, eb);
            r = Expr::makeBin(BinOp::And, vLane(vd, i, eb), std::move(nc));
        } else if (mn == "mvni" || mn == "fmov" || mn == "movi") {
            r = immC;
            if (mn == "mvni") {
                const uint64_t ncv = (~C) & laneMask;
                r = vImm(ncv, eb);
            }
        } else {
            return false;
        }
        lr.push_back(std::move(r));
    }
    ExprPtr res = vJoin(std::move(lr), eb);
    if (scalarD) {
        // 64-bit result in the low half of the 128-bit register.
        res = Expr::makeConcat(Expr::makeZeroExt(Expr::makeImm(0), 64),
                               std::move(res), 64, 64);
    }
    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd, std::move(res)));
    return true;
}

// VecShiftImm: plain/accumulating/rounding/insert shifts and the widening
// (long) forms. Saturating (sq*/uq*), narrowing (opc 16..19) and the
// int<->fp converts stay on the intrinsic path.
bool vecShiftImmLane(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t op5 = in.opc;
    const uint32_t ec = in.size;
    const char* mn = kVecShiftImmName[U][op5][ec];
    if (!mn || !*mn) return false;
    const int eb = 8 << ec;
    const uint32_t sh = static_cast<uint32_t>(in.imm2);
    std::string m(mn);
    if (op5 >= 16 && op5 <= 19) return false;           // narrow: intrinsic
    if (op5 == 28 || op5 == 31) return false;           // cvt: intrinsic
    if (m.rfind("sq", 0) == 0 || m.rfind("uq", 0) == 0) return false;

    const ExprPtr vd = vreg(in.rd);
    const ExprPtr vn = vreg(in.rn);

    if (op5 == 20) {
        // sshll/ushll: dst = 2*eb lanes widened from src eb lanes; Q=1
        // (the "2" form) reads the upper half of the source register.
        const int n = 64 / eb;                          // dst lane count
        const int deb = eb * 2;
        const bool sgn = (U == 0);
        const ExprPtr shE = vImm(sh, deb);
        std::vector<ExprPtr> lr;
        const int base = Q ? n : 0;
        for (int i = 0; i < n; ++i) {
            ExprPtr a = vLane(vn, base + i, eb);
            a = sgn ? Expr::makeSignExt(std::move(a), deb)
                   : Expr::makeZeroExt(std::move(a), deb);
            lr.push_back(Expr::makeBin(BinOp::Shl, std::move(a), shE));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr))));
        return true;
    }

    // Same-size ops: lanes of eb bits.
    //   signed right: sshr ssra srshr srsra ; unsigned right: ushr usra
    //   urshr ursra sri ; left: shl sqshl* sqshlu uqshl* ; insert: sli.
    const bool isLeft = (m == "shl" || m == "sli");
    const bool isInsert = (m == "sli" || m == "sri");
    const bool isRound = (m.find("rshr") != std::string::npos ||
                          m.find("rsra") != std::string::npos);
    const bool isSignedR = (U == 0);      // U=0 group is the signed one
    const bool isAcc = (m.size() >= 2 && m.compare(m.size() - 2, 2, "ra") == 0);
    // Rounding shifts (srshr/urshr/srsra/ursra) and degenerate
    // full-width right shifts stay on the intrinsic path: the lane-wise
    // rounding Add would wrap at lane width, and Shr/Sar mask the shift
    // amount to the lane width.
    if (isRound) return false;
    if (!isLeft && sh >= static_cast<uint32_t>(eb)) return false;
    const int lanes = vecLanes(Q, ec);
    const ExprPtr shE = vImm(sh, eb);
    const ExprPtr half = isRound ? vImm(uint64_t(1) << (sh - 1), eb)
                                 : ExprPtr{};
    const uint64_t laneMask =
        (eb >= 64) ? ~0ull : ((1ull << eb) - 1);
    // Insert keep-masks: sli preserves the LOW sh bits of vd; sri
    // preserves the TOP sh bits.
    const uint64_t keepMask =
        (m == "sli")
            ? ((sh >= 64) ? ~0ull : ((1ull << sh) - 1))
            : (m == "sri"
                   ? (laneMask ^ ((uint64_t{1} << (eb - sh)) - 1))
                   : 0);
    const ExprPtr keepC = vImm(keepMask & laneMask, eb);
    std::vector<ExprPtr> lr;
    for (int i = 0; i < lanes; ++i) {
        ExprPtr a = vLane(vn, i, eb);
        if (isRound) a = Expr::makeBin(BinOp::Add, std::move(a), half);
        ExprPtr r;
        if (isLeft) {
            r = Expr::makeBin(BinOp::Shl, std::move(a), shE);
        } else {
            r = Expr::makeBin(isSignedR ? BinOp::Sar : BinOp::Shr,
                              std::move(a), shE);
        }
        if (isInsert) {
            r = Expr::makeBin(BinOp::Or, std::move(r),
                Expr::makeBin(BinOp::And, vLane(vd, i, eb), keepC));
        } else if (isAcc) {
            r = Expr::makeBin(BinOp::Add, std::move(r), vLane(vd, i, eb));
        }
        lr.push_back(std::move(r));
    }
    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                         vJoin(std::move(lr))));
    return true;
}

// VecIndexed: same-size mul/mla/mls and FP fmla/fmls/fmul/fmulx at .s/.d,
// plus the non-saturating integer widening ops (smlal/umlal/smlsl/umlsl/
// smull/umull). FP widening (needs half->single) and all saturating/dot
// forms stay on the intrinsic path.
bool vecIndexedLane(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t op5 = in.opc;
    const uint32_t isz = in.size;
    const char* mn = kVecIdxName[U][op5][isz];
    if (!mn || !*mn) return false;
    std::string m(mn);
    const uint32_t idx = static_cast<uint32_t>(in.imm2);
    const ExprPtr vm = vreg(in.rm);
    const ExprPtr vd = vreg(in.rd);
    const ExprPtr vn = vreg(in.rn);

    // Integer widening group: dst always 128-bit; sources narrow by Q.
    static const char* const kWiden[] = {
        "smlal", "umlal", "smlsl", "umlsl", "smull", "umull",
    };
    bool widen = false;
    for (const char* w : kWiden) if (m == w) widen = true;
    if (widen) {
        if (isz < 1 || isz > 2) return false;           // .h/.s sources only
        // isz 1 -> src .h dst .4s; isz 2 -> src .s dst .2d.
        const int seb = 16 << (isz - 1);               // 16 or 32
        const int deb = seb * 2;                       // 32 or 64
        const int n = 128 / deb;                       // 4 or 2
        const bool sgn = (m[0] == 's');
        const bool acc = (m.find("al") != std::string::npos ||
                          m.find("sl") != std::string::npos);
        const bool sub = (m.find("sl") != std::string::npos &&
                          m.find("al") == std::string::npos);
        const int base = Q ? n : 0;                    // "2" forms: upper half
        // Broadcast indexed narrow element to dst width.
        ExprPtr be = vLane(vm, idx, seb);
        be = sgn ? Expr::makeSignExt(std::move(be), deb)
                 : Expr::makeZeroExt(std::move(be), deb);
        std::vector<ExprPtr> lr;
        for (int i = 0; i < n; ++i) {
            ExprPtr a = vLane(vn, base + i, seb);
            a = sgn ? Expr::makeSignExt(std::move(a), deb)
                   : Expr::makeZeroExt(std::move(a), deb);
            ExprPtr p = Expr::makeBin(BinOp::Mul, std::move(a), be);
            ExprPtr r;
            if (acc) {
                r = Expr::makeBin(sub ? BinOp::Sub : BinOp::Add,
                                  vLane(vd, i, deb), std::move(p));
            } else {
                r = std::move(p);
            }
            lr.push_back(std::move(r));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr))));
        return true;
    }

    // FP indexed (.s/.d only; .h forms need half-precision -> intrinsic).
    if (isz < 2) return false;
    const int fes = 32 << (isz - 2);                  // 32 or 64
    static const char* const kFpIdx[] = {"fmla", "fmls", "fmul", "fmulx"};
    bool fp = false;
    for (const char* f : kFpIdx) if (m == f) fp = true;
    if (fp) {
        const int fl = vecLanes(Q, isz);
        const bool isD = (isz == 3);
        const BinOp mul = isD ? BinOp::FMulD : BinOp::FMulS;
        const BinOp add = isD ? BinOp::FAddD : BinOp::FAddS;
        const BinOp sub = isD ? BinOp::FSubD : BinOp::FSubS;
        // Indexed element broadcast to dst width.
        ExprPtr be = vLane(vm, idx, fes);
        std::vector<ExprPtr> lr;
        for (int i = 0; i < fl; ++i) {
            ExprPtr a = vLane(vn, i, fes);
            ExprPtr p = Expr::makeBin(mul, std::move(a), be);
            ExprPtr r;
            if (m == "fmul" || m == "fmulx") {
                r = std::move(p);   // fmulx ~ fmul (NaN behaviour differs)
            } else if (m == "fmla") {
                r = Expr::makeBin(add, vLane(vd, i, fes), std::move(p));
            } else {
                r = Expr::makeBin(sub, vLane(vd, i, fes), std::move(p));
            }
            lr.push_back(std::move(r));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr))));
        return true;
    }

    // Integer same-size: mul / mla / mls at .h/.s.
    if (m == "mul" || m == "mla" || m == "mls") {
        const int eb = 8 << isz;
        const int lanes = vecLanes(Q, isz);
        const ExprPtr be = vLane(vm, idx, eb);
        std::vector<ExprPtr> lr;
        for (int i = 0; i < lanes; ++i) {
            ExprPtr p = Expr::makeBin(BinOp::Mul, vLane(vn, i, eb), be);
            ExprPtr r;
            if (m == "mul") r = std::move(p);
            else if (m == "mla")
                r = Expr::makeBin(BinOp::Add, vLane(vd, i, eb),
                                  std::move(p));
            else
                r = Expr::makeBin(BinOp::Sub, vLane(vd, i, eb),
                                  std::move(p));
            lr.push_back(std::move(r));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr))));
        return true;
    }
    return false;
}

// VecMisc pairwise long ops: saddlp/uaddlp (widening pairwise add) and
// sadalp/uadalp (same, accumulating into vd). dst lanes are one element
// size wider with half the source count; 's' sign-extends, 'u' zero-
// extends each source element before the pairwise add.
bool vecMiscLane(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t sz = in.size;
    const char* mn = kVecMiscTab[U][sz][in.opc][in.aux];
    if (!mn || !*mn) return false;
    std::string m(mn);
    if (m.size() > 1 && m.back() == '2' && m != "rev32") m.pop_back();

    // fcvtl/fcvtl2 (widen) and fcvtn/fcvtn2/bfcvtn/bfcvtn2/fcvtxn/fcvtxn2
    // (narrow) map onto the FCvt* UnOps lane-wise. The '2' (Q=1) forms
    // read/write the second half: fcvtl2 converts the upper source lanes
    // into the full dst; fcvtn2-family convert into the upper dst lanes,
    // preserving the low half.
    //   fcvtl:  sz0 fp16->fp32 (.4h/.8h -> .4s), sz1 fp32->fp64 (.2s/.4s -> .2d)
    //   fcvtn:  sz0 fp32->fp16 (.4s -> .4h/.8h), sz1 fp64->fp32 (.2d -> .2s/.4s)
    //   bfcvtn: sz2 fp32->bf16 (.4s -> .4h/.8h) only
    //   fcvtxn: sz1 fp64->fp32 round-to-odd (.2d -> .2s/.4s) only
    if (m == "fcvtl" || m == "fcvtn" || m == "bfcvtn" || m == "fcvtxn") {
        const ExprPtr vn = vreg(in.rn);
        std::vector<ExprPtr> lr;
        if (m == "fcvtl") {
            if (sz > 1) return false;
            const UnOp cop = sz == 0 ? UnOp::FCvtSH : UnOp::FCvtDS;
            const int seb = sz == 0 ? 16 : 32;    // src element bits
            const int nconv = sz == 0 ? 4 : 2;    // dst lane count (.4s/.2d)
            const int base = Q ? nconv : 0;       // fcvtl2: upper src half
            for (int i = 0; i < nconv; ++i)
                lr.push_back(Expr::makeUn(cop, vLane(vn, base + i, seb)));
        } else {
            // Narrow forms: dst keeps its low lanes, upper lanes convert.
            UnOp cop;
            int seb, deb, nconv;
            if (m == "fcvtn") {
                if (sz > 1) return false;
                seb = sz == 0 ? 32 : 64;
                deb = sz == 0 ? 16 : 32;
                cop = sz == 0 ? UnOp::FCvtHS : UnOp::FCvtSD;
            } else if (m == "bfcvtn") {
                if (sz != 2) return false;
                seb = 32; deb = 16; cop = UnOp::FCvtBS;
            } else {  // fcvtxn
                if (sz != 1) return false;
                seb = 64; deb = 32; cop = UnOp::FCvtTO;
            }
            nconv = seb == 64 ? 2 : 4;             // src lanes consumed
            const int dl = deb == 16 ? (Q ? 8 : 4) : (Q ? 4 : 2);
            const int start = Q ? nconv : 0;
            const ExprPtr vd = vreg(in.rd);
            for (int j = 0; j < dl; ++j) {
                if (j >= start && j < start + nconv)
                    lr.push_back(Expr::makeUn(cop,
                                              vLane(vn, j - start, seb)));
                else
                    lr.push_back(vLane(vd, j, deb));
            }
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr))));
        return true;
    }

    bool acc = false, sgn;
    if (m == "saddlp") sgn = true;
    else if (m == "uaddlp") sgn = false;
    else if (m == "sadalp") { sgn = true; acc = true; }
    else if (m == "uadalp") { sgn = false; acc = true; }
    else return false;
    if (sz >= 3) return false;      // .d sources have no wider dst form
    const int seb = 8 << sz;        // source element bits
    const int deb = seb * 2;        // destination element bits
    const int nsrc = vecLanes(Q, sz);
    const int ndst = nsrc / 2;
    const ExprPtr vn = vreg(in.rn);
    const auto wide = [&](int idx) -> ExprPtr {
        ExprPtr e = vLane(vn, idx, seb);
        return sgn ? Expr::makeSignExt(std::move(e), deb)
                   : Expr::makeZeroExt(std::move(e), deb);
    };
    std::vector<ExprPtr> lr;
    for (int i = 0; i < ndst; ++i) {
        ExprPtr s = Expr::makeBin(BinOp::Add, wide(2 * i), wide(2 * i + 1));
        if (acc) s = Expr::makeBin(BinOp::Add, vLane(vreg(in.rd), i, deb),
                                   std::move(s));
        lr.push_back(std::move(s));
    }
    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                         vJoin(std::move(lr))));
    return true;
}

// VecPermute lane-wise: uzp1/uzp2/trn1/trn2/zip1/zip2 are pure lane
// permutations (element size = size field, Q selects 64/128-bit).
// tbl/tbx are byte-table permutes modeled as per-byte Select chains over
// Extracts of the consecutive table registers; ext is a Concat+Extract
// window over the {vm:vn} register pair; dup/ins/mov element forms and
// smov/umov extracts are lane inserts/extracts with immediate indices.
bool vecPermuteLane(const Insn& in, LiftedInsn& out) {
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t sz = in.size;
    const char* mn = kVecPermName[U][sz][in.opc];
    if (!mn || !*mn) return false;
    std::string m(mn);
    const uint32_t op6 = in.opc;

    // ---- tbl/tbx ---------------------------------------------------------
    // nreg = op6[5:3]+1 consecutive table registers starting at rn. Each
    // table register always contributes all 16 bytes (Q only selects the
    // Vd/Vm width — verified vs Unicorn). An index byte below the table
    // length selects that table byte; tbl yields 0 and tbx keeps the old
    // destination byte otherwise. Modeled as one nested Select per output
    // byte over byte Extracts; bounded by kTblSelectBudget total selects —
    // larger tables stay on the intrinsic path.
    if (m == "tbl" || m == "tbx") {
        constexpr int kTblSelectBudget = 512;
        const uint32_t nreg = (op6 >> 3) + 1;
        const int dbytes = Q ? 16 : 8;
        const int tableLen = static_cast<int>(nreg) * 16;
        if (dbytes * tableLen > kTblSelectBudget) return false;
        const bool isTbx = (m == "tbx");
        const ExprPtr idxV = vreg(in.rm);
        const ExprPtr oldVd = vreg(in.rd);
        std::vector<ExprPtr> lr;
        for (int j = 0; j < dbytes; ++j) {
            const ExprPtr idx = vLane(idxV, j, 8);
            ExprPtr acc = isTbx ? vLane(oldVd, j, 8) : vZero(8);
            for (int k = tableLen; k-- > 0;) {
                const ExprPtr tb =
                    vLane(vreg((in.rn + (k / 16)) & 31), k % 16, 8);
                acc = Expr::makeSelect(
                    Expr::makeBin(BinOp::Eq, idx, vImm(k, 8)),
                    std::move(tb), std::move(acc));
            }
            lr.push_back(std::move(acc));
        }
        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                             vJoin(std::move(lr))));
        return true;
    }

    // ---- ext -------------------------------------------------------------
    // ext vd.T, vn.T, vm.T, #lsb: the `width`-bit window starting at byte
    // lsb of the 2*width-bit pair {vm:vn} (vm is the high half).
    if (m == "ext") {
        const int lsb = static_cast<int>(op6 >> 1);
        const int width = Q ? 128 : 64;
        auto half = [&](uint32_t r) -> ExprPtr {
            ExprPtr v = vreg(r);
            return width == 128 ? v : Expr::makeExtract(v, 0, 64);
        };
        ExprPtr pair = Expr::makeConcat(half(in.rm), half(in.rn));
        out.stmts.push_back(Stmt::makeAssign(
            0x4000u + in.rd,
            Expr::makeExtract(std::move(pair), lsb * 8, width)));
        return true;
    }

    // ---- dup / ins(mov) / mov / smov / umov element forms ----------------
    // imm5 (in.rm) packs esz:index via vecImm5Elem; the ins source index is
    // op6>>2. Register indices are immediate-only here — there is no
    // register-indexed element form in this encoding space.
    const bool isCopyU0 = (U == 0 && sz == 0 &&
        (m == "dup" || m == "mov" || m == "smov" || m == "umov"));
    const bool isInsU1 = (U == 1 && sz == 0 && (op6 & 1) && m == "mov");
    if (isCopyU0 || isInsU1) {
        uint32_t esz = 0, idx = 0;
        if (!vecImm5Elem(in.rm, esz, idx)) return false;
        const int eb = 8 << esz;
        const int slanes = vecLanes(true, esz);    // full 128-bit view
        const int dl = vecLanes(Q, esz);           // destination lanes
        const ExprPtr vd = vreg(in.rd);
        const ExprPtr vn = vreg(in.rn);
        // 64-bit GPR value for wN/xN operands (field 31 = wzr/xzr -> 0).
        const auto gpr64 = [&]() -> ExprPtr {
            if (in.rn == 31) return immE(0);
            ExprPtr r = Expr::makeReg(in.rn + 1);
            return esz == 3 ? r
                            : Expr::makeZeroExt(
                                  Expr::makeExtract(std::move(r), 0, 32), 64);
        };
        if (isInsU1) {
            // mov vd.e[i], vn.e[j]: dst element idx <- src element op6>>2.
            const uint32_t sidx = op6 >> 2;
            if (sidx >= static_cast<uint32_t>(slanes)) return false;
            std::vector<ExprPtr> lr;
            for (int j = 0; j < dl; ++j)
                lr.push_back(j == static_cast<int>(idx)
                                 ? vLane(vn, sidx, eb)
                                 : vLane(vd, j, eb));
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                                 vJoin(std::move(lr))));
            return true;
        }
        if (m == "dup" && op6 == 1) {
            // dup vd.T, vn.e[i]: broadcast source element idx.
            out.stmts.push_back(Stmt::makeAssign(
                0x4000u + in.rd, vDup(vn, idx, eb, dl)));
            return true;
        }
        if (m == "dup" && op6 == 3) {
            // dup vd.T, wN/xN: general-register broadcast.
            ExprPtr lane = Expr::makeExtract(gpr64(), 0, eb);
            std::vector<ExprPtr> lr(dl, lane);
            out.stmts.push_back(Stmt::makeAssign(
                0x4000u + in.rd, vJoin(std::move(lr))));
            return true;
        }
        if (m == "mov" && op6 == 7) {
            // mov vd.e[i], wN/xN: element insert, other lanes preserved.
            ExprPtr lane = Expr::makeExtract(gpr64(), 0, eb);
            std::vector<ExprPtr> lr;
            for (int j = 0; j < dl; ++j)
                lr.push_back(j == static_cast<int>(idx)
                                 ? Expr::makeExtract(lane, 0, eb)
                                 : vLane(vd, j, eb));
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                                 vJoin(std::move(lr))));
            return true;
        }
        if (m == "smov" || m == "umov") {
            // GPR extract: rd is a W (Q=0/esz<3) or X register. rd==31 is
            // wzr/xzr — the write is dropped.
            if (in.rd == 31) return true;
            const ExprPtr lane = vLane(vn, idx, eb);
            ExprPtr val;
            if (m == "smov") {
                // Sign-extend to the destination width (w for Q=0).
                val = Expr::makeSignExt(lane, Q ? 64 : 32);
                if (!Q) val = Expr::makeZeroExt(std::move(val), 64);
            } else {
                // umov/mov: w for b/h/s, x for d; zero-extended.
                val = (esz == 3) ? lane : Expr::makeZeroExt(lane, 64);
            }
            out.stmts.push_back(Stmt::makeAssign(in.rd + 1, std::move(val)));
            return true;
        }
        return false;
    }

    if (m != "uzp1" && m != "uzp2" && m != "trn1" && m != "trn2" &&
        m != "zip1" && m != "zip2")
        return false;
    const int eb = 8 << sz;
    const int n = vecLanes(Q, sz);
    const int half = n / 2;
    const ExprPtr va = vreg(in.rn), vb = vreg(in.rm);
    std::vector<ExprPtr> lr(n);
    for (int i = 0; i < n; ++i) {
        int src = -1;   // element index into va/vb
        bool useB = false;
        if (m == "zip1") {
            if (i % 2 == 0) { src = i / 2; }        // dst[2i] = a[i]
            else { src = i / 2; useB = true; }     // dst[2i+1] = b[i]
        } else if (m == "zip2") {
            if (i % 2 == 0) { src = half + i / 2; }
            else { src = half + i / 2; useB = true; }
        } else if (m == "uzp1" || m == "uzp2") {
            const int off = (m == "uzp1") ? 0 : 1;
            if (i < half) src = 2 * i + off;
            else { src = 2 * (i - half) + off; useB = true; }
        } else {                                     // trn1 / trn2
            // TRN1 interleaves the EVEN elements: dst[2i]=vn[2i],
            // dst[2i+1]=vm[2i]. TRN2 uses the ODD elements:
            // dst[2i]=vn[2i+1], dst[2i+1]=vm[2i+1]. (verified vs
            // Unicorn — element order, not contiguous halves.)
            const int off = (m == "trn2") ? 1 : 0;
            if (i % 2 == 0) { src = i + off; }
            else { src = i - 1 + off; useB = true; }
        }
        lr[i] = vLane(useB ? vb : va, src, eb);
    }
    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                         vJoin(std::move(lr))));
    return true;
}

// Generic vector lift: lane-wise where possible, else one intrinsic.
void liftVec(const Insn& in, LiftedInsn& out) {
    if (in.op == Op::VecThreeSame && vecThreeSameLane(in, out)) return;
    if (in.op == Op::VecModImm && vecModImmLane(in, out)) return;
    if (in.op == Op::VecShiftImm && vecShiftImmLane(in, out)) return;
    if (in.op == Op::VecIndexed && vecIndexedLane(in, out)) return;
    if (in.op == Op::VecMisc && vecMiscLane(in, out)) return;
    if (in.op == Op::VecPermute && vecPermuteLane(in, out)) return;
    // Fallback: emit a single intrinsic preserving the operation. Args are
    // the raw source registers; the selector packs group+params.
    std::vector<ExprPtr> args;
    args.push_back(vreg(in.rn));
    if (in.op == Op::VecPermute) {
        const char* pmn = kVecPermName[in.invert ? 1u : 0u][in.size][in.opc];
        const std::string pm(pmn ? pmn : "");
        if (pm == "tbl" || pm == "tbx") {
            // tbl/tbx read nreg consecutive table registers from rn plus
            // the rm index vector — pass them all so the intrinsic keeps
            // the full source set.
            const uint32_t nreg = (in.opc >> 3) + 1;
            for (uint32_t i = 1; i < nreg; ++i)
                args.push_back(vreg((in.rn + i) & 31));
        }
    }
    args.push_back(vreg(in.rm));
    uint32_t sub = 0, extra = 0;
    switch (in.op) {
        case Op::VecThreeSame: sub = 100; break;
        case Op::VecMisc:      sub = 101; extra = in.aux; break;
        case Op::VecPermute:   sub = 102; extra = in.opc; break;
        case Op::VecShiftImm:  sub = 103; extra = in.opc; break;
        case Op::VecModImm:    sub = 104; extra = in.opc; break;
        case Op::VecIndexed:   sub = 105; extra = in.opc; break;
        default:               sub = 106; break;
    }
    vIntr(out, in.rd, std::move(args), sub, in.size, in.is64, extra);
}

// Packed MRS/MSR system-register encoding, matching arm64_decode.cpp's
// imm2 layout: op0 | op1<<2 | CRn<<5 | CRm<<9 | op2<<13.
constexpr int64_t sysregPack(unsigned op0, unsigned op1, unsigned crn,
                             unsigned crm, unsigned op2) {
    return static_cast<int64_t>(op0 | (op1 << 2) | (crn << 5) |
                                (crm << 9) | (op2 << 13));
}

// User-visible system registers with decompilation-relevant state. They
// share the existing volatile CSR emission channel: reads are impure and
// writes survive DCE, so TLS/FPCR/state dataflow is preserved instead of
// degenerating to opaque zeroes. Unknown/privileged registers stay opaque.
uint32_t a64SysregCsr(int64_t packed) {
    if (packed == sysregPack(3, 3, 13, 0, 2)) return kCsrA64TpidrEl0;
    if (packed == sysregPack(3, 3, 13, 0, 5)) return kCsrA64Tpidr2El0;
    if (packed == sysregPack(3, 3, 4, 4, 0)) return kCsrA64Fpcr;
    if (packed == sysregPack(3, 3, 4, 4, 1)) return kCsrA64Fpsr;
    if (packed == sysregPack(3, 3, 0, 0, 7)) return kCsrA64DczidEl0;
    if (packed == sysregPack(3, 3, 0, 0, 1)) return kCsrA64CtrEl0;
    if (packed == sysregPack(3, 0, 0, 0, 0)) return kCsrA64MidrEl1;
    if (packed == sysregPack(3, 3, 2, 5, 1)) return kCsrA64GcsprEl0;
    return 0;
}

}  // namespace

// Scratch pseudo-registers in the CSE-temp range (0x1000+, same range
// rv64_lift.cpp uses for kCsrTmp). Staged within a single lifted insn
// so later stmts can read a value captured before an earlier assign
// clobbered the architectural register.
constexpr uint32_t kArmTmp = 0x1000;    // base-address snapshot
constexpr uint32_t kArmTmp2 = 0x1001;   // discarded load destination

LiftedInsn liftInsn(const Insn& in) {
    LiftedInsn out;

    // ---- operand helpers -------------------------------------------------
    // Data-context read of field n: 31 = xzr -> 0.
    const auto dreg = [&](uint32_t n) -> ExprPtr {
        if (n == 31) return Expr::makeImm(0);
        return Expr::makeReg(n + 1);
    };
    // 32-bit data operand: low 32 bits zero-extended to 64.
    const auto zext32 = [](const ExprPtr& e) {
        return Expr::makeZeroExt(Expr::makeExtract(e, 0, 32), 64);
    };
    const auto sext32 = [](const ExprPtr& e) {
        return Expr::makeSignExt(Expr::makeExtract(e, 0, 32), 64);
    };
    const auto opnd = [&](uint32_t n) -> ExprPtr {
        ExprPtr e = dreg(n);
        return in.is64 ? e : zext32(e);
    };
    // Result wrap for W-form: low 32 bits zero-extended.
    const auto wrap = [&](ExprPtr e) -> ExprPtr {
        return in.is64 ? std::move(e) : zext32(e);
    };
    // Assignment respecting xzr (field 31 writes are dropped).
    const auto assign = [&](uint32_t field, ExprPtr value) {
        if (field != 31)
            out.stmts.push_back(Stmt::makeAssign(field + 1, std::move(value)));
    };
    // SP-context operand read for add/sub (immediate|extended): field 31
    // reads SP (id 33), not XZR. W-form uses the low 32 bits of SP
    // (verified vs Unicorn: add w0, sp, #8 -> low32(SP)+8).
    const auto spOpnd = [&](uint32_t n) -> ExprPtr {
        ExprPtr e = n == 31 ? Expr::makeReg(33u) : dreg(n);
        return in.is64 ? e : zext32(e);
    };
    // Destination write for add/sub (immediate|extended): field 31 writes
    // SP when S==0 and is dropped (ZR, i.e. cmp/cmn) when S==1. The SP
    // value is the wrapped result — sf=0 zero-extends into SP
    // (verified vs Unicorn: 32-bit add sp,sp,#8 clears SP[63:32]).
    const auto assignAddSub = [&](uint32_t field, ExprPtr value) {
        if (field != 31) {
            out.stmts.push_back(Stmt::makeAssign(field + 1,
                                                 std::move(value)));
        } else if (!in.setFlags) {
            out.stmts.push_back(Stmt::makeAssign(33u,
                                                 wrap(std::move(value))));
        }
    };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    // Base register (SP-context): field 31 = sp (id 33).
    const auto base = [&](uint32_t n) -> ExprPtr {
        return Expr::makeReg(n == 31 ? 33u : n + 1u);
    };
    // Branch-register read: field 31 = xzr -> literal 0. BR/BLR/RET
    // take <Xn> only (no SP operand), and ARM pseudocode reads X[n]
    // which yields the zero register for n == 31 — verified against
    // Unicorn (ret xzr faults fetching pc=0, not x30).
    const auto breg = [&](uint32_t n) -> ExprPtr {
        return n == 31 ? imm(0) : Expr::makeReg(n + 1u);
    };

    const auto flagReg = [](uint32_t id) { return Expr::makeReg(id); };
    const auto one = [] { return Expr::makeImm(1); };
    const auto zero = [] { return Expr::makeImm(0); };

    // ---- NZCV helpers ------------------------------------------------------
    // Condition-code -> 0/1 Expr over the flag pseudo-registers.
    const auto condExpr = [&](uint32_t c) -> ExprPtr {
        const ExprPtr N = flagReg(kFlagN), Z = flagReg(kFlagZ),
                      C = flagReg(kFlagC), V = flagReg(kFlagV);
        const auto not1 = [](const ExprPtr& e) {
            return Expr::makeBin(BinOp::Xor, e, Expr::makeImm(1));
        };
        switch (c & 15) {
            case 0:  return Z;                          // eq
            case 1:  return not1(Z);                    // ne
            case 2:  return C;                          // hs/cs
            case 3:  return not1(C);                    // lo/cc
            case 4:  return N;                          // mi
            case 5:  return not1(N);                    // pl
            case 6:  return V;                          // vs
            case 7:  return not1(V);                    // vc
            case 8:  return Expr::makeBin(BinOp::And, C, not1(Z));      // hi
            case 9:  return Expr::makeBin(BinOp::Or, not1(C), Z);       // ls
            case 10: return Expr::makeBin(BinOp::Eq, N, V);             // ge
            case 11: return Expr::makeBin(BinOp::Ne, N, V);             // lt
            case 12: return Expr::makeBin(BinOp::And, not1(Z),
                                          Expr::makeBin(BinOp::Eq, N, V));  // gt
            case 13: return Expr::makeBin(BinOp::Or, Z,
                                          Expr::makeBin(BinOp::Ne, N, V));  // le
            case 14: case 15: return one();         // al / nv(=al in A64)
            default: return zero();
        }
    };

    // Sign bit index for the current width.
    const int w = in.is64 ? 64 : 32;
    const int sb = w - 1;

    // Assign the four NZCV flags for an add/sub-style op.
    //   a, b   : operand Exprs already in "container" form (zext32 for W)
    //   res    : the w-bit result in container form (top bits may be
    //            garbage for W; callers pass the wrapped value)
    //   isSub  : subtract semantics
    //   carryIn: optional ExprPtr (0/1) for adc/sbc; empty for plain ops.
    //   resNoC : for carry ops, the result WITHOUT carry-in (a+/-b), used
    //            for the exact carry chain. Empty -> res is used.
    const auto emitFlags = [&](bool isSub, const ExprPtr& a, const ExprPtr& b,
                               const ExprPtr& res, const ExprPtr* carryIn,
                               const ExprPtr& resNoC) {
        // N: sign bit of the w-bit result.
        out.stmts.push_back(Stmt::makeAssign(
            kFlagN, Expr::makeExtract(res, sb, 1)));
        // Z: result == 0 (res is wrapped so high bits are clean).
        out.stmts.push_back(Stmt::makeAssign(
            kFlagZ, Expr::makeBin(BinOp::Eq, res, zero())));

        // Operands in w-bit container form. W-form shifted/extended
        // paths can hand us 64-bit exprs (sext32 for asr/sxtw); flag
        // compares must see the architected w-bit values or GeU/LtU
        // see the sign-extension garbage (verified vs Unicorn:
        // subs w4,w21,w17,lsl#24 carry was always 0).
        const ExprPtr aw = in.is64 ? a : zext32(a);
        const ExprPtr bw = in.is64 ? b : zext32(b);
        ExprPtr C, V;
        const ExprPtr sa = Expr::makeExtract(aw, sb, 1);
        const ExprPtr sb_ = Expr::makeExtract(bw, sb, 1);
        const ExprPtr sr = Expr::makeExtract(res, sb, 1);
        if (!isSub) {
            // V = (sa == sb) && (sr != sa). Carry-in does NOT enter the
            // sign comparison — verified vs Unicorn over ~16k adcs/sbcs
            // cases (W and X, edge patterns included): 0 mismatches.
            V = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Eq, sa, sb_),
                Expr::makeBin(BinOp::Ne, sr, sa));
            if (carryIn) {
                // a + b + cin: carry(a+b) | carry((a+b wrapped)+cin).
                // resNoC is the WRAPPED a+b; res is the wrapped total.
                const ExprPtr ab = resNoC ? resNoC : res;
                C = Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::LtU, ab, aw),
                    Expr::makeBin(BinOp::LtU, res, ab));
            } else {
                // Plain add: carry-out iff res <u a.
                C = Expr::makeBin(BinOp::LtU, res, aw);
            }
        } else {
            // V = (sa != sb) && (sr != sa)  (carry-in ignored — verified)
            V = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Ne, sa, sb_),
                Expr::makeBin(BinOp::Ne, sr, sa));
            if (carryIn) {
                // a - b - (1-cin): borrow = (a<b) | (a>=b && (a-b) <u (1-cin)).
                const ExprPtr notCin = Expr::makeBin(
                    BinOp::Sub, one(), *carryIn);
                const ExprPtr b1 = Expr::makeBin(BinOp::LtU, aw, bw);
                const ExprPtr diffRaw = Expr::makeBin(BinOp::Sub, aw, bw);
                const ExprPtr diff = in.is64 ? diffRaw : zext32(diffRaw);
                const ExprPtr b2 = Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::GeU, aw, bw),
                    Expr::makeBin(BinOp::LtU, diff, notCin));
                const ExprPtr borrow = Expr::makeBin(BinOp::Or, b1, b2);
                C = Expr::makeBin(BinOp::Xor, borrow, one());
            } else {
                // Plain sub: carry = NOT borrow = a >=u b.
                C = Expr::makeBin(BinOp::GeU, aw, bw);
            }
        }
        out.stmts.push_back(Stmt::makeAssign(kFlagC, std::move(C)));
        out.stmts.push_back(Stmt::makeAssign(kFlagV, std::move(V)));
    };

    // Flags for a logical op (ands): N/Z from result, C=V=0.
    const auto emitLogicalFlags = [&](const ExprPtr& res) {
        out.stmts.push_back(Stmt::makeAssign(
            kFlagN, Expr::makeExtract(res, sb, 1)));
        out.stmts.push_back(Stmt::makeAssign(
            kFlagZ, Expr::makeBin(BinOp::Eq, res, zero())));
        out.stmts.push_back(Stmt::makeAssign(kFlagC, zero()));
        out.stmts.push_back(Stmt::makeAssign(kFlagV, zero()));
    };

    // ---- extend helper (extended-register operand) -------------------------
    // Builds the 64-bit extended value of register field `n` per extType.
    const auto extendOp = [&](uint32_t n, uint8_t extType, uint8_t extAmt,
                              bool idx64) -> ExprPtr {
        ExprPtr baseE;
        if (idx64) {
            baseE = dreg(n);   // Xm (64-bit index)
        } else {
            baseE = zext32(dreg(n));  // Wm index
        }
        ExprPtr e;
        switch (extType) {
            case 0: e = Expr::makeZeroExt(Expr::makeExtract(baseE, 0, 8), 64); break;   // uxtb
            case 1: e = Expr::makeZeroExt(Expr::makeExtract(baseE, 0, 16), 64); break;  // uxth
            case 2: e = zext32(baseE); break;                                            // uxtw
            case 3: e = idx64 ? baseE : zext32(baseE); break;                            // uxtx/lsl
            case 4: e = Expr::makeSignExt(Expr::makeExtract(baseE, 0, 8), 64); break;   // sxtb
            case 5: e = Expr::makeSignExt(Expr::makeExtract(baseE, 0, 16), 64); break;  // sxth
            case 6: e = sext32(baseE); break;                                            // sxtw
            default: e = idx64 ? baseE : sext32(baseE); break;                          // sxtx
        }
        if (extAmt) e = Expr::makeBin(BinOp::Shl, std::move(e), imm(extAmt));
        return e;
    };

    // Effective-address Expr for scalar load/store.
    const auto memAddr = [&](const Insn& m) -> ExprPtr {
        switch (static_cast<AddrMode>(m.mode)) {
            case AddrMode::Literal:
                return imm(static_cast<int64_t>(m.pc + m.imm));
            case AddrMode::RegOff: {
                // Index is Xm only for uxtx/sxtx (option 3/7); else Wm.
                const bool idx64 = (m.extType == 3 || m.extType == 7);
                // extendOp applies the extend type and (when S=1) the
                // access-size shift; S=0 leaves extAmt==0.
                ExprPtr e = extendOp(m.rm, m.extType, m.extAmt, idx64);
                return Expr::makeBin(BinOp::Add, base(m.rn), std::move(e));
            }
            case AddrMode::UImm:
            case AddrMode::Unscaled:
            case AddrMode::Unpriv:
            case AddrMode::PreIndex: {
                ExprPtr a = base(m.rn);
                if (m.imm != 0)
                    a = Expr::makeBin(BinOp::Add, std::move(a), imm(m.imm));
                return a;
            }
            case AddrMode::PostIndex:
                // Post-index accesses the OLD base; imm only feeds the
                // writeback emitted after the access.
                return base(m.rn);
        }
        return imm(0);
    };

    const auto accessWidth = [](uint8_t size) -> uint32_t {
        return uint32_t{1} << size;   // 1,2,4,8 bytes
    };

    // ======================================================================
    switch (in.op) {
        // ---- PC-relative ----------------------------------------------------
        case Op::Adr:
            assign(in.rd, imm(static_cast<int64_t>(in.pc + in.imm)));
            break;
        case Op::Adrp:
            assign(in.rd, imm(static_cast<int64_t>(
                (in.pc & ~Addr{0xfff}) + in.imm)));
            break;

        // ---- DP immediate ----------------------------------------------------
        case Op::AddSubImm: {
            // rn field 31 = SP (not XZR); rd field 31 = SP when S==0.
            const ExprPtr a = spOpnd(in.rn);
            const ExprPtr b = imm(in.imm);
            ExprPtr res = in.isSub ? Expr::makeBin(BinOp::Sub, a, b)
                                   : Expr::makeBin(BinOp::Add, a, b);
            const ExprPtr wres = wrap(std::move(res));
            // Flags BEFORE the rd assign: flag exprs re-read the operand
            // registers, so rd aliasing rn/rm must not corrupt them
            // (verified vs Unicorn: subs x12,x7,x12,lsl#35 -> N flag).
            if (in.setFlags)
                emitFlags(in.isSub, a, b, wres, nullptr, ExprPtr{});
            assignAddSub(in.rd, wres);
            break;
        }
        case Op::LogicalImm: {
            const ExprPtr a = opnd(in.rn);
            const ExprPtr b = imm(in.imm);
            BinOp bop;
            switch (in.opc & 3) {
                case 0: bop = BinOp::And; break;
                case 1: bop = BinOp::Or; break;
                case 2: bop = BinOp::Xor; break;
                default: bop = BinOp::And; break;
            }
            ExprPtr res = Expr::makeBin(bop, a, b);
            const ExprPtr wres = wrap(std::move(res));
            if (in.opc == 3) emitLogicalFlags(wres);
            assign(in.rd, wres);
            break;
        }
        case Op::MoveWide: {
            // movn/movz/movk on the raw imm16 at shift aux.
            const uint64_t widthMask = in.is64 ? ~uint64_t{0} : 0xffffffffull;
            const uint64_t imm16 = static_cast<uint64_t>(in.imm & 0xffff);
            const unsigned sh = in.aux;
            uint64_t v;
            ExprPtr res;
            if (in.opc == 0) {          // movn: ~imm << sh
                v = (~(imm16 << sh)) & widthMask;
                res = imm(static_cast<int64_t>(v));
            } else if (in.opc == 2) {   // movz: imm << sh
                v = (imm16 << sh) & widthMask;
                res = imm(static_cast<int64_t>(v));
            } else {                    // movk: insert imm16 at sh
                // dst = (dst & ~(0xffff<<sh)) | (imm16<<sh)
                const uint64_t field = (imm16 << sh) & widthMask;
                const uint64_t keep = (~(uint64_t{0xffff} << sh)) & widthMask;
                res = Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::And, dreg(in.rd), imm(static_cast<int64_t>(keep))),
                    imm(static_cast<int64_t>(field)));
            }
            assign(in.rd, wrap(std::move(res)));
            break;
        }
        case Op::Bitfield: {
            const uint32_t width = in.is64 ? 64u : 32u;
            const int64_t immr = in.imm, imms = in.imm2;
            const ExprPtr src = opnd(in.rn);
            ExprPtr res;
            if (in.opc == 1) {
                // BFM: dst-preserving rotate-insert (verified vs Unicorn).
                //   ror = ROR_w(src, immr)
                //   imms >= immr: dst<imms-immr:0>            = ror<imms-immr:0>
                //   imms <  immr: dst<w-immr+imms:w-immr>     = ror<w-immr+imms:w-immr>
                ExprPtr ror;
                if (immr == 0) {
                    ror = src;
                } else if (in.is64) {
                    ror = Expr::makeBin(BinOp::Or,
                        Expr::makeBin(BinOp::Shr, src, imm(immr)),
                        Expr::makeBin(BinOp::Shl, src, imm(64 - immr)));
                } else {
                    ror = zext32(Expr::makeBin(BinOp::Or,
                        Expr::makeBin(BinOp::Shr, src, imm(immr)),
                        Expr::makeBin(BinOp::Shl, src, imm(32 - immr))));
                }
                uint64_t dmask;
                if (imms >= immr) {
                    const uint64_t fw =
                        static_cast<uint64_t>(imms - immr + 1);
                    dmask = fw >= 64 ? ~uint64_t{0}
                                     : ((uint64_t{1} << fw) - 1);
                } else {
                    const uint64_t fw = static_cast<uint64_t>(imms + 1);
                    const uint64_t fm = fw >= 64 ? ~uint64_t{0}
                                                 : ((uint64_t{1} << fw) - 1);
                    dmask = fm << (width - immr);
                }
                res = Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::And, opnd(in.rd),
                                  imm(static_cast<int64_t>(~dmask))),
                    Expr::makeBin(BinOp::And, std::move(ror),
                                  imm(static_cast<int64_t>(dmask))));
            } else {
                // SBFM/UBFM: extract a field and sign/zero extend it.
                //   imms >= immr: field = src<imms:immr> -> result bits[0+)
                //   imms <  immr: field = src<imms:0>  -> << (w-immr)
                //     (rotate/LSL aliases; verified vs Unicorn)
                ExprPtr field;
                ExprPtr sh;
                if (imms >= immr) {
                    field = Expr::makeExtract(
                        src, static_cast<int>(immr),
                        static_cast<int>(imms - immr + 1));
                } else {
                    field = Expr::makeExtract(src, 0,
                                              static_cast<int>(imms + 1));
                    sh = imm(width - immr);
                }
                if (in.opc == 0)   // sbfm: sign-extend the field
                    field = Expr::makeSignExt(std::move(field),
                                              in.is64 ? 64 : 32);
                res = sh ? Expr::makeBin(BinOp::Shl, std::move(field),
                                         std::move(sh))
                         : std::move(field);
            }
            assign(in.rd, wrap(std::move(res)));
            break;
        }
        case Op::Extract: {
            // extr rd, rn, rm, #lsb — the concat is {Rn:Rm} with Rn the
            // HIGH half (verified vs Unicorn: extr w3,w20,w10,#0x11
            // produced rm>>lsb | rn<<(w-lsb)); result = low w bits of
            // concat >> lsb = rm>>lsb | rn<<(w-lsb).
            const int64_t lsb = in.imm;
            const uint32_t ww = in.is64 ? 64u : 32u;
            ExprPtr res;
            if (lsb == 0) {
                res = opnd(in.rm);
            } else {
                const ExprPtr lo = opnd(in.rm), hi = opnd(in.rn);
                if (in.is64) {
                    res = Expr::makeBin(BinOp::Or,
                        Expr::makeBin(BinOp::Shr, lo, imm(lsb)),
                        Expr::makeBin(BinOp::Shl, hi, imm(ww - lsb)));
                } else {
                    res = zext32(Expr::makeBin(BinOp::Or,
                        Expr::makeBin(BinOp::Shr, lo, imm(lsb)),
                        Expr::makeBin(BinOp::Shl, hi, imm(ww - lsb))));
                }
            }
            assign(in.rd, res);
            break;
        }

        // ---- branches / system ----------------------------------------------
        case Op::B:
            out.term.kind = TermKind::Jump;
            out.term.target = in.pc + in.imm;
            break;
        case Op::Bl: {
            // AAPCS64 int args x0..x7 (ids 1..8).
            std::vector<ExprPtr> args;
            for (uint32_t r = 1; r <= 8; ++r) args.push_back(Expr::makeReg(r));
            out.stmts.push_back(Stmt::makeCall(
                imm(static_cast<int64_t>(in.pc + in.imm)), std::move(args)));
            break;
        }
        case Op::BCond:
            out.term.kind = TermKind::CondJump;
            out.term.cond = condExpr(in.cond);
            out.term.target = in.pc + in.imm;
            out.term.fallthrough = in.pc + 4;
            break;
        case Op::Cbz:
        case Op::Cbnz: {
            const ExprPtr v = opnd(in.rd);
            out.term.kind = TermKind::CondJump;
            out.term.cond = Expr::makeBin(
                in.op == Op::Cbz ? BinOp::Eq : BinOp::Ne, v, zero());
            out.term.target = in.pc + in.imm;
            out.term.fallthrough = in.pc + 4;
            break;
        }
        case Op::Tbz:
        case Op::Tbnz: {
            const ExprPtr v = opnd(in.rd);
            ExprPtr bit = Expr::makeExtract(v, in.aux & 0x3f, 1);
            out.term.kind = TermKind::CondJump;
            out.term.cond = Expr::makeBin(
                in.op == Op::Tbz ? BinOp::Eq : BinOp::Ne, std::move(bit), zero());
            out.term.target = in.pc + in.imm;
            out.term.fallthrough = in.pc + 4;
            break;
        }
        case Op::Br:
            out.term.kind = TermKind::IndirectJump;
            out.term.targetExpr = breg(in.rn);
            break;
        case Op::Blr:
            if (in.rn == 30) {
                std::vector<ExprPtr> args;
                for (uint32_t r = 1; r <= 8; ++r) args.push_back(Expr::makeReg(r));
                out.stmts.push_back(Stmt::makeCall(breg(in.rn), std::move(args)));
            } else {
                // blr xN (N != 30): link + indirect jump.
                assign(30, imm(static_cast<int64_t>(in.pc + 4)));
                out.term.kind = TermKind::IndirectJump;
                out.term.targetExpr = breg(in.rn);
            }
            break;
        case Op::Ret:
            if (in.rn == 30) {
                // ret / ret x30: the link-register return.
                out.term.kind = TermKind::Return;
            } else {
                // ret xN (N != lr): an indirect branch — TermKind::Return
                // always targets x30 in the interpreter, so carry the
                // actual target register like br does. rn==31 is xzr
                // (breg yields literal 0), NOT x30.
                out.term.kind = TermKind::IndirectJump;
                out.term.targetExpr = breg(in.rn);
            }
            break;

        // Linux user-space syscall boundary. The immediate is not the
        // syscall number: SVC #0 reads x8 as nr and x0..x5 as arguments,
        // returns in x0, and restores every other user register.
        case Op::Svc:
            if (in.imm == 0) {
                out.stmts.push_back(Stmt::makeSyscall(kScA64Syscall));
                out.stmts.push_back(Stmt::makeAssign(1u, Expr::makeOpaque()));
            } else {
                out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            }
            break;

        // brk raises a synchronous trap. Signal handlers can technically
        // resume execution, but decompiled control flow cannot model that
        // kernel-mediated boundary; the useful static fact is that there
        // is no ordinary fallthrough (glibc uses brk #0x3e8 as a noreturn
        // trap after exit/error paths). Keep the opaque side-effect marker
        // and make the terminator a trap-flagged structural exit.
        case Op::Brk:
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            out.term.kind = TermKind::Return;
            out.term.trap = true;
            break;

        // Exception/system: opaque side-effect markers.
        case Op::Hvc: case Op::Smc:
        case Op::Hlt: case Op::Dcps:
        case Op::Dsb: case Op::Dmb: case Op::Isb: case Op::Clrex:
        case Op::DaifSet: case Op::DaifClr:
        case Op::Eret: case Op::Drps:
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            break;
        case Op::Hint:
            // The entire HINT space is semantically opaque for decompiled
            // pseudocode: nops and the ARMv8.3/8.5 security markers
            // (paciasp/autiasp sign-and-check the link register, bti
            // constrains indirect-branch targets) affect runtime hardening
            // only, never algorithmic dataflow — the standard decompiler
            // treatment is silence. 2500+ per-binary ebreaks in glibc
            // builds were these markers.
            break;
        case Op::Msr: {
            const uint32_t csr = a64SysregCsr(in.imm2);
            if (csr != 0) {
                out.stmts.push_back(Stmt::makeStore(
                    Expr::makeUn(UnOp::CsrAddr, imm(csr)), dreg(in.rd), 8));
            } else {
                out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            }
            break;
        }
        case Op::Mrs: {
            const uint32_t csr = a64SysregCsr(in.imm2);
            if (csr != 0) {
                assign(in.rd, Expr::makeUn(UnOp::CsrRead, imm(csr)));
            } else {
                out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
                if (in.rd != 31)
                    out.stmts.push_back(Stmt::makeAssign(
                        in.rd + 1, Expr::makeOpaque()));
            }
            break;
        }

        // ---- loads / stores ---------------------------------------------------
        case Op::LoadStore: {
            const bool prfm = (in.opc == 3 && in.size == 3);
            const uint32_t width = accessWidth(in.size);
            const AddrMode mode = static_cast<AddrMode>(in.mode);
            const bool wb = (mode == AddrMode::PreIndex ||
                             mode == AddrMode::PostIndex);
            // Writeback (pre AND post) runs AFTER the access: on a fault
            // the base stays unchanged, matching hardware rollback.
            // When a GPR load's destination aliases the base register
            // (rt==rn) the loaded value would corrupt the writeback —
            // snapshot the old base first (writeback still wins, matching
            // Unicorn: ldr x3,[x3],#8 -> x3 = old_base + 8).
            const bool needSnap = wb && in.isLoad && in.rd == in.rn;
            if (needSnap)
                out.stmts.push_back(Stmt::makeAssign(
                    kArmTmp, base(in.rn)));
            const ExprPtr addrE = memAddr(in);
            if (in.isFp) {
                // Scalar FP ldr/str s/d: fpSize marks the FP-typed access;
                // destination/source is v register 0x4000+n (never xzr —
                // field 31 is v31 here).
                const uint32_t vreg = 0x4000u + in.rd;
                if (width == 16) {
                    // ldr/str q is an AdvSIMD vector-container access, not a
                    // scalar quad-float value. Keep the same little-endian
                    // lo:hi 128-bit representation as AdvSIMD structure
                    // loads/stores and the x64 vector lifter.
                    if (in.isLoad) {
                        ExprPtr lo = Expr::makeLoad(addrE, 8, false, 0);
                        ExprPtr hi = Expr::makeLoad(
                            Expr::makeBin(BinOp::Add, addrE, immE(8)),
                            8, false, 0);
                        out.stmts.push_back(Stmt::makeAssign(
                            vreg, Expr::makeConcat(std::move(hi), std::move(lo))));
                    } else {
                        const ExprPtr v = Expr::makeReg(vreg);
                        out.stmts.push_back(Stmt::makeStore(
                            addrE, Expr::makeExtract(v, 0, 64), 8, 0));
                        out.stmts.push_back(Stmt::makeStore(
                            Expr::makeBin(BinOp::Add, addrE, immE(8)),
                            Expr::makeExtract(v, 64, 64), 8, 0));
                    }
                } else if (in.isLoad) {
                    // B/H forms are raw SIMD element bit containers; only
                    // S/D are scalar FP-typed accesses in the IR.
                    const uint32_t fpWidth = (width == 4 || width == 8) ? width : 0;
                    out.stmts.push_back(Stmt::makeAssign(vreg,
                        Expr::makeLoad(addrE, width, false, fpWidth)));
                } else {
                    const uint32_t fpWidth = (width == 4 || width == 8) ? width : 0;
                    out.stmts.push_back(Stmt::makeStore(
                        addrE, Expr::makeReg(vreg), width, fpWidth));
                }
            } else if (!prfm) {
                if (in.isLoad) {
                    ExprPtr v = Expr::makeLoad(addrE, width, in.signExt, 0);
                    // W-dest loads (incl. sign-ext-W) zero-extend low32.
                    if (!in.is64) v = zext32(std::move(v));
                    // rd==31 (xzr): the load still executes — it can
                    // fault — so stage it into a scratch register
                    // instead of dropping the whole stmt.
                    out.stmts.push_back(Stmt::makeAssign(
                        in.rd == 31 ? kArmTmp2 : in.rd + 1,
                        std::move(v)));
                } else {
                    out.stmts.push_back(Stmt::makeStore(
                        addrE, dreg(in.rd), width, 0));
                }
            }
            // Writeback: base = old_base + imm (post-index) or the same
            // value pre-index already used for the access. Emitted even
            // when imm==0: pre/post-index ALWAYS write back, and the
            // store is observable when a load destination aliases rn
            // (rt==rn keeps the writeback value, matching Unicorn).
            if (wb) {
                ExprPtr nb = needSnap ? Expr::makeReg(kArmTmp)
                                      : base(in.rn);
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u,
                    Expr::makeBin(BinOp::Add, std::move(nb), imm(in.imm))));
            }
            break;
        }
        case Op::LoadStorePair: {
            const PairMode pm = static_cast<PairMode>(in.mode);
            const uint32_t width = accessWidth(in.size);   // per-register
            const bool wb = (pm == PairMode::PreIndex ||
                             pm == PairMode::PostIndex);
            // GPR pair loads can clobber the base register (rt or rt2
            // == rn): the SECOND half's address and any writeback must
            // still use the OLD base — snapshot it first (verified vs
            // Unicorn: ldnp x18,x11,[x18,#-0x158] faulted on a wild
            // second address before this fix).
            const bool needSnap = in.isLoad && !in.isFp &&
                (in.rd == in.rn || in.rt2 == in.rn);
            ExprPtr addrE = needSnap ? Expr::makeReg(kArmTmp)
                                     : base(in.rn);
            if (needSnap)
                out.stmts.push_back(Stmt::makeAssign(kArmTmp, base(in.rn)));
            // Effective address: base + imm (Offset/NoAlloc/PreIndex —
            // writeback runs after the access so rn is still old here);
            // PostIndex accesses the OLD base (imm feeds writeback only).
            if (pm != PairMode::PostIndex && in.imm != 0)
                addrE = Expr::makeBin(BinOp::Add, std::move(addrE),
                                      imm(in.imm));
            if (in.isFp) {
                // FP pair: regs are v0..v31 (0x4000+n); field 31 = v31.
                const uint32_t v1 = 0x4000u + in.rd;
                const uint32_t v2 = 0x4000u + in.rt2;
                // Q pairs are 128-bit AdvSIMD vector-container accesses.
                // Keep the same little-endian lo:hi representation as scalar
                // ldr/str q and structure load/store: Concat(high64, low64).
                const auto load128 = [&](const ExprPtr& a) {
                    ExprPtr lo = Expr::makeLoad(a, 8, false, 0);
                    ExprPtr hi = Expr::makeLoad(
                        Expr::makeBin(BinOp::Add, a, imm(8)), 8, false, 0);
                    return Expr::makeConcat(std::move(hi), std::move(lo));
                };
                const auto store128 = [&](const ExprPtr& a, uint32_t v) {
                    const ExprPtr value = Expr::makeReg(v);
                    out.stmts.push_back(Stmt::makeStore(
                        a, Expr::makeExtract(value, 0, 64), 8, 0));
                    out.stmts.push_back(Stmt::makeStore(
                        Expr::makeBin(BinOp::Add, a, imm(8)),
                        Expr::makeExtract(value, 64, 64), 8, 0));
                };
                if (in.isLoad) {
                    ExprPtr a = width == 16
                        ? load128(addrE)
                        : Expr::makeLoad(addrE, width, false, width);
                    ExprPtr b = width == 16
                        ? load128(Expr::makeBin(BinOp::Add, addrE, imm(width)))
                        : Expr::makeLoad(
                              Expr::makeBin(BinOp::Add, addrE, imm(width)),
                              width, false, width);
                    // Emit the second half FIRST so a rt==rt2 pair keeps
                    // the FIRST (lower-address) value, matching hw.
                    out.stmts.push_back(Stmt::makeAssign(v2, std::move(b)));
                    out.stmts.push_back(Stmt::makeAssign(v1, std::move(a)));
                } else if (width == 16) {
                    store128(addrE, v1);
                    store128(Expr::makeBin(BinOp::Add, addrE, imm(width)), v2);
                } else {
                    out.stmts.push_back(Stmt::makeStore(
                        addrE, Expr::makeReg(v1), width, width));
                    out.stmts.push_back(Stmt::makeStore(
                        Expr::makeBin(BinOp::Add, addrE, imm(width)),
                        Expr::makeReg(v2), width, width));
                }
            } else if (in.isLoad) {
                ExprPtr v1 = Expr::makeLoad(addrE, width, in.signExt, 0);
                ExprPtr a2 = Expr::makeBin(BinOp::Add, addrE, imm(width));
                ExprPtr v2 = Expr::makeLoad(std::move(a2), width, in.signExt, 0);
                if (!in.is64) { v1 = zext32(std::move(v1)); v2 = zext32(std::move(v2)); }
                // rt/rt2 == 31 (xzr): the load still executes (it can
                // fault) — stage it into a scratch register.
                const uint32_t d1 = in.rd == 31 ? kArmTmp2 : in.rd + 1;
                const uint32_t d2 = in.rt2 == 31 ? kArmTmp2 : in.rt2 + 1;
                // Emit the rt2 half FIRST: when rt==rt2 the register keeps
                // the FIRST (lower-address) loaded value, matching hw
                // (verified vs Unicorn: ldp x5,x5 -> x5 = [base]).
                out.stmts.push_back(Stmt::makeAssign(d2, std::move(v2)));
                out.stmts.push_back(Stmt::makeAssign(d1, std::move(v1)));
            } else {
                out.stmts.push_back(Stmt::makeStore(addrE, dreg(in.rd), width, 0));
                ExprPtr a2 = Expr::makeBin(BinOp::Add, addrE, imm(width));
                out.stmts.push_back(Stmt::makeStore(
                    std::move(a2), in.rt2 == 31 ? imm(0) : Expr::makeReg(in.rt2 + 1),
                    width, 0));
            }
            // Writeback after the access (both pre and post index) —
            // unconditional: imm==0 still writes back, which is
            // observable when rt/rt2 aliases rn (writeback wins over
            // the loaded value, matching Unicorn).
            if (wb) {
                ExprPtr nb = needSnap ? Expr::makeReg(kArmTmp)
                                      : base(in.rn);
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u,
                    Expr::makeBin(BinOp::Add, std::move(nb), imm(in.imm))));
            }
            break;
        }

        // ---- DP register ------------------------------------------------------
        case Op::AddSubShift: {
            ExprPtr a = opnd(in.rn);
            ExprPtr b = opnd(in.rm);
            // For 32-bit asr the shifted operand must be sign-extended so
            // Sar fills from bit 31.
            if (!in.is64 && in.shiftType == 2) b = sext32(dreg(in.rm));
            if (in.shiftAmt || in.shiftType) {
                BinOp sop;
                switch (in.shiftType & 3) {
                    case 0: sop = BinOp::Shl; break;
                    case 1: sop = BinOp::Shr; break;
                    case 2: sop = BinOp::Sar; break;
                    default: sop = BinOp::Shr; break;  // ror not valid here
                }
                b = Expr::makeBin(sop, std::move(b), imm(in.shiftAmt));
            }
            ExprPtr res = in.isSub ? Expr::makeBin(BinOp::Sub, a, b)
                                   : Expr::makeBin(BinOp::Add, a, b);
            const ExprPtr wres = wrap(std::move(res));
            if (in.setFlags) emitFlags(in.isSub, a, b, wres, nullptr, ExprPtr{});
            assign(in.rd, wres);
            break;
        }
        case Op::AddSubExt: {
            const bool idx64 = in.is64 &&
                               (in.extType == 3 || in.extType == 7);
            ExprPtr b = extendOp(in.rm, in.extType, in.extAmt, idx64);
            // rn field 31 = SP (not XZR); rd field 31 = SP when S==0.
            const ExprPtr a = spOpnd(in.rn);
            ExprPtr res = in.isSub ? Expr::makeBin(BinOp::Sub, a, b)
                                   : Expr::makeBin(BinOp::Add, a, b);
            const ExprPtr wres = wrap(std::move(res));
            if (in.setFlags) emitFlags(in.isSub, a, b, wres, nullptr, ExprPtr{});
            assignAddSub(in.rd, wres);
            break;
        }
        case Op::AddSubCarry: {
            // cin = C flag (0/1); adc: a+b+cin; sbc: a-b-(1-cin).
            const ExprPtr a = opnd(in.rn), b = opnd(in.rm);
            ExprPtr cin = flagReg(kFlagC);
            if (in.setFlags) {
                // The flag assigns overwrite kFlagC before assign(rd)
                // evaluates — snapshot the carry-in into a scratch reg.
                out.stmts.push_back(Stmt::makeAssign(kArmTmp, cin));
                cin = Expr::makeReg(kArmTmp);
            }
            ExprPtr res;
            if (!in.isSub) {
                res = Expr::makeBin(BinOp::Add,
                        Expr::makeBin(BinOp::Add, a, b), cin);
            } else {
                const ExprPtr notCin = Expr::makeBin(BinOp::Sub, one(), cin);
                res = Expr::makeBin(BinOp::Sub,
                        Expr::makeBin(BinOp::Sub, a, b), notCin);
            }
            const ExprPtr wres = wrap(std::move(res));
            if (in.setFlags) {
                // Pass carryIn so emitFlags uses the chain; resNoC is the
                // plain a+/-b result for the carry/borrow split. Flags go
                // BEFORE assign(rd): the cin read of kFlagC and the a/b
                // operand reads must see pre-instruction state.
                ExprPtr resNoC = in.isSub
                    ? Expr::makeBin(BinOp::Sub, a, b)
                    : Expr::makeBin(BinOp::Add, a, b);
                if (!in.is64) resNoC = zext32(std::move(resNoC));
                emitFlags(in.isSub, a, b, wres, &cin, resNoC);
            }
            assign(in.rd, wres);
            break;
        }
        case Op::LogicalShift: {
            const uint32_t opc = in.opc & 3;
            const bool inv = in.invert;
            BinOp bop;
            // opc 0=and 1=orr 2=eor 3=ands; invert -> bic/orn/eon/bics.
            switch ((opc << 1) | (inv ? 1u : 0u)) {
                case 0: bop = BinOp::And; break;
                case 1: bop = BinOp::And; break;   // bic = and ~b
                case 2: bop = BinOp::Or; break;
                case 3: bop = BinOp::Or; break;    // orn = or ~b
                case 4: bop = BinOp::Xor; break;
                case 5: bop = BinOp::Xor; break;  // eon = xor ~b
                default: bop = BinOp::And; break; // ands/bics
            }
            ExprPtr b = opnd(in.rm);
            if (!in.is64 && in.shiftType == 2) b = sext32(dreg(in.rm));
            if (in.shiftAmt || in.shiftType) {
                BinOp sop = in.shiftType == 0 ? BinOp::Shl
                         : in.shiftType == 1 ? BinOp::Shr : BinOp::Sar;
                b = Expr::makeBin(sop, std::move(b), imm(in.shiftAmt));
            }
            if (inv) b = Expr::makeUn(UnOp::BitNot, std::move(b));
            ExprPtr res = Expr::makeBin(bop, opnd(in.rn), std::move(b));
            const ExprPtr wres = wrap(std::move(res));
            if (opc == 3) emitLogicalFlags(wres);
            assign(in.rd, wres);
            break;
        }
        case Op::CondSelect: {
            ExprPtr a = opnd(in.rn), b = opnd(in.rm);
            // csinc/csinv/csneg modify the FALSE operand.
            switch (in.opc & 3) {
                case 1: b = Expr::makeBin(BinOp::Add, std::move(b), one()); break;  // csinc
                case 2: b = Expr::makeUn(UnOp::BitNot, std::move(b)); break;         // csinv
                case 3: b = Expr::makeUn(UnOp::Neg, std::move(b)); break;            // csneg
                default: break;
            }
            // W-form must wrap: the select operands are zext32'd but the
            // csinv/csneg transforms set high bits — wrap keeps bits[63:32]
            // clean (verified vs Unicorn: csneg w10 left garbage before).
            assign(in.rd, wrap(Expr::makeSelect(condExpr(in.cond),
                                                std::move(a), std::move(b))));
            break;
        }
        case Op::CondCompare: {
            // Compare rn vs rm/imm5; NZCV = cond ? flags(op) : nzcvImm.
            const ExprPtr a = opnd(in.rn);
            ExprPtr b = in.isImm ? imm(in.imm2) : opnd(in.rm);
            // Compute the add/sub result + flags into temporaries.
            ExprPtr res = in.isSub ? Expr::makeBin(BinOp::Sub, a, b)
                                   : Expr::makeBin(BinOp::Add, a, b);
            const ExprPtr wres = wrap(std::move(res));
            // The condition reads the OLD NZCV flags, but the four flag
            // assigns below overwrite them one by one — snapshot the
            // condition result first (verified hazard: ccmp ... ,mi
            // would read the just-written N flag).
            out.stmts.push_back(Stmt::makeAssign(
                kArmTmp, condExpr(in.cond)));
            const ExprPtr cnd = Expr::makeReg(kArmTmp);
            const int64_t nz = in.imm;   // nzcv bits[3:0]: N=3 Z=2 C=1 V=0
            const auto pick = [&](int bit, ExprPtr computed) {
                // cnd is copied (shared_ptr) — pick runs 4 times.
                return Expr::makeSelect(cnd, std::move(computed),
                                        imm((nz >> bit) & 1));
            };
            const ExprPtr sa = Expr::makeExtract(a, sb, 1);
            const ExprPtr sb2 = Expr::makeExtract(b, sb, 1);
            const ExprPtr sr = Expr::makeExtract(wres, sb, 1);
            ExprPtr fN = Expr::makeExtract(wres, sb, 1);
            ExprPtr fZ = Expr::makeBin(BinOp::Eq, wres, zero());
            ExprPtr fC, fV;
            if (!in.isSub) {
                fV = Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::Eq, sa, sb2),
                    Expr::makeBin(BinOp::Ne, sr, sa));
                fC = Expr::makeBin(BinOp::LtU, wres, a);
            } else {
                fV = Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::Ne, sa, sb2),
                    Expr::makeBin(BinOp::Ne, sr, sa));
                fC = Expr::makeBin(BinOp::GeU, a, b);
            }
            out.stmts.push_back(Stmt::makeAssign(kFlagN, pick(3, std::move(fN))));
            out.stmts.push_back(Stmt::makeAssign(kFlagZ, pick(2, std::move(fZ))));
            out.stmts.push_back(Stmt::makeAssign(kFlagC, pick(1, std::move(fC))));
            out.stmts.push_back(Stmt::makeAssign(kFlagV, pick(0, std::move(fV))));
            break;
        }
        case Op::DataProc2Src: {
            if (in.aux >= 16) {
                // CRC32 family (aux 16..23 = idx 0..7: b,h,w,x,cb,ch,cw,cx).
                // acc = Wn (always 32-bit), data = Wm or Xm by variant.
                // Result is a 32-bit Wd.
                const uint32_t idx = in.aux - 16;
                const ExprPtr acc = zext32(dreg(in.rn));
                // idx 3 (crc32x) / 7 (crc32cx) take a 64-bit Xm operand.
                const ExprPtr data = ((idx & 3) == 3)
                    ? dreg(in.rm) : zext32(dreg(in.rm));
                // Third arg packs the variant index for the emitter helper.
                ExprPtr res = Expr::makeIntrinsic(kIntrinsicA64,
                    {acc, data, imm((7u << 8) | idx)});
                assign(in.rd, zext32(std::move(res)));
                break;
            }
            const ExprPtr a = opnd(in.rn), b = opnd(in.rm);
            ExprPtr res;
            switch (in.aux % 6) {
                case 0: res = Expr::makeBin(BinOp::DivU, a, b); break;   // udiv
                case 1: res = Expr::makeBin(BinOp::Div,
                            in.is64 ? a : sext32(dreg(in.rn)),
                            in.is64 ? b : sext32(dreg(in.rm))); break;   // sdiv
                case 2: case 3: case 4: {
                    // lsl/lsr/asr: amount = rm mod datasize.
                    const uint32_t mask = in.is64 ? 63u : 31u;
                    ExprPtr amt = Expr::makeBin(BinOp::And, dreg(in.rm), imm(mask));
                    BinOp sop = in.aux == 2 ? BinOp::Shl
                             : in.aux == 3 ? BinOp::Shr : BinOp::Sar;
                    ExprPtr lhs = a;
                    if (!in.is64 && in.aux == 4) lhs = sext32(dreg(in.rn));
                    res = Expr::makeBin(sop, std::move(lhs), std::move(amt));
                    break;
                }
                default: {  // ror: intrinsic (variable rotate)
                    ExprPtr amt = Expr::makeBin(BinOp::And, dreg(in.rm),
                                                 imm(in.is64 ? 63 : 31));
                    res = Expr::makeIntrinsic(kIntrinsicA64,
                        {a, std::move(amt), imm(sel(kSelRor, in.is64))});
                    break;
                }
            }
            assign(in.rd, wrap(std::move(res)));
            break;
        }
        case Op::DataProc1Src: {
            if ((in.aux % 6) == 5) {
                // cls: the interp's clsN returns w for an all-zero operand
                // but hw gives w-1 (CLS of 0/!0 = width-1; verified vs
                // Unicorn: cls w0,wzr -> 31, cls x0,xzr -> 63). Patch the
                // operand-equal-zero case with a select.
                const ExprPtr a = opnd(in.rn);
                const uint64_t width = in.is64 ? 64 : 32;
                ExprPtr r = Expr::makeIntrinsic(kIntrinsicA64,
                    {a, imm(sel(kSelCls, in.is64))});
                r = Expr::makeSelect(Expr::makeBin(BinOp::Eq, a, zero()),
                                     imm(static_cast<int64_t>(width - 1)),
                                     std::move(r));
                assign(in.rd, std::move(r));
                break;
            }
            static const uint32_t kSub[6] = {
                kSelRbit, kSelRev16, kSelRev32, kSelRev, kSelClz, kSelCls,
            };
            const ExprPtr a = opnd(in.rn);
            assign(in.rd, Expr::makeIntrinsic(kIntrinsicA64,
                {a, imm(sel(kSub[in.aux % 6], in.is64))}));
            break;
        }
        case Op::MulDiv: {
            const ExprPtr a = opnd(in.rn), b = opnd(in.rm);
            const bool isMul = (in.rt2 == 31);
            ExprPtr prod = Expr::makeBin(BinOp::Mul, a, b);
            ExprPtr res;
            if (in.opc == 0) {          // madd / mul
                res = isMul ? std::move(prod)
                            : Expr::makeBin(BinOp::Add, prod, opnd(in.rt2));
            } else {                    // msub / mneg
                res = isMul
                    ? Expr::makeUn(UnOp::Neg, std::move(prod))
                    : Expr::makeBin(BinOp::Sub, opnd(in.rt2), std::move(prod));
            }
            assign(in.rd, wrap(std::move(res)));
            break;
        }
        case Op::MulWide: {
            // Long multiplies: 32x32 -> 64 into Xd (size==2, W sources);
            // opc 0..7 = smull umull smaddl umaddl smsubl umsubl smnegl umnegl.
            // Signedness alternates: even opc = signed.
            const bool sgn = (in.opc & 1) == 0;
            const ExprPtr a = sgn ? sext32(dreg(in.rn)) : zext32(dreg(in.rn));
            const ExprPtr b = sgn ? sext32(dreg(in.rm)) : zext32(dreg(in.rm));
            ExprPtr prod = Expr::makeBin(BinOp::Mul, a, b);
            ExprPtr res;
            const uint32_t k = in.opc & 7;
            if (k <= 1) {
                res = std::move(prod);
            } else if (k <= 3) {
                res = Expr::makeBin(BinOp::Add, std::move(prod), dreg(in.rt2));
            } else if (k <= 5) {
                res = Expr::makeBin(BinOp::Sub, dreg(in.rt2), std::move(prod));
            } else {
                res = Expr::makeUn(UnOp::Neg, std::move(prod));
            }
            assign(in.rd, std::move(res));   // is64: Xd, no wrap
            break;
        }
        case Op::MulHi: {
            // smulh/umulh: high 64 bits of the signed/unsigned 64x64
            // product. BinOp::MulH/MulHU are the XLEN high-half nodes —
            // 64-bit on this arch (arm64_interp mulhiSS/mulhiUU).
            const ExprPtr res = Expr::makeBin(
                in.invert ? BinOp::MulHU : BinOp::MulH,
                dreg(in.rn), dreg(in.rm));
            assign(in.rd, std::move(res));
            break;
        }

        // ---- scalar FP --------------------------------------------------------
        // v registers: id 0x4000+n, FP-valued (double in the emitter).
        // Field 31 is v31 (never a zero register) in FP contexts.
        case Op::FpMoveImm:
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                Expr::makeFImm(in.imm, in.invert ? 8u : 4u)));
            break;
        case Op::FpArith: {
            const bool isD = in.invert;
            const ExprPtr a = Expr::makeReg(0x4000u + in.rn);
            const ExprPtr b = Expr::makeReg(0x4000u + in.rm);
            BinOp bop;
            switch (in.opc & 7) {
                case 0: bop = isD ? BinOp::FMulD : BinOp::FMulS; break;
                case 1: bop = isD ? BinOp::FDivD : BinOp::FDivS; break;
                case 2: bop = isD ? BinOp::FAddD : BinOp::FAddS; break;
                case 3: bop = isD ? BinOp::FSubD : BinOp::FSubS; break;
                case 4: bop = isD ? BinOp::FMaxD : BinOp::FMaxS; break;
                default: bop = isD ? BinOp::FMinD : BinOp::FMinS; break;
            }
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                Expr::makeBin(bop, a, b)));
            break;
        }
        case Op::FpUnary: {
            const bool isD = in.invert;
            const ExprPtr src = Expr::makeReg(0x4000u + in.rn);
            // fjcvtzs wd, dn: JS double->int32 (round-to-zero, saturating,
            // NaN->0). No IR node -> intrinsic; result is a 32-bit int.
            if (in.opc == 6) {
                ExprPtr v = Expr::makeIntrinsic(kIntrinsicA64,
                    {src, imm(sel(kSelA64Jcvtzs, true))});
                assign(in.rd, zext32(std::move(v)));
                break;
            }
            // frint* family (opc 7..17): FP rounding modes with no IR node
            // -> intrinsic. Selector packs variant<<1 | isD.
            if (in.opc >= 7 && in.opc <= 17) {
                ExprPtr v = Expr::makeIntrinsic(kIntrinsicA64,
                    {src, imm(sel(kSelA64Frint + (in.opc - 7), isD))});
                out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                                      std::move(v)));
                break;
            }
            ExprPtr res;
            switch (in.opc) {
                case 0:  // fmov s/d, s/d (register move)
                    res = src;
                    break;
                case 1:  // fneg: flip the sign bit — a pure bit op, so
                         // NaN payloads and zero signs survive exactly
                         // (the old (-0.0)-x form canonicalized NaN).
                    res = Expr::makeBin(BinOp::Xor, src,
                        Expr::makeImm(isD ? (int64_t)0x8000000000000000ll
                                         : (int64_t)0x80000000ll));
                    break;
                case 2:  // fabs: no FP bit-op in IR -> intrinsic.
                    res = Expr::makeIntrinsic(kIntrinsicA64,
                        {src, imm(sel(kSelA64Fabs, isD))});
                    break;
                case 3:  // fsqrt
                    res = Expr::makeUn(isD ? UnOp::FSqrtD : UnOp::FSqrtS, src);
                    break;
                case 4:  // fcvt s <- d
                    res = Expr::makeUn(UnOp::FCvtSD, src);
                    break;
                case 18: // fcvt h <- s
                    res = Expr::makeUn(UnOp::FCvtHS, src);
                    break;
                case 19: // fcvt s <- h
                    res = Expr::makeUn(UnOp::FCvtSH, src);
                    break;
                default: // case 5: fcvt d <- s
                    res = Expr::makeUn(UnOp::FCvtDS, src);
                    break;
            }
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd, std::move(res)));
            break;
        }
        case Op::FpFma: {
            // Scalar fused multiply-add: Rd = (Rn*Rm) +/- Ra.
            // aux = ARM mnemonic index (o1<<1)|o0; map to the IR fmaOp
            // (0=fmadd 1=fmsub 2=fnmsub 3=fnmadd):
            //   fmadd(+p+a)->0  fmsub(-p+a)->2  fnmadd(-p-a)->3  fnmsub(p-a)->1
            static const uint32_t kFmaOpMap[4] = {0, 2, 3, 1};
            const bool isD = in.invert;
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                Expr::makeFma(kFmaOpMap[in.aux & 3], isD ? 8u : 4u,
                    Expr::makeReg(0x4000u + in.rn),
                    Expr::makeReg(0x4000u + in.rm),
                    Expr::makeReg(0x4000u + in.rt2))));
            break;
        }
        case Op::FpCmp:
        case Op::FpCondCmp: {
            // fcmp/fcmpe and fccmp/fccmpe write NZCV. For fccmp the flags
            // are selected by the condition (else branch = nzcv immediate).
            const bool isD = in.invert;
            BinOp lt = isD ? BinOp::FLtD : BinOp::FLtS;
            BinOp eq = isD ? BinOp::FEqD : BinOp::FEqS;
            const ExprPtr a = Expr::makeReg(0x4000u + in.rn);
            ExprPtr b;
            if (in.op == Op::FpCmp && in.isImm) {
                b = Expr::makeFImm(0, isD ? 8u : 4u);   // +0.0
            } else {
                b = Expr::makeReg(0x4000u + in.rm);
            }
            // lt/gt/eq are int 0/1; unordered (NaN) = !(lt|gt|eq).
            const ExprPtr l = Expr::makeBin(lt, a, b);
            const ExprPtr g = Expr::makeBin(lt, b, a);
            const ExprPtr e = Expr::makeBin(eq, a, b);
            const ExprPtr any = Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::Or, l, g), e);
            const ExprPtr unord = Expr::makeBin(BinOp::Xor, any, one());
            ExprPtr fN = l, fZ = e;
            // fcmp C = "not less-than" (a>=b incl. equal) or unordered.
            ExprPtr fC = Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::Or, g, e), unord);
            ExprPtr fV = unord;
            if (in.op == Op::FpCondCmp) {
                // fccmp: cond ? fcmp-flags : nzcv imm (N=3 Z=2 C=1 V=0).
                // Snapshot the condition into kArmTmp first: the four
                // flag assigns below overwrite NZCV one by one, and a
                // live flagReg(kFlagZ) read in a later Select would see
                // the just-written value (same hazard as ccmp, see the
                // DataProcImm flag path).
                out.stmts.push_back(Stmt::makeAssign(
                    kArmTmp, condExpr(in.cond)));
                const ExprPtr cnd = Expr::makeReg(kArmTmp);
                const int64_t nz = in.imm;
                const auto pick = [&](int bit, ExprPtr computed) {
                    return Expr::makeSelect(cnd, std::move(computed),
                                            imm((nz >> bit) & 1));
                };
                fN = pick(3, std::move(fN));
                fZ = pick(2, std::move(fZ));
                fC = pick(1, std::move(fC));
                fV = pick(0, std::move(fV));
            }
            out.stmts.push_back(Stmt::makeAssign(kFlagN, std::move(fN)));
            out.stmts.push_back(Stmt::makeAssign(kFlagZ, std::move(fZ)));
            out.stmts.push_back(Stmt::makeAssign(kFlagC, std::move(fC)));
            out.stmts.push_back(Stmt::makeAssign(kFlagV, std::move(fV)));
            break;
        }
        case Op::FpCondSel:
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                Expr::makeSelect(condExpr(in.cond),
                    Expr::makeReg(0x4000u + in.rn),
                    Expr::makeReg(0x4000u + in.rm))));
            break;
        case Op::FpCvt: {
            const bool isD = in.invert;         // FP type: 0=S 1=D
            const bool sf = in.is64;            // int side width
            const uint32_t opc = in.opc;
            const uint32_t rmode = in.aux;
            if (opc == 6 || opc == 7) {
                // fmov general (bit move): only equal widths decoded —
                // sf==0: W<->S, sf==1: X<->D.
                if (!sf) {
                    if (opc == 7) {   // fmov s, w  (GP -> FP)
                        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                            Expr::makeUn(UnOp::FMvWX, zext32(dreg(in.rn)))));
                    } else {          // fmov w, s  (FP -> GP)
                        assign(in.rd, zext32(Expr::makeUn(UnOp::FMvXW,
                            Expr::makeReg(0x4000u + in.rn))));
                    }
                } else {
                    // 64-bit bit move via intrinsic (no IR node).
                    const ExprPtr src = (opc == 7)
                        ? dreg(in.rn) : Expr::makeReg(0x4000u + in.rn);
                    // detail: kind=1 (mov64), bit9 toFp = (opc==7)
                    const uint32_t detail = (1u << 8) | ((opc == 7 ? 1u : 0u) << 9);
                    ExprPtr v = Expr::makeIntrinsic(kIntrinsicA64,
                        {src, imm(detail)});
                    if (opc == 7)
                        out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd, v));
                    else
                        assign(in.rd, std::move(v));
                }
                break;
            }
            // Numeric conversions. Try the dedicated UnOps first; anything
            // involving 64-bit ints, non-trunc rounding, fixed-point scale,
            // or D<->int64 goes through the kIntrinsicA64 packed-detail
            // helper. imm2 != 0 marks the fixed-point forms (fbits).
            const bool fixed = (in.imm2 != 0);
            const bool toFp = (opc == 2 || opc == 3);   // scvtf/ucvtf
            const bool uns = (opc == 1 || opc == 3 || opc == 5);
            // rounding: opc 0/1 -> rmode field; opc 2/3 -> nearest(0);
            // opc 4/5 -> away(4).
            const uint32_t rm = (opc <= 1) ? rmode : (opc <= 3 ? 0u : 4u);
            ExprPtr res;
            bool done = false;
            if (!fixed && toFp) {
                // int -> FP. UnOps cover 32-bit int sources:
                //   S dest: FCvtSW/SWU;  D dest: FCvtDW/DWVU (w->d).
                if (!sf) {
                    if (!isD) {
                        res = Expr::makeUn(uns ? UnOp::FCvtSWU : UnOp::FCvtSW,
                                           zext32(dreg(in.rn)));
                    } else {
                        res = Expr::makeUn(uns ? UnOp::FCvtDWU : UnOp::FCvtDW,
                                           zext32(dreg(in.rn)));
                    }
                    done = true;
                }
            } else if (!fixed) {
                // FP -> int. UnOps cover 32-bit int dests at fcvtz only:
                //   S src: FCvtWS/WUS;  D src: FCvtWD/WUD.
                if (rm == 3 && !sf) {
                    if (!isD) {
                        res = Expr::makeUn(uns ? UnOp::FCvtWUS : UnOp::FCvtWS,
                            Expr::makeReg(0x4000u + in.rn));
                    } else {
                        res = Expr::makeUn(uns ? UnOp::FCvtWUD : UnOp::FCvtWD,
                            Expr::makeReg(0x4000u + in.rn));
                    }
                    done = true;
                }
            }
            if (done) {
                if (toFp) {
                    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                                          std::move(res)));
                } else {
                    assign(in.rd, zext32(std::move(res)));
                }
            } else {
                // Intrinsic fallback: detail packs the conversion spec.
                //   [0] intIs64  [1] toFp  [2] uns  [3:5] rmode
                //   [6:7] fpw(0=S,1=D)  [8] kind(0=cvt)  [9] movToFp
                //   [10] fixed-point (imm2 = fbits carried as 3rd arg)
                //   [11] cvt marker — without it small details (e.g.
                //        scvtf s<-x = 3) collide with the scalar
                //        intrinsic selector range (sub<<1|is64 <= 39)
                //        and get mis-dispatched as rbit/rev16/etc.
                const uint32_t detail =
                    (sf ? 1u : 0u) | (toFp ? 2u : 0u) | (uns ? 4u : 0u) |
                    ((rm & 7u) << 3) | ((isD ? 1u : 0u) << 6) |
                    (fixed ? (1u << 10) : 0u) | (1u << 11);
                const ExprPtr src = toFp
                    ? opnd(in.rn) : Expr::makeReg(0x4000u + in.rn);
                std::vector<ExprPtr> iargs{src, imm(detail)};
                if (fixed) iargs.push_back(imm(in.imm2));   // fbits
                ExprPtr v = Expr::makeIntrinsic(kIntrinsicA64,
                                                std::move(iargs));
                if (toFp) {
                    out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd, v));
                } else {
                    assign(in.rd, sf ? std::move(v) : zext32(std::move(v)));
                }
            }
            break;
        }

        // ---- exclusive / atomic load-store ------------------------------------
        case Op::Exclusive: {
            const uint32_t width = accessWidth(in.size);
            // Pair LOADS clobber rd before the second element's address
            // is evaluated when rd == rn (ldxp w13,w4,[x13]): snapshot
            // the base so both halves use the OLD address register —
            // same hazard the LDP pair lift handles with kArmTmp.
            const bool needSnap = in.isLoad && in.isPair &&
                                  in.rd == in.rn;
            ExprPtr addrE = needSnap ? Expr::makeReg(kArmTmp)
                                     : base(in.rn);
            if (needSnap)
                out.stmts.push_back(
                    Stmt::makeAssign(kArmTmp, base(in.rn)));
            const bool is64v = (in.size == 3);
            // Opaque marker: reservation/exclusivity is a side effect the IR
            // cannot express; also prevents load/store forwarding across it.
            const auto marker = [&] {
                out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            };
            if (in.isLoad) {
                // rt/rt2 == 31 (xzr): the access still executes — it can
                // fault — so stage it into a scratch register instead of
                // dropping the whole stmt (same convention as LoadStore).
                auto ldst = [&](uint32_t rt, const ExprPtr& a) {
                    ExprPtr v = Expr::makeLoad(a, width, false, 0);
                    if (!is64v) v = zext32(std::move(v));
                    out.stmts.push_back(Stmt::makeAssign(
                        rt == 31 ? kArmTmp2 : rt + 1, std::move(v)));
                };
                // Pair order: rt2's assign runs LAST so a rt==rt2 pair
                // keeps the SECOND (higher-address) value — verified vs
                // Unicorn: ldxp w0,w0,[x2] yields the upper half (unlike
                // ldp, where the lower half wins).
                ldst(in.rd, addrE);
                if (in.isPair) {
                    ExprPtr a2 = Expr::makeBin(BinOp::Add, addrE, imm(width));
                    ldst(in.rt2, a2);
                }
            } else {
                auto st = [&](uint32_t rt, const ExprPtr& a) {
                    ExprPtr v = is64v ? dreg(rt) : zext32(dreg(rt));
                    out.stmts.push_back(Stmt::makeStore(a, std::move(v),
                                                      width, 0));
                };
                st(in.rd, addrE);
                if (in.isPair) {
                    ExprPtr a2 = Expr::makeBin(BinOp::Add, addrE, imm(width));
                    st(in.rt2, a2);
                }
                // Status register Rs (rm field): model success (0). Field 31
                // = XZR/WZR -> dropped by assign().
                assign(in.rm, imm(0));
            }
            marker();
            break;
        }
        case Op::Cas: {
            // cas/casl/casa/casal Ws, Wt, [Xn]: Ws always receives the OLD
            // memory value; the Wt store happens only when old == Ws.
            // The IR has no conditional store, so emit
            //   [Xn] <- (old == Ws) ? Wt : old
            // — a failed compare writes the same bytes back (observably
            // identical on normal memory; only write-protected targets
            // could tell the difference). Ws is read by the store expr
            // BEFORE the assign below overwrites it (stmt order).
            const uint32_t width = accessWidth(in.size);
            const uint32_t ebits = width * 8;
            const bool is64v = (in.size == 3);
            const ExprPtr addrE = base(in.rn);
            // Stage the pre-access value into a scratch register: the
            // Ws assign runs AFTER the store, so a Load expr there would
            // read the just-written (new) contents on a successful CAS.
            out.stmts.push_back(Stmt::makeAssign(kArmTmp,
                Expr::makeLoad(addrE, width, false, 0)));
            ExprPtr old = Expr::makeReg(kArmTmp);
            if (!is64v) old = zext32(std::move(old));
            ExprPtr exp = is64v ? dreg(in.rm) : zext32(dreg(in.rm));
            ExprPtr nw = is64v ? dreg(in.rd) : zext32(dreg(in.rd));
            const bool subw = (width < 8);
            const uint64_t mask = subw
                ? ((uint64_t{1} << ebits) - 1) : ~uint64_t{0};
            ExprPtr oldM = subw
                ? Expr::makeBin(BinOp::And, old, imm(static_cast<int64_t>(mask)))
                : old;
            ExprPtr expM = subw
                ? Expr::makeBin(BinOp::And, exp, imm(static_cast<int64_t>(mask)))
                : exp;
            ExprPtr newM = subw
                ? Expr::makeBin(BinOp::And, nw, imm(static_cast<int64_t>(mask)))
                : nw;
            // Build the compare BEFORE the makeSelect call: oldM is an
            // argument to BOTH the Eq and the else arm, and hoisting it
            // out of the call's argument list removes the dependence on
            // unspecified argument evaluation order (a sibling std::move
            // could otherwise null oldM before makeBin reads it,
            // collapsing the condition to Opaque).
            ExprPtr casEq = Expr::makeBin(BinOp::Eq, oldM, expM);
            ExprPtr stored = Expr::makeSelect(std::move(casEq),
                                              std::move(newM),
                                              std::move(oldM));
            if (subw)
                stored = Expr::makeBin(BinOp::And, std::move(stored),
                                       imm(static_cast<int64_t>(mask)));
            out.stmts.push_back(Stmt::makeStore(addrE, std::move(stored),
                                                width, 0));
            assign(in.rm, std::move(old));   // Ws <- old (dropped if 31)
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            break;
        }
        case Op::Atomic: {
            // LSE read-modify-write: Rs <- old, [Rn] <- f(old, Rt).
            const uint32_t width = accessWidth(in.size);   // bytes
            const uint32_t ebits = width * 8;
            const bool is64v = (in.size == 3);
            // rd receives the old value BEFORE the store stmt runs, and
            // the store's address/operand exprs are evaluated after that
            // assign — alias rd==rn or rd==rt2 would read the clobbered
            // register. Snapshot whichever is needed (verified hazard:
            // ldadd x5,x5,[x5] stored to the loaded value's address).
            const bool needAddr = (in.rd == in.rn);
            const bool needOper = (in.rd == in.rt2);
            ExprPtr addrE = needAddr ? Expr::makeReg(kArmTmp)
                                     : base(in.rn);
            if (needAddr)
                out.stmts.push_back(
                    Stmt::makeAssign(kArmTmp, base(in.rn)));
            ExprPtr old = Expr::makeLoad(addrE, width, false, 0);
            // Operand Rt (rt2 field): W for size<3, X for size==3.
            ExprPtr oper = is64v ? dreg(in.rt2) : zext32(dreg(in.rt2));
            if (needOper) {
                out.stmts.push_back(Stmt::makeAssign(kArmTmp2, oper));
                oper = Expr::makeReg(kArmTmp2);
            }
            // Mask operands to the access width for sub-word forms.
            const bool subw = (width < 8);
            const uint64_t mask = subw ? ((uint64_t{1} << ebits) - 1) : ~uint64_t{0};
            ExprPtr oldM = subw
                ? Expr::makeBin(BinOp::And, old, imm(static_cast<int64_t>(mask)))
                : old;
            ExprPtr opM = subw
                ? Expr::makeBin(BinOp::And, oper, imm(static_cast<int64_t>(mask)))
                : oper;
            // Signed-compare operands sign-extended to 64.
            const auto toSigned = [&](const ExprPtr& e) -> ExprPtr {
                if (width == 8) return e;
                return Expr::makeSignExt(Expr::makeExtract(e, 0, ebits), 64);
            };
            ExprPtr nw;
            switch (in.opc & 15) {
                case 0:  // ldadd
                    nw = Expr::makeBin(BinOp::Add, oldM, opM); break;
                case 1:  // ldclr
                    nw = Expr::makeBin(BinOp::And, oldM,
                        Expr::makeUn(UnOp::BitNot, opM)); break;
                case 2:  // ldeor
                    nw = Expr::makeBin(BinOp::Xor, oldM, opM); break;
                case 3:  // ldset / swp store the operand
                case 8:
                    nw = opM; break;
                case 4:  // ldsmax
                    nw = Expr::makeSelect(
                        Expr::makeBin(BinOp::Gt,
                            toSigned(opM), toSigned(oldM)), opM, oldM); break;
                case 5:  // ldsmin
                    nw = Expr::makeSelect(
                        Expr::makeBin(BinOp::Lt,
                            toSigned(opM), toSigned(oldM)), opM, oldM); break;
                case 6:  // ldumax
                    nw = Expr::makeSelect(
                        Expr::makeBin(BinOp::GtU, opM, oldM), opM, oldM); break;
                default: // case 7: ldumin
                    nw = Expr::makeSelect(
                        Expr::makeBin(BinOp::LtU, opM, oldM), opM, oldM); break;
            }
            if (subw)
                nw = Expr::makeBin(BinOp::And, std::move(nw),
                                   imm(static_cast<int64_t>(mask)));
            // Rs (rd field) receives the old value.
            ExprPtr oldOut = old;
            if (!is64v) oldOut = zext32(std::move(oldOut));
            assign(in.rd, std::move(oldOut));
            out.stmts.push_back(Stmt::makeStore(addrE, std::move(nw), width, 0));
            // Ordering (A/R bits) + atomicity: opaque marker.
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            break;
        }

        // ---- FEAT_MOPS memory copy/set ------------------------------------
        case Op::Mops: {
            // Each stage performs an implementation-defined amount of memory
            // work and carries internal state in the writeback registers and
            // PSTATE.C. Do not invent a fixed memory expansion: preserve an
            // explicit side effect and conservatively invalidate exactly the
            // architectural writeback state.
            out.stmts.push_back(Stmt::makeSyscall(kScUnsupported));
            assign(in.rd, Expr::makeOpaque());
            assign(in.rn, Expr::makeOpaque());   // byte count writeback
            if (in.aux <= 6)
                assign(in.rm, Expr::makeOpaque());   // copy source writeback
            out.stmts.push_back(Stmt::makeAssign(kFlagC, Expr::makeOpaque()));
            break;
        }

        // ---- scalar AdvSIMD forms ------------------------------------------
        case Op::VecScalar: {
            const ExprPtr src = vreg(in.rn);
            ExprPtr result;
            if (in.aux == 1) {
                // ADDP Dd, Vn.2D: exact integer sum of the two 64-bit lanes.
                result = Expr::makeBin(BinOp::Add, vLane(src, 0, 64),
                                       vLane(src, 1, 64));
            } else {
                // CMGE Dd, Dn, #0: signed comparison, producing an all-ones
                // or zero 64-bit scalar mask. This is integer comparison, not
                // a PSTATE flag update.
                ExprPtr cond = Expr::makeBin(BinOp::Ge, vLane(src, 0, 64),
                                             vZero(64));
                result = Expr::makeSelect(std::move(cond), vOnes(64),
                                          vZero(64));
            }
            // Scalar D writes zero the upper half of the containing V register.
            std::vector<ExprPtr> lanes;
            lanes.push_back(std::move(result));
            lanes.push_back(vZero(64));
            out.stmts.push_back(Stmt::makeAssign(0x4000u + in.rd,
                                                 vJoin(std::move(lanes), 64)));
            break;
        }

        // ---- Memory Tagging Extension -------------------------------------
        case Op::Mte: {
            if (in.aux == 7) {
                // GMI is exact integer arithmetic: insert the allocation
                // tag index from Xn/SP[59:56] into the 16-bit mask Xm.
                ExprPtr tag = Expr::makeZeroExt(
                    Expr::makeExtract(base(in.rn), 56, 4), 64);
                ExprPtr bit = Expr::makeBin(BinOp::Shl, imm(1),
                                            std::move(tag));
                assign(in.rd, Expr::makeBin(BinOp::Or, dreg(in.rm),
                                            std::move(bit)));
                break;
            }

            // Allocation-tag memory/state is hardening metadata outside the
            // IR. As with PAC/BTI, dropping the tag operation does not change
            // the algorithmic dataflow being decompiled: LDG/IRG alter only
            // pointer tag bits [59:56], while the address bits are exactly
            // their input address. Model those results as the underlying
            // address (instead of opaque zeroes — that destroyed every MTE
            // malloc/free memory access), keep STG/ST2G tag-only writes
            // silent, and model STZG/STZ2G's architecturally visible data
            // zeroing exactly.
            const ExprPtr oldBase = base(in.rn);
            ExprPtr access = oldBase;
            if (in.mode != 1 && in.imm != 0)
                access = Expr::makeBin(BinOp::Add, oldBase, imm(in.imm));

            if (in.aux == 1) {          // ldg: address result + ignored tag
                assign(in.rd, access);
                break;
            }
            if (in.aux == 6) {          // irg: random tag bits ignored
                if (in.rd == 31)
                    out.stmts.push_back(Stmt::makeAssign(33u, base(in.rn)));
                else
                    assign(in.rd, base(in.rn));
                break;
            }

            // STZG/STZ2G zero one/two 16-byte granules. The allocation-tag
            // write itself is metadata; these are the exact data stores.
            if (in.aux == 3 || in.aux == 5) {
                const int stores = (in.aux == 3) ? 2 : 4;
                for (int i = 0; i < stores; ++i) {
                    ExprPtr a = access;
                    if (i)
                        a = Expr::makeBin(BinOp::Add, access, imm(i * 8));
                    out.stmts.push_back(Stmt::makeStore(
                        std::move(a), imm(0), 8, 0));
                }
            }

            // Post- and pre-index forms write base+imm after the access.
            if (in.mode == 1 || in.mode == 3) {
                ExprPtr wb = oldBase;
                if (in.imm != 0)
                    wb = Expr::makeBin(BinOp::Add, oldBase, imm(in.imm));
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u, std::move(wb)));
            }
            break;
        }

        // ---- scalable-vector boundary -------------------------------------
        case Op::Sve: {
            if (in.aux == 3) {
                // DUP/mov z.<elem>, w/xn: the replicated element is exact
                // in every lane, so the modeled low 128 bits of the
                // scalable vector are exact even though the full VL is not.
                const int eb = 8 << (in.size & 3);
                const int lanes = 128 / eb;
                const ExprPtr lane = Expr::makeExtract(dreg(in.rn), 0,
                                                       static_cast<uint32_t>(eb));
                std::vector<ExprPtr> xs(static_cast<size_t>(lanes), lane);
                out.stmts.push_back(Stmt::makeAssign(
                    0x4000u + in.rd, vJoin(std::move(xs))));
                break;
            }
            // VL-dependent scalar counts/addends and predicate state are
            // implementation-dependent or outside the current register
            // model. Keep an explicit side-effect marker and make any
            // scalar destination opaque rather than truncating the CFG.
            out.stmts.push_back(Stmt::makeSyscall(kScVector));
            if (in.aux == 1) {
                assign(in.rd, Expr::makeOpaque());
            } else if (in.aux == 2) {
                if (in.rd == 31)
                    out.stmts.push_back(Stmt::makeAssign(33u,
                                                         Expr::makeOpaque()));
                else
                    assign(in.rd, Expr::makeOpaque());
            } else if (in.aux == 7) {
                // WHILELO writes predicate state outside the model and sets
                // First/None/!Last flags; V is architecturally zero. Avoid
                // leaving stale integer-condition flags visible to later code.
                out.stmts.push_back(Stmt::makeAssign(kFlagN, Expr::makeOpaque()));
                out.stmts.push_back(Stmt::makeAssign(kFlagZ, Expr::makeOpaque()));
                out.stmts.push_back(Stmt::makeAssign(kFlagC, Expr::makeOpaque()));
                out.stmts.push_back(Stmt::makeAssign(kFlagV, imm(0)));
            }
            break;
        }

        // ---- Advanced SIMD vector ops --------------------------------------
        case Op::VecThreeSame:
        case Op::VecMisc:
        case Op::VecPermute:
        case Op::VecShiftImm:
        case Op::VecModImm:
        case Op::VecIndexed:
            liftVec(in, out);
            break;
        case Op::VecLdst:
            liftVecLdst(in, out);
            break;

        case Op::Invalid:
        default:
            out.stmts.push_back(Stmt::makeSyscall(arm64::kScArmBase));
            break;
    }

    // Same per-instruction insnAddr stamping contract as the RV/x64
    // lifters (db xrefs and the IR path emulator's siteAddr use it).
    for (auto& s : out.stmts) s.insnAddr = in.pc;
    out.term.insnAddr = in.pc;
    return out;
}

}  // namespace arm64
}  // namespace dc
