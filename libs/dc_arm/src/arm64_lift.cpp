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
//   * System/exception instructions (svc/hvc/smc/brk/hlt/dcps/msr/mrs/
//     non-nop hints/barriers/daif/eret/drps) become opaque Syscall
//     markers (kScArmBase + op*0x10000 + imm16) so they are never
//     silently deleted; mrs additionally defines its Rd as Opaque.
//   * Bit-reverse/byte-reverse/clz/cls/register-ror have no IR node;
//     they emit kIntrinsicA64 with a packed (subop,width) selector.
//
// Known IR limitation (inherited, documented in rv64_lift.cpp): Imm
// constants are int64; 64-bit masks with bit63 set print/behave as
// negative — the bit pattern is preserved.

#include "arm64_common.hpp"

#include "dc/arch.hpp"

namespace dc {
namespace arm64 {
namespace {

// Intrinsic selector sub-ops (packed as subop<<8 | width-in-bits/32? —
// see emit: selector = subop * 2 + (is64 ? 1 : 0)).
enum IntrSel : uint32_t {
    kSelRbit = 0, kSelRev16 = 1, kSelRev32 = 2, kSelRev = 3,
    kSelClz = 4, kSelCls = 5, kSelRor = 6,
};

uint32_t sel(uint32_t sub, bool is64) { return (sub << 1) | (is64 ? 1u : 0u); }

}  // namespace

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
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    // Base register (SP-context): field 31 = sp (id 33).
    const auto base = [&](uint32_t n) -> ExprPtr {
        return Expr::makeReg(n == 31 ? 33u : n + 1u);
    };
    // Branch-register read: field 31 = x30/lr (id 31).
    const auto breg = [&](uint32_t n) -> ExprPtr {
        return Expr::makeReg(n == 31 ? 31u : n + 1u);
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
            case 14: return one();                     // al
            default: return zero();                    // nv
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

        ExprPtr C, V;
        const ExprPtr sa = Expr::makeExtract(a, sb, 1);
        const ExprPtr sb_ = Expr::makeExtract(b, sb, 1);
        const ExprPtr sr = Expr::makeExtract(res, sb, 1);
        if (!isSub) {
            // V = (sa == sb) && (sr != sa)
            V = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Eq, sa, sb_),
                Expr::makeBin(BinOp::Ne, sr, sa));
            if (carryIn) {
                // a + b + cin: carry(a+b) | carry((a+b wrapped)+cin).
                // resNoC is the WRAPPED a+b; res is the wrapped total.
                const ExprPtr ab = resNoC ? resNoC : res;
                C = Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::LtU, ab, a),
                    Expr::makeBin(BinOp::LtU, res, ab));
            } else {
                // Plain add: carry-out iff res <u a.
                C = Expr::makeBin(BinOp::LtU, res, a);
            }
        } else {
            // V = (sa != sb) && (sr != sa)  (carry-in ignored — approx)
            V = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Ne, sa, sb_),
                Expr::makeBin(BinOp::Ne, sr, sa));
            if (carryIn) {
                // a - b - (1-cin): borrow = (a<b) | (a>=b && (a-b) <u (1-cin)).
                const ExprPtr notCin = Expr::makeBin(
                    BinOp::Sub, one(), *carryIn);
                const ExprPtr b1 = Expr::makeBin(BinOp::LtU, a, b);
                const ExprPtr diffRaw = Expr::makeBin(BinOp::Sub, a, b);
                const ExprPtr diff = in.is64 ? diffRaw : zext32(diffRaw);
                const ExprPtr b2 = Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::GeU, a, b),
                    Expr::makeBin(BinOp::LtU, diff, notCin));
                const ExprPtr borrow = Expr::makeBin(BinOp::Or, b1, b2);
                C = Expr::makeBin(BinOp::Xor, borrow, one());
            } else {
                // Plain sub: carry = NOT borrow = a >=u b.
                C = Expr::makeBin(BinOp::GeU, a, b);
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
            case AddrMode::PostIndex:
            case AddrMode::PreIndex: {
                ExprPtr a = base(m.rn);
                if (m.imm != 0)
                    a = Expr::makeBin(BinOp::Add, std::move(a), imm(m.imm));
                return a;
            }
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
            const ExprPtr a = opnd(in.rn);
            const ExprPtr b = imm(in.imm);
            ExprPtr res = in.isSub ? Expr::makeBin(BinOp::Sub, a, b)
                                   : Expr::makeBin(BinOp::Add, a, b);
            const ExprPtr wres = wrap(std::move(res));
            assign(in.rd, wres);
            if (in.setFlags)
                emitFlags(in.isSub, a, b, wres, nullptr, ExprPtr{});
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
            assign(in.rd, wres);
            if (in.opc == 3) emitLogicalFlags(wres);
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
            bool opaque = false;
            if (immr <= imms) {
                const int64_t fwidth = imms - immr + 1;
                ExprPtr field = Expr::makeExtract(src, static_cast<int>(immr),
                                                  static_cast<int>(fwidth));
                switch (in.opc) {
                    case 0:  // sbfm: sign-extend field
                        res = Expr::makeSignExt(std::move(field), in.is64 ? 64 : 32);
                        break;
                    case 2:  // ubfm: zero-extend field
                        res = std::move(field);
                        break;
                    default: {  // bfm: insert src[0:fwidth) at immr
                        const uint64_t fmask = fwidth >= 64
                            ? ~uint64_t{0}
                            : (((uint64_t{1} << fwidth) - 1) << immr);
                        const uint64_t kmask = ~fmask;
                        ExprPtr keep = Expr::makeBin(BinOp::And, dreg(in.rd),
                                                     imm(static_cast<int64_t>(kmask)));
                        ExprPtr ins = Expr::makeBin(BinOp::Shl,
                            Expr::makeZeroExt(Expr::makeExtract(src, 0,
                                static_cast<int>(fwidth)), 64), imm(immr));
                        res = Expr::makeBin(BinOp::Or, std::move(keep), std::move(ins));
                        break;
                    }
                }
                (void)width;
            } else {
                // immr > imms: wrapped bitfield forms — not modeled.
                opaque = true;
            }
            if (opaque) {
                assign(in.rd, Expr::makeOpaque());
            } else {
                assign(in.rd, wrap(std::move(res)));
            }
            break;
        }
        case Op::Extract: {
            // extr rd, rn, rm, #lsb — concat(rm:rn) >> lsb, low w bits.
            const int64_t lsb = in.imm;
            const uint32_t ww = in.is64 ? 64u : 32u;
            ExprPtr res;
            if (lsb == 0) {
                res = opnd(in.rn);
            } else {
                const ExprPtr a = opnd(in.rn), b = opnd(in.rm);
                if (in.is64) {
                    res = Expr::makeBin(BinOp::Or,
                        Expr::makeBin(BinOp::Shr, a, imm(lsb)),
                        Expr::makeBin(BinOp::Shl, b, imm(ww - lsb)));
                } else {
                    res = zext32(Expr::makeBin(BinOp::Or,
                        Expr::makeBin(BinOp::Shr, a, imm(lsb)),
                        Expr::makeBin(BinOp::Shl, b, imm(ww - lsb))));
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
            out.term.kind = TermKind::Return;
            break;

        // Exception/system: opaque side-effect markers.
        case Op::Svc: case Op::Hvc: case Op::Smc:
        case Op::Brk: case Op::Hlt: case Op::Dcps:
        case Op::Dsb: case Op::Dmb: case Op::Isb: case Op::Clrex:
        case Op::DaifSet: case Op::DaifClr:
        case Op::Eret: case Op::Drps:
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            break;
        case Op::Hint:
            if (in.imm == 0) break;   // nop: no statement
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            break;
        case Op::Msr:
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            break;
        case Op::Mrs:
            out.stmts.push_back(Stmt::makeSyscall(sysScNum(in)));
            if (in.rd != 31)
                out.stmts.push_back(Stmt::makeAssign(
                    in.rd + 1, Expr::makeOpaque()));
            break;

        // ---- loads / stores ---------------------------------------------------
        case Op::LoadStore: {
            const bool prfm = (in.opc == 3 && in.size == 3);
            const uint32_t width = accessWidth(in.size);
            const AddrMode mode = static_cast<AddrMode>(in.mode);
            const bool wbPre = (mode == AddrMode::PreIndex);
            const bool wbPost = (mode == AddrMode::PostIndex);
            // Pre-index: base += imm before the access.
            if (wbPre && in.imm != 0) {
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u,
                    Expr::makeBin(BinOp::Add, base(in.rn), imm(in.imm))));
            }
            const ExprPtr addrE = memAddr(in);
            if (!prfm) {
                if (in.isLoad) {
                    // prfm handled above; loads:
                    ExprPtr v = Expr::makeLoad(addrE, width, in.signExt, 0);
                    // W-dest loads (incl. sign-ext-W) zero-extend low32.
                    if (!in.is64) v = zext32(std::move(v));
                    assign(in.rd, std::move(v));
                } else {
                    out.stmts.push_back(Stmt::makeStore(
                        addrE, dreg(in.rd), width, 0));
                }
            }
            // Post-index: base += imm after the access.
            if (wbPost && in.imm != 0) {
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u,
                    Expr::makeBin(BinOp::Add, base(in.rn), imm(in.imm))));
            }
            break;
        }
        case Op::LoadStorePair: {
            const PairMode pm = static_cast<PairMode>(in.mode);
            const uint32_t width = accessWidth(in.size);   // per-register
            const bool wbPre = (pm == PairMode::PreIndex);
            const bool wbPost = (pm == PairMode::PostIndex);
            // Pair byte offset is already scaled in imm (imm7 * access).
            if (wbPre && in.imm != 0) {
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u,
                    Expr::makeBin(BinOp::Add, base(in.rn), imm(in.imm))));
            }
            // Effective address: base + imm (Offset/NoAlloc) or base
            // (PostIndex uses old base).
            ExprPtr addrE = base(in.rn);
            if (pm != PairMode::PostIndex && in.imm != 0)
                addrE = Expr::makeBin(BinOp::Add, std::move(addrE), imm(in.imm));
            const uint32_t rt2id = in.rt2 == 31 ? 0u : in.rt2 + 1u;
            if (in.isLoad) {
                ExprPtr v1 = Expr::makeLoad(addrE, width, in.signExt, 0);
                ExprPtr a2 = Expr::makeBin(BinOp::Add, addrE, imm(width));
                ExprPtr v2 = Expr::makeLoad(std::move(a2), width, in.signExt, 0);
                if (!in.is64) { v1 = zext32(std::move(v1)); v2 = zext32(std::move(v2)); }
                assign(in.rd, std::move(v1));
                if (in.rt2 != 31)
                    out.stmts.push_back(Stmt::makeAssign(rt2id, std::move(v2)));
            } else {
                out.stmts.push_back(Stmt::makeStore(addrE, dreg(in.rd), width, 0));
                ExprPtr a2 = Expr::makeBin(BinOp::Add, addrE, imm(width));
                out.stmts.push_back(Stmt::makeStore(
                    std::move(a2), in.rt2 == 31 ? imm(0) : Expr::makeReg(in.rt2 + 1),
                    width, 0));
            }
            if (wbPost && in.imm != 0) {
                out.stmts.push_back(Stmt::makeAssign(
                    in.rn == 31 ? 33u : in.rn + 1u,
                    Expr::makeBin(BinOp::Add, base(in.rn), imm(in.imm))));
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
            assign(in.rd, wres);
            if (in.setFlags) emitFlags(in.isSub, a, b, wres, nullptr, ExprPtr{});
            break;
        }
        case Op::AddSubExt: {
            const bool idx64 = in.is64 &&
                               (in.extType == 3 || in.extType == 7);
            ExprPtr b = extendOp(in.rm, in.extType, in.extAmt, idx64);
            const ExprPtr a = opnd(in.rn);
            ExprPtr res = in.isSub ? Expr::makeBin(BinOp::Sub, a, b)
                                   : Expr::makeBin(BinOp::Add, a, b);
            const ExprPtr wres = wrap(std::move(res));
            assign(in.rd, wres);
            if (in.setFlags) emitFlags(in.isSub, a, b, wres, nullptr, ExprPtr{});
            break;
        }
        case Op::AddSubCarry: {
            // cin = C flag (0/1); adc: a+b+cin; sbc: a-b-(1-cin).
            const ExprPtr cin = flagReg(kFlagC);
            const ExprPtr a = opnd(in.rn), b = opnd(in.rm);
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
            assign(in.rd, wres);
            if (in.setFlags) {
                // Pass carryIn so emitFlags uses the chain; resNoC is the
                // plain a+/-b result for the carry/borrow split.
                ExprPtr resNoC = in.isSub
                    ? Expr::makeBin(BinOp::Sub, a, b)
                    : Expr::makeBin(BinOp::Add, a, b);
                if (!in.is64) resNoC = zext32(std::move(resNoC));
                emitFlags(in.isSub, a, b, wres, &cin, resNoC);
            }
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
            assign(in.rd, wres);
            if (opc == 3) emitLogicalFlags(wres);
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
            assign(in.rd, Expr::makeSelect(condExpr(in.cond), std::move(a), std::move(b)));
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
            const ExprPtr cnd = condExpr(in.cond);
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

        case Op::Invalid:
        default:
            out.stmts.push_back(Stmt::makeSyscall(arm64::kScArmBase));
            break;
    }

    out.term.insnAddr = in.pc;
    return out;
}

}  // namespace arm64
}  // namespace dc
