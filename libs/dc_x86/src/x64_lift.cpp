// x86-64 IR lifter (BUILD_PLAN Phase 2, x86-64 slice) — bounded subset.
//
// Coverage (mnemonic -> IR):
//   mov (incl. movabs imm64 and moffs forms Zydis reports as MOV),
//   movzx, movsx, movsxd, lea
//   add, or, adc, sbb, and, sub, xor, cmp, test   (reg/r-mem/imm forms)
//   inc, dec, neg, not
//   shl, shr, sar                            (imm count + CL count)
//   imul                                           (1/2/3-operand forms)
//   push, pop, call, ret, jmp, jcc (all cc),
//   jcxz/jecxz/jrcxz, loop/loope/loopne
//   xchg, nop, endbr32/64, pause
//   cmovcc (all), setcc (all)
//   cbw, cwde, cdqe, cwd, cdq, cqo, leave
//   clc, stc, cmc                                   (CF only)
//
// Everything else (x87, SSE/AVX, string ops, mul/div, bit ops, far
// control flow, priv/syscall insns, segment ops, ...) lifts to an
// opaque Syscall marker statement + Fall terminator so it remains
// visible as a side effect and is never silently deleted by passes.
//
// FLAGS MODEL (lazy EFLAGS): ALU ops assign pseudo-registers
// kFlagCF/ZF/SF/OF/PF (0x600..0x604) BEFORE the destination write so the
// flag expressions read pre-instruction operand values. jcc/setcc/cmovcc/
// adc/sbb read those pseudo-registers. adc/sbb snapshot CF into
// kScratchReg before the flag writes so both the result and the new CF
// see the OLD carry (a plain reg read after the CF assign would see the
// new one — the "flag double-emit" hazard this ordering avoids).
// Width-correctness: flags are computed on the operand-width window
// (8/16/32/64) — ZF/SF/PF/CF/OF are exact for add/sub/logic/inc/dec/neg/
// cmp/test at all widths; adc/sbb OF ignores the carry-in at 64 bits
// (documented imprecision); shift OF is only modeled for count==1 and
// shift CF only for immediate counts (CL-count shifts assign CF/OF=0,
// preserved when the masked count is 0 — documented imprecision);
// PF is computed exactly via CPop; AF/DF are NOT modeled (no consumer
// in the supported set — DF-using string ops are unsupported).
// inc/dec preserve CF (no assign), matching the architecture.
//
// SEMANTIC NOTES / LIMITATIONS:
//   * Sub-64-bit register writes preserve the unwritten upper bits via
//     Concat/Extract (x86 partial-register semantics); 32-bit writes
//     zero-extend (x86-64 rule).
//   * `call` is modeled as a Call stmt only — the pushed return address
//     and rsp adjustment are implicit (the ABI restores rsp before ret).
//   * `ret imm16` emits an rsp += imm16 assign before Return.
//   * imul one-operand 64-bit form uses Intrinsic id 1 ("x86 mulh64s")
//     for the signed high half — no 64x64->128 BinOp exists yet.
//   * High-byte registers AH/CH/DH/BH are rejected (unsupported marker).
//   * RIP-relative memory uses pc+length as the base (correct).
//   * Segment overrides (fs/gs) are ignored.
//   * loop/jcxz-family decrement RCX (64-bit form; the addr-size
//     ECX/CX variants are not distinguished — documented).
//   * xchg with a memory operand whose address register is also the
//     other operand (`xchg rax, [rax]`) reads the NEW base — accepted
//     imprecision for a pathological encoding.

#include "x64_common.hpp"

#include <Zydis.h>

#include <cstdint>
#include <limits>
#include <vector>

namespace dc {
namespace x64 {
namespace {

// Intrinsic id for signed 64x64 -> high-64 multiply (imul r64 one-op
// form). Kept in the dc_x86-local id space; emit/passes treat unknown
// intrinsics opaquely.
constexpr uint32_t kIntrinsicMulH64S = 1;

uint64_t maskFor(int w) {
    return w >= 64 ? ~uint64_t{0} : ((uint64_t{1} << w) - 1);
}

// Signed bound of a w-bit operand: min/max representable signed value.
int64_t minSignedFor(int w) {
    if (w >= 64) return std::numeric_limits<int64_t>::min();
    return -(int64_t{1} << (w - 1));
}
int64_t maxSignedFor(int w) {
    if (w >= 64) return std::numeric_limits<int64_t>::max();
    return (int64_t{1} << (w - 1)) - 1;
}

// Which ALU family a mnemonic belongs to (drives flag computation).
enum class AluKind { Add, Adc, Sub, Sbb, Logic };

// Normalized condition codes shared by jcc/cmovcc/setcc.
enum class Cond : uint8_t {
    O, NO, B, NB, BE, NBE, L, NL, LE, NLE, S, NS, P, NP, Z, NZ
};

struct Lifter {
    const ZydisDecodedInstruction& insn;
    const ZydisDecodedOperand* ops;
    int nops;
    Addr pc;
    LiftedInsn out;
    // Explicit (visible) operands in Intel-syntax order.
    std::vector<const ZydisDecodedOperand*> vis;

    Lifter(const ZydisDecodedInstruction& i, const ZydisDecodedOperand* o,
           Addr p)
        : insn(i), ops(o), nops(static_cast<int>(i.operand_count)), pc(p) {
        for (int k = 0; k < nops; ++k) {
            if (ops[k].visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT)
                vis.push_back(&ops[k]);
        }
    }

    // ------------------------------------------------------------------
    // Expr helpers
    // ------------------------------------------------------------------
    static ExprPtr imm(int64_t v) { return Expr::makeImm(v); }
    static ExprPtr regE(uint32_t id) { return Expr::makeReg(id); }

    // Mask an expr to the low `w` bits (identity for w >= 64).
    static ExprPtr maskTo(ExprPtr e, int w) {
        if (w >= 64) return e;
        return Expr::makeExtract(std::move(e), 0, w);
    }
    static ExprPtr zextTo(ExprPtr e, int w) {
        if (w >= 64) return e;
        return Expr::makeZeroExt(std::move(e), w);
    }
    static ExprPtr sextTo(ExprPtr e, int w) {
        if (w >= 64) return e;
        return Expr::makeSignExt(std::move(e), w);
    }

    void assign(uint32_t dst, ExprPtr v) {
        out.stmts.push_back(Stmt::makeAssign(dst, std::move(v)));
    }
    void assignFlag(uint32_t flag, ExprPtr v) {
        out.stmts.push_back(Stmt::makeAssign(flag, std::move(v)));
    }
    static ExprPtr flagVal(uint32_t flag) { return Expr::makeReg(flag); }
    static ExprPtr isZero(ExprPtr e) {
        return Expr::makeBin(BinOp::Eq, std::move(e), imm(0));
    }
    static ExprPtr notZero(ExprPtr e) {
        return Expr::makeBin(BinOp::Ne, std::move(e), imm(0));
    }
    // Logical NOT of a known 0/1 expr (flag values, comparisons).
    static ExprPtr logNot(ExprPtr e) { return isZero(std::move(e)); }
    static ExprPtr logAnd(ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::And, std::move(a), std::move(b));
    }
    static ExprPtr logOr(ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Or, std::move(a), std::move(b));
    }
    static ExprPtr logXor(ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Xor, std::move(a), std::move(b));
    }

    // Parity flag: 1 when the low byte of `v` (a w-bit pattern, w >= 8)
    // has even parity. PF = (popcount(low8) & 1) == 0.
    static ExprPtr parityFlag(const ExprPtr& v) {
        ExprPtr low8 = Expr::makeExtract(v, 0, 8);
        ExprPtr cnt = Expr::makeUn(UnOp::CPop, std::move(low8));
        ExprPtr odd = Expr::makeBin(BinOp::And, std::move(cnt), imm(1));
        return isZero(std::move(odd));
    }

    // ZF/SF/PF assigns shared by every flag-writing op. `resZ` is the
    // masked w-bit result pattern.
    void emitLogicFlags(const ExprPtr& resZ, int w) {
        assignFlag(kFlagZF, isZero(resZ));
        assignFlag(kFlagSF, Expr::makeExtract(resZ, w - 1, 1));
        assignFlag(kFlagPF, parityFlag(resZ));
    }

    // ------------------------------------------------------------------
    // Operand reads
    // ------------------------------------------------------------------
    // w-bit "pattern" of a register: value in [0, 2^w). For w == 64 the
    // raw 64-bit register expr; below that an Extract of the low bits.
    ExprPtr readGprPattern(uint32_t id, int w) const {
        ExprPtr r = regE(id);
        return w >= 64 ? r : Expr::makeExtract(std::move(r), 0, w);
    }

    // Effective address expr for a memory operand: [base + index*scale +
    // disp]. RIP/EIP-relative uses pc+length. Absolute (no base/index)
    // uses the displacement alone. Segment overrides are ignored.
    ExprPtr addrExpr(const ZydisDecodedOperand& m) const {
        ExprPtr addr;
        bool have = false;
        const ZydisRegister base = m.mem.base;
        if (base == ZYDIS_REGISTER_RIP || base == ZYDIS_REGISTER_EIP) {
            addr = imm(static_cast<int64_t>(pc + insn.length));
            have = true;
        } else if (base != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(base);
            if (id == 0) return nullptr;
            addr = regE(id);
            have = true;
        }
        const ZydisRegister index = m.mem.index;
        if (index != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(index);
            if (id == 0) return nullptr;
            ExprPtr idx = regE(id);
            const uint32_t scale = m.mem.scale == 0 ? 1 : m.mem.scale;
            if (scale != 1)
                idx = Expr::makeBin(BinOp::Mul, imm(scale), std::move(idx));
            addr = have ? Expr::makeBin(BinOp::Add, std::move(addr),
                                        std::move(idx))
                        : std::move(idx);
            have = true;
        }
        const int64_t disp = m.mem.disp.has_displacement
                                 ? m.mem.disp.value
                                 : 0;
        if (disp != 0 || !have) {
            ExprPtr d = imm(disp);
            addr = have ? Expr::makeBin(BinOp::Add, std::move(addr),
                                        std::move(d))
                        : std::move(d);
            have = true;
        }
        return have ? addr : imm(0);
    }

    // w-bit pattern for any operand. `wHint` is the ALU operand width
    // used for immediates (their own size field is unreliable). Returns
    // nullptr for unsupported operand kinds (XMM/vector, high-byte regs,
    // non-64-bit memory, segment regs, ...).
    ExprPtr readOpPattern(const ZydisDecodedOperand& op, int wHint) const {
        switch (op.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER: {
                const ZydisRegister r = op.reg.value;
                if (isHighByteReg(r)) return nullptr;
                const uint32_t id = gprId(r);
                if (id != 0) {
                    const int w = operandWidthBits(op);
                    if (w != 8 && w != 16 && w != 32 && w != 64) return nullptr;
                    return readGprPattern(id, w);
                }
                return nullptr;  // XMM/vector/segment/IP — unsupported
            }
            case ZYDIS_OPERAND_TYPE_MEMORY: {
                const int w = operandWidthBits(op);
                if (w != 8 && w != 16 && w != 32 && w != 64) return nullptr;
                if (op.mem.type != ZYDIS_MEMOP_TYPE_MEM) return nullptr;
                ExprPtr a = addrExpr(op);
                if (!a) return nullptr;
                // Plain (non-sign-extending) load: the w-bit pattern.
                return Expr::makeLoad(std::move(a),
                                      static_cast<uint32_t>(w / 8), false);
            }
            case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
                // Pattern at the ALU width: the low wHint bits of the
                // decoded immediate (sign- or zero-extended forms agree
                // on the low bits).
                const int w = wHint > 0 ? wHint : 64;
                const uint64_t pat =
                    static_cast<uint64_t>(op.imm.value.s) & maskFor(w);
                ExprPtr v = imm(static_cast<int64_t>(pat));
                return w >= 64 ? v : Expr::makeExtract(std::move(v), 0, w);
            }
            default:
                return nullptr;
        }
    }

    // Width (bits) of an operand for dst-write decisions.
    static int widthOf(const ZydisDecodedOperand& op) {
        const int w = operandWidthBits(op);
        return (w == 8 || w == 16 || w == 32 || w == 64) ? w : 0;
    }

    // True when `op` can be a write destination (register GPR or plain
    // memory). Used to pre-validate before emitting flag statements.
    bool canWriteDst(const ZydisDecodedOperand& op) const {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            return gprId(op.reg.value) != 0 &&
                   !isHighByteReg(op.reg.value);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            return op.mem.type == ZYDIS_MEMOP_TYPE_MEM;
        }
        return false;
    }

    // Write a w-bit masked pattern into a GPR destination, modeling
    // partial-register writes: 32-bit writes zero-extend; 8/16-bit
    // writes preserve the upper bits via Concat.
    void writeGpr(uint32_t id, ExprPtr val, int w) {
        switch (w) {
            case 64:
                assign(id, std::move(val));
                break;
            case 32:
                assign(id, zextTo(std::move(val), 64));
                break;
            case 16: {
                ExprPtr hi = Expr::makeExtract(regE(id), 16, 48);
                ExprPtr lo = zextTo(std::move(val), 16);
                assign(id, Expr::makeConcat(std::move(hi), std::move(lo)));
                break;
            }
            case 8: {
                ExprPtr hi = Expr::makeExtract(regE(id), 8, 56);
                ExprPtr lo = zextTo(std::move(val), 8);
                assign(id, Expr::makeConcat(std::move(hi), std::move(lo)));
                break;
            }
            default:
                break;
        }
    }

    // Store a w-bit pattern to a memory destination.
    bool writeMem(const ZydisDecodedOperand& op, ExprPtr val, int w) {
        if (w % 8 != 0) return false;
        ExprPtr a = addrExpr(op);
        if (!a) return false;
        out.stmts.push_back(
            Stmt::makeStore(std::move(a), std::move(val),
                            static_cast<uint32_t>(w / 8)));
        return true;
    }

    // Write `val` (w-bit pattern) to a register-or-memory destination.
    bool writeDst(const ZydisDecodedOperand& op, ExprPtr val, int w) {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const uint32_t id = gprId(op.reg.value);
            if (id == 0 || isHighByteReg(op.reg.value)) return false;
            writeGpr(id, std::move(val), w);
            return true;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) return writeMem(op, val, w);
        return false;
    }

    // ------------------------------------------------------------------
    // Flags
    // ------------------------------------------------------------------
    // Sign-extended 64-bit view of a w-bit pattern (w < 64 only; for
    // w == 64 the pattern IS the signed value already).
    ExprPtr signedView(const ExprPtr& pat, int w) const {
        return w >= 64 ? pat : sextTo(pat, 64);
    }

    // Emit CF/OF for add/sub families. `kind` selects add vs sub; `adc`/
    // `sbb` pass a non-null cfIn (a snapshot of the OLD CF — see the
    // header note; callers must assign kScratchReg = CF before the flag
    // writes). Emits assigns in order: caller must invoke BEFORE the
    // destination write.
    void emitArithFlags(const ExprPtr& pA, const ExprPtr& pB, int w,
                        AluKind kind, const ExprPtr& resZ,
                        const ExprPtr& cfIn) {
        const bool isAdd = (kind == AluKind::Add || kind == AluKind::Adc);
        const bool hasCfIn = cfIn != nullptr;

        // ZF/SF/PF from the masked result.
        emitLogicFlags(resZ, w);

        if (w >= 64) {
            // 64-bit carry/overflow via the dedicated Flag ops. For
            // adc/sbb the carry-in corner is OR-ed in for CF; OF ignores
            // the carry-in (documented).
            ExprPtr cf;
            ExprPtr of;
            if (isAdd) {
                cf = Expr::makeFlag(FlagOp::CarryAdd, pA, pB);
                of = Expr::makeFlag(FlagOp::OverflowAdd, pA, pB);
            } else {
                cf = Expr::makeFlag(FlagOp::CarrySub, pA, pB);
                of = Expr::makeFlag(FlagOp::OverflowSub, pA, pB);
            }
            if (hasCfIn) {
                // a+b+cf carries iff a+b == 2^64-1 && cf (the wrapped
                // partial sum is all-ones); sbb borrows iff a-b == 0 &&
                // cf. OF ignores the carry-in (documented).
                const ExprPtr wrapped =
                    isAdd ? Expr::makeBin(BinOp::Add, pA, pB)
                          : Expr::makeBin(BinOp::Sub, pA, pB);
                const ExprPtr edge = isAdd
                    ? Expr::makeBin(BinOp::Eq, wrapped, imm(-1))
                    : isZero(wrapped);
                cf = logOr(std::move(cf),
                           logAnd(std::move(edge), cfIn));
            }
            assignFlag(kFlagCF, std::move(cf));
            assignFlag(kFlagOF, std::move(of));
            return;
        }

        // w < 64: operands are exact int64 values in [0, 2^w).
        const uint64_t mask = maskFor(w);
        const ExprPtr aS = signedView(pA, w);
        const ExprPtr bS = signedView(pB, w);
        const ExprPtr resS = sextTo(resZ, 64);

        ExprPtr cf;
        ExprPtr of;
        if (isAdd) {
            const ExprPtr t = Expr::makeBin(BinOp::Add, pA, pB);
            ExprPtr carry1 =
                Expr::makeBin(BinOp::GtU, t, imm(static_cast<int64_t>(mask)));
            if (hasCfIn) {
                // t == mask && cf -> one more carry; result adds cf.
                const ExprPtr edge =
                    Expr::makeBin(BinOp::Eq, t, imm(static_cast<int64_t>(mask)));
                cf = logOr(std::move(carry1), logAnd(std::move(edge), cfIn));
                const ExprPtr sumS = Expr::makeBin(
                    BinOp::Add, aS, Expr::makeBin(BinOp::Add, bS, cfIn));
                of = Expr::makeBin(BinOp::Ne, std::move(sumS), resS);
            } else {
                cf = std::move(carry1);
                const ExprPtr sumS =
                    Expr::makeBin(BinOp::Add, aS, bS);
                of = Expr::makeBin(BinOp::Ne, std::move(sumS), resS);
            }
        } else {
            const ExprPtr d = Expr::makeBin(BinOp::Sub, pA, pB);
            ExprPtr borrow =
                Expr::makeBin(BinOp::LtU, pA, pB);
            if (hasCfIn) {
                const ExprPtr edge = isZero(d);
                cf = logOr(std::move(borrow), logAnd(std::move(edge), cfIn));
                const ExprPtr diffS = Expr::makeBin(
                    BinOp::Sub, aS, Expr::makeBin(BinOp::Add, bS, cfIn));
                of = Expr::makeBin(BinOp::Ne, std::move(diffS), resS);
            } else {
                cf = std::move(borrow);
                const ExprPtr diffS =
                    Expr::makeBin(BinOp::Sub, aS, bS);
                of = Expr::makeBin(BinOp::Ne, std::move(diffS), resS);
            }
        }
        assignFlag(kFlagCF, std::move(cf));
        assignFlag(kFlagOF, std::move(of));
    }

    // CF=0/OF=0 for logic ops.
    void emitLogicCF_OF0() {
        assignFlag(kFlagCF, imm(0));
        assignFlag(kFlagOF, imm(0));
    }

    // ------------------------------------------------------------------
    // Control-flow / condition helpers
    // ------------------------------------------------------------------
    // First operand (of any visibility) with the given Zydis type, or
    // nullptr. Used for branch/call targets whose operand may be marked
    // implicit by some Zydis versions.
    const ZydisDecodedOperand* findOperand(ZydisOperandType t) const {
        for (int k = 0; k < nops; ++k)
            if (ops[k].type == t) return &ops[k];
        return nullptr;
    }

    // Absolute target of a relative-immediate control operand
    // (branches, calls): runtime_address + insn.length + displacement.
    Addr relTarget(const ZydisDecodedOperand& op) const {
        return maskAddr(pc + insn.length + op.imm.value.s, 64);
    }

    // The control operand of a branch/call/jump: the first explicit
    // operand when present, else the first IMMEDIATE operand anywhere.
    const ZydisDecodedOperand* ctrlOperand() const {
        if (!vis.empty()) return vis[0];
        return findOperand(ZYDIS_OPERAND_TYPE_IMMEDIATE);
    }

    // Target expr for indirect jmp/call: register -> reg value,
    // memory -> 64-bit load. nullptr for unsupported forms.
    ExprPtr indirectTarget(const ZydisDecodedOperand& op) const {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (isHighByteReg(op.reg.value)) return nullptr;
            const uint32_t id = gprId(op.reg.value);
            if (id == 0) return nullptr;
            return regE(id);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (op.mem.type != ZYDIS_MEMOP_TYPE_MEM) return nullptr;
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a), 8, false);
        }
        return nullptr;
    }

    // 0/1 condition expr for a normalized Cond, reading the lazy EFLAGS
    // pseudo-registers. Returns nullptr for an out-of-range code.
    ExprPtr condExpr(Cond c) const {
        const auto F = [](uint32_t f) { return Expr::makeReg(f); };
        switch (c) {
            case Cond::O:  return F(kFlagOF);
            case Cond::NO: return isZero(F(kFlagOF));
            case Cond::B:  return F(kFlagCF);
            case Cond::NB: return isZero(F(kFlagCF));
            case Cond::BE: return logOr(F(kFlagCF), F(kFlagZF));
            case Cond::NBE: return isZero(logOr(F(kFlagCF), F(kFlagZF)));
            case Cond::L:  return logXor(F(kFlagSF), F(kFlagOF));
            case Cond::NL: return Expr::makeBin(BinOp::Eq, F(kFlagSF), F(kFlagOF));
            case Cond::LE: return logOr(F(kFlagZF), logXor(F(kFlagSF), F(kFlagOF)));
            case Cond::NLE: return isZero(logOr(F(kFlagZF), logXor(F(kFlagSF), F(kFlagOF))));
            case Cond::S:  return F(kFlagSF);
            case Cond::NS: return isZero(F(kFlagSF));
            case Cond::P:  return F(kFlagPF);
            case Cond::NP: return isZero(F(kFlagPF));
            case Cond::Z:  return F(kFlagZF);
            case Cond::NZ: return isZero(F(kFlagZF));
        }
        return nullptr;
    }

    static bool isJcc(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_JNO:
            case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_JNB:
            case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_JNBE:
            case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_JNL:
            case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_JNLE:
            case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_JNS:
            case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_JNP:
            case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_JNZ:
                return true;
            default: return false;
        }
    }
    static bool isCmov(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_CMOVO: case ZYDIS_MNEMONIC_CMOVNO:
            case ZYDIS_MNEMONIC_CMOVB: case ZYDIS_MNEMONIC_CMOVNB:
            case ZYDIS_MNEMONIC_CMOVBE: case ZYDIS_MNEMONIC_CMOVNBE:
            case ZYDIS_MNEMONIC_CMOVL: case ZYDIS_MNEMONIC_CMOVNL:
            case ZYDIS_MNEMONIC_CMOVLE: case ZYDIS_MNEMONIC_CMOVNLE:
            case ZYDIS_MNEMONIC_CMOVS: case ZYDIS_MNEMONIC_CMOVNS:
            case ZYDIS_MNEMONIC_CMOVP: case ZYDIS_MNEMONIC_CMOVNP:
            case ZYDIS_MNEMONIC_CMOVZ: case ZYDIS_MNEMONIC_CMOVNZ:
                return true;
            default: return false;
        }
    }
    static bool isSetcc(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_SETNO:
            case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_SETNB:
            case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_SETNBE:
            case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_SETNL:
            case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_SETNLE:
            case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_SETNS:
            case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_SETNP:
            case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_SETNZ:
                return true;
            default: return false;
        }
    }
    // Map any cc-family mnemonic to its normalized Cond.
    static Cond condOf(ZydisMnemonic m) {
        // Normalize by mnemonic suffix patterns: the Zydis names differ
        // only in prefix (J*/CMOV*/SET*). Compare via small lookup.
        switch (m) {
            case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_CMOVO:
            case ZYDIS_MNEMONIC_SETO: return Cond::O;
            case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_CMOVNO:
            case ZYDIS_MNEMONIC_SETNO: return Cond::NO;
            case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_CMOVB:
            case ZYDIS_MNEMONIC_SETB: return Cond::B;
            case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_CMOVNB:
            case ZYDIS_MNEMONIC_SETNB: return Cond::NB;
            case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_CMOVBE:
            case ZYDIS_MNEMONIC_SETBE: return Cond::BE;
            case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_CMOVNBE:
            case ZYDIS_MNEMONIC_SETNBE: return Cond::NBE;
            case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_CMOVL:
            case ZYDIS_MNEMONIC_SETL: return Cond::L;
            case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_CMOVNL:
            case ZYDIS_MNEMONIC_SETNL: return Cond::NL;
            case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_CMOVLE:
            case ZYDIS_MNEMONIC_SETLE: return Cond::LE;
            case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_CMOVNLE:
            case ZYDIS_MNEMONIC_SETNLE: return Cond::NLE;
            case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_CMOVS:
            case ZYDIS_MNEMONIC_SETS: return Cond::S;
            case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_CMOVNS:
            case ZYDIS_MNEMONIC_SETNS: return Cond::NS;
            case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_CMOVP:
            case ZYDIS_MNEMONIC_SETP: return Cond::P;
            case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_CMOVNP:
            case ZYDIS_MNEMONIC_SETNP: return Cond::NP;
            case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_CMOVZ:
            case ZYDIS_MNEMONIC_SETZ: return Cond::Z;
            case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_CMOVNZ:
            case ZYDIS_MNEMONIC_SETNZ: return Cond::NZ;
            default: return Cond::NZ;  // unreachable — callers check
        }
    }

    // SysV integer argument registers as call-arg exprs (mirrors the
    // RV lifter passing a0..a7). FP args carry no expression slots.
    std::vector<ExprPtr> callArgs() const {
        std::vector<ExprPtr> list;
        for (uint32_t r : x64Arch().conv.intArgRegs)
            list.push_back(regE(r));
        return list;
    }

    // ------------------------------------------------------------------
    // Instruction lifters — each returns false when the operand shape is
    // not supported (caller emits the opaque marker).
    // ------------------------------------------------------------------

    // Two-operand ALU: dst OP src where src may be r/m/imm. Covers
    // add/or/adc/sbb/and/sub/xor/cmp/test.
    bool liftAlu2(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0) return false;
        // cmp/test have no writeback; everything else writes dst.
        const bool noWrite = (m == ZYDIS_MNEMONIC_CMP ||
                              m == ZYDIS_MNEMONIC_TEST);
        if (noWrite && d.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        // Validate the destination before emitting flag statements so a
        // rejected shape never leaves partial IR behind.
        if (!noWrite && !canWriteDst(d)) return false;

        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;

        AluKind kind;
        BinOp bop;
        switch (m) {
            case ZYDIS_MNEMONIC_ADD: kind = AluKind::Add; bop = BinOp::Add; break;
            case ZYDIS_MNEMONIC_ADC: kind = AluKind::Adc; bop = BinOp::Add; break;
            case ZYDIS_MNEMONIC_SUB: kind = AluKind::Sub; bop = BinOp::Sub; break;
            case ZYDIS_MNEMONIC_SBB: kind = AluKind::Sbb; bop = BinOp::Sub; break;
            case ZYDIS_MNEMONIC_OR:  kind = AluKind::Logic; bop = BinOp::Or; break;
            case ZYDIS_MNEMONIC_AND: kind = AluKind::Logic; bop = BinOp::And; break;
            case ZYDIS_MNEMONIC_XOR: kind = AluKind::Logic; bop = BinOp::Xor; break;
            case ZYDIS_MNEMONIC_CMP: kind = AluKind::Sub; bop = BinOp::Sub; break;
            case ZYDIS_MNEMONIC_TEST: kind = AluKind::Logic; bop = BinOp::And; break;
            default: return false;
        }

        const bool isAdd = (kind == AluKind::Add || kind == AluKind::Adc);
        const bool hasCfIn = (m == ZYDIS_MNEMONIC_ADC ||
                              m == ZYDIS_MNEMONIC_SBB);
        ExprPtr cfIn;
        if (hasCfIn) {
            // Snapshot OLD CF into the scratch pseudo BEFORE any flag
            // assign: resZ and the new-CF expr both read it, and the CF
            // assign below would otherwise clobber the value they see.
            assign(kScratchReg, flagVal(kFlagCF));
            cfIn = regE(kScratchReg);
        }

        // Result pattern (masked to w bits).
        ExprPtr resZ;
        if (kind == AluKind::Logic || w >= 64) {
            resZ = Expr::makeBin(bop, pA, pB);
            if (hasCfIn && w >= 64)
                resZ = Expr::makeBin(
                    isAdd ? BinOp::Add : BinOp::Sub, std::move(resZ), cfIn);
            if (w < 64) resZ = maskTo(std::move(resZ), w);
        } else {
            // w < 64 arith: exact int64 intermediate, then mask.
            ExprPtr t = Expr::makeBin(bop, pA, pB);
            if (hasCfIn)
                t = Expr::makeBin(isAdd ? BinOp::Add : BinOp::Sub,
                                  std::move(t), cfIn);
            resZ = maskTo(std::move(t), w);
        }

        // Flags FIRST (they read pre-write operand values).
        if (kind == AluKind::Logic) {
            emitLogicCF_OF0();
            emitLogicFlags(resZ, w);
        } else {
            // emitArithFlags emits ZF/SF/PF itself — exactly once.
            emitArithFlags(pA, pB, w, kind, resZ, cfIn);
        }

        if (!noWrite) {
            if (!writeDst(d, std::move(resZ), w)) return false;
        }
        return true;
    }

    bool liftMov() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0) return false;
        // mov overwrites dst — no read of the old value, no flags.
        ExprPtr pB = readOpPattern(s, w);
        if (!pB) return false;
        return writeDst(d, std::move(pB), w);
    }

    // movzx / movsx / movsxd: dst = extend(src at srcW bits).
    bool liftMovExt(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        const int dstW = widthOf(d);
        const int srcW = widthOf(s);
        if (dstW != 32 && dstW != 64) return false;
        if (srcW != 8 && srcW != 16 && srcW != 32) return false;
        if (srcW >= dstW) return false;

        // srcW-bit pattern of the source.
        ExprPtr p;
        if (s.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (isHighByteReg(s.reg.value)) return false;
            const uint32_t id = gprId(s.reg.value);
            if (id == 0) return false;
            p = Expr::makeExtract(regE(id), 0, srcW);
        } else if (s.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (s.mem.type != ZYDIS_MEMOP_TYPE_MEM) return false;
            ExprPtr a = addrExpr(s);
            if (!a) return false;
            p = Expr::makeExtract(
                Expr::makeLoad(std::move(a),
                               static_cast<uint32_t>(srcW / 8), false),
                0, srcW);
        } else {
            return false;  // movzx/movsx have no immediate form
        }

        const bool sign = (m != ZYDIS_MNEMONIC_MOVZX);
        ExprPtr ext = sign ? sextTo(std::move(p), dstW)
                           : zextTo(std::move(p), dstW);
        return writeDst(d, std::move(ext), dstW);
    }

    bool liftLea() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& m = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            m.type != ZYDIS_OPERAND_TYPE_MEMORY) {
            return false;
        }
        if (isHighByteReg(d.reg.value)) return false;
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w != 16 && w != 32 && w != 64) return false;
        ExprPtr a = addrExpr(m);
        if (!a) return false;
        // lea r32 truncates the effective address to 32 bits (then
        // zero-extends via the 32-bit write rule).
        ExprPtr val = (w >= 64) ? a : maskTo(std::move(a), w);
        writeGpr(id, std::move(val), w);
        return true;
    }

    bool liftIncDec(ZydisMnemonic m) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        const bool isInc = (m == ZYDIS_MNEMONIC_INC);
        ExprPtr resZ = maskTo(
            Expr::makeBin(isInc ? BinOp::Add : BinOp::Sub,
                          pA, imm(1)),
            w);
        // ZF/SF/PF + OF; CF is preserved (no assign — matches x86).
        emitLogicFlags(resZ, w);
        const ExprPtr oldS = signedView(pA, w);
        const int64_t bound = isInc ? maxSignedFor(w) : minSignedFor(w);
        assignFlag(kFlagOF, Expr::makeBin(BinOp::Eq, oldS, imm(bound)));
        return writeDst(d, std::move(resZ), w);
    }

    bool liftNegNot(ZydisMnemonic m) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        if (m == ZYDIS_MNEMONIC_NOT) {
            // Bitwise NOT: no flags affected.
            ExprPtr resZ = (w >= 64) ? Expr::makeUn(UnOp::BitNot, pA)
                                     : maskTo(Expr::makeUn(UnOp::BitNot, pA), w);
            return writeDst(d, std::move(resZ), w);
        }
        // NEG: dst = 0 - dst.
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, imm(0), pA), w);
        emitLogicFlags(resZ, w);
        assignFlag(kFlagCF, notZero(pA));          // CF = (dst != 0)
        assignFlag(kFlagOF,
                   Expr::makeBin(BinOp::Eq, signedView(pA, w),
                                 imm(minSignedFor(w))));
        return writeDst(d, std::move(resZ), w);
    }

    bool liftShift(ZydisMnemonic m) {
        if (vis.empty()) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;

        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst = false;
        uint64_t cntVal = 1;  // D1 /r form: implicit count of 1
        ExprPtr cntExpr = imm(1);
        if (vis.size() >= 2) {
            const ZydisDecodedOperand& c = *vis[1];
            if (c.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                cntIsConst = true;
                cntVal = static_cast<uint64_t>(c.imm.value.u) & cntMask;
                cntExpr = imm(static_cast<int64_t>(cntVal));
            } else if (c.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       gprId(c.reg.value) == kRcx &&
                       !isHighByteReg(c.reg.value)) {
                // CL count: low 8 bits of rcx masked to 5/6 bits.
                cntExpr = Expr::makeBin(
                    BinOp::And, Expr::makeExtract(regE(kRcx), 0, 8),
                    imm(cntMask));
            } else {
                return false;
            }
        }
        // Masked count of 0 leaves dst and ALL flags unchanged.
        if (cntIsConst && cntVal == 0) return true;

        const bool isShl = (m == ZYDIS_MNEMONIC_SHL);
        const bool isSar = (m == ZYDIS_MNEMONIC_SAR);
        // Const count wider than the operand (8/16-bit only): result 0.
        const bool zeroResult =
            cntIsConst && cntVal > static_cast<uint64_t>(w);

        ExprPtr resZ;
        if (zeroResult) {
            resZ = imm(0);
        } else if (isSar) {
            ExprPtr wide = (w >= 64) ? pA : sextTo(pA, 64);
            resZ = maskTo(Expr::makeBin(BinOp::Sar, std::move(wide),
                                        cntExpr),
                          w);
        } else {
            const BinOp sop = isShl ? BinOp::Shl : BinOp::Shr;
            resZ = maskTo(Expr::makeBin(sop, pA, cntExpr), w);
        }

        // ZF/SF/PF from the result (idempotent when a CL count masks to
        // 0 at runtime — resZ then equals the unchanged dst pattern).
        emitLogicFlags(resZ, w);

        if (cntIsConst) {
            if (zeroResult) {
                assignFlag(kFlagCF, imm(0));
                assignFlag(kFlagOF, imm(0));
            } else {
                // CF = last bit shifted out (exact for 1 <= cnt <= w).
                ExprPtr cf = isShl
                    ? Expr::makeExtract(pA, w - static_cast<int>(cntVal), 1)
                    : Expr::makeExtract(pA, static_cast<int>(cntVal) - 1, 1);
                assignFlag(kFlagCF, cf);
                if (cntVal == 1) {
                    // OF only defined for count == 1: shl/shr ->
                    // msb(result) XOR CF; sar -> 0. Larger counts are
                    // architecturally undefined; model as 0.
                    ExprPtr of = isSar
                        ? imm(0)
                        : logXor(Expr::makeExtract(resZ, w - 1, 1), cf);
                    assignFlag(kFlagOF, std::move(of));
                } else {
                    assignFlag(kFlagOF, imm(0));
                }
            }
        } else {
            // CL count: the shifted-out bit position is not a constant,
            // so CF/OF cannot be expressed. Preserve them when the
            // masked count is 0, else model as 0 (documented).
            ExprPtr keep = isZero(cntExpr);
            assignFlag(kFlagCF,
                       Expr::makeSelect(std::move(keep), flagVal(kFlagCF),
                                        imm(0)));
            keep = isZero(cntExpr);
            assignFlag(kFlagOF,
                       Expr::makeSelect(std::move(keep), flagVal(kFlagOF),
                                        imm(0)));
        }

        return writeDst(d, std::move(resZ), w);
    }

    bool liftImul() {
        if (vis.empty() || vis.size() > 3) return false;
        if (vis.size() == 1) {
            // One-operand form: implicit dx:ax / edx:eax / rdx:rax pair.
            const ZydisDecodedOperand& s = *vis[0];
            const int w = operandWidthBits(s);
            if (w != 8 && w != 16 && w != 32 && w != 64) return false;
            ExprPtr p = readOpPattern(s, w);
            if (!p) return false;
            // CF/OF report high-half != sign-extension of low half;
            // modeled as 0 (documented imprecision).
            assignFlag(kFlagCF, imm(0));
            assignFlag(kFlagOF, imm(0));
            if (w == 64) {
                // rdx:rax = sxt(a) * sxt(a); low half wraps mod 2^64,
                // high half via the mulh intrinsic.
                assign(kRax, Expr::makeBin(BinOp::Mul, p, p));
                assign(kRdx,
                       Expr::makeIntrinsic(kIntrinsicMulH64S, {p, p}));
                return true;
            }
            // Narrower forms: sign-extend to a wide-enough signed
            // domain (32 bits for 8/16-bit sources, 64 for 32-bit),
            // multiply, then split the product into low/high halves.
            const int wide = (w <= 16) ? 32 : 64;
            ExprPtr a = sextTo(std::move(p), wide);
            ExprPtr prod = Expr::makeBin(BinOp::Mul, a, a);
            if (w == 8) {
                // AX = AL * r/m8 (no dx write).
                writeGpr(kRax, maskTo(std::move(prod), 16), 16);
            } else {
                writeGpr(kRax, maskTo(prod, w), w);
                // dx/edx = bits [w+14 .. w-1]... i.e. prod >> w, kept
                // to w bits (the sign-extended high half).
                ExprPtr hi = maskTo(
                    Expr::makeBin(BinOp::Sar, prod, imm(w)), w);
                writeGpr(kRdx, std::move(hi), w);
            }
            return true;
        }

        // Two- and three-operand forms: dst = dst * src (or src1 * src2).
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0 || d.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        if (!canWriteDst(d)) return false;
        ExprPtr pA, pB;
        if (vis.size() == 2) {
            pA = readOpPattern(d, w);
            pB = readOpPattern(*vis[1], w);
        } else {
            pA = readOpPattern(*vis[1], w);
            pB = readOpPattern(*vis[2], w);
        }
        if (!pA || !pB) return false;
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Mul, pA, pB), w);
        // CF/OF report signed-high != sign-extension of low half;
        // modeled as 0 (documented imprecision).
        assignFlag(kFlagCF, imm(0));
        assignFlag(kFlagOF, imm(0));
        return writeDst(d, std::move(resZ), w);
    }

    bool liftPushPop(bool isPush) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& op = *vis[0];
        // Stack operand size: 64-bit default, 16 with the operand-size
        // prefix (insn.operand_width is in bits).
        const int w = (insn.operand_width == 16) ? 16 : 64;
        const uint32_t dec = static_cast<uint32_t>(w / 8);
        if (isPush) {
            ExprPtr val = readOpPattern(op, w);
            if (!val) return false;
            // push: [rsp - dec] = val; rsp -= dec. The store reads the
            // OLD rsp (its stmt precedes the rsp assign).
            ExprPtr addr = Expr::makeBin(BinOp::Sub, regE(kRsp), imm(dec));
            out.stmts.push_back(
                Stmt::makeStore(std::move(addr), std::move(val), dec));
            assign(kRsp, Expr::makeBin(BinOp::Sub, regE(kRsp), imm(dec)));
            return true;
        }
        // pop: val = [rsp]; dst = val; rsp += dec.
        ExprPtr val = Expr::makeLoad(regE(kRsp), dec, false);
        int dw = widthOf(op);
        if (dw == 0) dw = w;
        if (dw != w) return false;  // operand/stack size must agree
        if (!writeDst(op, val, dw)) return false;
        assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRsp), imm(dec)));
        return true;
    }

    bool liftCall() {
        const ZydisDecodedOperand* tgt = ctrlOperand();
        ExprPtr callee;
        if (tgt && tgt->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            callee = imm(static_cast<int64_t>(relTarget(*tgt)));
        } else if (tgt) {
            callee = indirectTarget(*tgt);
        } else {
            return false;
        }
        if (!callee) return false;
        // Call stmt only — pushed return address / rsp adjust implicit.
        out.stmts.push_back(
            Stmt::makeCall(std::move(callee), callArgs()));
        return true;
    }

    bool liftRet() {
        // Optional imm16 operand (any visibility) adjusts rsp after the
        // implicit pop.
        if (const ZydisDecodedOperand* immOp =
                findOperand(ZYDIS_OPERAND_TYPE_IMMEDIATE)) {
            const uint64_t adj = immOp->imm.value.u & 0xFFFFu;
            if (adj != 0)
                assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRsp),
                                           imm(static_cast<int64_t>(adj))));
        }
        out.term.kind = TermKind::Return;
        return true;
    }

    bool liftJmp() {
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt) return false;
        if (tgt->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            out.term.kind = TermKind::Jump;
            out.term.target = relTarget(*tgt);
            return true;
        }
        ExprPtr t = indirectTarget(*tgt);
        if (!t) return false;
        out.term.kind = TermKind::IndirectJump;
        out.term.targetExpr = std::move(t);
        return true;
    }

    bool liftJcc(ZydisMnemonic m) {
        if (!isJcc(m)) return false;
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt || tgt->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        ExprPtr cond = condExpr(condOf(m));
        if (!cond) return false;
        out.term.kind = TermKind::CondJump;
        out.term.cond = std::move(cond);
        out.term.target = relTarget(*tgt);
        out.term.fallthrough = maskAddr(pc + insn.length, 64);
        return true;
    }

    bool liftJcxz(ZydisMnemonic m) {
        // JRCXZ tests rcx, JECXZ ecx, JCXZ cx (address-size forms).
        const int w = (m == ZYDIS_MNEMONIC_JRCXZ) ? 64
                    : (m == ZYDIS_MNEMONIC_JECXZ) ? 32 : 16;
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt || tgt->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        ExprPtr p = readGprPattern(kRcx, w);
        ExprPtr dec = maskTo(Expr::makeBin(BinOp::Sub, p, imm(1)), w);
        writeGpr(kRcx, dec, w);
        ExprPtr cond = isZero(dec);
        out.term.kind = TermKind::CondJump;
        out.term.cond = std::move(cond);
        out.term.target = relTarget(*tgt);
        out.term.fallthrough = maskAddr(pc + insn.length, 64);
        return true;
    }

    bool liftLoop(ZydisMnemonic m) {
        // rcx-- then conditional jump (64-bit count — the addr-size
        // ECX/CX variants are not distinguished; documented).
        ExprPtr p = readGprPattern(kRcx, 64);
        ExprPtr dec = maskTo(Expr::makeBin(BinOp::Sub, p, imm(1)), 64);
        assign(kRcx, dec);
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt || tgt->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        ExprPtr cond;
        if (m == ZYDIS_MNEMONIC_LOOP) {
            cond = isZero(dec);
        } else if (m == ZYDIS_MNEMONIC_LOOPE) {
            cond = logAnd(notZero(dec), flagVal(kFlagZF));
        } else {  // LOOPNE
            cond = logAnd(notZero(dec), isZero(flagVal(kFlagZF)));
        }
        out.term.kind = TermKind::CondJump;
        out.term.cond = std::move(cond);
        out.term.target = relTarget(*tgt);
        out.term.fallthrough = maskAddr(pc + insn.length, 64);
        return true;
    }

    bool liftXchg() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;
        // xchg affects no flags.
        assign(kScratchReg, pA);
        if (!writeDst(d, pB, w)) return false;
        if (!writeDst(s, regE(kScratchReg), w)) return false;
        return true;
    }

    bool liftCmov(ZydisMnemonic m) {
        if (!isCmov(m) || vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr cond = condExpr(condOf(m));
        if (!cond) return false;
        ExprPtr pB = readOpPattern(s, w);
        if (!pB) return false;
        ExprPtr pA = readGprPattern(id, w);
        ExprPtr sel = Expr::makeSelect(std::move(cond), std::move(pB),
                                       std::move(pA));
        writeGpr(id, std::move(sel), w);
        return true;
    }

    bool liftSetcc(ZydisMnemonic m) {
        if (!isSetcc(m) || vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (widthOf(d) != 8) return false;
        ExprPtr cond = condExpr(condOf(m));
        if (!cond) return false;
        ExprPtr val = Expr::makeSelect(std::move(cond), imm(1), imm(0));
        return writeDst(d, std::move(val), 8);
    }

    // cbw/cwde/cdqe (ax/eax/rax = sext of al/ax/eax) and
    // cwd/cdq/cqo (dx/edx/rdx = sign of al/eax/rax). No flags affected.
    bool liftCbwFamily(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_CBW:
                writeGpr(kRax,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 8), 16),
                         16);
                return true;
            case ZYDIS_MNEMONIC_CWDE:
                writeGpr(kRax,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 16), 32),
                         32);
                return true;
            case ZYDIS_MNEMONIC_CDQE:
                writeGpr(kRax,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 32), 64),
                         64);
                return true;
            case ZYDIS_MNEMONIC_CWD:
                writeGpr(kRdx,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 8), 16),
                         16);
                return true;
            case ZYDIS_MNEMONIC_CDQ: {
                // edx = 0 or 0xFFFFFFFF following the sign of eax.
                ExprPtr e = sextTo(Expr::makeExtract(regE(kRax), 0, 32),
                                   64);
                ExprPtr sign = maskTo(
                    Expr::makeBin(BinOp::Sar, std::move(e), imm(63)), 32);
                writeGpr(kRdx, std::move(sign), 32);
                return true;
            }
            case ZYDIS_MNEMONIC_CQO: {
                // rdx = sign of rax replicated (0 or -1).
                ExprPtr sign = Expr::makeBin(BinOp::Sar, regE(kRax),
                                             imm(63));
                writeGpr(kRdx, std::move(sign), 64);
                return true;
            }
            default:
                return false;
        }
    }

    bool liftLeave() {
        // leave = mov rsp, rbp; pop rbp.
        assign(kRsp, regE(kRbp));
        ExprPtr v = Expr::makeLoad(regE(kRsp), 8, false);
        writeGpr(kRbp, std::move(v), 64);
        assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRsp), imm(8)));
        return true;
    }

    // ------------------------------------------------------------------

    LiftedInsn run() {
        bool ok = false;
        const ZydisMnemonic m = insn.mnemonic;
        switch (m) {
            case ZYDIS_MNEMONIC_MOV:
                ok = liftMov();
                break;
            case ZYDIS_MNEMONIC_MOVZX:
            case ZYDIS_MNEMONIC_MOVSX:
            case ZYDIS_MNEMONIC_MOVSXD:
                ok = liftMovExt(m);
                break;
            case ZYDIS_MNEMONIC_LEA:
                ok = liftLea();
                break;
            case ZYDIS_MNEMONIC_ADD:
            case ZYDIS_MNEMONIC_ADC:
            case ZYDIS_MNEMONIC_SUB:
            case ZYDIS_MNEMONIC_SBB:
            case ZYDIS_MNEMONIC_OR:
            case ZYDIS_MNEMONIC_AND:
            case ZYDIS_MNEMONIC_XOR:
            case ZYDIS_MNEMONIC_CMP:
            case ZYDIS_MNEMONIC_TEST:
                ok = liftAlu2(m);
                break;
            case ZYDIS_MNEMONIC_INC:
            case ZYDIS_MNEMONIC_DEC:
                ok = liftIncDec(m);
                break;
            case ZYDIS_MNEMONIC_NEG:
            case ZYDIS_MNEMONIC_NOT:
                ok = liftNegNot(m);
                break;
            case ZYDIS_MNEMONIC_SHL:
            case ZYDIS_MNEMONIC_SHR:
            case ZYDIS_MNEMONIC_SAR:
                ok = liftShift(m);
                break;
            case ZYDIS_MNEMONIC_IMUL:
                ok = liftImul();
                break;
            case ZYDIS_MNEMONIC_PUSH:
                ok = liftPushPop(true);
                break;
            case ZYDIS_MNEMONIC_POP:
                ok = liftPushPop(false);
                break;
            case ZYDIS_MNEMONIC_CALL:
                ok = liftCall();
                break;
            case ZYDIS_MNEMONIC_RET:
                ok = liftRet();
                break;
            case ZYDIS_MNEMONIC_JMP:
                ok = liftJmp();
                break;
            case ZYDIS_MNEMONIC_JCXZ:
            case ZYDIS_MNEMONIC_JECXZ:
            case ZYDIS_MNEMONIC_JRCXZ:
                ok = liftJcxz(m);
                break;
            case ZYDIS_MNEMONIC_LOOP:
            case ZYDIS_MNEMONIC_LOOPE:
            case ZYDIS_MNEMONIC_LOOPNE:
                ok = liftLoop(m);
                break;
            case ZYDIS_MNEMONIC_XCHG:
                ok = liftXchg();
                break;
            case ZYDIS_MNEMONIC_CBW:
            case ZYDIS_MNEMONIC_CWDE:
            case ZYDIS_MNEMONIC_CDQE:
            case ZYDIS_MNEMONIC_CWD:
            case ZYDIS_MNEMONIC_CDQ:
            case ZYDIS_MNEMONIC_CQO:
                ok = liftCbwFamily(m);
                break;
            case ZYDIS_MNEMONIC_LEAVE:
                ok = liftLeave();
                break;
            case ZYDIS_MNEMONIC_NOP:
            case ZYDIS_MNEMONIC_ENDBR32:
            case ZYDIS_MNEMONIC_ENDBR64:
            case ZYDIS_MNEMONIC_PAUSE:
                // No register-visible effect: empty stmts + Fall.
                ok = true;
                break;
            case ZYDIS_MNEMONIC_CLC:
                assignFlag(kFlagCF, imm(0));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_STC:
                assignFlag(kFlagCF, imm(1));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_CMC:
                assignFlag(kFlagCF, logXor(flagVal(kFlagCF), imm(1)));
                ok = true;
                break;
            default:
                if (isJcc(m)) ok = liftJcc(m);
                else if (isCmov(m)) ok = liftCmov(m);
                else if (isSetcc(m)) ok = liftSetcc(m);
                break;
        }
        if (!ok) {
            // Opaque side-effect marker: passes never delete it, so an
            // unsupported instruction can never silently vanish.
            out.stmts.push_back(Stmt::makeSyscall(kUnsupportedSyscall));
        }
        return std::move(out);
    }
};

}  // namespace

LiftedInsn liftInstruction(Addr pc, std::span<const uint8_t> bytes) {
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!decodeFull(bytes, pc, insn, ops)) {
        LiftedInsn out;
        out.stmts.push_back(Stmt::makeSyscall(kUnsupportedSyscall));
        return out;
    }
    Lifter lifter(insn, ops, pc);
    return lifter.run();
}

}  // namespace x64
}  // namespace dc
