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
//   clc, stc, cmc, cld, std                    (CF/DF only)
//   pushf/popf (flag image subset), push/pop r/m
//   bsf, bsr, tzcnt, lzcnt, popcnt
//   bswap
//   xadd, cmpxchg
//   rol, ror (imm + CL counts), rcl, rcr (imm counts only)
//   shld, shrd (imm + CL counts)
//   bt, bts, btr, btc (imm index, or reg index for reg dst)
//   mul, div, idiv (r/m source; w<=32 exact, w=64 via intrinsics)
//   movs*/stos*/lods*/scas*/cmps* string ops, incl. rep/repe/repne
//     (modeled as one body pass + conditional back-edge to pc; DF via
//     the kFlagDF pseudo — see FLAGS MODEL)
//   SSE moves: movss/movsd (scalar merge), movups/movupd/movaps/
//     movapd/movdqa/movdqu (128-bit), movd/movq both directions
//
// Everything else (x87, most SSE/AVX arithmetic, AVX-512, MPX, far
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
// PF is computed exactly via CPop; AF is NOT modeled. DF IS modeled via
// the kFlagDF pseudo (cld/std/popf/string ops).
// inc/dec preserve CF (no assign), matching the architecture.
// cld/std assign kFlagDF; string ops read it to pick +size/-size
// pointer deltas (DF=1 -> decrement, the x86 direction-flag semantics).
// popf/pushf model only the flags the lifter tracks (CF/PF/ZF/SF/DF/OF);
// the remaining EFLAGS bits read as 0 on pushf and are left untouched
// on popf (documented imprecision).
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
//   * String ops: `rep`-prefixed forms emit the body once, decrement
//     rcx, and CondJump back to pc while rcx != 0 (repe/repne also test
//     ZF). A rep string op entered with rcx == 0 still executes one
//     body pass — accepted imprecision (real code virtually never
//     relies on the zero-trip case). Address-size override (67h) is
//     rejected; segment overrides on rsi/rdi are ignored. Non-rep
//     string ops execute exactly one pass. #DE faults (div/idiv
//     overflow or zero divisor) are not modeled.
//   * rcl/rcr are lifted only for IMMEDIATE counts (bounded unroll,
//     count masked to 5/6 bits, <= 63 steps); the CL-count forms stay
//     opaque. OF is modeled only for count == 1.
//   * rol/ror/shld/shrd model count-0 as "all flags preserved" via
//     Select guards; count > operand width for shld/shrd yields the
//     source operand (documented approximation); OF is modeled only
//     for count == 1 (0 otherwise).
//   * bt/bts/btr/btc with a register bit index on a MEMORY destination
//     are rejected (the bit string can extend past the operand into
//     adjacent memory); register destinations take index mod width.
//   * cmpxchg with dst == rax skips the redundant accumulator write
//     (the comparison is then trivially equal).
//   * mul/div/idiv at 64-bit operand width use Intrinsic nodes for the
//     128-bit products/quotients/remainders (ids below); narrower
//     widths compute exactly in the 64-bit domain. mul/div/idiv write
//     no flags (architecturally undefined) — modeled as preserved.
//   * movss/movsd use legacy-SSE merge semantics (destination upper
//     bits preserved for both register and memory sources). movq xmm
//     forms zero the upper 64 bits; movd/movq gpr forms zero-extend.
//     SSE alignment faults are not modeled.

#include "x64_common.hpp"

#include <Zydis.h>

#include <cstdint>
#include <limits>
#include <vector>

namespace dc {
namespace x64 {
namespace {

// Intrinsic ids for 64-bit multiply/divide helpers that have no BinOp
// (the operands/results are 128-bit). Kept in the dc_x86-local id space;
// emit/passes treat unknown intrinsics opaquely.
constexpr uint32_t kIntrinsicMulH64S = 1;    // (a,b) -> sxt128(a*b) hi64
constexpr uint32_t kIntrinsicMulHU64U = 2;   // (a,b) -> uxt128(a*b) hi64
constexpr uint32_t kIntrinsicDivU128Q = 3;   // (lo,hi,div) -> quot64
constexpr uint32_t kIntrinsicDivU128R = 4;   // (lo,hi,div) -> rem64
constexpr uint32_t kIntrinsicDivS128Q = 5;   // (lo,hi,div) -> quot64
constexpr uint32_t kIntrinsicDivS128R = 6;   // (lo,hi,div) -> rem64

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

    // Write a w-bit pattern into bits [bitOff, bitOff+w) of a 64-bit GPR,
    // preserving all other bits (Concat of up to three slices). Used for
    // destinations the flat writeGpr cannot address — currently only AH
    // (div/idiv 8-bit remainder). bitOff must be > 0 here (callers use
    // writeGpr for bitOff == 0).
    void writeGprBits(uint32_t id, int bitOff, int w, ExprPtr val) {
        ExprPtr mid = zextTo(std::move(val), w);
        ExprPtr lo = Expr::makeExtract(regE(id), 0, bitOff);
        const int hiBits = 64 - bitOff - w;
        ExprPtr hi;
        if (hiBits > 0)
            hi = Expr::makeExtract(regE(id), bitOff + w, hiBits);
        ExprPtr body = hi ? Expr::makeConcat(std::move(hi), std::move(mid))
                          : std::move(mid);
        assign(id, Expr::makeConcat(std::move(body), std::move(lo)));
    }

    // Shift/rotate count operand: an IMMEDIATE (explicit or the implicit
    // count-1 of the D0/D1 forms) or the implicit CL register. Zydis marks
    // CL IMPLICIT on the D2/D3 forms, so this scans ALL operands, not just
    // `vis` — scanning only explicit operands silently degraded
    // `shr r, cl` to a count of 1. IMMEDIATE wins when both appear (an
    // 8-bit destination register like `cl` would otherwise look like a
    // CL count). `cntMask` is the architectural count mask (63/31).
    void countInfo(bool& isConst, uint64_t& val, ExprPtr& expr,
                   uint32_t cntMask) const {
        const ZydisDecodedOperand* immOp = nullptr;
        const ZydisDecodedOperand* clOp = nullptr;
        for (int k = 0; k < nops; ++k) {
            const ZydisDecodedOperand& o = ops[k];
            if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                if (!immOp) immOp = &o;
            } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && !clOp &&
                       gprId(o.reg.value) == kRcx &&
                       operandWidthBits(o) == 8 &&
                       !isHighByteReg(o.reg.value)) {
                clOp = &o;
            }
        }
        if (immOp) {
            isConst = true;
            val = static_cast<uint64_t>(immOp->imm.value.u) & cntMask;
            expr = imm(static_cast<int64_t>(val));
        } else if (clOp) {
            isConst = false;
            val = 0;
            expr = Expr::makeBin(
                BinOp::And, Expr::makeExtract(regE(kRcx), 0, 8),
                imm(cntMask));
        } else {
            isConst = true;
            val = 1;
            expr = imm(1);
        }
    }

    // Flag-preserving select for count-guarded flag writes: when `cnt`
    // (an integer expr) is zero the flag keeps its old value.
    ExprPtr keepFlagIfZero(const ExprPtr& cnt, uint32_t flag,
                           ExprPtr newVal) const {
        return Expr::makeSelect(isZero(cnt), flagVal(flag), std::move(newVal));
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
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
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
    // String ops (movs/stos/lods/scas/cmps + rep variants)
    // ------------------------------------------------------------------
    // All string-op operands are HIDDEN in Zydis (no explicit operands),
    // so the bodies below use the architectural registers directly:
    //   movs: [rdi] <- [rsi];  stos: [rdi] <- rax;  lods: rax <- [rsi]
    //   scas: flags <- [rdi] - rax;  cmps: flags <- [rsi] - [rdi]
    // Pointer updates honor DF via the kFlagDF pseudo (+elem/-elem).
    // rep/repe/repne emit the body once, decrement rcx, and CondJump
    // back to pc while the repeat condition holds (see header notes for
    // the rcx==0-entry imprecision).
    ExprPtr dfDelta(int bytes) const {
        return Expr::makeSelect(isZero(flagVal(kFlagDF)), imm(bytes),
                                imm(-bytes));
    }

    bool liftString(ZydisMnemonic m) {
        if (insn.address_width != 64) return false;  // 67h addr-size: opaque
        const int w = static_cast<int>(insn.operand_width);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        const int bytes = w / 8;
        const ExprPtr delta = dfDelta(bytes);

        const bool isMovs = (m == ZYDIS_MNEMONIC_MOVSB ||
                             m == ZYDIS_MNEMONIC_MOVSW ||
                             m == ZYDIS_MNEMONIC_MOVSD ||
                             m == ZYDIS_MNEMONIC_MOVSQ);
        const bool isStos = (m == ZYDIS_MNEMONIC_STOSB ||
                             m == ZYDIS_MNEMONIC_STOSW ||
                             m == ZYDIS_MNEMONIC_STOSD ||
                             m == ZYDIS_MNEMONIC_STOSQ);
        const bool isLods = (m == ZYDIS_MNEMONIC_LODSB ||
                             m == ZYDIS_MNEMONIC_LODSW ||
                             m == ZYDIS_MNEMONIC_LODSD ||
                             m == ZYDIS_MNEMONIC_LODSQ);
        const bool isScas = (m == ZYDIS_MNEMONIC_SCASB ||
                             m == ZYDIS_MNEMONIC_SCASW ||
                             m == ZYDIS_MNEMONIC_SCASD ||
                             m == ZYDIS_MNEMONIC_SCASQ);
        const bool isCmps = (m == ZYDIS_MNEMONIC_CMPSB ||
                             m == ZYDIS_MNEMONIC_CMPSW ||
                             m == ZYDIS_MNEMONIC_CMPSD ||
                             m == ZYDIS_MNEMONIC_CMPSQ);

        if (isMovs) {
            ExprPtr v = Expr::makeLoad(regE(kRsi),
                                       static_cast<uint32_t>(bytes), false);
            out.stmts.push_back(Stmt::makeStore(regE(kRdi), std::move(v),
                                                static_cast<uint32_t>(bytes)));
            assign(kRsi, Expr::makeBin(BinOp::Add, regE(kRsi), delta));
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else if (isStos) {
            ExprPtr v = readGprPattern(kRax, w);
            out.stmts.push_back(Stmt::makeStore(regE(kRdi), std::move(v),
                                                static_cast<uint32_t>(bytes)));
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else if (isLods) {
            ExprPtr v = Expr::makeLoad(regE(kRsi),
                                       static_cast<uint32_t>(bytes), false);
            writeGpr(kRax, std::move(v), w);
            assign(kRsi, Expr::makeBin(BinOp::Add, regE(kRsi), delta));
        } else if (isScas) {
            ExprPtr pM = Expr::makeLoad(regE(kRdi),
                                        static_cast<uint32_t>(bytes), false);
            ExprPtr pA = readGprPattern(kRax, w);
            ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, pM, pA), w);
            emitArithFlags(pM, pA, w, AluKind::Sub, resZ, nullptr);
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else if (isCmps) {
            ExprPtr pS = Expr::makeLoad(regE(kRsi),
                                        static_cast<uint32_t>(bytes), false);
            ExprPtr pD = Expr::makeLoad(regE(kRdi),
                                        static_cast<uint32_t>(bytes), false);
            ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, pS, pD), w);
            emitArithFlags(pS, pD, w, AluKind::Sub, resZ, nullptr);
            assign(kRsi, Expr::makeBin(BinOp::Add, regE(kRsi), delta));
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else {
            return false;
        }

        // rep/repe/repne: rcx-- then loop while the repeat condition
        // holds. The condition reads the post-decrement rcx and (for
        // scas/cmps) the ZF written by the compare above.
        const bool hasRep = (insn.attributes & ZYDIS_ATTRIB_HAS_REP) != 0;
        const bool hasRepe = (insn.attributes & ZYDIS_ATTRIB_HAS_REPE) != 0;
        const bool hasRepne = (insn.attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0;
        if (hasRep || hasRepe || hasRepne) {
            assign(kRcx, Expr::makeBin(BinOp::Sub, regE(kRcx), imm(1)));
            const ExprPtr rcxNz = notZero(regE(kRcx));
            ExprPtr cond;
            if (hasRepne)
                cond = logAnd(rcxNz, isZero(flagVal(kFlagZF)));
            else if (hasRepe)
                cond = logAnd(rcxNz, flagVal(kFlagZF));
            else
                cond = rcxNz;
            out.term.kind = TermKind::CondJump;
            out.term.cond = std::move(cond);
            out.term.target = pc;  // re-execute this instruction
            out.term.fallthrough = maskAddr(pc + insn.length, 64);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // pushf/popf
    // ------------------------------------------------------------------
    // Only the tracked flags are modeled (CF/PF/ZF/SF/DF/OF at their
    // EFLAGS bit positions); the pushed image reads 0 for every other
    // bit and popf restores exactly the six tracked flags.
    bool liftPushPopFlags(bool isPush) {
        const int w = (insn.operand_width == 16) ? 16 : 64;
        const uint32_t bytes = static_cast<uint32_t>(w / 8);
        static const struct {
            uint32_t flag;
            int bit;
        } kMap[] = {
            {kFlagCF, 0}, {kFlagPF, 2}, {kFlagZF, 6},
            {kFlagSF, 7}, {kFlagDF, 10}, {kFlagOF, 11},
        };
        if (isPush) {
            ExprPtr v = imm(0);
            for (const auto& e : kMap)
                v = Expr::makeBin(
                    BinOp::Add, std::move(v),
                    Expr::makeBin(BinOp::Mul, flagVal(e.flag),
                                  imm(int64_t{1} << e.bit)));
            // push: [rsp - bytes] = image; rsp -= bytes (store first so
            // it reads the OLD rsp).
            ExprPtr addr = Expr::makeBin(BinOp::Sub, regE(kRsp),
                                         imm(static_cast<int64_t>(bytes)));
            out.stmts.push_back(Stmt::makeStore(std::move(addr),
                                                std::move(v), bytes));
            assign(kRsp, Expr::makeBin(BinOp::Sub, regE(kRsp),
                                       imm(static_cast<int64_t>(bytes))));
            return true;
        }
        ExprPtr v = Expr::makeLoad(regE(kRsp), bytes, false);
        for (const auto& e : kMap)
            assignFlag(e.flag, Expr::makeExtract(v, e.bit, 1));
        assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRsp),
                                   imm(static_cast<int64_t>(bytes))));
        return true;
    }

    // ------------------------------------------------------------------
    // Bit scans: bsf/bsr/tzcnt/lzcnt/popcnt
    // ------------------------------------------------------------------
    bool liftBitScan(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        ExprPtr p = readOpPattern(s, w);
        if (!p) return false;

        switch (m) {
            case ZYDIS_MNEMONIC_TZCNT: {
                // tzcnt dst,src: count trailing zeros; src==0 -> w.
                ExprPtr cnt = Expr::makeUn(UnOp::Ctz, p);
                ExprPtr val = Expr::makeSelect(isZero(p), imm(w),
                                               std::move(cnt));
                return writeDst(d, std::move(val), w);
            }
            case ZYDIS_MNEMONIC_LZCNT: {
                // lzcnt = leading zeros within the w-bit window:
                // Clz64(p) - (64 - w) for p != 0; src==0 -> w.
                ExprPtr clz = Expr::makeUn(UnOp::Clz, p);
                ExprPtr cnt = (w >= 64)
                                  ? clz
                                  : Expr::makeBin(BinOp::Sub, std::move(clz),
                                                  imm(64 - w));
                ExprPtr val = Expr::makeSelect(isZero(p), imm(w),
                                               std::move(cnt));
                return writeDst(d, std::move(val), w);
            }
            case ZYDIS_MNEMONIC_POPCNT:
                // popcnt has no flag effects; the count is width-exact.
                return writeDst(d,
                                Expr::makeUn(UnOp::CPop, std::move(p)), w);
            case ZYDIS_MNEMONIC_BSF:
            case ZYDIS_MNEMONIC_BSR: {
                // dst = index of lowest/highest set bit; src==0 leaves
                // dst UNCHANGED and sets ZF (CF/OF undefined -> preserved).
                assignFlag(kFlagZF, isZero(p));
                ExprPtr idx;
                if (m == ZYDIS_MNEMONIC_BSF) {
                    idx = Expr::makeUn(UnOp::Ctz, p);
                } else {
                    // bsr = 63 - clz64(p): holds for every w because p is
                    // a w-bit pattern (p < 2^w).
                    idx = Expr::makeBin(BinOp::Sub, imm(63),
                                        Expr::makeUn(UnOp::Clz, p));
                }
                ExprPtr oldDst = readGprPattern(id, w);
                ExprPtr val = Expr::makeSelect(isZero(p), std::move(oldDst),
                                               std::move(idx));
                return writeDst(d, std::move(val), w);
            }
            default:
                return false;
        }
    }

    bool liftBswap() {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const int w = widthOf(d);
        if (w != 32 && w != 64) return false;  // bswap r16 does not exist
        ExprPtr p = readOpPattern(d, w);
        if (!p) return false;
        if (w == 64)
            return writeDst(d, Expr::makeUn(UnOp::Rev8, std::move(p)), 64);
        // bswap r32: rev8 of the zero-extended value puts the reversed
        // low dword in bits [63:32].
        ExprPtr r = Expr::makeUn(UnOp::Rev8, zextTo(std::move(p), 64));
        return writeDst(d, Expr::makeExtract(std::move(r), 32, 32), 32);
    }

    // ------------------------------------------------------------------
    // xadd / cmpxchg
    // ------------------------------------------------------------------
    bool liftXadd() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d) || !canWriteDst(s)) return false;
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Add, pA, pB), w);
        // temp = dst; dst += src; src = temp; flags = add.
        assign(kScratchReg, pA);
        emitArithFlags(pA, pB, w, AluKind::Add, resZ, nullptr);
        if (!writeDst(d, std::move(resZ), w)) return false;
        if (!writeDst(s, regE(kScratchReg), w)) return false;
        return true;
    }

    bool liftCmpxchg() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d)) return false;
        if (s.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(s.reg.value) || gprId(s.reg.value) == 0) {
            return false;
        }
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        ExprPtr pRax = readGprPattern(kRax, w);
        if (!pA || !pB) return false;
        // flags = cmp rax, dst  (ZF = equal)
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, pRax, pA), w);
        assign(kScratchReg, pA);  // old dst snapshot (dst may be mem)
        emitArithFlags(pRax, pA, w, AluKind::Sub, resZ, nullptr);
        const ExprPtr zf = flagVal(kFlagZF);
        ExprPtr selDst = Expr::makeSelect(zf, pB, regE(kScratchReg));
        const bool dstIsRax =
            (d.type == ZYDIS_OPERAND_TYPE_REGISTER &&
             gprId(d.reg.value) == kRax);
        if (!writeDst(d, std::move(selDst), w)) return false;
        if (!dstIsRax) {
            // rax <- dst on mismatch; unchanged (= old dst == old rax)
            // on match. Written after dst so a src==rax operand still
            // reads the pre-write accumulator.
            ExprPtr selRax =
                Expr::makeSelect(zf, regE(kScratchReg), pRax);
            writeGpr(kRax, std::move(selRax), w);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Rotates: rol/ror (imm + CL), rcl/rcr (imm only), shld/shrd
    // ------------------------------------------------------------------
    bool liftRotate(ZydisMnemonic m) {
        if (vis.empty()) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        const bool isRol = (m == ZYDIS_MNEMONIC_ROL);
        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        if (cntIsConst && cntVal == 0) return true;  // no-op, flags kept

        ExprPtr cntM = cntIsConst ? imm(static_cast<int64_t>(cntVal))
                                  : cntExpr;
        const int wM1 = w - 1;  // w is a power of two
        // eff = cnt mod w (rotate amount); b = (w - eff) mod w. Both stay
        // in [0, w-1] so no shift-by-width expression is ever built; for
        // eff == 0 the rotate formula degenerates to the identity, which
        // is exactly right for full-turn counts.
        ExprPtr eff = cntIsConst
                          ? imm(static_cast<int64_t>(cntVal & wM1))
                          : Expr::makeBin(BinOp::And, cntM, imm(wM1));
        ExprPtr b = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Sub, imm(w), eff), imm(wM1));
        ExprPtr rot;
        if (isRol) {
            rot = Expr::makeBin(
                BinOp::Or, Expr::makeBin(BinOp::Shl, pA, eff),
                Expr::makeBin(BinOp::Shr, pA, b));
        } else {
            rot = Expr::makeBin(
                BinOp::Or, Expr::makeBin(BinOp::Shr, pA, eff),
                Expr::makeBin(BinOp::Shl, pA, b));
        }
        ExprPtr resZ = maskTo(std::move(rot), w);

        // CF = last bit rotated through the end: rol -> bit (w-eff) of the
        // OLD value (= b's index); ror -> bit (eff-1) -> index (eff-1)
        // mod w (the +w-1 keeps the index non-negative for eff == 0; that
        // case is discarded by the select anyway).
        ExprPtr cfIdx = isRol
                            ? b
                            : Expr::makeBin(
                                  BinOp::And,
                                  Expr::makeBin(BinOp::Add, eff, imm(wM1)),
                                  imm(wM1));
        ExprPtr cfRaw = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Shr, pA, cfIdx), imm(1));
        ExprPtr cf = Expr::makeSelect(
            isZero(cntM), flagVal(kFlagCF),
            Expr::makeSelect(isZero(eff), imm(0), std::move(cfRaw)));
        assignFlag(kFlagCF, cf);
        // OF only defined for count == 1: msb(result) XOR CF.
        ExprPtr ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1),
                               flagVal(kFlagCF));
        assignFlag(kFlagOF,
                   Expr::makeSelect(
                       isZero(cntM), flagVal(kFlagOF),
                       Expr::makeSelect(
                           Expr::makeBin(BinOp::Eq, cntM, imm(1)),
                           std::move(ofOne), imm(0))));
        assignFlag(kFlagZF, keepFlagIfZero(cntM, kFlagZF, isZero(resZ)));
        assignFlag(kFlagSF,
                   keepFlagIfZero(cntM, kFlagSF,
                                  Expr::makeExtract(resZ, w - 1, 1)));
        assignFlag(kFlagPF, keepFlagIfZero(cntM, kFlagPF, parityFlag(resZ)));
        return writeDst(d, std::move(resZ), w);
    }

    bool liftRotateCarry(ZydisMnemonic m) {
        if (vis.empty()) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d)) return false;
        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        // CL-count rotates-through-carry stay opaque (data-dependent
        // iteration count cannot be expressed as a bounded expression).
        if (!cntIsConst) return false;
        if (cntVal == 0) return true;
        const bool isRcl = (m == ZYDIS_MNEMONIC_RCL);
        // Bounded unroll: each step snapshots CF into the scratch pseudo
        // BEFORE the CF assign, then rewrites the destination so the next
        // step's operand read sees the updated value (reg and mem dst
        // alike; <= 63 iterations).
        for (uint64_t i = 0; i < cntVal; ++i) {
            assign(kScratchReg, flagVal(kFlagCF));
            ExprPtr v = readOpPattern(d, w);
            if (!v) return false;
            const ExprPtr cfIn = regE(kScratchReg);
            ExprPtr nv;
            ExprPtr ncf;
            if (isRcl) {
                nv = maskTo(
                    Expr::makeBin(BinOp::Add,
                                  Expr::makeBin(BinOp::Shl, v, imm(1)),
                                  cfIn),
                    w);
                ncf = Expr::makeExtract(v, w - 1, 1);
            } else {
                nv = maskTo(
                    Expr::makeBin(
                        BinOp::Or, Expr::makeBin(BinOp::Shr, v, imm(1)),
                        Expr::makeBin(BinOp::Shl, cfIn, imm(w - 1))),
                    w);
                ncf = Expr::makeExtract(v, 0, 1);
            }
            assignFlag(kFlagCF, ncf);
            if (!writeDst(d, std::move(nv), w)) return false;
        }
        ExprPtr fin = readOpPattern(d, w);
        if (!fin) return false;
        emitLogicFlags(fin, w);
        if (cntVal == 1) {
            assignFlag(kFlagOF,
                       logXor(Expr::makeExtract(fin, w - 1, 1),
                              flagVal(kFlagCF)));
        } else {
            assignFlag(kFlagOF, imm(0));  // OF undefined for count > 1
        }
        return true;
    }

    bool liftShiftDouble(ZydisMnemonic m) {
        if (vis.size() < 2 || vis.size() > 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d)) return false;
        ExprPtr pD = readOpPattern(d, w);
        ExprPtr pS = readOpPattern(s, w);
        if (!pD || !pS) return false;
        const bool isShld = (m == ZYDIS_MNEMONIC_SHLD);
        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        if (cntIsConst && cntVal == 0) return true;  // no-op

        ExprPtr cntM = cntIsConst ? imm(static_cast<int64_t>(cntVal))
                                  : cntExpr;
        const int wM1 = w - 1;
        // cL = cnt mod w, cR = (w - cnt) mod w — both in [0, w-1]. For
        // cnt in [1, w-1] they are exactly cnt and w-cnt.
        ExprPtr cL = Expr::makeBin(BinOp::And, cntM, imm(wM1));
        ExprPtr cR = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Sub, imm(w), cntM), imm(wM1));
        // shld: dst = (dst << cnt) | (src >> (w - cnt)); shrd mirrors.
        // count >= w yields the source operand (documented approximation);
        // count == 0 preserves dst and every flag (Select-guarded).
        ExprPtr inner;
        if (isShld) {
            inner = maskTo(
                Expr::makeBin(
                    BinOp::Or, Expr::makeBin(BinOp::Shl, pD, cL),
                    Expr::makeBin(BinOp::Shr, pS, cR)),
                w);
        } else {
            inner = maskTo(
                Expr::makeBin(
                    BinOp::Or, Expr::makeBin(BinOp::Shr, pD, cL),
                    Expr::makeBin(BinOp::Shl, pS, cR)),
                w);
        }
        ExprPtr resZ = Expr::makeSelect(
            isZero(cntM), pD,
            Expr::makeSelect(Expr::makeBin(BinOp::GeU, cntM, imm(w)), pS,
                             std::move(inner)));

        // CF = last bit shifted out of the destination:
        //   shld -> dst bit (w - cnt) [= cR]; shrd -> dst bit (cnt - 1).
        ExprPtr cfIdx = isShld
                            ? cR
                            : Expr::makeBin(
                                  BinOp::And,
                                  Expr::makeBin(BinOp::Add, cntM, imm(wM1)),
                                  imm(wM1));
        ExprPtr cfRaw = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Shr, pD, cfIdx), imm(1));
        assignFlag(kFlagCF,
                   keepFlagIfZero(
                       cntM, kFlagCF,
                       Expr::makeSelect(Expr::makeBin(BinOp::GeU, cntM,
                                                      imm(w)),
                                        imm(0), std::move(cfRaw))));
        // OF: only count == 1 is defined (msb(result) XOR CF); count > 1
        // is architecturally undefined -> model 0.
        ExprPtr ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1),
                               flagVal(kFlagCF));
        assignFlag(kFlagOF,
                   Expr::makeSelect(
                       isZero(cntM), flagVal(kFlagOF),
                       Expr::makeSelect(
                           Expr::makeBin(BinOp::Eq, cntM, imm(1)),
                           std::move(ofOne), imm(0))));
        assignFlag(kFlagZF, keepFlagIfZero(cntM, kFlagZF, isZero(resZ)));
        assignFlag(kFlagSF,
                   keepFlagIfZero(cntM, kFlagSF,
                                  Expr::makeExtract(resZ, w - 1, 1)));
        assignFlag(kFlagPF, keepFlagIfZero(cntM, kFlagPF, parityFlag(resZ)));
        return writeDst(d, std::move(resZ), w);
    }

    // ------------------------------------------------------------------
    // mul / div / idiv (one explicit r/m source; implicit ax:dx pair)
    // ------------------------------------------------------------------
    bool liftMulDiv(ZydisMnemonic m) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& s = *vis[0];
        const int w = operandWidthBits(s);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        ExprPtr pS = readOpPattern(s, w);
        if (!pS) return false;

        if (m == ZYDIS_MNEMONIC_MUL) {
            if (w == 64) {
                // rdx:rax = rax * src (unsigned 128-bit product): low via
                // BinOp::Mul, high via the mulhu intrinsic.
                ExprPtr a = readGprPattern(kRax, 64);
                ExprPtr hi = Expr::makeIntrinsic(kIntrinsicMulHU64U,
                                                 {a, pS});
                assignFlag(kFlagCF, notZero(hi));
                assignFlag(kFlagOF, notZero(hi));
                assign(kRax, Expr::makeBin(BinOp::Mul, a, pS));
                assign(kRdx, std::move(hi));
                return true;
            }
            // Narrow forms compute exactly in the 64-bit domain:
            // product < 2^(2w) <= 2^64 for w <= 32.
            ExprPtr a = readGprPattern(kRax, w);
            ExprPtr prod = Expr::makeBin(BinOp::Mul, zextTo(a, 64),
                                         zextTo(pS, 64));
            ExprPtr hi = maskTo(Expr::makeBin(BinOp::Shr, prod, imm(w)), w);
            // CF=OF = (high half != 0); all other flags undefined.
            assignFlag(kFlagCF, notZero(hi));
            assignFlag(kFlagOF, notZero(hi));
            if (w == 8) {
                // mul r/m8: AX = AL * src; DX untouched.
                writeGpr(kRax, maskTo(prod, 16), 16);
            } else {
                writeGpr(kRax, maskTo(prod, w), w);
                writeGpr(kRdx, std::move(hi), w);
            }
            return true;
        }

        // div / idiv: quotient -> ax/eax/rax, remainder -> dx/edx/rdx.
        // No flags affected; #DE (zero divisor / quotient overflow) is
        // not modeled.
        const bool isIdiv = (m == ZYDIS_MNEMONIC_IDIV);
        if (w == 64) {
            // 128-bit dividend rdx:rax cannot be a BinOp operand ->
            // intrinsic helpers (documented opaque in emit).
            ExprPtr a = readGprPattern(kRax, 64);
            ExprPtr h = readGprPattern(kRdx, 64);
            const uint32_t qId =
                isIdiv ? kIntrinsicDivS128Q : kIntrinsicDivU128Q;
            const uint32_t rId =
                isIdiv ? kIntrinsicDivS128R : kIntrinsicDivU128R;
            assign(kRax, Expr::makeIntrinsic(qId, {a, h, pS}));
            assign(kRdx, Expr::makeIntrinsic(rId, {a, h, pS}));
            return true;
        }
        // Dividend hi:lo at width w (8-bit uses AH:AL inside rax).
        ExprPtr hiP;
        ExprPtr loP;
        if (w == 8) {
            loP = Expr::makeExtract(regE(kRax), 0, 8);
            hiP = Expr::makeExtract(regE(kRax), 8, 8);
        } else {
            loP = readGprPattern(kRax, w);
            hiP = readGprPattern(kRdx, w);
        }
        ExprPtr dividend = Expr::makeConcat(std::move(hiP), std::move(loP));
        // Widen to the 64-bit domain; idiv sign-extends the 2w-bit
        // dividend and the w-bit divisor, div zero-extends.
        ExprPtr dvd = isIdiv ? sextTo(std::move(dividend), 64)
                             : zextTo(std::move(dividend), 64);
        ExprPtr dvs = isIdiv ? sextTo(pS, 64) : zextTo(pS, 64);
        ExprPtr quot = isIdiv ? Expr::makeBin(BinOp::Div, dvd, dvs)
                              : Expr::makeBin(BinOp::DivU, dvd, dvs);
        ExprPtr rem = isIdiv ? Expr::makeBin(BinOp::Rem, dvd, dvs)
                             : Expr::makeBin(BinOp::RemU, dvd, dvs);
        writeGpr(kRax, maskTo(std::move(quot), w), w);
        ExprPtr rW = maskTo(std::move(rem), w);
        if (w == 8) {
            writeGprBits(kRax, 8, 8, std::move(rW));  // remainder -> AH
        } else {
            writeGpr(kRdx, std::move(rW), w);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // bt / bts / btr / btc
    // ------------------------------------------------------------------
    bool liftBitOp(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0) return false;
        const bool dstIsReg =
            (d.type == ZYDIS_OPERAND_TYPE_REGISTER &&
             gprId(d.reg.value) != 0 && !isHighByteReg(d.reg.value));
        if (!dstIsReg &&
            !(d.type == ZYDIS_OPERAND_TYPE_MEMORY &&
              d.mem.type == ZYDIS_MEMOP_TYPE_MEM)) {
            return false;
        }
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;

        // Bit index in [0, w): immediate (must be < w for a memory dst —
        // register dst wraps mod w) or a register (mod w for reg dst;
        // reg index on a memory dst is rejected since the bit string can
        // extend into adjacent memory).
        ExprPtr idx;
        if (s.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const uint64_t iv = s.imm.value.u;
            if (!dstIsReg && iv >= static_cast<uint64_t>(w)) return false;
            idx = imm(static_cast<int64_t>(iv % static_cast<uint64_t>(w)));
        } else if (s.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (!dstIsReg || isHighByteReg(s.reg.value)) return false;
            const uint32_t sid = gprId(s.reg.value);
            if (sid == 0) return false;
            const int sw = operandWidthBits(s);
            if (sw <= 0 || sw > 64) return false;
            ExprPtr pi = readGprPattern(sid, sw);
            idx = Expr::makeBin(BinOp::And, zextTo(pi, 64), imm(w - 1));
        } else {
            return false;
        }

        // CF = the addressed bit of the PRE-write value; other flags are
        // unaffected by the whole bt family.
        ExprPtr bit = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Shr, pA, idx), imm(1));
        assignFlag(kFlagCF, bit);
        if (m == ZYDIS_MNEMONIC_BT) return true;  // no writeback

        ExprPtr mask = Expr::makeBin(BinOp::Shl, imm(1), idx);
        ExprPtr nv;
        if (m == ZYDIS_MNEMONIC_BTS) {
            nv = Expr::makeBin(BinOp::Or, pA, mask);
        } else if (m == ZYDIS_MNEMONIC_BTR) {
            nv = Expr::makeBin(BinOp::And, pA,
                               Expr::makeUn(UnOp::BitNot, mask));
        } else {  // BTC
            nv = Expr::makeBin(BinOp::Xor, pA, mask);
        }
        return writeDst(d, maskTo(std::move(nv), w), w);
    }

    // ------------------------------------------------------------------
    // SSE moves (movss/movsd scalar merge, packed 128-bit, movd/movq)
    // ------------------------------------------------------------------
    static bool isXmmReg(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               xmmId(op.reg.value) != 0;
    }

    // 128-bit register-or-memory read for packed moves.
    ExprPtr readXmm128(const ZydisDecodedOperand& op) const {
        if (isXmmReg(op)) return regE(xmmId(op.reg.value));
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a), 16, false);
        }
        return nullptr;
    }

    bool writeXmm128(const ZydisDecodedOperand& op, ExprPtr val) {
        if (isXmmReg(op)) {
            assign(xmmId(op.reg.value), std::move(val));
            return true;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            return writeMem(op, std::move(val), 128);
        return false;
    }

    bool liftXmmMove(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];

        // Packed 128-bit moves: plain copy/load/store.
        switch (m) {
            case ZYDIS_MNEMONIC_MOVUPS:
            case ZYDIS_MNEMONIC_MOVUPD:
            case ZYDIS_MNEMONIC_MOVAPS:
            case ZYDIS_MNEMONIC_MOVAPD:
            case ZYDIS_MNEMONIC_MOVDQA:
            case ZYDIS_MNEMONIC_MOVDQU: {
                ExprPtr v = readXmm128(s);
                if (!v) return false;
                return writeXmm128(d, std::move(v));
            }
            default:
                break;
        }

        const bool dXmm = isXmmReg(d);
        const bool sXmm = isXmmReg(s);

        if (m == ZYDIS_MNEMONIC_MOVSS || m == ZYDIS_MNEMONIC_MOVSD) {
            const int eb = (m == ZYDIS_MNEMONIC_MOVSS) ? 4 : 8;
            const int ebits = eb * 8;
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                // store form: [mem] <- low ebits of the xmm source.
                if (!sXmm) return false;
                ExprPtr v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                              ebits);
                return writeMem(d, std::move(v), ebits);
            }
            if (!dXmm) return false;
            const uint32_t did = xmmId(d.reg.value);
            ExprPtr lo;
            if (sXmm) {
                lo = Expr::makeExtract(regE(xmmId(s.reg.value)), 0, ebits);
            } else if (s.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       s.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
                ExprPtr a = addrExpr(s);
                if (!a) return false;
                lo = Expr::makeExtract(
                    Expr::makeLoad(std::move(a), static_cast<uint32_t>(eb),
                                   false),
                    0, ebits);
            } else {
                return false;
            }
            // Legacy-SSE merge: destination bits [ebits,128) preserved.
            ExprPtr hi = Expr::makeExtract(regE(did), ebits, 128 - ebits);
            assign(did, Expr::makeConcat(std::move(hi), std::move(lo)));
            return true;
        }

        if (m == ZYDIS_MNEMONIC_MOVD || m == ZYDIS_MNEMONIC_MOVQ) {
            const int eb = (m == ZYDIS_MNEMONIC_MOVD) ? 4 : 8;
            const int ebits = eb * 8;
            if (dXmm) {
                const uint32_t did = xmmId(d.reg.value);
                ExprPtr v;
                if (sXmm) {
                    v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                          ebits);
                } else {
                    if (operandWidthBits(s) != ebits) return false;
                    v = readOpPattern(s, ebits);
                    if (!v) return false;
                }
                // movd/movq xmm <- src zeroes bits [ebits,128).
                assign(did, zextTo(std::move(v), 128));
                return true;
            }
            if (sXmm) {
                // movd/movq r/m <- xmm: low ebits of the xmm source.
                ExprPtr v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                              ebits);
                return writeDst(d, std::move(v), ebits);
            }
            return false;
        }
        return false;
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
            case ZYDIS_MNEMONIC_CLD:
                assignFlag(kFlagDF, imm(0));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_STD:
                assignFlag(kFlagDF, imm(1));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_PUSHF:
            case ZYDIS_MNEMONIC_PUSHFD:
            case ZYDIS_MNEMONIC_PUSHFQ:
                ok = liftPushPopFlags(true);
                break;
            case ZYDIS_MNEMONIC_POPF:
            case ZYDIS_MNEMONIC_POPFD:
            case ZYDIS_MNEMONIC_POPFQ:
                ok = liftPushPopFlags(false);
                break;
            case ZYDIS_MNEMONIC_BSF:
            case ZYDIS_MNEMONIC_BSR:
            case ZYDIS_MNEMONIC_TZCNT:
            case ZYDIS_MNEMONIC_LZCNT:
            case ZYDIS_MNEMONIC_POPCNT:
                ok = liftBitScan(m);
                break;
            case ZYDIS_MNEMONIC_BSWAP:
                ok = liftBswap();
                break;
            case ZYDIS_MNEMONIC_XADD:
                ok = liftXadd();
                break;
            case ZYDIS_MNEMONIC_CMPXCHG:
                ok = liftCmpxchg();
                break;
            case ZYDIS_MNEMONIC_ROL:
            case ZYDIS_MNEMONIC_ROR:
                ok = liftRotate(m);
                break;
            case ZYDIS_MNEMONIC_RCL:
            case ZYDIS_MNEMONIC_RCR:
                ok = liftRotateCarry(m);
                break;
            case ZYDIS_MNEMONIC_SHLD:
            case ZYDIS_MNEMONIC_SHRD:
                ok = liftShiftDouble(m);
                break;
            case ZYDIS_MNEMONIC_MUL:
            case ZYDIS_MNEMONIC_DIV:
            case ZYDIS_MNEMONIC_IDIV:
                ok = liftMulDiv(m);
                break;
            case ZYDIS_MNEMONIC_BT:
            case ZYDIS_MNEMONIC_BTS:
            case ZYDIS_MNEMONIC_BTR:
            case ZYDIS_MNEMONIC_BTC:
                ok = liftBitOp(m);
                break;
            // String ops: all operands hidden/implicit -> liftString.
            // MOVSD is shared with the SSE scalar move; the string form
            // has no explicit operands, the SSE form has two.
            case ZYDIS_MNEMONIC_MOVSB:
            case ZYDIS_MNEMONIC_MOVSW:
            case ZYDIS_MNEMONIC_MOVSQ:
            case ZYDIS_MNEMONIC_STOSB:
            case ZYDIS_MNEMONIC_STOSW:
            case ZYDIS_MNEMONIC_STOSD:
            case ZYDIS_MNEMONIC_STOSQ:
            case ZYDIS_MNEMONIC_LODSB:
            case ZYDIS_MNEMONIC_LODSW:
            case ZYDIS_MNEMONIC_LODSD:
            case ZYDIS_MNEMONIC_LODSQ:
            case ZYDIS_MNEMONIC_SCASB:
            case ZYDIS_MNEMONIC_SCASW:
            case ZYDIS_MNEMONIC_SCASD:
            case ZYDIS_MNEMONIC_SCASQ:
            case ZYDIS_MNEMONIC_CMPSB:
            case ZYDIS_MNEMONIC_CMPSW:
            case ZYDIS_MNEMONIC_CMPSD:
            case ZYDIS_MNEMONIC_CMPSQ:
                ok = liftString(m);
                break;
            case ZYDIS_MNEMONIC_MOVSD:
                ok = vis.empty() ? liftString(m) : liftXmmMove(m);
                break;
            case ZYDIS_MNEMONIC_MOVSS:
            case ZYDIS_MNEMONIC_MOVUPS:
            case ZYDIS_MNEMONIC_MOVUPD:
            case ZYDIS_MNEMONIC_MOVAPS:
            case ZYDIS_MNEMONIC_MOVAPD:
            case ZYDIS_MNEMONIC_MOVDQA:
            case ZYDIS_MNEMONIC_MOVDQU:
            case ZYDIS_MNEMONIC_MOVD:
            case ZYDIS_MNEMONIC_MOVQ:
                ok = liftXmmMove(m);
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
