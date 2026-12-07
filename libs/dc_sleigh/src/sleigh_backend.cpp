// SleighBackend — IArchBackend adapter over a parsed SleighSpec.
// See include/dc/sleigh.hpp for the carrier contract, the p-code subset,
// and the documented translation approximations.
//
// Unlike dc_x86/dc_arm there is NO static self-registration: a SLEIGH
// backend is parameterized by a parsed spec (dynamic), so instances are
// created with makeSleighBackend(). backendFor(ArchId::SLEIGH) remains
// nullptr until the CLI "--sleigh <spec>" slice wires spec loading —
// that is deliberate, not an omission.
//
// LIFT PATH (v2): liftDecodedResult() re-matches DecodedInsn::bytes,
// finds the same-named `define constructor`, and translates its p-code
// statements to dc IR (see the POp table in sleigh.hpp). Anything the
// translator cannot handle — unknown p-code ops, user-defined ops,
// assignments to immediate operands, malformed arg counts — produces a
// Result::error diagnostic; liftDecoded() then falls back to the opaque
// Syscall marker so unsupported instructions stay visible side effects
// instead of silently miscompiling.

#include "dc/sleigh.hpp"

#include <cstring>
#include <iterator>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dc::sleigh {
namespace {

uint32_t loadLe32(std::span<const uint8_t> bytes) {
    uint32_t v = 0;
    const size_t n = bytes.size() < 4 ? bytes.size() : 4;
    for (size_t i = 0; i < n; ++i)
        v |= static_cast<uint32_t>(bytes[i]) << (8 * i);
    return v;
}

// Re-decode DecodedInsn::bytes through the spec. Returns false when the
// bytes no longer match (should not happen — decode() produced them).
bool rematch(const SleighSpec& spec, const DecodedInsn& d,
             SleighDecode& out) {
    return spec.decode(d.bytes, out);
}

// ---------------------------------------------------------------------------
// p-code -> IR translator
// ---------------------------------------------------------------------------

struct TranslateCtx {
    const SleighSpec& spec;
    const SleighDecode& dec;
    const ConstructorDef& ctor;
    Addr pc = 0;
    LiftedInsn out;
    std::string error;   // first diagnostic; empty = clean
    std::string errFile;
    size_t errLine = 0;

    bool failed() const { return !error.empty(); }
    void fail(const PStmt& st, const std::string& msg) {
        if (failed()) return;
        error = msg;
        errFile = st.file;
        errLine = st.line;
    }
    std::string loc() const {
        if (errFile.empty()) return "line " + std::to_string(errLine) + ": ";
        return errFile + ":" + std::to_string(errLine) + ": ";
    }
};

// Register id for a constructor var. OperandReg/Register vars bound to
// a 'define register' varnode (regIndex >= 0) return that register's
// real IR id (kSleighRegIdBase+n, listed in ArchInfo::regs); unbound
// vars keep the v2 synthetic bases. v7 INDEXED operands
// (PCtorVar::regIndexTable non-empty): the field's decoded value
// selects the register — an out-of-range index, a '_' gap, or an
// attached name that never resolved is a lift diagnostic via cx.fail,
// NEVER a guess at a neighbouring register. Returns 0 and sets *bad
// for OperandImm (not a register) and out-of-range indices.
uint32_t varRegId(TranslateCtx& cx, int32_t varIdx, const PStmt& st,
                  bool& bad);

// Operand-field value lookup for OperandImm vars.
const std::pair<std::string, uint64_t>* findOperand(
    const SleighDecode& d, const std::string& field) {
    for (const auto& op : d.operands)
        if (op.first == field) return &op;
    return nullptr;
}

uint32_t varRegId(TranslateCtx& cx, int32_t varIdx, const PStmt& st,
                  bool& bad) {
    bad = false;
    if (varIdx < 0 ||
        varIdx >= static_cast<int32_t>(cx.ctor.vars.size())) {
        bad = true;
        return 0;
    }
    const SleighSpec& spec = cx.spec;
    const PCtorVar& v = cx.ctor.vars[static_cast<size_t>(varIdx)];
    switch (v.kind) {
        case PVarKind::OperandReg:
            if (!v.regIndexTable.empty()) {
                // v7 indexed operand: the decoded field value selects
                // the register in the 'attach variables' table.
                const auto* op = findOperand(cx.dec, v.fieldName);
                if (!op) {
                    cx.fail(st, "indexed register operand '" + v.fieldName +
                                   "' has no decoded value");
                    bad = true;
                    return 0;
                }
                // 'regpair' vars carry regIndexBias (decoded index +
                // bias — MIPS32 dmfc1/dmtc1's GPR[rt+1] half).
                const int64_t biased =
                    static_cast<int64_t>(op->second) + v.regIndexBias;
                if (biased < 0 ||
                    static_cast<uint64_t>(biased) >=
                        v.regIndexTable.size()) {
                    cx.fail(st, "register index " +
                                   std::to_string(op->second) +
                                   (v.regIndexBias != 0
                                        ? " (+ bias " +
                                              std::to_string(v.regIndexBias) + ")"
                                        : "") +
                                   " for field '" + v.fieldName +
                                   "' is out of range "
                                   "(attach table has " +
                                   std::to_string(v.regIndexTable.size()) +
                                   " entries)");
                    bad = true;
                    return 0;
                }
                const uint64_t idx = static_cast<uint64_t>(biased);
                const int32_t ri = v.regIndexTable[static_cast<size_t>(idx)];
                if (ri < 0 ||
                    ri >= static_cast<int32_t>(spec.registers.size())) {
                    cx.fail(st, "register index " +
                                   std::to_string(idx) + " for field '" +
                                   v.fieldName +
                                   "' does not resolve to a register "
                                   "('_' gap or unknown name in "
                                   "'attach variables')");
                    bad = true;
                    return 0;
                }
                return spec.registers[static_cast<size_t>(ri)].irId;
            }
            if (v.regIndex >= 0 &&
                v.regIndex <
                    static_cast<int32_t>(spec.registers.size()))
                return spec.registers[static_cast<size_t>(v.regIndex)]
                    .irId;
            return kSleighOperandRegBase +
                   static_cast<uint32_t>(v.operandIndex);
        case PVarKind::Register:
            if (v.regIndex >= 0 &&
                v.regIndex <
                    static_cast<int32_t>(spec.registers.size()))
                return spec.registers[static_cast<size_t>(v.regIndex)]
                    .irId;
            bad = true;
            return 0;
        case PVarKind::Local:
            return kSleighLocalRegBase + static_cast<uint32_t>(varIdx);
        case PVarKind::Temp:
            return kSleighTempRegBase + static_cast<uint32_t>(varIdx);
        case PVarKind::OperandImm:
        case PVarKind::Pc:  // pseudo-varnode: Imm(insnAddr), not a reg
        case PVarKind::BitRange:  // never a plain register id
            bad = true;
            return 0;
    }
    bad = true;
    return 0;
}

// v14: true when ctor var `varIdx` resolves to an FP-file register —
// a direct 'define register' reference in an "fp"-space, or an
// 'attach variables' indexed operand whose whole table is FP regs.
// Used to tag FP loads/stores (fpSize) — see SleighSpec::registerIsFp.
bool varIsFpReg(TranslateCtx& cx, int32_t varIdx) {
    if (varIdx < 0 ||
        varIdx >= static_cast<int32_t>(cx.ctor.vars.size()))
        return false;
    const PCtorVar& v = cx.ctor.vars[static_cast<size_t>(varIdx)];
    if (!v.regIndexTable.empty()) {
        bool saw = false;
        for (int32_t ri : v.regIndexTable) {
            if (ri < 0) continue;  // '_' gap
            if (!cx.spec.registerIsFp(static_cast<size_t>(ri)))
                return false;
            saw = true;
        }
        return saw;
    }
    return v.regIndex >= 0 &&
           cx.spec.registerIsFp(static_cast<size_t>(v.regIndex));
}

// v7: read lowering for a non-byte-aligned 'define bitrange' var —
// Extract(baseReg, bitLoBit, bitSizeBits). Fails (diagnostic) when the
// base register or bit geometry is unusable.
ExprPtr bitRangeReadExpr(TranslateCtx& cx, const PCtorVar& v,
                         const PStmt& st) {
    if (v.regIndex < 0 ||
        v.regIndex >=
            static_cast<int32_t>(cx.spec.registers.size())) {
        cx.fail(st, "bit-range varnode '" + v.name +
                       "' has no resolvable base register");
        return nullptr;
    }
    const SleighRegister& base =
        cx.spec.registers[static_cast<size_t>(v.regIndex)];
    const uint32_t baseBits = base.sizeBytes * 8;
    if (baseBits == 0 || baseBits > 0xfff0 || v.bitSizeBits == 0 ||
        v.bitLoBit + v.bitSizeBits > baseBits) {
        cx.fail(st, "bit-range varnode '" + v.name +
                       "' bit geometry is out of range for base '" +
                       base.name + "'");
        return nullptr;
    }
    return Expr::makeExtract(Expr::makeReg(base.irId),
                             static_cast<int>(v.bitLoBit),
                             static_cast<int>(v.bitSizeBits));
}

// v7: write lowering for `bitrange = expr` — read-modify-write on the
// base register (the IR has no bit-insert op):
//   base' = Concat( Concat( Extract(base, lo+size, hiBits),
//                          Extract(expr, 0, size) ),
//                   Extract(base, 0, lo) )
// Zero-width slices are omitted. The inserted value is truncated to
// `size` bits via Extract (documented approximation). Emits the assign
// stmt(s) into cx.out; returns false on diagnostic.
bool bitRangeWriteStmt(TranslateCtx& cx, const PStmt& st,
                       const PCtorVar& v, ExprPtr val) {
    if (v.regIndex < 0 ||
        v.regIndex >=
            static_cast<int32_t>(cx.spec.registers.size())) {
        cx.fail(st, "bit-range varnode '" + v.name +
                       "' has no resolvable base register");
        return false;
    }
    const SleighRegister& base =
        cx.spec.registers[static_cast<size_t>(v.regIndex)];
    const uint32_t baseBits = base.sizeBytes * 8;
    if (baseBits == 0 || baseBits > 0xfff0 || v.bitSizeBits == 0 ||
        v.bitSizeBits > 0xfff0 ||
        v.bitLoBit + v.bitSizeBits > baseBits) {
        cx.fail(st, "bit-range varnode '" + v.name +
                       "' bit geometry is out of range for base '" +
                       base.name + "'");
        return false;
    }
    ExprPtr baseE = Expr::makeReg(base.irId);
    // Inserted field: exactly `size` low bits of the value.
    ExprPtr ins =
        Expr::makeExtract(std::move(val), 0,
                          static_cast<int>(v.bitSizeBits));
    const uint32_t hiLo = v.bitLoBit + v.bitSizeBits;
    const uint32_t hiBits = baseBits - hiLo;
    ExprPtr mid;
    if (hiBits != 0) {
        mid = Expr::makeConcat(
            Expr::makeExtract(baseE, static_cast<int>(hiLo),
                              static_cast<int>(hiBits)),
            std::move(ins), hiBits, v.bitSizeBits);
    } else {
        mid = std::move(ins);
    }
    ExprPtr res;
    if (v.bitLoBit != 0) {
        res = Expr::makeConcat(
            std::move(mid),
            Expr::makeExtract(baseE, 0, static_cast<int>(v.bitLoBit)),
            baseBits - v.bitLoBit, v.bitLoBit);
    } else {
        res = std::move(mid);
    }
    Stmt s = Stmt::makeAssign(base.irId, std::move(res));
    s.insnAddr = cx.pc;
    cx.out.stmts.push_back(std::move(s));
    return true;
}

ExprPtr translateArg(TranslateCtx& cx, const PArg& a, const PStmt& st,
                     uint32_t dstSizeBytes);
ExprPtr translateExpr(TranslateCtx& cx, const PExpr& ex, const PStmt& st,
                      uint32_t dstSizeBytes, bool topLevel);

ExprPtr varExpr(TranslateCtx& cx, int32_t varIdx, const PStmt& st) {
    const PCtorVar& v = cx.ctor.vars[static_cast<size_t>(varIdx)];
    switch (v.kind) {
        case PVarKind::OperandReg:
        case PVarKind::Register:
        case PVarKind::Local:
        case PVarKind::Temp: {
            bool bad;
            uint32_t id = varRegId(cx, varIdx, st, bad);
            if (bad) {
                cx.fail(st, "internal: bad register var");
                return nullptr;
            }
            return Expr::makeReg(id);
        }
        case PVarKind::OperandImm: {
            const auto* op = findOperand(cx.dec, v.fieldName);
            if (!op) {
                cx.fail(st, "operand field '" + v.fieldName +
                               "' has no decoded value");
                return nullptr;
            }
            return Expr::makeImm(static_cast<int64_t>(op->second));
        }
        case PVarKind::Pc:
            // v10: 'pc' reads as the address of the instruction being
            // lifted. Emitting a plain Imm lets pc-relative branch
            // targets (pc + off) fold to a constant through
            // makeBin/makeUn's Imm folding — the IR itself has no pc
            // varnode.
            return Expr::makeImm(static_cast<int64_t>(cx.pc));
        case PVarKind::BitRange:
            // v7: non-byte-aligned bitrange read -> Extract of the
            // base register's bit slice.
            return bitRangeReadExpr(cx, v, st);
    }
    return nullptr;
}

ExprPtr translateArg(TranslateCtx& cx, const PArg& a, const PStmt& st,
                     uint32_t dstSizeBytes) {
    switch (a.kind) {
        case PArg::Kind::Imm:
            return Expr::makeImm(a.imm);
        case PArg::Kind::Var: {
            if (a.var < 0 ||
                a.var >= static_cast<int32_t>(cx.ctor.vars.size())) {
                cx.fail(st, "internal: operand var index out of range");
                return nullptr;
            }
            return varExpr(cx, a.var, st);
        }
        case PArg::Kind::Expr:
            if (!a.expr) {
                cx.fail(st, "internal: empty nested expression");
                return nullptr;
            }
            // Nested ops are not top-level: LOAD/STORE/control ops are
            // rejected there by translateExpr's topLevel check.
            return translateExpr(cx, *a.expr, st, dstSizeBytes, false);
        case PArg::Kind::UserOp:
            cx.fail(st, "user-defined op '" + a.name +
                           "' (another constructor) is not supported by "
                           "the IR translator");
            return nullptr;
        case PArg::Kind::Bad:
            cx.fail(st, "internal: unresolved identifier '" + a.name +
                           "' survived parsing");
            return nullptr;
    }
    return nullptr;
}

// Expect exactly `want` args; report and return false otherwise.
bool checkArity(TranslateCtx& cx, const PStmt& st, const PExpr& ex,
                size_t want, const char* opname) {
    if (ex.args.size() == want) return true;
    cx.fail(st, std::string("p-code op ") + opname + " expects " +
                   std::to_string(want) + " arg(s), got " +
                   std::to_string(ex.args.size()));
    return false;
}

ExprPtr binOrUn(TranslateCtx& cx, const PStmt& st, const PExpr& ex,
                BinOp bop, UnOp uop, bool isBin) {
    if (isBin) {
        if (!checkArity(cx, st, ex, 2, ex.opName.c_str())) return nullptr;
        ExprPtr a = translateArg(cx, ex.args[0], st, 0);
        ExprPtr b = translateArg(cx, ex.args[1], st, 0);
        if (cx.failed() || !a || !b) return nullptr;
        return Expr::makeBin(bop, std::move(a), std::move(b));
    }
    if (!checkArity(cx, st, ex, 1, ex.opName.c_str())) return nullptr;
    ExprPtr a = translateArg(cx, ex.args[0], st, 0);
    if (cx.failed() || !a) return nullptr;
    return Expr::makeUn(uop, std::move(a));
}

ExprPtr cmpOp(TranslateCtx& cx, const PStmt& st, const PExpr& ex,
              BinOp bop) {
    if (!checkArity(cx, st, ex, 2, ex.opName.c_str())) return nullptr;
    ExprPtr a = translateArg(cx, ex.args[0], st, 0);
    ExprPtr b = translateArg(cx, ex.args[1], st, 0);
    if (cx.failed() || !a || !b) return nullptr;
    return Expr::makeBin(bop, std::move(a), std::move(b));
}

// 2-arg op -> IR Flag node (1-bit carry/overflow result).
ExprPtr flagOp(TranslateCtx& cx, const PStmt& st, const PExpr& ex,
               FlagOp fop) {
    if (!checkArity(cx, st, ex, 2, ex.opName.c_str())) return nullptr;
    ExprPtr a = translateArg(cx, ex.args[0], st, 0);
    ExprPtr b = translateArg(cx, ex.args[1], st, 0);
    if (cx.failed() || !a || !b) return nullptr;
    return Expr::makeFlag(fop, std::move(a), std::move(b));
}

// Fallback access width (bytes) for LOAD/STORE when the value's varnode
// size is unknown (0) or outside the documented 1..16-byte window:
// the spec's address size in bytes. v2 hardcoded 4, which silently
// emitted 32-bit accesses for addrsize=64 specs; addrBits/8 gives 8
// there and preserves 4 for 32-bit specs. Clamped defensively.
uint32_t defaultAccessWidthBytes(const SleighSpec& spec) {
    uint32_t w = spec.addrBits / 8;
    if (w == 0 || w > 16) w = 4;
    return w;
}

// Branch/call target address from a folded Imm: mask to the spec's
// address width so sign-extended pc-relative offsets that wrap below
// zero (or above 2^addrBits) land on the architecturally correct
// wrapped address instead of a sign-extended 64-bit Addr. Exact for
// addrsize<=64; addrBits==0/oversized falls back to the raw cast.
Addr branchTargetAddr(const SleighSpec& spec, int64_t imm) {
    if (spec.addrBits >= 1 && spec.addrBits < 64) {
        const uint64_t mask = (uint64_t{1} << spec.addrBits) - 1;
        return static_cast<Addr>(static_cast<uint64_t>(imm) & mask);
    }
    return static_cast<Addr>(imm);
}

// Byte size of a p-code operand for width-sensitive ops: Var args use
// their declared sizeBytes; a nested FLOAT2FLOAT(x, n) reports its
// explicit destination width n (dc-sleigh extension — lets a spec
// express single-precision values inside an 8-byte FP register file);
// anything else (Imm / other nested expr) falls back to `fallback`.
// See the FLOAT width rule in sleigh.hpp.
uint32_t argSizeBytes(const TranslateCtx& cx, const PArg& a,
                      uint32_t fallback) {
    if (a.kind == PArg::Kind::Var && a.var >= 0 &&
        a.var < static_cast<int32_t>(cx.ctor.vars.size()))
        return cx.ctor.vars[static_cast<size_t>(a.var)].sizeBytes;
    if (a.kind == PArg::Kind::Expr && a.expr &&
        a.expr->op == POp::Float2Float && a.expr->args.size() == 2 &&
        a.expr->args[1].kind == PArg::Kind::Imm) {
        const int64_t w = a.expr->args[1].imm;
        if (w == 4 || w == 8) return static_cast<uint32_t>(w);
    }
    return fallback;
}

// FP precision for FLOAT_* ops: 4 (single) or 8 (double) bytes, taken
// from the first operand's varnode size with `dstSizeBytes` as the
// fallback. Fails with a diagnostic for any other width.
uint32_t fpWidth(TranslateCtx& cx, const PStmt& st,
                 const PExpr& ex, uint32_t dstSizeBytes, bool unary) {
    size_t want = unary ? 1 : 2;
    if (!checkArity(cx, st, ex, want, ex.opName.c_str())) return 0;
    uint32_t w = argSizeBytes(cx, ex.args[0], dstSizeBytes);
    if (w == 4 || w == 8) return w;
    cx.fail(st, "p-code op " + ex.opName +
                   " needs a 4- or 8-byte floating-point operand");
    return 0;
}

ExprPtr fpBinOp(TranslateCtx& cx, const PStmt& st, const PExpr& ex,
                BinOp sop, BinOp dop, uint32_t dstSizeBytes) {
    uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, false);
    if (w == 0) return nullptr;
    ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
    ExprPtr b = translateArg(cx, ex.args[1], st, dstSizeBytes);
    if (cx.failed() || !a || !b) return nullptr;
    return Expr::makeBin(w == 4 ? sop : dop, std::move(a), std::move(b));
}

ExprPtr fpUnOp(TranslateCtx& cx, const PStmt& st, const PExpr& ex,
               UnOp sop, UnOp dop, uint32_t dstSizeBytes) {
    uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, true);
    if (w == 0) return nullptr;
    ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
    if (cx.failed() || !a) return nullptr;
    return Expr::makeUn(w == 4 ? sop : dop, std::move(a));
}

ExprPtr translateExpr(TranslateCtx& cx, const PExpr& ex, const PStmt& st,
                      uint32_t dstSizeBytes, bool topLevel) {
    // Bare atom -> Copy.
    if (ex.op == POp::Copy) {
        if (ex.args.size() != 1) {
            cx.fail(st, "COPY expects exactly one operand");
            return nullptr;
        }
        return translateArg(cx, ex.args[0], st, dstSizeBytes);
    }

    switch (ex.op) {
        case POp::Load: {
            if (!topLevel) {
                cx.fail(st, "LOAD is only supported as a top-level "
                           "assignment RHS");
                return nullptr;
            }
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            ExprPtr addr = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !addr) return nullptr;
            uint32_t width = dstSizeBytes;
            if (width == 0 || width > 16)
                width = defaultAccessWidthBytes(cx.spec);
            return Expr::makeLoad(std::move(addr), width, false, 0);
        }
        case POp::Store:
        case POp::Branch:
        case POp::Call:
        case POp::CallInd:
        case POp::Return:
            cx.fail(st, std::string("p-code op ") + ex.opName +
                           " cannot appear in expression position");
            return nullptr;
        case POp::Unknown:
            cx.fail(st, "unsupported p-code op '" + ex.opName + "'");
            return nullptr;
        case POp::UserOp:
            cx.fail(st, "user-defined p-code operation '" + ex.opName +
                           "' (declared by 'define pcodeop') is not "
                           "supported by the IR translator");
            return nullptr;
        case POp::Copy:
            break;  // handled above

        case POp::IntAdd: return binOrUn(cx, st, ex, BinOp::Add, UnOp::Neg, true);
        case POp::IntSub: return binOrUn(cx, st, ex, BinOp::Sub, UnOp::Neg, true);
        case POp::IntMult: return binOrUn(cx, st, ex, BinOp::Mul, UnOp::Neg, true);
        // dc-sleigh subset extensions: 32-bit product-high multiplies
        // (PPC mulhw/mulhwu) and byte reverse (PPC lwbrx/stwbrx).
        case POp::IntMulH:
            return binOrUn(cx, st, ex, BinOp::MulH, UnOp::Neg, true);
        case POp::IntMulHU:
            return binOrUn(cx, st, ex, BinOp::MulHU, UnOp::Neg, true);
        case POp::IntRev8:
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::Rev8, false);
        case POp::IntDiv:  // p-code INT_DIV = unsigned
            return binOrUn(cx, st, ex, BinOp::DivU, UnOp::Neg, true);
        case POp::IntSDiv: // p-code INT_SDIV = signed
            return binOrUn(cx, st, ex, BinOp::Div, UnOp::Neg, true);
        case POp::IntRem:
            return binOrUn(cx, st, ex, BinOp::RemU, UnOp::Neg, true);
        case POp::IntSRem:
            return binOrUn(cx, st, ex, BinOp::Rem, UnOp::Neg, true);
        case POp::IntNegate:  // p-code INT_NEGATE = bitwise ~ (Ghidra ref)
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::BitNot, false);
        case POp::IntNot:     // non-standard alias; same BitNot mapping
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::BitNot, false);
        case POp::Int2Comp:   // p-code INT_2COMP = arithmetic -v0
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::Neg, false);
        case POp::IntCarry:
            return flagOp(cx, st, ex, FlagOp::CarryAdd);
        case POp::IntSCarry:
            return flagOp(cx, st, ex, FlagOp::OverflowAdd);
        case POp::IntSBorrow:
            return flagOp(cx, st, ex, FlagOp::OverflowSub);
        case POp::PopCount:
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::CPop, false);
        case POp::LZCount:
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::Clz, false);
        case POp::Piece: {
            // PIECE(mostSig, leastSig) -> Concat(hi, lo).
            if (!checkArity(cx, st, ex, 2, ex.opName.c_str()))
                return nullptr;
            ExprPtr hi = translateArg(cx, ex.args[0], st, dstSizeBytes);
            ExprPtr lo = translateArg(cx, ex.args[1], st, dstSizeBytes);
            if (cx.failed() || !hi || !lo) return nullptr;
            return Expr::makeConcat(std::move(hi), std::move(lo));
        }
        case POp::SubPiece: {
            // SUBPIECE(v, n): drop n least-significant BYTES of v; the
            // result takes the destination var's byte width. n must be
            // an Imm constant (the p-code spec requires it).
            if (!checkArity(cx, st, ex, 2, ex.opName.c_str()))
                return nullptr;
            if (ex.args[1].kind != PArg::Kind::Imm) {
                cx.fail(st, "SUBPIECE byte count must be a constant");
                return nullptr;
            }
            const int64_t n = ex.args[1].imm;
            if (n < 0 || n > 0x1fff ||
                dstSizeBytes == 0 || dstSizeBytes > 16 ||
                n * 8 + static_cast<int64_t>(dstSizeBytes) * 8 > 0xffff) {
                cx.fail(st, "SUBPIECE byte count / destination size "
                           "out of range");
                return nullptr;
            }
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeExtract(std::move(a),
                                     static_cast<int>(n) * 8,
                                     static_cast<int>(dstSizeBytes) * 8);
        }
        case POp::IntAnd:
        case POp::BoolAnd:
            return binOrUn(cx, st, ex, BinOp::And, UnOp::Neg, true);
        case POp::IntOr:
        case POp::BoolOr:
            return binOrUn(cx, st, ex, BinOp::Or, UnOp::Neg, true);
        case POp::IntXor:
        case POp::BoolXor:
            return binOrUn(cx, st, ex, BinOp::Xor, UnOp::Neg, true);
        case POp::BoolNegate:
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::LogNot, false);

        case POp::IntEqual:     return cmpOp(cx, st, ex, BinOp::Eq);
        case POp::IntNotEqual:  return cmpOp(cx, st, ex, BinOp::Ne);
        case POp::IntLess:      return cmpOp(cx, st, ex, BinOp::LtU);
        case POp::IntSLess:     return cmpOp(cx, st, ex, BinOp::Lt);
        case POp::IntLessEqual: return cmpOp(cx, st, ex, BinOp::LeU);
        case POp::IntSLessEqual:return cmpOp(cx, st, ex, BinOp::Le);

        case POp::IntLeft: {
            if (!checkArity(cx, st, ex, 2, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, 0);
            ExprPtr b = translateArg(cx, ex.args[1], st, 0);
            if (cx.failed() || !a || !b) return nullptr;
            return Expr::makeBin(BinOp::Shl, std::move(a), std::move(b));
        }
        case POp::IntRight: {
            if (!checkArity(cx, st, ex, 2, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, 0);
            ExprPtr b = translateArg(cx, ex.args[1], st, 0);
            if (cx.failed() || !a || !b) return nullptr;
            return Expr::makeBin(BinOp::Shr, std::move(a), std::move(b));
        }
        case POp::IntSRight: {
            if (!checkArity(cx, st, ex, 2, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, 0);
            ExprPtr b = translateArg(cx, ex.args[1], st, 0);
            if (cx.failed() || !a || !b) return nullptr;
            return Expr::makeBin(BinOp::Sar, std::move(a), std::move(b));
        }
        case POp::IntZExt:
        case POp::IntSExt: {
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            uint32_t bits = dstSizeBytes * 8;
            if (bits == 0 || bits > 1024) bits = 32;
            return ex.op == POp::IntZExt
                       ? Expr::makeZeroExt(std::move(a), bits)
                       : Expr::makeSignExt(std::move(a), bits);
        }

        // ---- FLOAT_* family (see the width rule in sleigh.hpp) ----
        case POp::FloatAdd:
            return fpBinOp(cx, st, ex, BinOp::FAddS, BinOp::FAddD,
                           dstSizeBytes);
        case POp::FloatSub:
            return fpBinOp(cx, st, ex, BinOp::FSubS, BinOp::FSubD,
                           dstSizeBytes);
        case POp::FloatMult:
            return fpBinOp(cx, st, ex, BinOp::FMulS, BinOp::FMulD,
                           dstSizeBytes);
        case POp::FloatDiv:
            return fpBinOp(cx, st, ex, BinOp::FDivS, BinOp::FDivD,
                           dstSizeBytes);
        case POp::FloatEqual:
            return fpBinOp(cx, st, ex, BinOp::FEqS, BinOp::FEqD,
                           dstSizeBytes);
        case POp::FloatLess:
            return fpBinOp(cx, st, ex, BinOp::FLtS, BinOp::FLtD,
                           dstSizeBytes);
        case POp::FloatLessEqual:
            return fpBinOp(cx, st, ex, BinOp::FLeS, BinOp::FLeD,
                           dstSizeBytes);
        case POp::FloatNotEqual: {
            // p-code FLOAT_NOTEQUAL is FALSE when either input is NaN.
            // Or(FLt(a,b), FLt(b,a)) reproduces that exactly: ordered
            // less-than is false on NaN, and covers every a!=b pair.
            uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, false);
            if (w == 0) return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            ExprPtr b = translateArg(cx, ex.args[1], st, dstSizeBytes);
            if (cx.failed() || !a || !b) return nullptr;
            const BinOp flt = w == 4 ? BinOp::FLtS : BinOp::FLtD;
            ExprPtr lt1 = Expr::makeBin(flt, a, b);
            ExprPtr lt2 = Expr::makeBin(flt, b, a);
            return Expr::makeBin(BinOp::Or, std::move(lt1),
                                 std::move(lt2));
        }
        case POp::FloatNan: {
            // isNaN via the IR FClass bitmask: bits 8 (sNaN) | 9 (qNaN).
            uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, true);
            if (w == 0) return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            ExprPtr cls = Expr::makeUn(w == 4 ? UnOp::FClassS
                                              : UnOp::FClassD,
                                       std::move(a));
            ExprPtr masked = Expr::makeBin(
                BinOp::And, std::move(cls), Expr::makeImm(0x300));
            return Expr::makeBin(BinOp::Ne, std::move(masked),
                                 Expr::makeImm(0));
        }
        // dc-sleigh subset extensions: raw IEEE-754 bit-reinterpret
        // moves (see the POp note in sleigh.hpp). Unary, no width rule —
        // the operand's own varnode width carries through unchanged.
        case POp::FmvXW:
        case POp::FmvWX: {
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeUn(ex.op == POp::FmvXW ? UnOp::FMvXW
                                                  : UnOp::FMvWX,
                                std::move(a));
        }
        case POp::FloatSqrt:
            return fpUnOp(cx, st, ex, UnOp::FSqrtS, UnOp::FSqrtD,
                          dstSizeBytes);
        // dc-sleigh subset extensions: FLOAT_MIN/FLOAT_MAX -> IR
        // FMin*/FMax* (RISC-V NaN semantics — see the POp note), and
        // FLOAT_CLASS -> IR FClass* (int32 classification bitmask).
        case POp::FloatMin:
            return fpBinOp(cx, st, ex, BinOp::FMinS, BinOp::FMinD,
                           dstSizeBytes);
        case POp::FloatMax:
            return fpBinOp(cx, st, ex, BinOp::FMaxS, BinOp::FMaxD,
                           dstSizeBytes);
        case POp::FloatClass: {
            uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, true);
            if (w == 0) return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeUn(w == 4 ? UnOp::FClassS : UnOp::FClassD,
                                std::move(a));
        }
        // dc-sleigh copysign extensions: FLOAT_SGNJ(a,b) = copysign(a,b),
        // FLOAT_SGNJN(a,b) = copysign(a,-b), FLOAT_SGNJX(a,b) =
        // copysign(a, sign(a)^sign(b)). Same width rule as FLOAT_*.
        case POp::FloatSgnj:
            return fpBinOp(cx, st, ex, BinOp::FSGnjS, BinOp::FSGnjD,
                           dstSizeBytes);
        case POp::FloatSgnjn:
            return fpBinOp(cx, st, ex, BinOp::FSGnjnS, BinOp::FSGnjnD,
                           dstSizeBytes);
        case POp::FloatSgnjx:
            return fpBinOp(cx, st, ex, BinOp::FSGnjxS, BinOp::FSGnjxD,
                           dstSizeBytes);
        case POp::FloatFma: {
            // dc-sleigh extension: FLOAT_FMA(fmaOp, a, b, c) — fused
            // multiply-add -> IR Fma (single rounding). arg0 is an Imm
            // variant selector (0..3, the IR fmaOp encoding); args 1..3
            // are multiplicand/multiplicand/addend. Precision comes
            // from args[1]'s varnode size (4 -> fmaf, 8 -> fma), same
            // width rule as the binary FLOAT_* ops.
            if (!checkArity(cx, st, ex, 4, ex.opName.c_str()))
                return nullptr;
            if (ex.args[0].kind != PArg::Kind::Imm ||
                ex.args[0].imm < 0 || ex.args[0].imm > 3) {
                cx.fail(st, "FLOAT_FMA first arg must be an immediate "
                           "fmaOp in 0..3");
                return nullptr;
            }
            const uint32_t w =
                argSizeBytes(cx, ex.args[1], dstSizeBytes);
            if (w != 4 && w != 8) {
                cx.fail(st, "p-code op " + ex.opName +
                               " needs a 4- or 8-byte floating-point "
                               "operand");
                return nullptr;
            }
            ExprPtr a = translateArg(cx, ex.args[1], st, dstSizeBytes);
            ExprPtr b = translateArg(cx, ex.args[2], st, dstSizeBytes);
            ExprPtr c = translateArg(cx, ex.args[3], st, dstSizeBytes);
            if (cx.failed() || !a || !b || !c) return nullptr;
            return Expr::makeFma(static_cast<uint32_t>(ex.args[0].imm), w,
                                 std::move(a), std::move(b),
                                 std::move(c));
        }
        case POp::FloatNeg: {
            // Sign-bit flip: exact on IEEE-754 bits, NaN payload kept.
            uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, true);
            if (w == 0) return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            const int64_t signMask =
                w == 4 ? int64_t{0x80000000}
                       : static_cast<int64_t>(0x8000000000000000ull);
            return Expr::makeBin(BinOp::Xor, std::move(a),
                                 Expr::makeImm(signMask));
        }
        case POp::FloatAbs: {
            uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, true);
            if (w == 0) return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            const int64_t absMask =
                w == 4 ? int64_t{0x7fffffff}
                       : static_cast<int64_t>(0x7fffffffffffffffll);
            return Expr::makeBin(BinOp::And, std::move(a),
                                 Expr::makeImm(absMask));
        }

        // ---- float <-> int conversions ----
        case POp::Int2Float: {
            // Signed int -> float of dst width. The IR conversions are
            // int32-sourced only: a Var operand wider than 4 bytes has
            // no matching UnOp -> diagnostic.
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            if (dstSizeBytes != 4 && dstSizeBytes != 8) {
                cx.fail(st, "INT2FLOAT destination must be 4 or 8 "
                           "bytes (single/double)");
                return nullptr;
            }
            if (ex.args[0].kind == PArg::Kind::Var &&
                argSizeBytes(cx, ex.args[0], 0) > 4) {
                cx.fail(st, "INT2FLOAT from a >32-bit integer is not "
                           "supported by the IR");
                return nullptr;
            }
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeUn(dstSizeBytes == 4 ? UnOp::FCvtSW
                                                  : UnOp::FCvtDW,
                                std::move(a));
        }
        case POp::Float2Float: {
            // Precision conversion. Destination width: an optional
            // second Imm arg gives it explicitly in bytes (dc-sleigh
            // extension — needed when the conversion sits inside a
            // wider assignment, e.g. narrowing an 8-byte FP register
            // to single for an frsp-class op or an fstfs store);
            // otherwise the enclosing dstSizeBytes applies.
            // FLOAT2FLOAT(LOAD(addr)) is the fused FP-load form
            // (dc-sleigh extension): the memory access takes the
            // SOURCE precision — the non-dst width — is tagged
            // fpSize, and the result is converted to dst precision.
            // This models lfs (4-byte single load widened to the
            // double-valued FPR) where a plain LOAD would read the
            // register's full 8 bytes.
            if (ex.args.size() != 1 && ex.args.size() != 2) {
                cx.fail(st, "FLOAT2FLOAT expects 1 or 2 arg(s), got " +
                               std::to_string(ex.args.size()));
                return nullptr;
            }
            uint32_t dstW = dstSizeBytes;
            if (ex.args.size() == 2) {
                if (ex.args[1].kind != PArg::Kind::Imm ||
                    (ex.args[1].imm != 4 && ex.args[1].imm != 8)) {
                    cx.fail(st, "FLOAT2FLOAT size arg must be an "
                                   "immediate 4 or 8 (bytes)");
                    return nullptr;
                }
                dstW = static_cast<uint32_t>(ex.args[1].imm);
            }
            if (dstW != 4 && dstW != 8) {
                cx.fail(st, "FLOAT2FLOAT destination must be 4 or 8 "
                           "bytes (single/double)");
                return nullptr;
            }
            if (ex.args[0].kind == PArg::Kind::Expr && ex.args[0].expr &&
                ex.args[0].expr->op == POp::Load) {
                const PExpr& ld = *ex.args[0].expr;
                if (!checkArity(cx, st, ld, 1, "LOAD")) return nullptr;
                const uint32_t loadW = dstW == 8 ? 4 : 8;
                ExprPtr addr =
                    translateArg(cx, ld.args[0], st, dstSizeBytes);
                if (cx.failed() || !addr) return nullptr;
                ExprPtr load = Expr::makeLoad(std::move(addr), loadW,
                                              false, loadW);
                return Expr::makeUn(dstW == 8 ? UnOp::FCvtDS
                                             : UnOp::FCvtSD,
                                    std::move(load));
            }
            const uint32_t srcW = argSizeBytes(cx, ex.args[0], dstW);
            if (srcW != 4 && srcW != 8) {
                cx.fail(st, "FLOAT2FLOAT source must be 4 or 8 bytes "
                           "(single/double)");
                return nullptr;
            }
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            if (srcW == dstW) return a;  // same precision: Copy
            // FCvtDS = single->double; FCvtSD = double->single.
            return Expr::makeUn(srcW == 4 ? UnOp::FCvtDS : UnOp::FCvtSD,
                                std::move(a));
        }
        case POp::Trunc: {
            // Float -> signed int32, round toward zero (IR FCvtWS/WD
            // implement fcvtz exactly). Result is always 32-bit: a dst
            // varnode wider than 4 bytes is a diagnostic.
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            const uint32_t srcW = argSizeBytes(cx, ex.args[0], 4);
            if (srcW != 4 && srcW != 8) {
                cx.fail(st, "TRUNC source must be 4 or 8 bytes "
                           "(single/double)");
                return nullptr;
            }
            if (dstSizeBytes == 0 || dstSizeBytes > 4) {
                cx.fail(st, "TRUNC result wider than 32 bits is not "
                           "supported by the IR");
                return nullptr;
            }
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeUn(srcW == 4 ? UnOp::FCvtWS : UnOp::FCvtWD,
                                std::move(a));
        }
        // dc-sleigh subset extension: FMV_DX(x) -> UnOp::FMvDX — raw
        // int64->double bit reinterpret (fmv.d.x), NO numeric convert.
        // Unary, no width rule: the operand's own bits carry through.
        case POp::FmvDX: {
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeUn(UnOp::FMvDX, std::move(a));
        }
        // dc-sleigh subset extension: FMV_XD(x) -> UnOp::FMvXD — raw
        // double->int64 bit reinterpret (fmv.x.d), NO numeric convert.
        // Unary, no width rule — mirror of FMV_DX. The result is
        // int-valued (the 64-bit pattern), so it stays outside
        // isFpUnOp and prints via the union pun in ExprPrinter.
        case POp::FmvXD: {
            if (!checkArity(cx, st, ex, 1, ex.opName.c_str()))
                return nullptr;
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            return Expr::makeUn(UnOp::FMvXD, std::move(a));
        }
        // dc-sleigh subset extensions: FLOAT_RINT*/FMV-family FP-domain
        // round-to-integral -> IR *D UnOps. Double only: the IR has no
        // single-precision round variants, so a 4-byte operand is a
        // diagnostic rather than a silent wrong precision.
        case POp::FloatRint:
        case POp::FloatRintZ:
        case POp::FloatRintP:
        case POp::FloatRintM: {
            const uint32_t w = fpWidth(cx, st, ex, dstSizeBytes, true);
            if (w == 0) return nullptr;
            if (w != 8) {
                cx.fail(st, "p-code op " + ex.opName +
                               " needs an 8-byte (double) operand; the "
                               "IR has no single-precision round op");
                return nullptr;
            }
            ExprPtr a = translateArg(cx, ex.args[0], st, dstSizeBytes);
            if (cx.failed() || !a) return nullptr;
            const UnOp op = ex.op == POp::FloatRint  ? UnOp::FRoundD
                           : ex.op == POp::FloatRintZ ? UnOp::FTruncD
                           : ex.op == POp::FloatRintP ? UnOp::FCeilD
                                                      : UnOp::FFloorD;
            return Expr::makeUn(op, std::move(a));
        }
        case POp::Select: {
            // dc-sleigh extension: SELECT(cond, then, else) -> IR
            // Select node. cond is translated like any int-valued
            // expression; then/else carry their own precision (float
            // arms arrive as FLOAT2FLOAT/FLOAT_* exprs or fp varnodes).
            if (!checkArity(cx, st, ex, 3, ex.opName.c_str()))
                return nullptr;
            ExprPtr c = translateArg(cx, ex.args[0], st, dstSizeBytes);
            ExprPtr t = translateArg(cx, ex.args[1], st, dstSizeBytes);
            ExprPtr e = translateArg(cx, ex.args[2], st, dstSizeBytes);
            if (cx.failed() || !c || !t || !e) return nullptr;
            return Expr::makeSelect(std::move(c), std::move(t),
                                    std::move(e));
        }
    }
    cx.fail(st, "internal: unmapped p-code op " + ex.opName);
    return nullptr;
}

// v14: true when a translated store value is FP-typed — mirrors the
// exprFpResult classification in detail_ssa.cpp (kept TU-local there):
// FP loads, FP-typed registers' producers, FP binops (non-compare) and
// FP unops whose result is a float value. Used to tag STORE fpSize for
// values that are not bare FP-register vars (e.g. an frsp-class
// FLOAT2FLOAT narrowing stored by an fstfs).
bool exprFpTyped(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::FImm:
            return true;
        case Expr::Kind::Load:
            return e->fpSize != 0;
        case Expr::Kind::Bin:
            return isFpBinOp(e->binOp) && !isFpCompare(e->binOp);
        case Expr::Kind::Un: {
            if (!isFpUnOp(e->unOp)) return false;
            switch (e->unOp) {
                case UnOp::FClassS:
                case UnOp::FClassD:
                case UnOp::FMvXW:
                case UnOp::FCvtWS:
                case UnOp::FCvtWUS:
                case UnOp::FCvtWD:
                case UnOp::FCvtWUD:
                    return false;  // integral result
                default:
                    return true;
            }
        }
        default:
            return false;
    }
}

// v14: FP-load tagging. When an assignment's RHS is a Load and the
// destination var resolves to an "fp"-space register (lfd-class double
// loads of a double-VALUED FPR), rebuild the Load with fpSize=width so
// it prints `*(float|double*)` and exprFpResult sees an FP value.
// Non-FP destinations and non-Load RHS pass through unchanged.
ExprPtr tagFpLoad(TranslateCtx& cx, const PStmt& st, int32_t dstVar,
                  ExprPtr val) {
    if (!val || val->kind != Expr::Kind::Load ||
        !varIsFpReg(cx, dstVar) ||
        (val->width != 4 && val->width != 8))
        return val;
    return Expr::makeLoad(std::move(val->lhs), val->width,
                          val->signExt, val->width);
}

void translateStmt(TranslateCtx& cx, const PStmt& st) {
    if (cx.failed()) return;

    switch (st.kind) {
        case PStmtKind::With:
            // 'with <var> <expr>' is a value-propagation HINT only — it
            // never computes a value the IR must materialize, so it
            // emits no statements. (Parse + identifier resolution
            // still happened, so malformed 'with' lines are rejected.)
            return;
        case PStmtKind::LocalDecl: {
            // Optional initializer -> Assign at this program point.
            if (st.expr.opName.empty() && st.expr.args.empty()) return;
            if (st.dst < 0) {
                cx.fail(st, "internal: local decl without resolved var");
                return;
            }
            const PCtorVar& v = cx.ctor.vars[static_cast<size_t>(st.dst)];
            ExprPtr val = translateExpr(cx, st.expr, st, v.sizeBytes, true);
            if (cx.failed() || !val) return;
            val = tagFpLoad(cx, st, st.dst, std::move(val));
            if (cx.failed()) return;
            if (v.kind == PVarKind::BitRange) {
                // v7: write to a non-byte-aligned bitrange ->
                // read-modify-write on the base register.
                bitRangeWriteStmt(cx, st, v, std::move(val));
                return;
            }
            bool bad;
            uint32_t id = varRegId(cx, st.dst, st, bad);
            if (bad) {
                cx.fail(st, "cannot assign to immediate operand '" +
                               v.name + "'");
                return;
            }
            Stmt s = Stmt::makeAssign(id, std::move(val));
            s.insnAddr = cx.pc;
            cx.out.stmts.push_back(std::move(s));
            return;
        }
        case PStmtKind::Assign: {
            if (st.dst < 0) {
                cx.fail(st, "internal: assign without resolved dst");
                return;
            }
            const PCtorVar& v = cx.ctor.vars[static_cast<size_t>(st.dst)];
            ExprPtr val = translateExpr(cx, st.expr, st, v.sizeBytes, true);
            if (cx.failed() || !val) return;
            val = tagFpLoad(cx, st, st.dst, std::move(val));
            if (cx.failed()) return;
            if (v.kind == PVarKind::BitRange) {
                // v7: write to a non-byte-aligned bitrange ->
                // read-modify-write on the base register.
                bitRangeWriteStmt(cx, st, v, std::move(val));
                return;
            }
            bool bad;
            uint32_t id = varRegId(cx, st.dst, st, bad);
            if (bad) {
                cx.fail(st, "cannot assign to immediate operand '" +
                               v.name + "'");
                return;
            }
            Stmt s = Stmt::makeAssign(id, std::move(val));
            s.insnAddr = cx.pc;
            cx.out.stmts.push_back(std::move(s));
            return;
        }
        case PStmtKind::Store: {
            // expr = atom-wrapped addr; storeVal = value operand.
            ExprPtr addr = translateExpr(cx, st.expr, st, 0, true);
            if (cx.failed() || !addr) return;
            ExprPtr val = translateArg(cx, st.storeVal, st, 0);
            if (cx.failed() || !val) return;
            uint32_t width = 0;
            if (st.storeVal.kind == PArg::Kind::Var &&
                st.storeVal.var >= 0 &&
                st.storeVal.var <
                    static_cast<int32_t>(cx.ctor.vars.size())) {
                width = cx.ctor.vars[static_cast<size_t>(st.storeVal.var)]
                            .sizeBytes;
            }
            if (width == 0 || width > 16)
                width = defaultAccessWidthBytes(cx.spec);
            // v14: a store whose value is FP-typed is FP-typed — tag
            // fpSize so it prints `*(float|double*)` like the RISCV
            // fsw/fsd path. Covers a bare "fp"-space register var
            // (stfd-class, fpSize=width) and FP-producing exprs such as
            // FLOAT2FLOAT(frt, 4) (stfs-class narrowing, width 4).
            uint32_t fpSize = 0;
            if ((width == 4 || width == 8) &&
                ((st.storeVal.kind == PArg::Kind::Var &&
                  varIsFpReg(cx, st.storeVal.var)) ||
                 exprFpTyped(val)))
                fpSize = width;
            Stmt s = Stmt::makeStore(std::move(addr), std::move(val),
                                     width, fpSize);
            s.insnAddr = cx.pc;
            cx.out.stmts.push_back(std::move(s));
            return;
        }
        case PStmtKind::Branch: {
            ExprPtr t = translateExpr(cx, st.expr, st, 0, true);
            if (cx.failed() || !t) return;
            cx.out.term.insnAddr = cx.pc;
            if (t->kind == Expr::Kind::Imm) {
                cx.out.term.kind = TermKind::Jump;
                cx.out.term.target = branchTargetAddr(cx.spec, t->imm);
            } else {
                cx.out.term.kind = TermKind::IndirectJump;
                cx.out.term.targetExpr = std::move(t);
            }
            return;
        }
        case PStmtKind::CBranch: {
            // CBRANCH(cond, target): cond -> st.expr (Copy-wrapped),
            // target -> st.storeVal. A constant target is a CondJump; a
            // non-constant target is a conditional indirect branch
            // (`if (cond) goto *target else fallthrough`) carried on
            // TermKind::IndirectJump with cond/fallthrough set.
            ExprPtr cond = translateExpr(cx, st.expr, st, 0, true);
            if (cx.failed() || !cond) return;
            ExprPtr tgt = translateArg(cx, st.storeVal, st, 0);
            if (cx.failed() || !tgt) return;
            cx.out.term.insnAddr = cx.pc;
            cx.out.term.fallthrough =
                cx.pc + static_cast<Addr>(cx.dec.insnBytes);
            if (tgt->kind == Expr::Kind::Imm) {
                cx.out.term.kind = TermKind::CondJump;
                cx.out.term.cond = std::move(cond);
                cx.out.term.target = branchTargetAddr(cx.spec, tgt->imm);
            } else {
                cx.out.term.kind = TermKind::IndirectJump;
                cx.out.term.cond = std::move(cond);
                cx.out.term.targetExpr = std::move(tgt);
            }
            return;
        }
        case PStmtKind::Call: {
            ExprPtr callee = translateExpr(cx, st.expr, st, 0, true);
            if (cx.failed() || !callee) return;
            std::vector<ExprPtr> args;
            args.reserve(st.callArgs.size());
            for (const auto& a : st.callArgs) {
                ExprPtr e = translateArg(cx, a, st, 0);
                if (cx.failed() || !e) return;
                args.push_back(std::move(e));
            }
            Stmt s = Stmt::makeCall(std::move(callee), std::move(args));
            s.insnAddr = cx.pc;
            cx.out.stmts.push_back(std::move(s));
            return;
        }
        case PStmtKind::CCode: {
            // CCALL/CCALLIND(cond, target[, args...]): conditional call —
            // `if (cond) call target(args)`. Control always falls
            // through; carried on Stmt::cond (Call-only). cond ->
            // st.expr, target -> st.storeVal, args -> st.callArgs.
            ExprPtr cond = translateExpr(cx, st.expr, st, 0, true);
            if (cx.failed() || !cond) return;
            ExprPtr callee = translateArg(cx, st.storeVal, st, 0);
            if (cx.failed() || !callee) return;
            std::vector<ExprPtr> args;
            args.reserve(st.callArgs.size());
            for (const auto& a : st.callArgs) {
                ExprPtr e = translateArg(cx, a, st, 0);
                if (cx.failed() || !e) return;
                args.push_back(std::move(e));
            }
            Stmt s = Stmt::makeCall(std::move(callee), std::move(args));
            s.cond = std::move(cond);
            s.insnAddr = cx.pc;
            cx.out.stmts.push_back(std::move(s));
            return;
        }
        case PStmtKind::Return: {
            ExprPtr v = translateExpr(cx, st.expr, st, 0, true);
            if (cx.failed() || !v) return;
            cx.out.term.insnAddr = cx.pc;
            cx.out.term.kind = TermKind::Return;
            cx.out.term.retVal = std::move(v);
            return;
        }
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// IArchBackend implementation
// ---------------------------------------------------------------------------

// Translate one decoded insn's constructor p-code into a LiftedInsn.
// Shared by liftDecodedResult (the insn itself) and mergeDelaySlot (the
// captured delay-slot insn). Failure diagnostics match the v2 contract.
Result<LiftedInsn> translateMatch(const SleighSpec& spec,
                                  const SleighDecode& m, Addr pc) {
    if (!m.pattern) {
        return Result<LiftedInsn>::failure(
            "sleigh: decode has no pattern");
    }
    const ConstructorDef* ctor = spec.constructorByName(m.pattern->name);
    if (!ctor || !ctor->pattern) {
        return Result<LiftedInsn>::failure(
            "sleigh: pattern '" + m.pattern->name +
            "' has no 'define constructor' — p-code semantics unavailable");
    }
    TranslateCtx cx{spec, m, *ctor, pc, {}, "", "", 0};
    for (const auto& st : ctor->stmts) {
        if (cx.failed()) break;
        translateStmt(cx, st);
    }
    if (cx.failed()) {
        return Result<LiftedInsn>::failure(cx.loc() + cx.error);
    }
    // Default terminator is Fall (Terminator::kind default); constructors
    // that emitted BRANCH/CALL/RETURN/IndirectJump overwrote it.
    return Result<LiftedInsn>::success(std::move(cx.out));
}

Result<DecodedInsn> SleighBackend::decode(std::span<const uint8_t> bytes,
                                          Addr pc) const {
    SleighDecode m;
    if (!spec_->decode(bytes, m)) {
        return Result<DecodedInsn>::failure(
            "no sleigh pattern matches at pc=0x" + std::to_string(pc));
    }
    // Delay-slot capture (v11): when the spec declares delay slots and
    // the fetch window reached past this insn, decode the FOLLOWING
    // insn too so liftDecodedResult can merge delay-slot semantics.
    // Failure to decode the delay insn is not an error — it simply
    // means no merge happens for this insn (the delay insn will still
    // be decoded/lifted on its own when the stream reaches it).
    SleighDecode delayDec;
    bool hasDelay = false;
    if (spec_->delaySlotBytes != 0 && bytes.size() > m.insnBytes) {
        std::span<const uint8_t> rest = bytes.subspan(m.insnBytes);
        if (spec_->decode(rest, delayDec) &&
            delayDec.insnBytes != 0 &&
            delayDec.insnBytes <= spec_->delaySlotBytes) {
            hasDelay = true;
        } else {
            hasDelay = false;
        }
    }
    DecodedInsn out;
    out.insn.pc = pc;
    out.insn.length = m.insnBytes;
    out.insn.word = loadLe32(bytes.first(m.insnBytes));
    out.insn.id = InsnId::Invalid;
    // Best-effort carrier mapping: operand fields named like the RISC-V
    // carrier fields land there; everything else stays 0. Real operand
    // access goes through formatDecoded/liftDecoded.
    for (const auto& op : m.operands) {
        const std::string& n = op.first;
        const uint64_t v = op.second;
        if (n == "rd") out.insn.rd = static_cast<uint32_t>(v);
        else if (n == "rs1") out.insn.rs1 = static_cast<uint32_t>(v);
        else if (n == "rs2") out.insn.rs2 = static_cast<uint32_t>(v);
        else if (n == "imm") out.insn.imm = static_cast<int32_t>(v);
        else if (n == "funct3") out.insn.funct3 = static_cast<uint32_t>(v);
        else if (n == "funct7") out.insn.funct7 = static_cast<uint32_t>(v);
    }
    out.bytes.assign(bytes.begin(),
                     bytes.begin() + static_cast<std::ptrdiff_t>(m.insnBytes));
    remember(pc, out, hasDelay ? &delayDec : nullptr);
    return Result<DecodedInsn>::success(std::move(out));
}

std::string SleighBackend::formatInsn(
    const Insn& insn, const InsnSymResolver* /*symResolver*/) const {
    const CacheEntry* e = find(insn);
    if (!e) return "?";
    DecodedInsn d;
    d.insn = insn;
    d.bytes = e->bytes;
    return formatDecoded(d, nullptr);
}

std::string SleighBackend::formatDecoded(
    const DecodedInsn& decoded, const InsnSymResolver* /*symResolver*/) const {
    SleighDecode m;
    if (!rematch(*spec_, decoded, m)) return "?";
    return spec_->format(m);
}

LiftedInsn SleighBackend::lift(const Insn& insn) const {
    const CacheEntry* e = find(insn);
    if (!e) {
        // No decode() on record — emit the opaque marker (same convention
        // as the x86-64 backend's cache-miss path).
        LiftedInsn out;
        out.stmts.push_back(Stmt::makeSyscall(kSleighUnsupportedSyscall));
        out.term.kind = TermKind::Fall;
        return out;
    }
    DecodedInsn d;
    d.insn = insn;
    d.bytes = e->bytes;
    return liftDecoded(d);
}

Result<LiftedInsn> SleighBackend::liftDecodedResult(
    const DecodedInsn& decoded) const {
    // Delay-slot suppression (v11): this insn's effects were already
    // folded into its predecessor branch's lift by mergeDelaySlot —
    // emit nothing so they are not applied twice.
    {
        std::lock_guard<std::mutex> lock(cacheMu_);
        if (absorbedDelay_.count(decoded.insn.pc)) {
            return Result<LiftedInsn>::success(LiftedInsn{});
        }
    }
    SleighDecode m;
    if (!rematch(*spec_, decoded, m) || !m.pattern) {
        return Result<LiftedInsn>::failure(
            "sleigh: decoded bytes no longer match a pattern");
    }
    auto r = translateMatch(*spec_, m, decoded.insn.pc);
    if (!r.ok) return r;
    LiftedInsn out = std::move(r.value);
    mergeDelaySlot(decoded, m, out);
    return Result<LiftedInsn>::success(std::move(out));
}

// ---------------------------------------------------------------------------
// Delay-slot merge (v11)
// ---------------------------------------------------------------------------
//
// Specs with `define delay_slot = <bytes>` model architectures (MIPS32)
// where the instruction AFTER a control-flow insn executes before the
// transfer. The per-insn lift model cannot express that directly, so
// decode() captures the following insn's decode in the cache entry and
// this pass folds it into the branch's LiftedInsn:
//
//   * "always" delay slots (default for control-flow patterns): the
//     delay insn's statements are emitted between the branch's own
//     statements and its control transfer, and conditional terminators
//     skip the delay insn on the not-taken edge (fallthrough =
//     pc + branchLen + delayLen). The delay insn's own lift then emits
//     nothing (absorbedDelay_). Register reads in the branch's control
//     operands (cond / indirect target) architecturally happen at issue
//     time — BEFORE the delay slot — so a delay slot that writes a
//     register the branch reads is a hazard: the merge is skipped and
//     the pre-v11 approximation (delay insn as ordinary fallthrough
//     code) is kept. Call-stmt reads are exempt: the call itself
//     happens after the delay slot.
//
//   * "likely" delay slots (`delay likely` pattern item — MIPS
//     branch-likely): the delay insn executes ONLY when the branch is
//     taken. Each delay-slot Assign becomes a Select on the branch
//     condition (not-taken keeps the old value = annulment); stores,
//     calls and the unsupported marker cannot be annulled, so they
//     force the fallback below. When the merge cannot run at all, the
//     not-taken annulment is STILL expressed by skipping the delay
//     insn on the fallthrough edge — the taken path then lacks the
//     delay effects (documented gap, strictly better than executing a
//     nullified insn).
//
// Delay insns that are themselves control-flow override the branch's
// transfer on `always` slots (see the override path below); anything
// that cannot be merged cleanly falls back to pre-v11 behavior.
void SleighBackend::mergeDelaySlot(const DecodedInsn& decoded,
                                   const SleighDecode& m,
                                   LiftedInsn& out) const {
    if (spec_->delaySlotBytes == 0 || !m.pattern) return;
    SleighDelayMode mode = m.pattern->delaySlot;
    if (mode == SleighDelayMode::Unspecified)
        mode = SleighDelayMode::Always;
    if (mode == SleighDelayMode::None) return;

    // Control-flow detection: a terminator transfer OR a Call stmt
    // (sleigh CALL/CALLIND lower to Stmt::makeCall with a Fall term).
    bool hasCall = false;
    for (const Stmt& s : out.stmts) {
        if (s.kind == StmtKind::Call) { hasCall = true; break; }
    }
    const bool isControl =
        out.term.kind == TermKind::Jump ||
        out.term.kind == TermKind::CondJump ||
        out.term.kind == TermKind::Return ||
        out.term.kind == TermKind::IndirectJump || hasCall;
    if (!isControl) return;

    // Fetch the captured delay-insn decode (locked copy — a concurrent
    // decode() may replace the cache entry).
    SleighDecode dd;
    bool haveDelay = false;
    {
        std::lock_guard<std::mutex> lock(cacheMu_);
        const auto it = cache_.find(decoded.insn.pc);
        if (it != cache_.end() && it->second.hasDelay &&
            it->second.bytes == decoded.bytes) {
            dd = it->second.delayDec;
            haveDelay = true;
        }
    }
    if (!haveDelay || !dd.pattern || dd.insnBytes == 0 ||
        dd.insnBytes > spec_->delaySlotBytes) {
        return;
    }
    const Addr delayPc = decoded.insn.pc + decoded.insn.length;
    const Addr afterDelay = delayPc + dd.insnBytes;

    // Likely-annulment fallback: express the not-taken nullification by
    // skipping the delay insn on the fallthrough edge even when the
    // delay body cannot be merged.
    auto likelyFallback = [&]() {
        if (mode == SleighDelayMode::Likely && out.term.cond) {
            out.term.fallthrough = afterDelay;
        }
    };

    // Translate the delay insn. A failed translation maps to the same
    // opaque Syscall marker liftDecoded() emits — an honest visible
    // side effect in program order.
    LiftedInsn dly;
    {
        auto dr = translateMatch(*spec_, dd, delayPc);
        if (dr.ok) {
            dly = std::move(dr.value);
        } else {
            dly.stmts.push_back(
                Stmt::makeSyscall(kSleighUnsupportedSyscall));
            dly.term.kind = TermKind::Fall;
        }
    }

    // The delay insn must be "simple": Fall terminator and no Call of
    // its own (a jal inside a delay slot stays unmodeled).
    bool dlyCall = false;
    for (const Stmt& s : dly.stmts) {
        if (s.kind == StmtKind::Call) { dlyCall = true; break; }
    }
    if (dly.term.kind != TermKind::Fall || dlyCall) {
        // Control transfer inside a delay slot: on MIPS the delay-slot
        // branch/jump/return OVERRIDES the original branch's transfer
        // (the first branch is annulled). For `always` slots with a
        // terminator-based branch (no pending Call stmt) adopt the
        // delay insn's terminator and drop the branch's own control.
        // The delay insn's OWN delay slot is not recursively modeled.
        // Likely slots cannot express this (annulment would need both
        // outcomes) -> fallback; same when the branch carries a Call.
        const bool override_ok =
            mode == SleighDelayMode::Always && !dlyCall && !hasCall &&
            (dly.term.kind == TermKind::Jump ||
             dly.term.kind == TermKind::CondJump ||
             dly.term.kind == TermKind::Return ||
             dly.term.kind == TermKind::IndirectJump);
        if (!override_ok) {
            likelyFallback();
            return;
        }
        out.stmts.insert(out.stmts.end(),
                         std::make_move_iterator(dly.stmts.begin()),
                         std::make_move_iterator(dly.stmts.end()));
        out.term = dly.term;
        {
            std::lock_guard<std::mutex> lock(cacheMu_);
            absorbedDelay_.insert(delayPc);
        }
        return;
    }

    if (mode == SleighDelayMode::Likely) {
        // Annulment needs a conditional terminator and an all-Assign
        // delay body (stores/calls/markers cannot be nullified).
        if (!out.term.cond) { likelyFallback(); return; }
        for (const Stmt& s : dly.stmts) {
            if (s.kind != StmtKind::Assign) { likelyFallback(); return; }
        }
    }

    // Read/write hazard: registers the delay slot DEFINES must not be
    // read by the branch's control operands (cond / indirect target) —
    // those reads happen at branch issue, before the delay slot runs.
    {
        std::unordered_set<uint32_t> ddefs, treads;
        for (const Stmt& s : dly.stmts) {
            if (s.kind == StmtKind::Assign) ddefs.insert(s.dst);
        }
        collectReads(out.term.cond, treads);
        collectReads(out.term.targetExpr, treads);
        for (uint32_t r : ddefs) {
            if (treads.count(r) != 0) { likelyFallback(); return; }
        }
    }

    // Merge the delay stmts: before the first Call stmt (the call IS
    // the control transfer for jal/jalr — the delay slot executes
    // before it) or appended at the end (terminator-based control).
    std::vector<Stmt> dstmts = std::move(dly.stmts);
    if (mode == SleighDelayMode::Likely) {
        for (Stmt& s : dstmts) {
            s.value = Expr::makeSelect(out.term.cond, s.value,
                                       Expr::makeReg(s.dst));
        }
    }
    size_t pos = out.stmts.size();
    for (size_t i = 0; i < out.stmts.size(); ++i) {
        if (out.stmts[i].kind == StmtKind::Call) { pos = i; break; }
    }
    out.stmts.insert(out.stmts.begin() + static_cast<std::ptrdiff_t>(pos),
                     std::make_move_iterator(dstmts.begin()),
                     std::make_move_iterator(dstmts.end()));

    // The not-taken path continues AFTER the delay insn.
    if (out.term.kind == TermKind::CondJump ||
        (out.term.kind == TermKind::IndirectJump && out.term.cond)) {
        out.term.fallthrough = afterDelay;
    }

    {
        std::lock_guard<std::mutex> lock(cacheMu_);
        absorbedDelay_.insert(delayPc);
    }
}

LiftedInsn SleighBackend::liftDecoded(const DecodedInsn& decoded) const {
    auto r = liftDecodedResult(decoded);
    if (r.ok) return std::move(r.value);
    // p-code translation unavailable/failed: emit the opaque marker so
    // the instruction is a visible side effect, never a silent nop.
    // (The diagnostic is available via liftDecodedResult().)
    LiftedInsn out;
    out.stmts.push_back(Stmt::makeSyscall(kSleighUnsupportedSyscall));
    out.term.kind = TermKind::Fall;
    return out;
}

// ---------------------------------------------------------------------------
// decode cache (Insn-only path)
// ---------------------------------------------------------------------------

void SleighBackend::remember(Addr pc, const DecodedInsn& d,
                             const SleighDecode* delay) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    if (cache_.size() >= (size_t{1} << 16)) {
        cache_.clear();
        absorbedDelay_.clear();
    }
    CacheEntry e;
    e.bytes = d.bytes;
    if (delay) {
        e.delayDec = *delay;
        e.hasDelay = true;
    } else {
        // A wider-window decode (e.g. function discovery's section-bounded
        // fetch) may already have captured this insn's delay slot; a
        // narrower re-decode (function-extent-bounded) must not lose it —
        // the delay bytes are image-static. Only preserved when the insn
        // bytes themselves match (same decode site).
        const auto it = cache_.find(pc);
        if (it != cache_.end() && it->second.hasDelay &&
            it->second.bytes == d.bytes) {
            e.delayDec = it->second.delayDec;
            e.hasDelay = true;
        }
    }
    cache_[pc] = std::move(e);
}

const SleighBackend::CacheEntry* SleighBackend::find(const Insn& insn) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    const auto it = cache_.find(insn.pc);
    if (it == cache_.end()) return nullptr;
    const CacheEntry& e = it->second;
    // Validate: byte count and the low-4-byte word carrier must agree
    // with what decode() consumed.
    if (e.bytes.size() != insn.length ||
        loadLe32(std::span<const uint8_t>(e.bytes)) != insn.word) {
        return nullptr;
    }
    return &e;
}

std::unique_ptr<IArchBackend> makeSleighBackend(const SleighSpec& spec) {
    return std::make_unique<SleighBackend>(spec);
}

}  // namespace dc::sleigh
