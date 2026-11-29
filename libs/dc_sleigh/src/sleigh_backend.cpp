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
#include <mutex>
#include <string>
#include <unordered_map>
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
// vars keep the v2 synthetic bases. Returns 0 and sets *bad for
// OperandImm (not a register) and out-of-range indices.
uint32_t varRegId(const SleighSpec& spec, const ConstructorDef& ctor,
                  int32_t varIdx, bool& bad) {
    bad = false;
    if (varIdx < 0 ||
        varIdx >= static_cast<int32_t>(ctor.vars.size())) {
        bad = true;
        return 0;
    }
    const PCtorVar& v = ctor.vars[static_cast<size_t>(varIdx)];
    switch (v.kind) {
        case PVarKind::OperandReg:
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
            bad = true;
            return 0;
    }
    bad = true;
    return 0;
}

// Operand-field value lookup for OperandImm vars.
const std::pair<std::string, uint64_t>* findOperand(
    const SleighDecode& d, const std::string& field) {
    for (const auto& op : d.operands)
        if (op.first == field) return &op;
    return nullptr;
}

ExprPtr translateArg(TranslateCtx& cx, const PArg& a, const PStmt& st,
                     uint32_t dstSizeBytes);
ExprPtr translateExpr(TranslateCtx& cx, const PExpr& ex, const PStmt& st,
                      uint32_t dstSizeBytes, bool topLevel);

ExprPtr varExpr(TranslateCtx& cx, int32_t varIdx, const PStmt& st) {
    const PCtorVar& v = cx.ctor.vars[static_cast<size_t>(varIdx)];
    switch (v.kind) {
        case PVarKind::OperandReg:
        case PVarKind::Register: {
            bool bad;
            uint32_t id = varRegId(cx.spec, cx.ctor, varIdx, bad);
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
        case PVarKind::Local:
        case PVarKind::Temp: {
            bool bad;
            uint32_t id = varRegId(cx.spec, cx.ctor, varIdx, bad);
            if (bad) {
                cx.fail(st, "internal: bad var index");
                return nullptr;
            }
            return Expr::makeReg(id);
        }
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
                           "' is not supported by the v2 translator");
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
            uint32_t width = dstSizeBytes ? dstSizeBytes : 4;
            if (width == 0 || width > 16) width = 4;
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
            cx.fail(st, "user-defined op '" + ex.opName +
                           "' is not supported by the v2 translator");
            return nullptr;
        case POp::Copy:
            break;  // handled above

        case POp::IntAdd: return binOrUn(cx, st, ex, BinOp::Add, UnOp::Neg, true);
        case POp::IntSub: return binOrUn(cx, st, ex, BinOp::Sub, UnOp::Neg, true);
        case POp::IntMult: return binOrUn(cx, st, ex, BinOp::Mul, UnOp::Neg, true);
        case POp::IntDiv:  // p-code INT_DIV = unsigned
            return binOrUn(cx, st, ex, BinOp::DivU, UnOp::Neg, true);
        case POp::IntSDiv: // p-code INT_SDIV = signed
            return binOrUn(cx, st, ex, BinOp::Div, UnOp::Neg, true);
        case POp::IntRem:
            return binOrUn(cx, st, ex, BinOp::RemU, UnOp::Neg, true);
        case POp::IntSRem:
            return binOrUn(cx, st, ex, BinOp::Rem, UnOp::Neg, true);
        case POp::IntNegate:
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::Neg, false);
        case POp::IntNot:
            return binOrUn(cx, st, ex, BinOp::Add, UnOp::BitNot, false);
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
    }
    cx.fail(st, "internal: unmapped p-code op " + ex.opName);
    return nullptr;
}

void translateStmt(TranslateCtx& cx, const PStmt& st) {
    if (cx.failed()) return;

    switch (st.kind) {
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
            bool bad;
            uint32_t id = varRegId(cx.spec, cx.ctor, st.dst, bad);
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
            bool bad;
            uint32_t id = varRegId(cx.spec, cx.ctor, st.dst, bad);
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
            if (width == 0 || width > 16) width = 4;
            Stmt s = Stmt::makeStore(std::move(addr), std::move(val), width);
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
                cx.out.term.target = static_cast<Addr>(t->imm);
            } else {
                cx.out.term.kind = TermKind::IndirectJump;
                cx.out.term.targetExpr = std::move(t);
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

Result<DecodedInsn> SleighBackend::decode(std::span<const uint8_t> bytes,
                                          Addr pc) const {
    SleighDecode m;
    if (!spec_->decode(bytes, m)) {
        return Result<DecodedInsn>::failure(
            "no sleigh pattern matches at pc=0x" + std::to_string(pc));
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
    remember(pc, out);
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
    SleighDecode m;
    if (!rematch(*spec_, decoded, m) || !m.pattern) {
        return Result<LiftedInsn>::failure(
            "sleigh: decoded bytes no longer match a pattern");
    }
    const ConstructorDef* ctor =
        spec_->constructorByName(m.pattern->name);
    if (!ctor || !ctor->pattern) {
        return Result<LiftedInsn>::failure(
            "sleigh: pattern '" + m.pattern->name +
            "' has no 'define constructor' — p-code semantics unavailable");
    }
    TranslateCtx cx{*spec_, m, *ctor, decoded.insn.pc, {}, "", "", 0};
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

void SleighBackend::remember(Addr pc, const DecodedInsn& d) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    if (cache_.size() >= (size_t{1} << 16)) cache_.clear();
    cache_[pc] = CacheEntry{d.bytes};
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
