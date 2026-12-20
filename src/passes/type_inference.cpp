#include "passes_internal.hpp"

#include "dc/rust.hpp"

#include "dc/perf.hpp"


namespace dc {
using namespace detail;


std::unordered_map<uint32_t, std::string> inferRegTypes(
    const Function& fn, const std::unordered_map<Addr, std::string>* callReturns,
    const std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>* callParams,
    std::unordered_set<uint32_t>* ptrBlocked, const ArchInfo& arch,
    const RustFingerprint* rustFp) {
    PERF_SCOPE(dc::perf::inferTypes);
    std::unordered_map<uint32_t, UseInfo> uses;
    std::unordered_map<uint32_t, std::vector<ExprPtr>> assignDefs;
    // Return-terminator value exprs are pseudo-defs of a0 (`return expr` is
    // `a0 = expr; return a0`). They feed scalar `combine` but must not
    // disqualify pointer candidacy: the def happens at exit and says nothing
    // about how the register is used as an address inside the body.
    std::unordered_map<uint32_t, std::unordered_set<const Expr*>> retValDefs;
    // a0 definitions contributed by direct calls with known callee return
    // types (interprocedural feedback); merged into `combine` like assignDefs.
    std::unordered_map<uint32_t, std::vector<ScalarTy>> callRetDefs;
    // Bare-Reg call arguments contribute the callee's recovered param type
    // (interprocedural argument feedback): a uint32_t callee param pulls
    // unsigned-ness back through pass-through wrappers. Pointer-typed callee
    // params are stronger structural evidence: the call argument position is
    // itself a pointer-compatible use, and its pointee width seeds effMask.
    std::unordered_map<uint32_t, std::vector<ScalarTy>> callArgDefs;
    std::unordered_map<uint32_t, unsigned> ptrArgReads;
    std::unordered_map<uint32_t, unsigned> ptrArgWidthMasks;
    std::unordered_map<uint32_t, std::string> namedPtrHint;
    std::unordered_set<uint32_t> namedPtrConflict;
    std::unordered_set<uint32_t> clobbered;
    std::unordered_set<uint32_t> allRegs;

    const auto isNamedPtrType = [](const std::string& t) -> bool {
        if (t.find('*') == std::string::npos) return false;
        std::string base = t;
        // Strip trailing pointer stars, qualifiers, and whitespace.
        while (!base.empty()) {
            while (!base.empty() &&
                   (base.back() == ' ' || base.back() == '\t' || base.back() == '*'))
                base.pop_back();
            bool stripped = false;
            for (const char* q : {"const", "volatile", "restrict"}) {
                const size_t qlen = std::char_traits<char>::length(q);
                if (base.size() >= qlen &&
                    base.compare(base.size() - qlen, qlen, q) == 0 &&
                    (base.size() == qlen ||
                     base[base.size() - qlen - 1] == ' ' ||
                     base[base.size() - qlen - 1] == '\t' ||
                     base[base.size() - qlen - 1] == '*')) {
                    base.resize(base.size() - qlen);
                    stripped = true;
                    break;
                }
            }
            if (!stripped) break;
        }
        // Strip leading whitespace and qualifiers.
        size_t start = 0;
        while (start < base.size()) {
            while (start < base.size() &&
                   (base[start] == ' ' || base[start] == '\t'))
                ++start;
            bool stripped = false;
            for (const char* q : {"const", "volatile", "restrict"}) {
                const size_t qlen = std::char_traits<char>::length(q);
                if (base.size() - start >= qlen &&
                    base.compare(start, qlen, q) == 0 &&
                    (base.size() - start == qlen ||
                     base[start + qlen] == ' ' ||
                     base[start + qlen] == '\t')) {
                    start += qlen;
                    stripped = true;
                    break;
                }
            }
            if (!stripped) break;
        }
        const std::string_view sv(base.data() + start, base.size() - start);
        if (sv == "uint8_t" || sv == "int8_t" || sv == "char" ||
            sv == "uint16_t" || sv == "int16_t" || sv == "uint32_t" ||
            sv == "int32_t" || sv == "uint64_t" || sv == "int64_t" ||
            sv == "void")
            return false;
        return !sv.empty();
    };
    const auto recordNamedPtr = [&](uint32_t r, const std::string& t) -> bool {
        if (namedPtrConflict.count(r)) return false;
        const auto it = namedPtrHint.find(r);
        if (it == namedPtrHint.end()) {
            namedPtrHint.emplace(r, t);
            return true;
        }
        if (it->second != t) {
            namedPtrHint.erase(it);
            namedPtrConflict.insert(r);
            return true;
        }
        return false;
    };
    // Block start addresses: a CondJump targeting one is an internal branch;
    // a target outside the function is a conditional tail call.
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);

    // Interprocedural argument feedback: for each call argument position i,
    // the callee's recovered param-i type (keyed by ABI reg A0+i) becomes a
    // candidate for the source register when it is uint32_t. argExprs are
    // the explicit argument expressions (Call stmt args / folded tailArgs);
    // implicitArgs > 0 means positions beyond the explicit exprs read
    // Reg(A0+i) implicitly (unfolded tail-call ABI registers).
    const auto argTypeFeedback = [&](Addr calleeAddr,
                                     const std::vector<ExprPtr>& argExprs,
                                     int implicitArgs) {
        if (!callParams) return;
        static const bool noPtrArg = [] {
#ifdef _MSC_VER
            char* buf = nullptr;
            size_t len = 0;
            const bool set = (_dupenv_s(&buf, &len, "DC_NOPTRARG") == 0 && buf != nullptr);
            std::free(buf);
            return set;
#else
            return std::getenv("DC_NOPTRARG") != nullptr;
#endif
        }();
        if (noPtrArg) return;
        const auto pit = callParams->find(calleeAddr);
        if (pit == callParams->end()) return;
        const int explicitCount = static_cast<int>(argExprs.size());
        const int count = std::max(explicitCount, implicitArgs);
        for (int i = 0; i < count; ++i) {
            const uint32_t paramReg = arch.conv.intArgRegAt(i);
            const auto tit = pit->second.find(paramReg);
            if (tit == pit->second.end()) continue;
            uint32_t src = arch.conv.zeroReg;
            if (i < explicitCount) {
                if (argExprs[i] && argExprs[i]->kind == Expr::Kind::Reg)
                    src = argExprs[i]->reg;
            } else {
                src = paramReg;
            }
            if (src != arch.conv.zeroReg &&
                tit->second.find('*') != std::string::npos) {
                ++ptrArgReads[src];
                const std::string& pt = tit->second;
                unsigned mask = 0;
                if (pt.find("uint8_t") != std::string::npos ||
                    pt.find("int8_t") != std::string::npos ||
                    pt.find("char") != std::string::npos)
                    mask = 1u << 1;
                else if (pt.find("uint16_t") != std::string::npos ||
                         pt.find("int16_t") != std::string::npos)
                    mask = 1u << 2;
                else if (pt.find("uint32_t") != std::string::npos ||
                         pt.find("int32_t") != std::string::npos)
                    mask = 1u << 4;
                else if (pt.find("uint64_t") != std::string::npos ||
                         pt.find("int64_t") != std::string::npos)
                    mask = 1u << 8;
                ptrArgWidthMasks[src] |= mask;
                if (isNamedPtrType(pt))
                    recordNamedPtr(src, pt);
            }
            // Unsigned word-width params feed back their unsigned scalar:
            // "uint32_t" on RV32, "uint64_t" on RV64 (a genuinely-32-bit
            // "uint32_t" param still feeds back U32).
            const ScalarTy fb = scalarTyFromName(tit->second, arch);
            if (fb != ScalarTy::U32 && fb != ScalarTy::U64) continue;
            if (src != arch.conv.zeroReg) callArgDefs[src].push_back(fb);
        }
    };

    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            scanStmtUses(stmt, uses, arch);
            switch (stmt.kind) {
                case StmtKind::Assign:
                    if (stmt.dst != arch.conv.zeroReg) {
                        assignDefs[stmt.dst].push_back(stmt.value);
                        allRegs.insert(stmt.dst);
                    }
                    break;
                case StmtKind::Call:
                    for (uint32_t r = 1; r < arch.conv.intRegCount; ++r) {
                        if (isCallerSaved(r, arch)) {
                            clobbered.insert(r);
                            allRegs.insert(r);
                        }
                    }
                    if (callReturns && stmt.callee &&
                        stmt.callee->kind == Expr::Kind::Imm) {
                        const auto it = callReturns->find(
                            static_cast<Addr>(stmt.callee->imm));
                        if (it != callReturns->end()) {
                            callRetDefs[arch.conv.retReg].push_back(scalarTyFromName(it->second, arch));
                        }
                    }
                    if (stmt.callee && stmt.callee->kind == Expr::Kind::Imm)
                        argTypeFeedback(static_cast<Addr>(stmt.callee->imm),
                                        stmt.args, 0);
                    break;
                case StmtKind::Syscall: {
                    std::unordered_set<uint32_t> sysDefs;
                    collectSyscallDefs(stmt.syscallNum, sysDefs, arch);
                    for (uint32_t r : sysDefs) {
                        clobbered.insert(r);
                        allRegs.insert(r);
                    }
                    break;
                }
                default:
                    break;
            }
        }
        scanExprUses(block.term.cond, false, uses);
        scanExprUses(block.term.targetExpr, false, uses);
        scanExprUses(block.term.switchIndex, false, uses);
        scanExprUses(block.term.retVal, false, uses);
        if (block.term.kind == TermKind::Return && !block.term.trap) {
            if (block.term.retVal) {
                // `return expr` is `a0 = expr; return a0`: the folded value
                // is still a definition of the return register.
                assignDefs[arch.conv.retReg].push_back(block.term.retVal);
                retValDefs[arch.conv.retReg].insert(block.term.retVal.get());
                allRegs.insert(arch.conv.retReg);
            } else {
                uses[arch.conv.retReg].other = true;
                ++uses[arch.conv.retReg].reads;
                allRegs.insert(arch.conv.retReg);
            }
        } else if (block.term.kind == TermKind::TailCall) {
            if (!block.term.tailArgs.empty()) {
                // Folded argument exprs are the real reads; the ABI registers
                // they replaced are no longer read implicitly.
                for (const auto& a : block.term.tailArgs)
                    scanExprUses(a, false, uses);
            } else {
                const int count = block.term.argCount >= 0 ? std::min(block.term.argCount, 8) : 8;
                for (int j = 0; j < count; ++j) {
                    uses[arch.conv.intArgRegAt(j)].other = true;
                    ++uses[arch.conv.intArgRegAt(j)].reads;
                    allRegs.insert(arch.conv.intArgRegAt(j));
                }
            }
            // FP args arrive in fa0.. regardless of folded tailArgs.
            const int fcount = block.term.fpArgCount >= 0
                ? std::min(block.term.fpArgCount,
                           static_cast<int>(arch.conv.fpArgRegs.size())) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = arch.conv.fpArgRegAt(static_cast<uint32_t>(j));
                uses[r].other = true;
                ++uses[r].reads;
                allRegs.insert(r);
            }
        } else if (block.term.kind == TermKind::CondJump &&
                   (!blockStarts.count(block.term.target) ||
                    !blockStarts.count(block.term.fallthrough))) {
            // Only a conditional tail call (a target leaving the function)
            // reads ABI argument registers; an internal branch reads nothing
            // implicitly regardless of the argCount liveness watermark.
            if (!block.term.tailArgs.empty()) {
                for (const auto& a : block.term.tailArgs)
                    scanExprUses(a, false, uses);
            } else {
                const int count = block.term.argCount >= 0 ? std::min(block.term.argCount, 8) : 8;
                for (int j = 0; j < count; ++j) {
                    uses[arch.conv.intArgRegAt(j)].other = true;
                    ++uses[arch.conv.intArgRegAt(j)].reads;
                    allRegs.insert(arch.conv.intArgRegAt(j));
                }
            }
            const int fcount = block.term.fpArgCount >= 0
                ? std::min(block.term.fpArgCount,
                           static_cast<int>(arch.conv.fpArgRegs.size())) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = arch.conv.fpArgRegAt(static_cast<uint32_t>(j));
                uses[r].other = true;
                ++uses[r].reads;
                allRegs.insert(r);
            }
        }
        // Tail-call argument feedback: implicit ABI args read Reg(A0+i) at
        // position i; folded tailArgs behave like Call stmt args. A CondJump
        // is a conditional tail call when argCount is marked or its target
        // is not an in-function block start.
        if (block.term.kind == TermKind::TailCall) {
            const int implicit = block.term.tailArgs.empty()
                ? (block.term.argCount >= 0 ? std::min(block.term.argCount, 8) : 8)
                : 0;
            argTypeFeedback(block.term.target, block.term.tailArgs, implicit);
        } else if (block.term.kind == TermKind::CondJump &&
                   (!blockStarts.count(block.term.target) ||
                    !blockStarts.count(block.term.fallthrough))) {
            const int count = block.term.argCount >= 0
                ? std::min(block.term.argCount, 8) : 8;
            argTypeFeedback(block.term.target, {}, count);
        }
    }
    for (const auto& [reg, u] : uses) {
        (void)u;
        allRegs.insert(reg);
    }

    // ---- Scalar types -----------------------------------------------------
    // Candidate kinds per register; Copy defs resolve through the current
    // guess, iterated to a fixpoint (copy chains, phi-like joins).
    std::unordered_map<uint32_t, ScalarTy> ty;
    for (uint32_t r : allRegs) ty[r] = ScalarTy::Unknown;

    const auto candOf = [&](const ExprPtr& v) -> Cand {
        Cand c = classifyDef(v, arch);
        if (c.kind == CandKind::Copy) {
            const auto it = ty.find(c.copySrc);
            const ScalarTy s = it != ty.end() ? it->second : ScalarTy::Unknown;
            if (s == ScalarTy::Unknown) {
                c.kind = CandKind::Wild;  // unresolved copy: no constraint
            } else if (s == ScalarTy::I8 || s == ScalarTy::U8 || s == ScalarTy::I16 ||
                       s == ScalarTy::U16) {
                c.kind = CandKind::Narrow;
                c.narrow = s;
            } else if (s == ScalarTy::U32) {
                c.kind = CandKind::U32;
            } else if (s == ScalarTy::U64) {
                c.kind = CandKind::U64;
            } else if (s == ScalarTy::I64) {
                c.kind = CandKind::I64;
            } else {
                c.kind = CandKind::I32;
            }
        }
        return c;
    };

    const auto combine = [&](uint32_t r) -> ScalarTy {
        std::vector<Cand> cands;
        auto dit = assignDefs.find(r);
        if (dit != assignDefs.end()) {
            for (const auto& v : dit->second) cands.push_back(candOf(v));
        }
        auto cit = callRetDefs.find(r);
        if (cit != callRetDefs.end()) {
            for (ScalarTy s : cit->second) cands.push_back(scalarTyToCand(s, arch));
        }
        auto ait = callArgDefs.find(r);
        if (ait != callArgDefs.end()) {
            for (ScalarTy s : ait->second) cands.push_back(scalarTyToCand(s, arch));
        }
        // The register word scalar: int64_t/uint64_t on 64-bit targets,
        // int32_t/uint32_t on RV32 (word width = arch.addrBits).
        const ScalarTy wordSigned =
            arch.addrBits >= 64 ? ScalarTy::I64 : ScalarTy::I32;
        const ScalarTy wordUnsigned =
            arch.addrBits >= 64 ? ScalarTy::U64 : ScalarTy::U32;
        if (cands.empty()) {
            // Live-in or call/syscall-defined only. A parameter consumed
            // exclusively inside unsigned-semantic operands (divu/remu/srl/
            // unsigned compares) with no signed-sensitive or signed-self-cast
            // use may honestly be the unsigned word type — every
            // signed-sensitive site prints its own cast anyway, and this
            // lets the emitter drop the redundant (uintN_t) wrappers on the
            // unsigned ops themselves.
            const auto uit = uses.find(r);
            if (uit != uses.end()) {
                const UseInfo& u = uit->second;
                if (u.unsignedUse && !u.signedUse && !u.signedCastUse &&
                    !u.addrExact)
                    return wordUnsigned;
            }
            return wordSigned;
        }
        bool sawNarrow = false, sawI32 = false, sawU32 = false, sawI8or16 = false;
        bool sawI64 = false, sawU64 = false;
        ScalarTy narrow = ScalarTy::I32;
        bool narrowConflict = false;
        std::vector<int64_t> wildImms;
        for (const Cand& c : cands) {
            switch (c.kind) {
                case CandKind::Wild:
                    if (c.hasImm) wildImms.push_back(c.imm);
                    break;
                case CandKind::Narrow:
                    sawNarrow = true;
                    if (c.narrow == ScalarTy::I8 || c.narrow == ScalarTy::I16) sawI8or16 = true;
                    if (narrow == ScalarTy::I32 && !sawI32 && !sawU32 &&
                        !sawI64 && !sawU64) narrow = c.narrow;
                    else if (narrow != c.narrow) narrowConflict = true;
                    break;
                case CandKind::I32:
                    sawI32 = true;
                    break;
                case CandKind::U32:
                    sawU32 = true;
                    break;
                case CandKind::I64:
                    sawI64 = true;
                    break;
                case CandKind::U64:
                    sawU64 = true;
                    break;
                case CandKind::Copy:
                    break;  // unresolved copies act as wild
            }
        }
        const bool sawWide64 = sawI64 || sawU64;
        ScalarTy result = wordSigned;
        if (sawNarrow && !narrowConflict && !sawI32 && !sawU32 && !sawWide64) {
            result = narrow;
            for (int64_t imm : wildImms) {
                if (!immFits(result, imm, arch)) {
                    result = wordSigned;
                    break;
                }
            }
        } else if (sawWide64) {
            // 64-bit word evidence dominates narrower defs: unsigned only
            // when every word-width def is unsigned and no signed evidence
            // (32-bit signed or signed-narrow) exists.
            result = (sawU64 && !sawI64 && !sawI32 && !sawI8or16)
                         ? wordUnsigned
                         : wordSigned;
        } else if (sawU32 && !sawI32 && !sawI8or16) {
            // Unsigned-wide defs; unsigned narrow defs fit inside uint32_t.
            result = ScalarTy::U32;
        } else if (sawI32) {
            // Genuine 32-bit data (e.g. an RV64 `lw`): the register holds
            // a 32-bit value, so it names int32_t even though the word
            // type is 64-bit. sawU32+sawI32 stays signed (I32 wins).
            result = ScalarTy::I32;
        } else if (!sawNarrow && !sawI32 && !sawU32) {
            result = wordSigned;  // only wilds/copies: default to word
        }
        return result;
    };

    for (int iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (uint32_t r : allRegs) {
            const ScalarTy t = combine(r);
            if (t != ScalarTy::Unknown && ty[r] != t) {
                ty[r] = t;
                changed = true;
            }
        }
        if (!changed) break;
    }
    // Signed-sensitive uses demote the unsigned scalars to their signed
    // counterparts (uint32_t -> int32_t, uint64_t -> int64_t).
    for (uint32_t r : allRegs) {
        if (ty[r] == ScalarTy::U32 || ty[r] == ScalarTy::U64) {
            auto uit = uses.find(r);
            if (uit != uses.end() && uit->second.signedUse)
                ty[r] = ty[r] == ScalarTy::U32 ? ScalarTy::I32 : ScalarTy::I64;
        }
    }

    // Copy uses: `dst = src` (bare-Reg assign) reads src in copy position.
    // Pointer candidacy flows backward through these — a parameter copied
    // into a register that is only used as an address is itself a pointer.
    std::unordered_map<uint32_t, unsigned> copyReads;
    std::unordered_map<uint32_t, std::vector<uint32_t>> copyTargets;
    // Inverse of copyTargets: dst -> copy sources, for forward element-width
    // propagation (`d = s` gives d s's access width).
    std::unordered_map<uint32_t, std::vector<uint32_t>> copySrcs;
    // Self-arithmetic defs (`r = r +/- k`, `r = k + r`) and comparison
    // operands (`p != end`, `p < end`) are pointer-compatible reads:
    // induction variables and pointer comparisons are valid C on
    // byte-element pointers. Comparison reads against another register
    // record that register as a candidacy dependency.
    std::unordered_map<uint32_t, unsigned> arithReads;
    std::unordered_map<uint32_t, unsigned> arithOps;
    // Register operands of self-arith defs (`r = r + s`): s's element
    // width propagates to r — `end += p`-style accumulation is pointer
    // arithmetic in s's units.
    std::unordered_map<uint32_t, std::vector<uint32_t>> arithStepSrc;
    std::unordered_map<uint32_t, unsigned> cmpReads;
    // Value reads of registers used as operands of derived-pointer defs
    // (`end = p + n`): covered like copy/self-arith reads for readsOk.
    std::unordered_map<uint32_t, unsigned> derivedReads;
    // Per-def candidate-source sets for derived-pointer defs, keyed by the
    // def expr: `r = s + k` / `k + s` needs any operand candidate; `s - k`
    // needs the minuend. `ops` (all reg operands) feeds derivedReads.
    std::unordered_map<const Expr*, std::vector<uint32_t>> derivedDefs;
    // Registers read as the sole required-pointer operand of a
    // derived-pointer def (`p` in `end = p + n`, `p` in `p2 = p + 1`):
    // pointer-use evidence for hasUse, with derivedTargets recording
    // which defs consume them so the fixpoint can require a candidate
    // consumer (mirroring copyTargets).
    std::unordered_map<uint32_t, unsigned> derivedNeed;
    std::unordered_map<uint32_t, std::vector<uint32_t>> derivedTargets;
    // Return-value reads are pointer-compatible: `return p` / bare
    // `return` (implicit a0) hand the register's value to the caller,
    // which is exactly what a pointer-typed function does. Covers both
    // the implicit a0 read and a bare-Reg retVal.
    std::unordered_map<uint32_t, unsigned> retReads;
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> cmpDeps;
    // Mutual dependencies of reg-reg `Sub` operands inside pure Add/Sub
    // value trees (`end - start`): weak pointer evidence like cmpDeps —
    // seeds candidacy, but the fixpoint requires an anchored partner.
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> diffDeps;
    // `r = r <op> k` / `r = k + r` where k is an Imm or another register:
    // the register updates itself by an arithmetic step — pointer
    // induction (`p++`, `p += 4`, `end = p + n`). `r = k - r` and
    // `r = r + r` are negations/doublings, not steps, and non-self
    // arithmetic (`x = y + 1`) stays scalar. otherReg receives the
    // non-r register operand (arch.conv.zeroReg for immediate steps).
    auto arithDefShape = [&arch](const ExprPtr& v, uint32_t r, uint32_t& otherReg) {
        otherReg = arch.conv.zeroReg;
        if (!v || v->kind != Expr::Kind::Bin) return false;
        if (v->binOp != BinOp::Add && v->binOp != BinOp::Sub) return false;
        const ExprPtr& L = v->lhs;
        const ExprPtr& R = v->rhs;
        const bool lhsReg = L && L->kind == Expr::Kind::Reg && L->reg == r;
        const bool rhsReg = R && R->kind == Expr::Kind::Reg && R->reg == r;
        const bool lhsImm = L && L->kind == Expr::Kind::Imm;
        const bool rhsImm = R && R->kind == Expr::Kind::Imm;
        const bool lhsOther = L && L->kind == Expr::Kind::Reg && L->reg != r;
        const bool rhsOther = R && R->kind == Expr::Kind::Reg && R->reg != r;
        if (v->binOp == BinOp::Add) {
            if (lhsReg && rhsImm) return true;
            if (rhsReg && lhsImm) return true;
            if (lhsReg && rhsOther) { otherReg = R->reg; return true; }
            if (rhsReg && lhsOther) { otherReg = L->reg; return true; }
            return false;
        }
        // Sub: only `r - k` / `r - s` — the register must be the minuend.
        if (lhsReg && rhsImm) return true;
        if (lhsReg && rhsOther) { otherReg = R->reg; return true; }
        return false;
    };
    // Derived-pointer def: `r = s + k`, `r = k + s`, `r = s + t`,
    // `r = s - k`, `r = s - t` where s is a register other than r.
    // `need` receives the operand registers whose candidacy the def
    // requires (Add: every reg operand — either side may be the pointer;
    // Sub: the minuend only — `n - p` is a distance, not a pointer).
    // `ops` receives every register operand for read coverage.
    auto derivedShape = [&arch](const ExprPtr& v, uint32_t dst,
                           std::vector<uint32_t>& need,
                           std::vector<uint32_t>& ops) {
        need.clear();
        ops.clear();
        if (!v || v->kind != Expr::Kind::Bin || dst == arch.conv.zeroReg) return false;
        if (v->binOp != BinOp::Add && v->binOp != BinOp::Sub) return false;
        const ExprPtr& L = v->lhs;
        const ExprPtr& R = v->rhs;
        const bool lReg = L && L->kind == Expr::Kind::Reg && L->reg != arch.conv.zeroReg && L->reg != dst;
        const bool rReg = R && R->kind == Expr::Kind::Reg && R->reg != arch.conv.zeroReg && R->reg != dst;
        const bool lImm = L && L->kind == Expr::Kind::Imm;
        const bool rImm = R && R->kind == Expr::Kind::Imm;
        if (v->binOp == BinOp::Add) {
            if (lReg && (rImm || rReg)) {
                need.push_back(L->reg);
                if (rReg) need.push_back(R->reg);
            } else if (rReg && lImm) {
                need.push_back(R->reg);
            } else {
                return false;
            }
        } else {
            // Sub: minuend must be a non-dst register; subtrahend may be
            // Imm or Reg (the reg still counts as an operand read).
            if (!(lReg && (rImm || rReg))) return false;
            need.push_back(L->reg);
        }
        if (lReg) ops.push_back(L->reg);
        if (rReg) ops.push_back(R->reg);
        return !ops.empty();
    };
    // Pure Add/Sub register/immediate trees (`p - q + k + i`): every Reg
    // leaf is a pointer-compatible value read (the chain computes an
    // integer distance/offset, so operand candidacy is not required for
    // the result), and each reg-reg `Sub` node records a mutual
    // pointer-difference dependency — `end - start` is pointer semantics
    // only when both sides are pointers, exactly like reg-reg compares.
    // Any other node kind fails the whole tree so its reads stay
    // uncovered (conservative veto).
    std::function<bool(const ExprPtr&, std::vector<uint32_t>&,
                       std::vector<std::pair<uint32_t, uint32_t>>&)> arithWalk =
        [&](const ExprPtr& e, std::vector<uint32_t>& leaves,
            std::vector<std::pair<uint32_t, uint32_t>>& diffs) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Reg) {
            if (e->reg != arch.conv.zeroReg) leaves.push_back(e->reg);
            return true;
        }
        if (e->kind == Expr::Kind::Imm) return true;
        if (e->kind != Expr::Kind::Bin ||
            (e->binOp != BinOp::Add && e->binOp != BinOp::Sub))
            return false;
        std::vector<uint32_t> ll, lr;
        std::vector<std::pair<uint32_t, uint32_t>> ld, rd_;
        if (!arithWalk(e->lhs, ll, ld) || !arithWalk(e->rhs, lr, rd_))
            return false;
        leaves.insert(leaves.end(), ll.begin(), ll.end());
        leaves.insert(leaves.end(), lr.begin(), lr.end());
        diffs.insert(diffs.end(), ld.begin(), ld.end());
        diffs.insert(diffs.end(), rd_.begin(), rd_.end());
        if (e->binOp == BinOp::Sub && e->lhs->kind == Expr::Kind::Reg &&
            e->rhs->kind == Expr::Kind::Reg &&
            e->lhs->reg != arch.conv.zeroReg && e->rhs->reg != arch.conv.zeroReg &&
            e->lhs->reg != e->rhs->reg)
            diffs.emplace_back(e->lhs->reg, e->rhs->reg);
        return true;
    };
    // `diffsOnly` records just the reg-reg Sub dependencies without
    // counting leaf reads — used when arithDefShape/derivedShape already
    // covered the operands (counting twice would break readsOk).
    // Leaf reads are only covered when the tree contains a reg-reg Sub
    // (the pointer-difference shape `end - start + k`): a pure `p + k`
    // value tree produces an integer-consumed result, so its operands
    // keep the conservative uncovered-read veto.
    const auto scanArithTree = [&](const ExprPtr& e, bool diffsOnly = false) {
        if (!e || e->kind != Expr::Kind::Bin) return;
        std::vector<uint32_t> leaves;
        std::vector<std::pair<uint32_t, uint32_t>> diffs;
        if (!arithWalk(e, leaves, diffs)) return;
        if (!diffsOnly && !diffs.empty())
            for (uint32_t r : leaves) ++derivedReads[r];
        for (const auto& d : diffs) {
            diffDeps[d.first].insert(d.second);
            diffDeps[d.second].insert(d.first);
        }
    };
    // Value-expression walk for comparison uses. Load address subtrees and
    // Store addresses are skipped — those registers are address uses whose
    // classification uses[] already recorded.
    std::function<void(const ExprPtr&)> scanCmp = [&](const ExprPtr& e) {
        if (!e) return;
        if (e->kind == Expr::Kind::Bin && isComparison(e->binOp)) {
            const ExprPtr& L = e->lhs;
            const ExprPtr& R = e->rhs;
            const bool lok = L && L->kind == Expr::Kind::Reg && L->reg != arch.conv.zeroReg;
            const bool rok = R && R->kind == Expr::Kind::Reg && R->reg != arch.conv.zeroReg;
            // Equality and unsigned ordering are the pointer-compatible
            // comparisons C compilers emit for pointer values. Signed
            // relational ordering is strong scalar evidence instead: it
            // must not seed pointer candidacy or count as a covered read,
            // or integer max/min loops (whose dead vararg saves disappear)
            // bootstrap circular copy/compare pointer types.
            const bool signedRel = e->binOp == BinOp::Lt || e->binOp == BinOp::Le ||
                                   e->binOp == BinOp::Gt || e->binOp == BinOp::Ge;
            if (!signedRel) {
                if (lok) {
                    if (rok) cmpDeps[L->reg].insert(R->reg);
                    if (rok || (R && R->kind == Expr::Kind::Imm)) ++cmpReads[L->reg];
                }
                if (rok) {
                    if (lok) cmpDeps[R->reg].insert(L->reg);
                    if (lok || (L && L->kind == Expr::Kind::Imm)) ++cmpReads[R->reg];
                }
            }
            // Only complex sides can hide nested comparisons.
            if (L && L->kind != Expr::Kind::Reg && L->kind != Expr::Kind::Imm)
                scanCmp(L);
            if (R && R->kind != Expr::Kind::Reg && R->kind != Expr::Kind::Imm)
                scanCmp(R);
            return;
        }
        // `Flag(CarrySub, a, b)` is the unsigned borrow of `a - b` - exactly
        // `a <u b`, matching the emitter's `__dc_flag_carry_sub` rendering.
        // x64 unsigned pointer compares (`cmp`+`jb`/`jae` in memmove's
        // overlap test) surface in this form rather than as a BinOp::LtU;
        // without this case the operands count as uncovered scalar reads
        // and both pointers lose candidacy. Carry/overflow of ADDITION is
        // arithmetic evidence, not a value comparison, and stays uncovered.
        if (e->kind == Expr::Kind::Flag) {
            if (static_cast<FlagOp>(e->auxOp) == FlagOp::CarrySub) {
                const ExprPtr& L = e->lhs;
                const ExprPtr& R = e->rhs;
                const bool lok = L && L->kind == Expr::Kind::Reg && L->reg != arch.conv.zeroReg;
                const bool rok = R && R->kind == Expr::Kind::Reg && R->reg != arch.conv.zeroReg;
                if (lok) {
                    if (rok) cmpDeps[L->reg].insert(R->reg);
                    if (rok || (R && R->kind == Expr::Kind::Imm)) ++cmpReads[L->reg];
                }
                if (rok) {
                    if (lok) cmpDeps[R->reg].insert(L->reg);
                    if (lok || (L && L->kind == Expr::Kind::Imm)) ++cmpReads[R->reg];
                }
                if (L && L->kind != Expr::Kind::Reg && L->kind != Expr::Kind::Imm)
                    scanCmp(L);
                if (R && R->kind != Expr::Kind::Reg && R->kind != Expr::Kind::Imm)
                    scanCmp(R);
            } else {
                scanCmp(e->lhs);
                scanCmp(e->rhs);
            }
            return;
        }
        switch (e->kind) {
            case Expr::Kind::Bin:
                scanCmp(e->lhs);
                scanCmp(e->rhs);
                return;
            case Expr::Kind::Un:
            case Expr::Kind::Extract:
            case Expr::Kind::ZeroExt:
            case Expr::Kind::SignExt:
                scanCmp(e->lhs);
                return;
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                scanCmp(e->lhs);
                scanCmp(e->rhs);
                scanCmp(e->selElse);
                return;
            case Expr::Kind::Concat:
                scanCmp(e->lhs);
                scanCmp(e->rhs);
                return;
            case Expr::Kind::Intrinsic:
                for (const auto& arg : e->args) scanCmp(arg);
                return;
            default:
                return;
        }
    };
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.value) {
                // 0 = unscanned, 1 = arithDefShape (self-update — its
                // reg-reg Sub is `x -= y`, not a pointer distance, so no
                // diffDeps), 2 = derivedShape (reads covered; diffDeps
                // still recorded for `n = p - q`).
                int shapeCovered = 0;
                if (stmt.value->kind == Expr::Kind::Reg && stmt.value->reg != arch.conv.zeroReg) {
                    ++copyReads[stmt.value->reg];
                    copyTargets[stmt.value->reg].push_back(stmt.dst);
                    copySrcs[stmt.dst].push_back(stmt.value->reg);
                } else if (stmt.value->kind == Expr::Kind::Bin) {
                    uint32_t other = arch.conv.zeroReg;
                    if (arithDefShape(stmt.value, stmt.dst, other)) {
                        ++arithReads[stmt.dst];
                        shapeCovered = 1;
                        if (other != arch.conv.zeroReg) {
                            ++arithOps[other];
                            arithStepSrc[stmt.dst].push_back(other);
                        }
                    } else {
                        std::vector<uint32_t> need, ops;
                        if (derivedShape(stmt.value, stmt.dst, need, ops)) {
                            derivedDefs[stmt.value.get()] = need;
                            for (uint32_t s : ops) ++derivedReads[s];
                            // A sole required-pointer operand (`p + k`,
                            // `p - k`, `p - q` minuend) is pointer-use
                            // evidence even when the register itself is
                            // never dereferenced — e.g. the merged phi of
                            // a pointer walk whose incremented version
                            // takes the address use.
                            if (need.size() == 1) {
                                ++derivedNeed[need[0]];
                                derivedTargets[need[0]].push_back(stmt.dst);
                            }
                            shapeCovered = 2;
                        }
                    }
                }
                scanCmp(stmt.value);
                if (shapeCovered != 1)
                    scanArithTree(stmt.value, shapeCovered == 2);
            } else if (stmt.kind == StmtKind::Store) {
                scanCmp(stmt.value);   // stmt.addr is address context
                scanArithTree(stmt.value);
                scanCmp(stmt.mask);
                scanArithTree(stmt.mask);
            } else if (stmt.kind == StmtKind::Call) {
                scanCmp(stmt.callee);
                scanCmp(stmt.cond);
                scanArithTree(stmt.cond);
                for (const auto& arg : stmt.args) {
                    scanCmp(arg);
                    scanArithTree(arg);
                }
            }
        }
        const Terminator& t = block.term;
        scanCmp(t.cond);
        scanCmp(t.targetExpr);
        scanCmp(t.switchIndex);
        scanCmp(t.retVal);
        for (const auto& arg : t.tailArgs) {
            scanCmp(arg);
            scanArithTree(arg);
        }
        // `return p + i` / `return p - i` is pointer arithmetic yielding a
        // pointer: cover the register operands like derived-pointer defs so
        // the pointer side keeps candidacy (returnTypeName gives it the
        // pointer type when exactly one operand is pointer-typed).
        bool retShape = false;
        if (t.retVal && t.retVal->kind == Expr::Kind::Bin) {
            std::vector<uint32_t> need, ops;
            if (derivedShape(t.retVal, UINT32_MAX, need, ops)) {
                for (uint32_t s : ops) ++derivedReads[s];
                retShape = true;
            }
        }
        scanArithTree(t.retVal, retShape);
        if (t.kind == TermKind::Return && !t.trap) {
            if (t.retVal && t.retVal->kind == Expr::Kind::Reg &&
                t.retVal->reg != arch.conv.zeroReg) {
                ++retReads[t.retVal->reg];
            } else if (!t.retVal) {
                ++retReads[arch.conv.retReg];
            }
        }
    }

    // ---- Pointer types ----------------------------------------------------
    // A register is a pointer when every value-position read is a bare copy
    // (`dst = r`), a self-arithmetic operand (`r = r +/- k`), a comparison
    // operand (`p != end`), or an address use; it has at least one pointer
    // use (addrExact directly, or a copy into another candidate); every
    // definition is a copy of another pointer-typed register or a
    // self-arithmetic update (or it is live-in with no definitions); and
    // calls/syscalls do not clobber it.
    std::unordered_map<uint32_t, bool> ptrCand;
    for (uint32_t r : allRegs) {
        const UseInfo& u = uses[r];
        bool defsOk = true;
        auto dit = assignDefs.find(r);
        if (dit != assignDefs.end()) {
            const auto rit = retValDefs.find(r);
            for (const auto& v : dit->second) {
                // Skip return-value pseudo-defs (see retValDefs above).
                if (rit != retValDefs.end() &&
                    rit->second.count(v.get()) != 0)
                    continue;
                if (v && v->kind == Expr::Kind::Reg && v->reg != arch.conv.zeroReg) {
                    // Copy def — the source's candidacy is checked in the
                    // fixpoint below.
                } else if (v && derivedDefs.count(v.get())) {
                    // Derived-pointer def (`r = s +/- k`) — operand
                    // candidacy is checked in the fixpoint below.
                } else if (v && v->kind == Expr::Kind::Imm) {
                    // Absolute-address producer: `p = 0x2000` /
                    // `p = &obj` / `p = "str"` assigns a constant pointer
                    // value. Candidacy still requires address-use
                    // evidence through hasUse and the fixpoint.
                } else {
                    uint32_t other = arch.conv.zeroReg;
                    if (!(v && arithDefShape(v, r, other))) {
                        defsOk = false;
                        break;
                    }
                }
            }
        }
        const unsigned cr = copyReads[r];
        const unsigned ar = arithReads[r];
        const unsigned ao = arithOps[r];
        const unsigned cm = cmpReads[r];
        const unsigned rr = retReads[r];
        const unsigned dr = derivedReads[r];
        const auto pai = ptrArgReads.find(r);
        const unsigned pa = pai != ptrArgReads.end() ? pai->second : 0;
        // reads counts every value-position Reg read; the counters cover
        // the pointer-compatible positions (copy source, self-arith
        // operand, arith operand of a self-update, comparison operand,
        // return value, derived-def operand). storeReads and idxReads are
        // deliberately NOT coverage: a bare-register store value lands in
        // an unknown pointee slot, and a byte-index operand of `p + i`
        // must stay scalar — either printing pointer-typed is invalid C.
        // Equality means no other scalar use survives.
        const bool readsOk = u.reads == cr + ar + ao + cm + rr + dr + pa;
        // A register-reg comparison is weak pointer evidence on its own
        // (`end = p + n; p != end`): it seeds candidacy, but the fixpoint
        // requires an anchored partner so `a < b` on ints cannot
        // bootstrap pointer types.
        // find(), not operator[]: a default-inserted empty dep set would
        // make the fixpoint's find() succeed and demote via the
        // empty-partner anchor check.
        const auto cdi = cmpDeps.find(r);
        const auto ddi = diffDeps.find(r);
        const bool hasUse = u.addrExact || cr > 0 || derivedNeed[r] > 0 || pa > 0 ||
                            (cdi != cmpDeps.end() && !cdi->second.empty()) ||
                            (ddi != diffDeps.end() && !ddi->second.empty());
        // A call-clobbered architectural register normally cannot keep one
        // type across the call. Direct pointer-parameter feedback is stronger
        // evidence for the value consumed by that call: keep it as a
        // candidate and let the ordinary read/def coverage rules reject any
        // unrelated post-call scalar uses. The return register is the one
        // exception: the call genuinely overwrites it with the callee's
        // scalar/pointer result (every other caller-saved register's emitted
        // local survives the call), so pre-call pointer evidence can never
        // type the post-call architectural a0 — only its split-off SSA
        // versions may carry that pointer type.
        const bool clobberOverride = pa > 0 && r != arch.conv.retReg;
        ptrCand[r] = defsOk && (!clobbered.count(r) || clobberOverride) && readsOk && hasUse;
    }
    // Registers defined by an absolute-address constant (`p = 0x2000`,
    // `p = &obj`, `p = "str"`) count as anchored for pointer-difference
    // dependencies: the value IS an address, so `end - p` is a distance
    // only when the other side is a pointer too. Small immediates
    // (`i = 0`, `n = 27`) do not anchor — `end - i` is pointer-minus-int,
    // not a pointer difference, and must not promote `i`.
    std::unordered_map<uint32_t, int64_t> immDef;
    for (const auto& kv : assignDefs) {
        const auto rit = retValDefs.find(kv.first);
        for (const auto& v : kv.second) {
            if (rit != retValDefs.end() &&
                rit->second.count(v.get()) != 0)
                continue;
            if (v && v->kind == Expr::Kind::Imm) {
                int64_t& m = immDef[kv.first];
                if (v->imm > m) m = v->imm;
            }
        }
    }
    // "Anchored" pointer evidence for diffDeps partners: direct address
    // use/width, a copy read, an absolute-address def, or a copy def
    // whose source is itself an anchored candidate (a3 = a5_4 where
    // a5_4 dereferences). Evaluated inside the fixpoint so chains
    // converge.
    std::function<bool(uint32_t, int)> anchored =
        [&](uint32_t r, int depth) -> bool {
        if (depth > 8) return false;
        const UseInfo& u = uses[r];
        const auto imit = immDef.find(r);
        if (u.addrExact || u.addrWidthMask != 0 || copyReads[r] > 0 ||
            (imit != immDef.end() && imit->second >= 0x1000))
            return true;
        const auto dit = assignDefs.find(r);
        if (dit == assignDefs.end()) return false;
        const auto rit = retValDefs.find(r);
        for (const auto& v : dit->second) {
            if (rit != retValDefs.end() &&
                rit->second.count(v.get()) != 0)
                continue;
            if (v && v->kind == Expr::Kind::Reg && v->reg != arch.conv.zeroReg) {
                const auto sit = ptrCand.find(v->reg);
                if (sit != ptrCand.end() && sit->second &&
                    anchored(v->reg, depth + 1))
                    return true;
            }
        }
        return false;
    };
    // Self-arithmetic prints as `p += k`, which is only correct when the
    // element size is one byte — wider elements would need scaled steps.
    // Demotion runs inside the outer loop so cascades through copy targets
    // settle. effMask persists for the final naming pass.
    std::unordered_map<uint32_t, unsigned> effMask;
    for (int outer = 0; outer < 64; ++outer) {
        bool anyChange = false;
        for (int iter = 0; iter < 64; ++iter) {
            bool changed = false;
            for (uint32_t r : allRegs) {
                if (!ptrCand[r]) continue;
                auto dit = assignDefs.find(r);
                if (dit != assignDefs.end()) {
                    const auto rit = retValDefs.find(r);
                    for (const auto& v : dit->second) {
                        // Skip return-value pseudo-defs (`return expr` is
                        // `a0 = expr` at exit) — same exemption as defsOk:
                        // the exit value says nothing about body uses. A
                        // split pseudo source (`return a0_0`) must not
                        // veto the architectural register's candidacy.
                        if (rit != retValDefs.end() &&
                            rit->second.count(v.get()) != 0)
                            continue;
                        if (v && v->kind == Expr::Kind::Reg) {
                            const auto sit = ptrCand.find(v->reg);
                            const bool srcOk = sit != ptrCand.end() ? sit->second : false;
                            // A copy source with no recorded info (e.g. x0
                            // handled above, or a register never mentioned)
                            // cannot be a pointer producer.
                            if (!srcOk) {
                                ptrCand[r] = false;
                                changed = true;
                                break;
                            }
                        }
                    }
                    if (!ptrCand[r]) continue;
                }
                // Derived-pointer defs (`end = p + n`): each def needs at
                // least one operand register that is itself a candidate —
                // the pointer side of the arithmetic. A def whose operands
                // are all scalar cannot produce a pointer.
                {
                    auto adit = assignDefs.find(r);
                    if (adit != assignDefs.end()) {
                        const auto rit = retValDefs.find(r);
                        for (const auto& v : adit->second) {
                            if (rit != retValDefs.end() &&
                                rit->second.count(v.get()) != 0)
                                continue;
                            const auto dit2 = derivedDefs.find(v.get());
                            if (dit2 == derivedDefs.end()) continue;
                            bool anySrc = false;
                            for (uint32_t s : dit2->second) {
                                const auto sit = ptrCand.find(s);
                                if (sit != ptrCand.end() && sit->second) { anySrc = true; break; }
                            }
                            if (!anySrc) {
                                ptrCand[r] = false;
                                changed = true;
                                break;
                            }
                        }
                        if (!ptrCand[r]) continue;
                    }
                }
                // Use direction: a copy-only candidate (no address use of
                // its own) stays a pointer only while every copy target is
                // one. Registers with their own addrExact use are pointers
                // regardless — scalar copies of them just print casts.
                if (!uses[r].addrExact) {
                    const auto tit = copyTargets.find(r);
                    if (tit != copyTargets.end()) {
                        for (uint32_t t : tit->second) {
                            const auto sit = ptrCand.find(t);
                            if (sit == ptrCand.end() || !sit->second) {
                                ptrCand[r] = false;
                                changed = true;
                                break;
                            }
                        }
                    }
                    if (!ptrCand[r]) continue;
                    // Same use-direction rule for derived-pointer operand
                    // reads (`p` in `end = p + n`): every derived def
                    // consuming r as its sole required operand must
                    // itself stay a candidate, otherwise the arithmetic
                    // result is int-consumed and r is scalar too.
                    const auto dit2 = derivedTargets.find(r);
                    if (dit2 != derivedTargets.end()) {
                        for (uint32_t t : dit2->second) {
                            const auto sit = ptrCand.find(t);
                            if (sit == ptrCand.end() || !sit->second) {
                                ptrCand[r] = false;
                                changed = true;
                                break;
                            }
                        }
                    }
                    if (!ptrCand[r]) continue;
                }
                // Comparison dependencies: `p != end` is pointer semantics
                // only when the other side is a pointer candidate too —
                // otherwise the compare is integer arithmetic on p. A
                // register with its own address uses is a pointer by direct
                // evidence; comparing it against a scalar-typed register
                // still prints (with casts) and preserves bit semantics.
                if (!uses[r].addrExact) {
                    const auto xit = cmpDeps.find(r);
                    if (xit != cmpDeps.end()) {
                        for (uint32_t s : xit->second) {
                            const auto sit = ptrCand.find(s);
                            if (sit == ptrCand.end() || !sit->second) {
                                ptrCand[r] = false;
                                changed = true;
                                break;
                            }
                        }
                        if (!ptrCand[r]) continue;
                        // A comparison-only candidate (`end = p + n`
                        // compared against p, or two bare int params in
                        // `a < b`) needs anchor evidence — on itself
                        // (address use, address-sized Imm def, or a copy
                        // chain to an anchored candidate, e.g. a phi-merge
                        // of pointer versions) or on a partner — otherwise
                        // the compare is integer arithmetic and the
                        // candidacy was seeded by cmpDeps alone.
                        if (copyReads[r] == 0 && arithReads[r] == 0 &&
                            !anchored(r, 0)) {
                            bool partnerAnchored = false;
                            for (uint32_t s : xit->second) {
                                const auto sit = ptrCand.find(s);
                                if (sit != ptrCand.end() && sit->second &&
                                    (uses[s].addrExact || uses[s].addrWidthMask != 0 ||
                                     copyReads[s] > 0)) {
                                    partnerAnchored = true;
                                    break;
                                }
                            }
                            if (!partnerAnchored) {
                                ptrCand[r] = false;
                                changed = true;
                            }
                        }
                    }
                }
                // Pointer-difference dependencies: `end - start` is
                // pointer semantics only when both operands are candidates
                // — mirroring cmpDeps. A diff-only candidate additionally
                // needs anchor evidence on itself or a partner, so `x - y`
                // on two ints cannot bootstrap pointer types. Anchors
                // include absolute-address defs (`p = 0x2000`) and copy
                // defs from anchored candidates, which covers the
                // `end = p` / `start = "lit"` pair shape.
                if (!uses[r].addrExact) {
                    const auto xit = diffDeps.find(r);
                    if (xit != diffDeps.end()) {
                        for (uint32_t s : xit->second) {
                            const auto sit = ptrCand.find(s);
                            if (sit == ptrCand.end() || !sit->second) {
                                ptrCand[r] = false;
                                changed = true;
                                break;
                            }
                        }
                        if (!ptrCand[r]) continue;
                        if (!anchored(r, 0)) {
                            bool ok = false;
                            for (uint32_t s : xit->second) {
                                const auto sit = ptrCand.find(s);
                                if (sit != ptrCand.end() && sit->second &&
                                    anchored(s, 0)) {
                                    ok = true;
                                    break;
                                }
                            }
                            if (!ok) {
                                ptrCand[r] = false;
                                changed = true;
                            }
                        }
                    }
                }
            }
            anyChange |= changed;
            if (!changed) break;
        }

        // Effective address width: a copy-only register inherits the access
        // widths of the candidates it feeds (a0 -> a5 chain), so
        // `uint8_t *` recovery works for parameters copied before
        // dereferencing.
        effMask.clear();
        for (uint32_t r : allRegs) {
            effMask[r] = uses[r].addrWidthMask;
            const auto pwm = ptrArgWidthMasks.find(r);
            if (pwm != ptrArgWidthMasks.end()) effMask[r] |= pwm->second;
        }
        for (int iter = 0; iter < 64; ++iter) {
            bool changed = false;
            for (uint32_t r : allRegs) {
                if (!ptrCand[r]) continue;
                const auto tit = copyTargets.find(r);
                if (tit != copyTargets.end()) {
                    for (uint32_t t : tit->second) {
                        const auto sit = ptrCand.find(t);
                        if (sit == ptrCand.end() || !sit->second) continue;
                        unsigned& m = effMask[r];
                        const unsigned add = effMask[t] & ~m;
                        if (add) { m |= add; changed = true; }
                    }
                }
                // Forward copy edge (`d = s`): the destination inherits the
                // source's element width — `end = p` where p dereferences
                // uint8 gives end the same element type even when end
                // itself is never dereferenced (e.g. a pointer-difference
                // operand).
                const auto csit = copySrcs.find(r);
                if (csit != copySrcs.end()) {
                    for (uint32_t s : csit->second) {
                        const auto sit = ptrCand.find(s);
                        if (sit == ptrCand.end() || !sit->second) continue;
                        unsigned& m = effMask[r];
                        const unsigned add = effMask[s] & ~m;
                        if (add) { m |= add; changed = true; }
                    }
                }
                // Pointer-difference partners share the array's element
                // type: `end - start` operands point into the same object,
                // so an Imm-defined base (`start = &lit`) inherits the
                // walked end's width.
                const auto ddit = diffDeps.find(r);
                if (ddit != diffDeps.end()) {
                    for (uint32_t s : ddit->second) {
                        const auto sit = ptrCand.find(s);
                        if (sit == ptrCand.end() || !sit->second) continue;
                        unsigned& m = effMask[r];
                        const unsigned add = effMask[s] & ~m;
                        if (add) { m |= add; changed = true; }
                    }
                }
                // Derived-def operand reads (`p` in `end = p + n`) also
                // inherit the consumer's element width backward: the
                // merged phi of an increment-then-deref walk has no
                // address use of its own, so the uint8 evidence on the
                // incremented version must reach it (and through copy
                // chains, the pointer param).
                const auto dtit = derivedTargets.find(r);
                if (dtit != derivedTargets.end()) {
                    for (uint32_t t : dtit->second) {
                        const auto sit = ptrCand.find(t);
                        if (sit == ptrCand.end() || !sit->second) continue;
                        unsigned& m = effMask[r];
                        const unsigned add = effMask[t] & ~m;
                        if (add) { m |= add; changed = true; }
                    }
                }
                // Self-arith with a register step (`r += s`) inherits s's
                // element width — `end = p; end += q` accumulates in q's
                // units.
                const auto asit = arithStepSrc.find(r);
                if (asit != arithStepSrc.end()) {
                    for (uint32_t s : asit->second) {
                        const auto sit = ptrCand.find(s);
                        if (sit == ptrCand.end() || !sit->second) continue;
                        unsigned& m = effMask[r];
                        const unsigned add = effMask[s] & ~m;
                        if (add) { m |= add; changed = true; }
                    }
                }
                // Derived defs (`end = p + n`) inherit the pointer
                // operand's element width so `end` prints with the same
                // type as `p`.
                const auto dit = assignDefs.find(r);
                if (dit != assignDefs.end()) {
                    const auto rit = retValDefs.find(r);
                    for (const auto& v : dit->second) {
                        if (rit != retValDefs.end() &&
                            rit->second.count(v.get()) != 0)
                            continue;
                        const auto dit2 = derivedDefs.find(v.get());
                        if (dit2 == derivedDefs.end()) continue;
                        for (uint32_t s : dit2->second) {
                            const auto sit = ptrCand.find(s);
                            if (sit == ptrCand.end() || !sit->second) continue;
                            unsigned& m = effMask[r];
                            const unsigned add = effMask[s] & ~m;
                            if (add) { m |= add; changed = true; }
                        }
                    }
                }
            }
            if (!changed) break;
        }

        // `p += k` / `end = p + k` print literally; correct only for
        // one-byte elements — wider elements would need scaled steps.
        for (uint32_t r : allRegs) {
            if (!ptrCand[r]) continue;
            bool hasArith = arithReads[r] > 0;
            if (!hasArith) {
                const auto dit = assignDefs.find(r);
                if (dit != assignDefs.end()) {
                    const auto rit = retValDefs.find(r);
                    for (const auto& v : dit->second) {
                        if (rit != retValDefs.end() &&
                            rit->second.count(v.get()) != 0)
                            continue;
                        if (derivedDefs.count(v.get())) { hasArith = true; break; }
                    }
                }
            }
            if (hasArith && effMask[r] != (1u << 1)) {
                ptrCand[r] = false;
                anyChange = true;
            }
        }
        if (!anyChange) break;
    }

    std::unordered_map<uint32_t, std::string> out;
    for (uint32_t r : allRegs) {
        // A pointer candidate whose every address access is a single width
        // recovers that element type: all width-1 -> uint8_t *, all
        // width-2 -> uint16_t *, all width-4 -> int32_t *, and (on 64-bit
        // targets) all width-8 -> int64_t *. Mixed/unknown widths fall
        // back to the register-word pointer: int64_t * on RV64, int32_t *
        // on RV32. Element arithmetic is then plain indexing.
        std::string ptrName = std::string(wordIntType(arch)) + " *";
        if (effMask[r] == (1u << 1)) ptrName = "uint8_t *";
        else if (effMask[r] == (1u << 2)) ptrName = "uint16_t *";
        else if (effMask[r] == (1u << 4)) ptrName = "int32_t *";
        else if (effMask[r] == (1u << 8) && arch.addrBits >= 64) ptrName = "int64_t *";
        if (ptrCand[r] && !namedPtrConflict.count(r)) {
            const auto hit = namedPtrHint.find(r);
            if (hit != namedPtrHint.end()) ptrName = hit->second;
        }
        out[r] = ptrCand[r] ? ptrName : scalarName(ty[r], arch);
    }
    // Rust niche-enum naming (Phase 3 WS5): gated strictly on the toolchain
    // fingerprint — nullptr or a non-Rust image leaves `out` untouched, so
    // non-Rust output stays byte-identical.
    if (rustFp && rustFp->isRust)
        applyRustEnumNames(fn, out, arch);
    // Registers that *wanted* pointer candidacy — they have address uses —
    // but lost it to a vetoing non-pointer read. These are the dual-use
    // registers a version-splitting pass can recover.
    if (ptrBlocked) {
        // Param-use ranking supplies one more address-use signal: an ABI
        // argument register whose incoming value is read in address
        // position counts as address-taken even when the address shape was
        // too unclean for uses[].addrExact (multi-base `*(p + q)`, odd
        // offsets). It only ever ADDS split candidates — the speculative
        // split keeps a version split solely when it recovers more pointer
        // types, so ambiguous cases stay conservative.
        const ParamUseMap paramUse = classifyParamUses(fn);
        for (uint32_t r : allRegs) {
            const auto ddi = diffDeps.find(r);
            const bool inDiff = ddi != diffDeps.end() && !ddi->second.empty();
            // Only architectural registers may split: pseudoFor packs the
            // base into 6 bits, so frame-slot (0x100+) / CSE-temp (0x1000+)
            // bases would collide with unrelated arch pseudo-versions.
            if (!arch.regs.isInt(r) || ptrCand[r]) continue;
            bool feedsAddrUse = false;
            if (copyReads[r] > 0) {
                const auto tit = copyTargets.find(r);
                if (tit != copyTargets.end()) {
                    for (uint32_t t : tit->second) {
                        if (uses[t].addrExact || uses[t].addrWidthMask != 0) {
                            feedsAddrUse = true;
                            break;
                        }
                    }
                }
            }
            const auto pui = paramUse.find(r);
            const bool paramAddrUse =
                pui != paramUse.end() && pui->second.address;
            if (uses[r].addrExact || uses[r].addrWidthMask != 0 || inDiff ||
                feedsAddrUse || paramAddrUse ||
                ptrArgReads.find(r) != ptrArgReads.end())
                ptrBlocked->insert(r);
        }
        // Weakly-cand registers: pointer-typed only through copy reads
        // while also carrying small-immediate definitions and self-arith
        // updates — the counter-vs-pointer-param shape (`str_len`'s
        // `a0 = 0; a0 += 1` reused after `a4 = a0`). Their candidacy is
        // borrowed from another register's address use, so a version
        // split can separate the pointer param version from the scalar
        // counter version. Direct address/diff/cmp/derived evidence
        // disqualifies via the comparison/difference/derived evidence
        // paths — those registers are pointers on their own. Direct
        // address uses do *not* disqualify: a parameter dereferenced once
        // and then reused as a counter (`str_len`'s `*a0` check plus
        // `a0 = 0; a0 += 1`) still benefits from separating versions.
        for (uint32_t r : allRegs) {
            if (!arch.regs.isInt(r) || !ptrCand[r]) continue;
            const auto cdi = cmpDeps.find(r);
            if (cdi != cmpDeps.end() && !cdi->second.empty()) continue;
            const auto ddi = diffDeps.find(r);
            if (ddi != diffDeps.end() && !ddi->second.empty()) continue;
            const auto ndi = derivedNeed.find(r);
            if (ndi != derivedNeed.end() && ndi->second > 0) continue;
            if (copyReads[r] == 0 || arithReads[r] == 0) continue;
            const auto imi = immDef.find(r);
            if (imi == immDef.end() || imi->second >= 0x1000) continue;
            ptrBlocked->insert(r);
        }
    }
    // Wide-lane temporaries: a temp whose assignments all carry provably
    // 128-bit values (the ymm/zmm high-half pseudo lanes and their copy-propagated
    // SSA temps) must be declared unsigned __int128 — otherwise emission
    // truncates the container into the scalar word type and every downstream
    // slice reads garbage. Only regs still carrying the default word type are
    // eligible: FP lanes, pointer types, and narrow integer types are already
    // correct or intentionally narrower. Constants are width-agnostic and do
    // not veto; any non-constant non-128 definition does.
    {
        const std::function<bool(const ExprPtr&, int)> width128 =
            [&width128](const ExprPtr& e, int depth) -> bool {
            if (!e || depth > 6) return false;
            switch (e->kind) {
                case Expr::Kind::Extract:
                    return e->bits == 128;
                case Expr::Kind::ZeroExt:
                case Expr::Kind::SignExt:
                    return e->bits == 128;
                case Expr::Kind::Load:
                    return e->width == 16;
                case Expr::Kind::Concat:
                    return concatHiWidth(e) + concatLoWidth(e) == 128 &&
                           concatHiWidth(e) != 0;
                case Expr::Kind::Bin:
                    if (e->binOp != BinOp::And && e->binOp != BinOp::Or &&
                        e->binOp != BinOp::Xor)
                        return false;
                    return width128(e->lhs, depth + 1) ||
                           width128(e->rhs, depth + 1);
                default:
                    return false;
            }
        };
        std::unordered_map<uint32_t, int> wideVotes;  // 1 = 128-bit def seen, -1 = vetoed
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind != StmtKind::Assign || !s.value) continue;
                const uint32_t r = s.dst;
                if (arch.regs.isFp(r)) continue;
                if (s.value->kind == Expr::Kind::Imm) continue;
                int& v = wideVotes[r];
                if (v == -1) continue;
                if (width128(s.value, 0))
                    v = 1;
                else
                    v = -1;
            }
        }
        const std::string wordTy = wordIntType(arch);
        for (const auto& [r, v] : wideVotes) {
            if (v != 1) continue;
            const auto it = out.find(r);
            if (it != out.end() && it->second != wordTy &&
                it->second != std::string("u") + wordTy)
                continue;
            out[r] = "unsigned __int128";
        }
    }
    return out;
}

namespace {

enum class IpLatKind : uint8_t {
    Bottom = 0,
    DefaultWord = 1,
    Scalar = 2,
    PtrGeneric = 3,
    PtrTyped = 4,
    PtrNamed = 5,
    PtrConflict = 6,
    Top = 7,
};

struct IpLat {
    IpLatKind kind = IpLatKind::Bottom;
    uint16_t width = 0;   // bits for Scalar
    bool isSigned = true; // for Scalar
    std::string name;     // canonical C spelling for PtrTyped / PtrNamed

    bool operator==(const IpLat& o) const {
        return kind == o.kind && width == o.width && isSigned == o.isSigned &&
               name == o.name;
    }
    bool operator!=(const IpLat& o) const { return !(*this == o); }
};

std::string ipWordInt(const ArchInfo& arch) {
    return std::string(wordIntType(arch));
}

std::string ipWordPtr(const ArchInfo& arch) {
    return ipWordInt(arch) + " *";
}

bool ipIsGenericPtr(const std::string& t, const ArchInfo& arch) {
    return t == "void *" || t == "void*" || t == ipWordPtr(arch) ||
           t == (ipWordInt(arch) + "*");
}

bool ipIsPrimitivePtr(const std::string& t) {
    return t.find("uint8_t") != std::string::npos ||
           t.find("int8_t") != std::string::npos ||
           t.find("char") != std::string::npos ||
           t.find("uint16_t") != std::string::npos ||
           t.find("int16_t") != std::string::npos ||
           t.find("uint32_t") != std::string::npos ||
           t.find("int32_t") != std::string::npos ||
           t.find("uint64_t") != std::string::npos ||
           t.find("int64_t") != std::string::npos ||
           t.find("void") != std::string::npos;
}

IpLat ipFromName(const std::string& raw, const ArchInfo& arch) {
    IpLat l;
    if (raw.empty()) return l;
    const std::string word = ipWordInt(arch);
    if (raw == word) {
        l.kind = IpLatKind::DefaultWord;
        l.width = arch.addrBits >= 64 ? uint16_t{64} : uint16_t{32};
        l.isSigned = true;
        l.name = word;
        return l;
    }
    if (raw.find('*') != std::string::npos) {
        if (ipIsGenericPtr(raw, arch)) {
            l.kind = IpLatKind::PtrGeneric;
            l.name = ipWordPtr(arch);
        } else if (ipIsPrimitivePtr(raw)) {
            l.kind = IpLatKind::PtrTyped;
            l.name = raw;
        } else {
            l.kind = IpLatKind::PtrNamed;
            l.name = raw;
        }
        return l;
    }
    if (raw == "int8_t") { l = {IpLatKind::Scalar, 8, true, raw}; return l; }
    if (raw == "uint8_t") { l = {IpLatKind::Scalar, 8, false, raw}; return l; }
    if (raw == "int16_t") { l = {IpLatKind::Scalar, 16, true, raw}; return l; }
    if (raw == "uint16_t") { l = {IpLatKind::Scalar, 16, false, raw}; return l; }
    if (raw == "int32_t") { l = {IpLatKind::Scalar, 32, true, raw}; return l; }
    if (raw == "uint32_t") { l = {IpLatKind::Scalar, 32, false, raw}; return l; }
    if (raw == "int64_t") { l = {IpLatKind::Scalar, 64, true, raw}; return l; }
    if (raw == "uint64_t") { l = {IpLatKind::Scalar, 64, false, raw}; return l; }
    l.kind = IpLatKind::DefaultWord;
    l.width = arch.addrBits >= 64 ? uint16_t{64} : uint16_t{32};
    l.isSigned = true;
    l.name = word;
    return l;
}

std::string ipScalarSpelling(uint16_t width, bool isSigned, const ArchInfo& arch) {
    if (width <= 8) return isSigned ? "int8_t" : "uint8_t";
    if (width <= 16) return isSigned ? "int16_t" : "uint16_t";
    if (width <= 32) return isSigned ? "int32_t" : "uint32_t";
    if (width <= 64 && arch.addrBits >= 64) return isSigned ? "int64_t" : "uint64_t";
    return isSigned ? ipWordInt(arch) : ("u" + ipWordInt(arch));
}

// Monotone finite-height join: never flips back and forth across iterations.
IpLat ipJoin(const IpLat& a, const IpLat& b, const ArchInfo& arch) {
    if (a == b) return a;
    if (a.kind == IpLatKind::Bottom) return b;
    if (b.kind == IpLatKind::Bottom) return a;
    if (a.kind == IpLatKind::Top || b.kind == IpLatKind::Top)
        return {IpLatKind::Top, arch.addrBits >= 64 ? uint16_t{64} : uint16_t{32}, true, ipWordInt(arch)};
    if (a.kind == IpLatKind::DefaultWord) return b;
    if (b.kind == IpLatKind::DefaultWord) return a;

    const auto isPtr = [](IpLatKind k) {
        return k == IpLatKind::PtrGeneric || k == IpLatKind::PtrTyped ||
               k == IpLatKind::PtrNamed || k == IpLatKind::PtrConflict;
    };
    const bool ap = isPtr(a.kind);
    const bool bp = isPtr(b.kind);
    if (ap != bp) {
        return {IpLatKind::Top, arch.addrBits >= 64 ? uint16_t{64} : uint16_t{32}, true, ipWordInt(arch)};
    }
    if (ap && bp) {
        if (a.kind == IpLatKind::PtrConflict || b.kind == IpLatKind::PtrConflict)
            return {IpLatKind::PtrConflict, 0, true, ipWordPtr(arch)};
        if (a.kind == IpLatKind::PtrGeneric) return b;
        if (b.kind == IpLatKind::PtrGeneric) return a;
        if (a.kind == IpLatKind::PtrNamed && b.kind == IpLatKind::PtrTyped) return a;
        if (b.kind == IpLatKind::PtrNamed && a.kind == IpLatKind::PtrTyped) return b;
        // Two distinct PtrNamed or two distinct PtrTyped: latch to PtrConflict.
        return {IpLatKind::PtrConflict, 0, true, ipWordPtr(arch)};
    }
    // Both Scalar: widen width and make signed if either side is signed.
    const uint16_t w = std::max(a.width, b.width);
    const bool s = a.isSigned || b.isSigned;
    return {IpLatKind::Scalar, w, s, ipScalarSpelling(w, s, arch)};
}

std::string ipToName(const IpLat& l, const ArchInfo& arch) {
    if (l.kind == IpLatKind::Bottom || l.kind == IpLatKind::DefaultWord ||
        l.kind == IpLatKind::Top)
        return ipWordInt(arch);
    if (l.kind == IpLatKind::PtrConflict || l.kind == IpLatKind::PtrGeneric)
        return ipWordPtr(arch);
    return l.name;
}

}  // namespace

// Bounded fixed-point inter-procedural type propagation over the direct call
// graph. Uses the monotone IpLat lattice above so every (fn, slot) pair moves
// strictly upward and terminates cleanly even on recursive/mutually-recursive
// cycles. Existing entries in callReturns/callParams act as initial seeds.
void propagateInterproceduralTypes(
    const std::vector<Function>& functions,
    std::unordered_map<Addr, std::string>& callReturns,
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>& callParams,
    const ArchInfo& arch,
    int maxIterations,
    const RustFingerprint* rustFp) {
    if (functions.empty()) return;
    const int iterCap = std::clamp(maxIterations, 1, 32);

    std::unordered_map<Addr, IpLat> retState;
    std::unordered_map<Addr, std::unordered_map<uint32_t, IpLat>> paramState;

    const auto joinRet = [&](Addr fnAddr, const std::string& tyName) -> bool {
        if (tyName.empty()) return false;
        const IpLat incoming = ipFromName(tyName, arch);
        IpLat& cur = retState[fnAddr];
        const IpLat next = ipJoin(cur, incoming, arch);
        if (next == cur) return false;
        cur = next;
        return true;
    };
    const auto joinParam = [&](Addr fnAddr, uint32_t reg, const std::string& tyName) -> bool {
        if (tyName.empty()) return false;
        const IpLat incoming = ipFromName(tyName, arch);
        IpLat& cur = paramState[fnAddr][reg];
        const IpLat next = ipJoin(cur, incoming, arch);
        if (next == cur) return false;
        cur = next;
        return true;
    };

    for (const auto& [addr, ty] : callReturns)
        joinRet(addr, ty);
    for (const auto& [addr, pmap] : callParams) {
        for (const auto& [reg, ty] : pmap)
            joinParam(addr, reg, ty);
    }

    const int maxArgs = std::min(8, static_cast<int>(arch.conv.intArgRegs.size()));
    for (int iter = 0; iter < iterCap; ++iter) {
        bool changed = false;

        // Materialize current lattice view for inferRegTypes.
        for (const auto& [addr, lat] : retState) {
            if (lat.kind != IpLatKind::Bottom)
                callReturns[addr] = ipToName(lat, arch);
        }
        for (const auto& [addr, pmap] : paramState) {
            auto& outMap = callParams[addr];
            for (const auto& [reg, lat] : pmap) {
                if (lat.kind != IpLatKind::Bottom)
                    outMap[reg] = ipToName(lat, arch);
            }
        }

        for (const auto& fn : functions) {
            const auto regTypes =
                inferRegTypes(fn, &callReturns, &callParams, nullptr, arch, rustFp);

            // Callee -> Caller: own inferred parameter types.
            for (int i = 0; i < maxArgs; ++i) {
                const uint32_t r = arch.conv.intArgRegAt(i);
                const auto it = regTypes.find(r);
                if (it != regTypes.end())
                    changed |= joinParam(fn.address, r, it->second);
            }

            // Track registers assigned inside fn so we only forward live-in
            // parameter lattice states when the register is not redefined.
            std::unordered_set<uint32_t> assignedInFn;
            std::unordered_map<uint32_t, UseInfo> directUses;
            for (const auto& block : fn.blocks) {
                for (const auto& stmt : block.stmts) {
                    scanStmtUses(stmt, directUses, arch);
                    if (stmt.kind == StmtKind::Assign && stmt.dst != arch.conv.zeroReg)
                        assignedInFn.insert(stmt.dst);
                }
            }
            const auto paramLatIfLiveIn = [&](uint32_t r) -> const IpLat* {
                if (assignedInFn.count(r)) return nullptr;
                const auto fit = paramState.find(fn.address);
                if (fit == paramState.end()) return nullptr;
                const auto pit = fit->second.find(r);
                if (pit == fit->second.end() || pit->second.kind == IpLatKind::Bottom)
                    return nullptr;
                return &pit->second;
            };
            // Direct single-width address-use evidence on a register passed to
            // a callee breaks the caller<->callee deadlock when a caller both
            // dereferences `p` and forwards `p` to an untyped helper.
            const auto directPtrTypeOf = [&](uint32_t r) -> std::string {
                const auto uit = directUses.find(r);
                if (uit == directUses.end() || !uit->second.addrExact) return {};
                if (uit->second.signedUse || uit->second.idxReads > 0) return {};
                const unsigned m = uit->second.addrWidthMask;
                if (m == (1u << 1)) return "uint8_t *";
                if (m == (1u << 2)) return "uint16_t *";
                if (m == (1u << 4)) return "int32_t *";
                if (m == (1u << 8) && arch.addrBits >= 64) return "int64_t *";
                return {};
            };
            const auto propagateArgToCallee = [&](Addr calleeAddr, int argIdx, uint32_t src) {
                const uint32_t calleeReg = arch.conv.intArgRegAt(argIdx);
                const auto it = regTypes.find(src);
                if (it != regTypes.end())
                    changed |= joinParam(calleeAddr, calleeReg, it->second);
                const std::string directPtr = directPtrTypeOf(src);
                if (!directPtr.empty())
                    changed |= joinParam(calleeAddr, calleeReg, directPtr);
                if (const IpLat* p = paramLatIfLiveIn(src)) {
                    changed |= joinParam(calleeAddr, calleeReg, ipToName(*p, arch));
                    // Keep PtrConflict sticky when a live-in param passes
                    // straight into a conflicting callee param slot.
                    const auto cfit = paramState.find(calleeAddr);
                    if (cfit != paramState.end()) {
                        const auto cpit = cfit->second.find(calleeReg);
                        if (cpit != cfit->second.end() &&
                            cpit->second.kind == IpLatKind::PtrConflict) {
                            IpLat& cur = paramState[fn.address][src];
                            const IpLat next = ipJoin(cur, cpit->second, arch);
                            if (next != cur) {
                                cur = next;
                                changed = true;
                            }
                        }
                    }
                }
            };

            // Callee -> Caller: return type from non-trap Return blocks and
            // TailCall forwarding.
            for (const auto& block : fn.blocks) {
                if (block.term.kind == TermKind::Return && !block.term.trap) {
                    std::string rty;
                    if (block.term.retVal) {
                        if (block.term.retVal->kind == Expr::Kind::Reg) {
                            const uint32_t r = block.term.retVal->reg;
                            const auto it = regTypes.find(r);
                            if (it != regTypes.end()) rty = it->second;
                            if (const IpLat* p = paramLatIfLiveIn(r))
                                changed |= joinRet(fn.address, ipToName(*p, arch));
                        } else if (block.term.retVal->kind != Expr::Kind::Imm) {
                            const auto it = regTypes.find(arch.conv.retReg);
                            if (it != regTypes.end()) rty = it->second;
                        }
                    } else {
                        const auto it = regTypes.find(arch.conv.retReg);
                        if (it != regTypes.end()) rty = it->second;
                    }
                    changed |= joinRet(fn.address, rty);
                } else if (block.term.kind == TermKind::TailCall &&
                           block.term.target != 0) {
                    const auto rit = retState.find(block.term.target);
                    if (rit != retState.end() && rit->second.kind != IpLatKind::Bottom)
                        changed |= joinRet(fn.address, ipToName(rit->second, arch));
                }

                // Caller -> Callee: explicit direct Call argument types.
                for (const auto& stmt : block.stmts) {
                    if (stmt.kind != StmtKind::Call || !stmt.callee ||
                        stmt.callee->kind != Expr::Kind::Imm)
                        continue;
                    const Addr calleeAddr = static_cast<Addr>(stmt.callee->imm);
                    const int n = std::min(static_cast<int>(stmt.args.size()), maxArgs);
                    for (int i = 0; i < n; ++i) {
                        if (!stmt.args[i] || stmt.args[i]->kind != Expr::Kind::Reg)
                            continue;
                        propagateArgToCallee(calleeAddr, i, stmt.args[i]->reg);
                    }
                }

                // Caller -> Callee: TailCall argument types.
                if (block.term.kind == TermKind::TailCall && block.term.target != 0) {
                    const Addr calleeAddr = block.term.target;
                    if (!block.term.tailArgs.empty()) {
                        const int n = std::min(static_cast<int>(block.term.tailArgs.size()), maxArgs);
                        for (int i = 0; i < n; ++i) {
                            const auto& arg = block.term.tailArgs[i];
                            if (!arg || arg->kind != Expr::Kind::Reg) continue;
                            propagateArgToCallee(calleeAddr, i, arg->reg);
                        }
                    } else if (block.term.argCount > 0) {
                        const int n = std::min(block.term.argCount, maxArgs);
                        for (int i = 0; i < n; ++i) {
                            propagateArgToCallee(calleeAddr, i, arch.conv.intArgRegAt(i));
                        }
                    }
                }
            }
        }

        if (!changed) break;
    }

    // Final materialization so caller observes converged state.
    for (const auto& [addr, lat] : retState) {
        if (lat.kind != IpLatKind::Bottom)
            callReturns[addr] = ipToName(lat, arch);
    }
    for (const auto& [addr, pmap] : paramState) {
        auto& outMap = callParams[addr];
        for (const auto& [reg, lat] : pmap) {
            if (lat.kind != IpLatKind::Bottom)
                outMap[reg] = ipToName(lat, arch);
        }
    }
}

}  // namespace dc
