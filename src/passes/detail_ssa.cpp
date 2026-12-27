#include "passes_internal.hpp"

namespace dc {
namespace detail {


// Expression size in AST nodes; used to decide whether inlining a
// multi-use definition is cheaper than keeping its temporary.
int exprCost(const ExprPtr& e, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return 1;
    switch (e->kind) {
        case Expr::Kind::Bin:
            return 1 + exprCost(e->lhs, depth + 1) + exprCost(e->rhs, depth + 1);
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return 1 + exprCost(e->lhs, depth + 1);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return 1 + exprCost(e->lhs, depth + 1) + exprCost(e->rhs, depth + 1) +
                   exprCost(e->selElse, depth + 1);
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            return 1 + exprCost(e->lhs, depth + 1) + exprCost(e->rhs, depth + 1);
        case Expr::Kind::Intrinsic: {
            int c = 1;
            for (const auto& arg : e->args) c += exprCost(arg, depth + 1);
            return c;
        }
        default:
            return 1;
    }
}

// Children in expression-evaluation order. Shared by the shallow exact
// recursion and the deep fallback scanner below; every IR-v2 node kind must
// be represented so a register leaf cannot become invisible to SSA use
// counting merely because it sits under an Extract/ZeroExt/Concat/Intrinsic.
static void appendExprChildren(const ExprPtr& e, std::vector<ExprPtr>& out) {
    if (!e) return;
    switch (e->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            out.push_back(e->lhs);
            out.push_back(e->rhs);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            out.push_back(e->lhs);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            out.push_back(e->lhs);
            out.push_back(e->rhs);
            out.push_back(e->selElse);
            break;
        case Expr::Kind::Intrinsic:
            for (const auto& arg : e->args) out.push_back(arg);
            break;
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            break;
    }
}

// Count how many times each SSA version is read, keyed by version id.
// stmtIdx follows the SsaForm convention: block.stmts.size() for terminator
// reads. Runs before simplification mutating the function.
//
// Shallow expressions retain the historic exact occurrence count. Very deep
// expressions fall back to an iterative unique-register scan: that still
// guarantees the crucial liveness invariant (every read is counted at least
// once) without recursing thousands of frames into vector Concat chains or
// blowing up exponentially on shared DAG nodes. The fallback may undercount
// duplicate occurrences in one huge expression; use counts are an inlining
// cost heuristic, but zero-vs-nonzero is a correctness constraint.
void countVersionUses(const ExprPtr& e, int block, int stmtIdx, const SsaForm& ssa,
                      std::unordered_map<uint32_t, int>& counts,
                      std::unordered_set<uint32_t>* unresolved,
                      std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads,
                      int depth, const ArchInfo& arch) {
    if (!e) return;

    const auto resolveRead = [&](uint32_t reg) {
        if (reg == arch.conv.zeroReg) return;
        auto it = ssa.readVersion.find(std::make_tuple(block, stmtIdx, reg));
        if (it == ssa.readVersion.end()) {
            if (unresolved) unresolved->insert(reg);
            return;
        }
        const SsaVersion& v = ssa.version(it->second);
        // A call/syscall clobber version is not a real def in register-IR
        // semantics (locals survive calls in the emitted code), so the read
        // is reported separately for reaching-def resolution.
        if (!v.isPhi && v.stmt >= 0 && !v.value) {
            if (clobberReads)
                clobberReads->emplace_back(reg, block, it->second);
        } else {
            ++counts[it->second];
        }
    };

    if (depth > 16) {
        std::vector<ExprPtr> work;
        std::unordered_set<const Expr*> seenNodes;
        std::unordered_set<uint32_t> seenRegs;
        work.push_back(e);
        while (!work.empty()) {
            ExprPtr cur = work.back();
            work.pop_back();
            if (!cur || !seenNodes.insert(cur.get()).second) continue;
            if (cur->kind == Expr::Kind::Reg) {
                if (seenRegs.insert(cur->reg).second) resolveRead(cur->reg);
                continue;
            }
            appendExprChildren(cur, work);
        }
        return;
    }

    if (e->kind == Expr::Kind::Reg) {
        resolveRead(e->reg);
        return;
    }
    std::vector<ExprPtr> children;
    appendExprChildren(e, children);
    for (const ExprPtr& child : children) {
        countVersionUses(child, block, stmtIdx, ssa, counts, unresolved,
                         clobberReads, depth + 1, arch);
    }
}

void countStmtUses(const Stmt& stmt, int block, int stmtIdx, const SsaForm& ssa,
                   std::unordered_map<uint32_t, int>& counts,
                   std::unordered_set<uint32_t>* unresolved,
                   std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads, const ArchInfo& arch) {
    // Implicit ABI reads have no expression slot: a Syscall consumes
    // a0..a7, and a Call reads every argument slot its args vector does not
    // cover (including null entries). They resolve through readVersion like
    // expression reads so use counts match what the machine observes.
    const auto bumpImplicit = [&](uint32_t reg) {
        if (reg == arch.conv.zeroReg) return;
        auto it = ssa.readVersion.find(std::make_tuple(block, stmtIdx, reg));
        if (it == ssa.readVersion.end()) {
            if (unresolved) unresolved->insert(reg);
            return;
        }
        const SsaVersion& v = ssa.version(it->second);
        if (!v.isPhi && v.stmt >= 0 && !v.value) {
            if (clobberReads) clobberReads->emplace_back(reg, block, it->second);
        } else {
            ++counts[it->second];
        }
    };
    switch (stmt.kind) {
        case StmtKind::Assign:
            countVersionUses(stmt.value, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            break;
        case StmtKind::Store:
            countVersionUses(stmt.addr, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            countVersionUses(stmt.value, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            countVersionUses(stmt.mask, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            break;
        case StmtKind::Call: {
            countVersionUses(stmt.cond, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            countVersionUses(stmt.callee, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            for (const auto& arg : stmt.args)
                countVersionUses(arg, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                                : static_cast<int>(stmt.args.size());
            const size_t covered = std::min<size_t>(stmt.args.size(),
                                                    static_cast<size_t>(std::max(count, 0)));
            for (size_t j = 0; j < covered; ++j)
                if (!stmt.args[j]) bumpImplicit(arch.conv.intArgRegAt(static_cast<int>(j)));
            for (int j = static_cast<int>(covered); j < count; ++j)
                bumpImplicit(arch.conv.intArgRegAt(j));
            const int fcount = stmt.fpArgCount >= 0
                ? std::min(stmt.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                bumpImplicit(arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
            break;
        }
        case StmtKind::Syscall: {
            std::unordered_set<uint32_t> sysReads;
            collectSyscallReads(stmt.syscallNum, sysReads, arch,
                                stmt.syscallArgCount);
            for (uint32_t r : sysReads) bumpImplicit(r);
            break;
        }
    }
}

// SSA-driven replacement for the block-local substitution environment. A
// register read inlines to its reaching definition's value only when that
// definition is a same-block statement (the former env's scope), the resolved
// value is pure and not self-referential, and none of the value's register
// reads were redefined between the definition and this use (the former
// invalidateDependents semantics, expressed via the per-block def index).
// When useCounts is provided, a non-trivial value (exprCost >= 3) read more
// than once keeps its temporary instead of being duplicated at every use.
namespace {

struct SubstKey {
    const Expr* expr = nullptr;
    int stmtIdx = 0;
    bool operator==(const SubstKey& o) const {
        return expr == o.expr && stmtIdx == o.stmtIdx;
    }
};

struct SubstKeyHash {
    size_t operator()(const SubstKey& k) const {
        size_t h = std::hash<const void*>{}(k.expr);
        h ^= std::hash<int>{}(k.stmtIdx) + 0x9e3779b9u + (h << 6) + (h >> 2);
        return h;
    }
};

ExprPtr substituteSsaImpl(const ExprPtr& expr, int block, int stmtIdx,
                          const SsaForm& ssa,
                          const std::unordered_map<uint32_t, int>* useCounts,
                          const std::vector<char>* memBarriers,
                          int depth, int& budget,
                          std::unordered_map<SubstKey, ExprPtr, SubstKeyHash>& memo,
                          const ArchInfo& arch) {
    if (!expr || depth > 16 || budget <= 0) return expr;
    const SubstKey key{expr.get(), stmtIdx};
    if (auto mit = memo.find(key); mit != memo.end()) return mit->second;
    --budget;
    ExprPtr result = expr;
    switch (expr->kind) {
        case Expr::Kind::Reg: {
            const uint32_t r = expr->reg;
            if (r == arch.conv.zeroReg) break;
            auto it = ssa.readVersion.find(std::make_tuple(block, stmtIdx, r));
            if (it == ssa.readVersion.end()) break;
            const SsaVersion& v = ssa.version(it->second);
            if (v.block != block || v.stmt < 0 || v.isPhi || v.stmt >= stmtIdx || !v.value)
                break;
            // Early guard for impure defs: substitution cannot make a load pure,
            // so reject multi-use or barrier-crossed impure defs before recursing.
            if (!isPure(v.value)) {
                if (!useCounts || !memBarriers) break;
                const auto uit = useCounts->find(it->second);
                if (uit == useCounts->end() || uit->second != 1) break;
                const int lim = std::min<int>(stmtIdx,
                                              static_cast<int>(memBarriers->size()));
                bool blocked = false;
                for (int k = v.stmt + 1; k < lim; ++k) {
                    if ((*memBarriers)[static_cast<size_t>(k)]) {
                        blocked = true;
                        break;
                    }
                }
                if (blocked) break;
            }
            const ExprPtr sub = substituteSsaImpl(v.value, block, v.stmt, ssa,
                                                  useCounts, memBarriers,
                                                  depth + 1, budget, memo, arch);
            if (!withinInlineExprBudget(sub)) break;
            if (exprReadsReg(sub, r)) break;
            if (!isPure(sub)) {
                if (!useCounts || !memBarriers) break;
                const auto uit = useCounts->find(it->second);
                if (uit == useCounts->end() || uit->second != 1) break;
                const int lim = std::min<int>(stmtIdx,
                                              static_cast<int>(memBarriers->size()));
                bool blocked = false;
                for (int k = v.stmt + 1; k < lim; ++k) {
                    if ((*memBarriers)[static_cast<size_t>(k)]) {
                        blocked = true;
                        break;
                    }
                }
                if (blocked) break;
            } else if (useCounts && exprCost(sub) >= 3) {
                const auto uit = useCounts->find(it->second);
                if (uit != useCounts->end() && uit->second > 1) break;
            }
            // Invalidation: if any register the resolved value reads was
            // redefined between the definition and this use, the value is stale.
            std::unordered_set<uint32_t> reads;
            collectReads(sub, reads);
            bool stale = false;
            for (uint32_t q : reads) {
                auto dit = ssa.defStmts.find(std::make_pair(block, q));
                if (dit != ssa.defStmts.end()) {
                    const auto& ds = dit->second;
                    auto ub = std::upper_bound(ds.begin(), ds.end(), v.stmt);
                    if (ub != ds.end() && *ub < stmtIdx) {
                        stale = true;
                        break;
                    }
                }
            }
            if (!stale) result = sub;
            break;
        }
        case Expr::Kind::Bin: {
            ExprPtr out = Expr::makeBin(
                expr->binOp,
                substituteSsaImpl(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch),
                substituteSsaImpl(expr->rhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch));
            result = withinInlineExprBudget(out) ? out : expr;
            break;
        }
        case Expr::Kind::Un: {
            ExprPtr out = remakeUn(
                expr,
                substituteSsaImpl(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch));
            result = withinInlineExprBudget(out) ? out : expr;
            break;
        }
        case Expr::Kind::Load: {
            ExprPtr out = Expr::makeLoad(
                substituteSsaImpl(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch),
                expr->width, expr->signExt, expr->fpSize);
            result = withinInlineExprBudget(out) ? out : expr;
            break;
        }
        case Expr::Kind::Select: {
            ExprPtr out = Expr::makeSelect(
                substituteSsaImpl(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch),
                substituteSsaImpl(expr->rhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch),
                substituteSsaImpl(expr->selElse, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch));
            result = withinInlineExprBudget(out) ? out : expr;
            break;
        }
        case Expr::Kind::Fma: {
            ExprPtr out = Expr::makeFma(
                expr->fmaOp, expr->width,
                substituteSsaImpl(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch),
                substituteSsaImpl(expr->rhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch),
                substituteSsaImpl(expr->selElse, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1, budget, memo, arch));
            result = withinInlineExprBudget(out) ? out : expr;
            break;
        }
        default:
            break;
    }
    memo.emplace(key, result);
    return result;
}

}  // namespace

ExprPtr substituteSsa(const ExprPtr& expr, int block, int stmtIdx, const SsaForm& ssa,
                      const std::unordered_map<uint32_t, int>* useCounts,
                      const std::vector<char>* memBarriers,
                      int depth, const ArchInfo& arch) {
    if (!expr || depth > 16) return expr;
    int budget = 4096;
    std::unordered_map<SubstKey, ExprPtr, SubstKeyHash> memo;
    return substituteSsaImpl(expr, block, stmtIdx, ssa, useCounts, memBarriers,
                             depth, budget, memo, arch);
}

// ---------------------------------------------------------------------------
// Store-to-load forwarding facts
// ---------------------------------------------------------------------------

// Decompose an address expression into a root expression plus a constant byte
// offset: `p + 4`, `4 + p`, and `p - 4` all yield (p, +/-4). Anything not
// shaped like base +/- const keeps the whole expression as the root with
// offset 0, which degrades to exact-expression matching.
std::pair<ExprPtr, int64_t> addrBaseOffset(const ExprPtr& e, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return {e, 0};
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Add || e->binOp == BinOp::Sub)) {
        if (e->rhs->kind == Expr::Kind::Imm) {
            auto [root, off] = addrBaseOffset(e->lhs, depth + 1);
            const int64_t d = e->rhs->imm;
            return {root, off + (e->binOp == BinOp::Add ? d : -d)};
        }
        if (e->binOp == BinOp::Add && e->lhs->kind == Expr::Kind::Imm) {
            auto [root, off] = addrBaseOffset(e->rhs, depth + 1);
            return {root, off + e->lhs->imm};
        }
    }
    return {e, 0};
}

// A fact records that the bytes at [offset, offset + width) of `addr` hold
// the low `width` bytes of `value`. `addr` is the offset-stripped root, so
// facts cover constant-offset accesses into the same base.

void factReads(const MemFact& f, std::unordered_set<uint32_t>& out, const ArchInfo& /*arch*/) {
    collectReads(f.addr, out);
    collectReads(f.value, out);
}

bool sameFact(const MemFact& a, const MemFact& b, const ArchInfo& /*arch*/) {
    return a.width == b.width && a.offset == b.offset &&
           sameExpr(a.addr, b.addr) && sameExpr(a.value, b.value);
}

bool sameFacts(const std::vector<MemFact>& a, const std::vector<MemFact>& b, const ArchInfo& arch) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (!sameFact(a[i], b[i], arch)) return false;
    return true;
}

// Extract `width` bytes starting `byteOff` bytes into a stored value,
// extended per the load's signedness. The stored value's low bytes are the
// bytes written to memory in little-endian order.
ExprPtr extractStoredBytes(const ExprPtr& stored, int64_t byteOff, uint32_t width,
                           bool signExt, const ArchInfo& /*arch*/) {
    ExprPtr x = stored;
    if (byteOff != 0)
        x = Expr::makeBin(BinOp::Shr, x, Expr::makeImm(byteOff * 8));
    if (width >= 4) return x;
    const int shift = 32 - static_cast<int>(width) * 8;
    if (signExt) {
        return Expr::makeBin(BinOp::Sar,
                             Expr::makeBin(BinOp::Shl, x, Expr::makeImm(shift)),
                             Expr::makeImm(shift));
    }
    return Expr::makeBin(BinOp::And, x,
                         Expr::makeImm(width == 1 ? 0xff : 0xffff));
}

// Try to cover a load's byte range [loff, loff + lw) by concatenating
// adjacent facts at the same root. Facts at one root are pairwise disjoint,
// so the range is tiled greedily: each fact contributes the bytes of its
// value overlapping the load, shifted into position and OR-ed together.
// Returns nullptr when any byte in the range is not fact-covered.
ExprPtr concatFactsForLoad(const ExprPtr& root, int64_t loff, uint32_t lw,
                           const std::vector<MemFact>& facts, const ArchInfo& /*arch*/) {
    if (lw < 2 || lw > 4) return nullptr;
    const int64_t hi = loff + lw;
    ExprPtr result;
    int64_t pos = loff;
    for (int guard = 0; pos < hi && guard < 8; ++guard) {
        const MemFact* f = nullptr;
        for (const auto& cand : facts) {
            if (sameExpr(cand.addr, root) && pos >= cand.offset &&
                pos < cand.offset + cand.width) {
                f = &cand;
                break;
            }
        }
        if (!f) return nullptr;
        const int64_t e = std::min<int64_t>(hi, f->offset + f->width);
        const int64_t idx = pos - f->offset;  // byte index into f->value
        const uint32_t seg = static_cast<uint32_t>(e - pos);
        ExprPtr part = f->value;
        if (idx != 0)
            part = Expr::makeBin(BinOp::Shr, part, Expr::makeImm(idx * 8));
        if (seg < 4)
            part = Expr::makeBin(BinOp::And, part,
                                 Expr::makeImm(seg == 1 ? 0xff :
                                               seg == 2 ? 0xffff : 0xffffff));
        const int64_t shift = 8 * (pos - loff);
        if (shift != 0)
            part = Expr::makeBin(BinOp::Shl, part, Expr::makeImm(shift));
        result = result ? Expr::makeBin(BinOp::Or, result, part) : part;
        pos = e;
    }
    return pos == hi ? result : nullptr;
}

// Sign- or zero-extend a raw `width`-byte value per the load's signedness.
ExprPtr extendLoadedValue(ExprPtr v, uint32_t width, bool signExt, const ArchInfo& /*arch*/) {
    if (width >= 4 || !signExt) return v;
    const int shift = 32 - static_cast<int>(width) * 8;
    return Expr::makeBin(BinOp::Sar,
                         Expr::makeBin(BinOp::Shl, v, Expr::makeImm(shift)),
                         Expr::makeImm(shift));
}

// Replace Load nodes whose byte range is covered by fact(s) with the
// corresponding bytes of the stored value(s).
ExprPtr forwardLoadsWithFacts(const ExprPtr& e, const std::vector<MemFact>& facts,
                              int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 32) return e;
    if (e->kind == Expr::Kind::Load) {
        // FP loads never forward: the fact value is an integer expression
        // and int/FP bit patterns are not interchangeable (see
        // applyStoreFact). The address expression still forwards below.
        if (!e->fpSize) {
            ExprPtr forwarded;
            auto [lroot, loff] = addrBaseOffset(e->lhs);
            for (auto it = facts.rbegin(); it != facts.rend(); ++it) {
                if (!sameExpr(it->addr, lroot)) continue;
                const int64_t rel = loff - it->offset;
                if (rel >= 0 && rel + e->width <= it->width) {
                    forwarded = extractStoredBytes(it->value, rel, e->width, e->signExt);
                    break;
                }
            }
            if (!forwarded) {
                if (ExprPtr combined = concatFactsForLoad(lroot, loff, e->width, facts))
                    forwarded = extendLoadedValue(combined, e->width, e->signExt);
            }
            // Forwarding is optional, so reject a fact that would breach the
            // inline depth/node budget. Without this, store -> load ->
            // wrapper -> store chains can amplify depth linearly or expanded
            // DAG size exponentially one step per round.
            if (forwarded && withinInlineExprBudget(forwarded))
                return forwarded;
        }
    }
    const auto bounded = [](const ExprPtr& out, const ExprPtr& fallback) {
        return withinInlineExprBudget(out) ? out : fallback;
    };
    switch (e->kind) {
        case Expr::Kind::Bin:
            return bounded(Expr::makeBin(e->binOp, forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                                         forwardLoadsWithFacts(e->rhs, facts, depth + 1)), e);
        case Expr::Kind::Un:
            return bounded(remakeUn(e, forwardLoadsWithFacts(e->lhs, facts, depth + 1)), e);
        case Expr::Kind::Load:
            return bounded(Expr::makeLoad(forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                                          e->width, e->signExt, e->fpSize), e);
        case Expr::Kind::Select:
            return bounded(Expr::makeSelect(
                forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                forwardLoadsWithFacts(e->rhs, facts, depth + 1),
                forwardLoadsWithFacts(e->selElse, facts, depth + 1)), e);
        case Expr::Kind::Fma:
            return bounded(Expr::makeFma(e->fmaOp, e->width,
                forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                forwardLoadsWithFacts(e->rhs, facts, depth + 1),
                forwardLoadsWithFacts(e->selElse, facts, depth + 1)), e);
        default:
            return e;
    }
}

void killFactReads(std::vector<MemFact>& facts, uint32_t dst, const ArchInfo& arch) {
    if (dst == arch.conv.zeroReg) return;
    facts.erase(std::remove_if(facts.begin(), facts.end(), [&](const MemFact& f) {
                    std::unordered_set<uint32_t> reads;
                    factReads(f, reads, arch);
                    return reads.count(dst) != 0;
                }),
                facts.end());
}

// Two facts/stores are provably disjoint only when both roots are absolute
// Imm addresses whose byte ranges do not overlap; every other root pairing
// may alias at runtime, so the older fact must be killed.
bool storeFactDisjoint(const MemFact& f, const ExprPtr& root, int64_t off,
                       int64_t width, const ArchInfo& /*arch*/) {
    if (f.addr->kind != Expr::Kind::Imm || root->kind != Expr::Kind::Imm)
        return false;
    const int64_t fs = f.addr->imm + f.offset;
    const int64_t fe = fs + static_cast<int64_t>(f.width);
    const int64_t ss = root->imm + off;
    const int64_t se = ss + width;
    return se <= fs || fe <= ss;
}

// Record a store's effect on the fact set. An overlapping store splits any
// affected fact into its surviving prefix/suffix byte ranges (the fact's
// value bytes are little-endian, so the suffix is just the value shifted
// right); then a new fact is added when the stored value is pure. Stores
// through a different address expression may alias, so non-constant roots
// kill every fact they cannot prove disjoint from.
void applyStoreFact(std::vector<MemFact>& facts, const ExprPtr& addr, const ExprPtr& value,
                    uint32_t width, uint32_t fpSize, bool recordFact, const ArchInfo& arch) {
    auto [root, off] = addrBaseOffset(addr);
    const int64_t no = off, nw = width;
    std::vector<MemFact> kept;
    kept.reserve(facts.size() + 1);
    for (const MemFact& f : facts) {
        const int64_t fo = f.offset, fw = f.width;
        if (!sameExpr(f.addr, root)) {
            if (storeFactDisjoint(f, root, no, nw, arch)) kept.push_back(f);
            continue;
        }
        if (no >= fo + fw || no + nw <= fo) {
            kept.push_back(f);
            continue;
        }
        if (fo < no) {
            MemFact l = f;
            l.width = static_cast<uint32_t>(no - fo);
            kept.push_back(l);
        }
        if (no + nw < fo + fw) {
            MemFact r = f;
            const int64_t cut = (no + nw) - fo;
            r.offset = no + nw;
            r.width = static_cast<uint32_t>(fo + fw - (no + nw));
            r.value = Expr::makeBin(BinOp::Shr, f.value, Expr::makeImm(cut * 8));
            kept.push_back(r);
        }
    }
    facts = std::move(kept);
    // FP stores still kill/split overlapping facts above, but never create
    // one: forwarding is integer-byte-oriented, and an fsw->flw "value
    // copy" is unsound for .d-held values (fsw stores the low 32 bits,
    // flw NaN-boxes them — not the same double). Atomic RMWs likewise never
    // record a fact: the written value is not the stored operand (and for
    // sc.w the write is conditional), so forwarding from it would be wrong.
    if (recordFact && fpSize == 0 && width >= 1 && width <= 4 && isPure(value))
        facts.push_back({root, off, value, width});
}

// Transfer function shared by the analysis and the rewrite: statements that
// define a register kill facts reading it; calls/syscalls kill all facts.
void transferStoreFacts(const BasicBlock& block, std::vector<MemFact>& facts, const ArchInfo& arch) {
    for (const auto& stmt : block.stmts) {
        switch (stmt.kind) {
            case StmtKind::Assign:
                killFactReads(facts, stmt.dst, arch);
                break;
            case StmtKind::Store:
                if (stmt.mask) {
                    // Masked store: which bytes are written is
                    // data-dependent, so no fact survives — a later load
                    // may observe either the old or the new lane value.
                    facts.clear();
                } else {
                    applyStoreFact(facts, stmt.addr, stmt.value, stmt.width,
                                   stmt.fpSize, !stmt.atomic, arch);
                }
                break;
            case StmtKind::Call:
            case StmtKind::Syscall:
                facts.clear();
                break;
        }
    }
}

// Meet over predecessor exits: a fact survives only when every predecessor
// agrees on the same (address, value, width).
std::vector<MemFact> meetFacts(const std::vector<const std::vector<MemFact>*>& sets, const ArchInfo& arch) {
    if (sets.empty()) return {};
    std::vector<MemFact> out = *sets[0];
    for (size_t i = 1; i < sets.size() && !out.empty(); ++i) {
        std::vector<MemFact> next;
        for (const auto& f : out) {
            for (const auto& g : *sets[i]) {
                if (sameFact(f, g, arch)) {
                    next.push_back(f);
                    break;
                }
            }
        }
        out = std::move(next);
    }
    return out;
}

// Cross-block store-to-load forwarding (M4/M7): a must-analysis over the CFG.
// A fact is available at a block entry only when every predecessor exit
// agrees on it, so a forwarded load never uses a value another path may not
// have written. Facts are killed by calls/syscalls and by redefinition of any
// register they read, exactly as in the intra-block pass. The entry block
// starts with no facts: memory state at function entry is unknown.
void forwardStoresAcrossBlocks(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;
    std::vector<std::vector<int>> preds(n);
    for (const auto& b : fn.blocks) {
        for (int s : b.succ) {
            if (s >= 0 && s < n) preds[s].push_back(b.id);
        }
    }

    std::vector<std::vector<MemFact>> inFacts(n), outFacts(n);
    bool changed = true;
    int iter = 0;
    for (; iter < 256 && changed; ++iter) {
        changed = false;
        for (int b = 0; b < n; ++b) {
            std::vector<const std::vector<MemFact>*> sets;
            for (int p : preds[b]) sets.push_back(&outFacts[p]);
            std::vector<MemFact> in = b == fn.entry ? std::vector<MemFact>{} : meetFacts(sets, arch);
            std::vector<MemFact> out = in;
            transferStoreFacts(fn.blocks[b], out, arch);
            if (!sameFacts(in, inFacts[b], arch) || !sameFacts(out, outFacts[b], arch)) {
                inFacts[b] = std::move(in);
                outFacts[b] = std::move(out);
                changed = true;
            }
        }
    }
    // A non-converged fixpoint leaves in/out facts that are not valid
    // must-analysis results — forwarding with them could substitute a
    // stored value a path never wrote. Skip the rewrite entirely.
    if (changed) return;

    for (int b = 0; b < n; ++b) {
        std::vector<MemFact> facts = inFacts[b];
        auto& block = fn.blocks[b];
        for (auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    stmt.value = forwardLoadsWithFacts(stmt.value, facts);
                    killFactReads(facts, stmt.dst, arch);
                    break;
                case StmtKind::Store:
                    stmt.addr = forwardLoadsWithFacts(stmt.addr, facts);
                    stmt.value = forwardLoadsWithFacts(stmt.value, facts);
                    stmt.mask = forwardLoadsWithFacts(stmt.mask, facts);
                    if (stmt.mask) {
                        facts.clear();
                    } else {
                        applyStoreFact(facts, stmt.addr, stmt.value, stmt.width,
                                       stmt.fpSize, !stmt.atomic, arch);
                    }
                    break;
                case StmtKind::Call:
                    stmt.cond = forwardLoadsWithFacts(stmt.cond, facts);
                    stmt.callee = forwardLoadsWithFacts(stmt.callee, facts);
                    for (auto& arg : stmt.args) arg = forwardLoadsWithFacts(arg, facts);
                    facts.clear();
                    break;
                case StmtKind::Syscall:
                    facts.clear();
                    break;
            }
        }
        block.term.cond = forwardLoadsWithFacts(block.term.cond, facts);
        block.term.targetExpr = forwardLoadsWithFacts(block.term.targetExpr, facts);
        block.term.switchIndex = forwardLoadsWithFacts(block.term.switchIndex, facts);
        block.term.retVal = forwardLoadsWithFacts(block.term.retVal, facts);
        for (auto& a : block.term.tailArgs)
            a = forwardLoadsWithFacts(a, facts);
    }
}



// ---------------------------------------------------------------------------
// Variadic (`...`) detection
// ---------------------------------------------------------------------------

// `base`, `base + k`, `base - k` address shapes yield the constant offset.
bool frameBaseOffset(const ExprPtr& addr, uint32_t base, int64_t& off, const ArchInfo& /*arch*/) {
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Reg) {
        if (addr->reg != base) return false;
        off = 0;
        return true;
    }
    if (addr->kind != Expr::Kind::Bin) return false;
    const auto isBase = [&](const ExprPtr& e) {
        return e && e->kind == Expr::Kind::Reg && e->reg == base;
    };
    const auto isImm = [&](const ExprPtr& e, int64_t& v) {
        if (!e || e->kind != Expr::Kind::Imm) return false;
        v = e->imm;
        return true;
    };
    int64_t k;
    if (addr->binOp == BinOp::Add) {
        if (isBase(addr->lhs) && isImm(addr->rhs, k)) { off = k; return true; }
        if (isBase(addr->rhs) && isImm(addr->lhs, k)) { off = k; return true; }
    } else if (addr->binOp == BinOp::Sub && isBase(addr->lhs) &&
               isImm(addr->rhs, k)) {
        off = -k;
        return true;
    }
    return false;
}

// One argument-register spill into the register save area.

// True when `saves` holds >= 4 distinct argument registers at consecutive
// 4-byte offsets — the shape of the ABI register save area a variadic
// prologue writes (`sw a0..a7, 0..28(base)`, arch).
bool hasArgSaveRun(const std::vector<ArgSave>& saves, const ArchInfo& /*arch*/) {
    std::map<int, int64_t> byReg;
    std::unordered_set<int> conflict;
    for (const ArgSave& s : saves) {
        auto it = byReg.find(s.idx);
        if (it == byReg.end()) byReg[s.idx] = s.off;
        else if (it->second != s.off) conflict.insert(s.idx);
    }
    // A register saved at two different offsets is ambiguous evidence —
    // drop it rather than letting iteration order pick a run member.
    for (int r : conflict) byReg.erase(r);
    if (byReg.size() < 4) return false;
    std::vector<int64_t> offs;
    for (const auto& [r, o] : byReg) offs.push_back(o);
    std::sort(offs.begin(), offs.end());
    int run = 1;
    for (size_t i = 1; i < offs.size(); ++i) {
        run = (offs[i] - offs[i - 1] == 4) ? run + 1 : 1;
        if (run >= 4) return true;
    }
    return false;
}

// Conservative variadic heuristic: the function spills at least four
// argument registers to consecutive frame slots (the ABI register save
// area, either as raw `sw aN, off(sp/fp)` stores or as recoverFrame's
// promoted slot-register assigns) AND walks memory through a computed
// frame address — a register derived from sp/fp combined with another
// register (`reg_save_area + gp_offset`), a self-stepping frame pointer,
// or a dynamic sp/fp offset. Either signal alone is too weak: arg spills
// happen around calls, and stack indexing is ubiquitous.
bool detectVarArgs(const Function& fn, const ArchInfo& arch) {
    constexpr uint32_t kSlotBase = 0x100;
    constexpr uint32_t kSlotLimit = 0x100 + 1024;
    // Save-area bases: sp plus the callee-saved frame-pointer candidates
    // (s0=8, s1=9, s2..s11=18..27 — the rv namespace only names S0/S1/S2/
    // S11, so the range is spelled numerically).
    // Save-area bases: sp plus the callee-saved integer registers
    // (s0..s11 on RV32) — i.e. every callee-saved architectural int reg.
    std::vector<uint32_t> saveBases;
    for (const RegisterInfo& e : arch.regs.entries)
        if (!e.isFp && arch.conv.isCalleeSaved(e.id)) saveBases.push_back(e.id);

    std::map<uint32_t, std::vector<ArgSave>> memSaves;
    std::vector<ArgSave> slotSaves;
    std::unordered_map<uint32_t, std::vector<ExprPtr>> defs;

    const auto argIdxOf = [&arch](const ExprPtr& v, int& idx) {
        return v && v->kind == Expr::Kind::Reg &&
               argRegIndex(v->reg, idx, arch);
    };

    for (const auto& block : fn.blocks) {
        for (const auto& s : block.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    if (s.dst != arch.conv.zeroReg && s.value)
                        defs[s.dst].push_back(s.value);
                    // recoverFrame-promoted save slots: `local_N = aN`.
                    {
                        int idx;
                        if (s.dst >= kSlotBase && s.dst < kSlotLimit &&
                            argIdxOf(s.value, idx)) {
                            slotSaves.push_back(
                                {idx, static_cast<int64_t>(s.dst - kSlotBase)});
                        }
                    }
                    break;
                case StmtKind::Store:
                    // Raw register-save-area store: `sw aN, off(base)`.
                    // Masked stores (x86 scatter lanes) never match.
                    if (!s.mask && !s.fpSize && s.width == 4 && s.addr) {
                        int idx;
                        if (argIdxOf(s.value, idx)) {
                            for (uint32_t base : saveBases) {
                                int64_t off;
                                if (frameBaseOffset(s.addr, base, off, arch)) {
                                    memSaves[base].push_back({idx, off});
                                    break;
                                }
                            }
                        }
                    }
                    break;
                default:
                    break;
            }
        }
    }

    bool saved = hasArgSaveRun(slotSaves, arch);
    for (const auto& [base, saves] : memSaves)
        if (!saved && hasArgSaveRun(saves, arch)) saved = true;
    if (!saved) return false;

    // Memory-derived registers: a va_list walk is driven by fields loaded
    // from the va_list struct itself (gp_offset, fp_offset,
    // overflow_arg_area). Ordinary stack indexing `p = sp + i` uses a
    // register-computed index, so requiring a load-derived operand keeps
    // plain frame arrays from false-positiving.
    const auto containsLoad = [&](const auto& self, const ExprPtr& e,
                                  int depth) -> bool {
        if (!e || depth > 16) return false;
        if (e->kind == Expr::Kind::Load) return true;
        return self(self, e->lhs, depth + 1) ||
               self(self, e->rhs, depth + 1) ||
               self(self, e->selElse, depth + 1);
    };
    // Precompute per-def reads and load presence once for the fixpoints below.
    struct DefInfo {
        std::unordered_set<uint32_t> reads;
        bool hasLoad = false;
    };
    std::unordered_map<uint32_t, std::vector<DefInfo>> defInfos;
    defInfos.reserve(defs.size());
    for (const auto& [d, es] : defs) {
        auto& vec = defInfos[d];
        vec.reserve(es.size());
        for (const ExprPtr& e : es) {
            DefInfo info;
            collectReads(e, info.reads);
            info.hasLoad = containsLoad(containsLoad, e, 0);
            vec.push_back(std::move(info));
        }
    }

    std::unordered_set<uint32_t> loadRegs;
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [d, infos] : defInfos) {
            if (loadRegs.count(d)) continue;
            for (const DefInfo& info : infos) {
                bool hit = info.hasLoad;
                if (!hit)
                    for (uint32_t q : info.reads)
                        if (loadRegs.count(q)) { hit = true; break; }
                if (hit) { loadRegs.insert(d); changed = true; break; }
            }
        }
    }
    // True when the expression reads at least one memory-derived register.
    const auto readsLoadDerived = [&](const ExprPtr& e) {
        std::unordered_set<uint32_t> r;
        collectReads(e, r);
        for (uint32_t q : r)
            if (loadRegs.count(q)) return true;
        return false;
    };

    // Frame-ish registers: defined (transitively) from sp — fp aliases,
    // `rsa = sp + k` save-area bases, and registers computed from them.
    std::unordered_set<uint32_t> frameRegs;
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [d, infos] : defInfos) {
            if (frameRegs.count(d)) continue;
            for (const DefInfo& info : infos) {
                bool hit = info.reads.count(arch.conv.stackPointer) != 0;
                if (!hit)
                    for (uint32_t q : info.reads)
                        if (frameRegs.count(q)) { hit = true; break; }
                if (hit) {
                    frameRegs.insert(d);
                    changed = true;
                    break;
                }
            }
        }
    }

    // Computed frame addresses: `t = rsa + gp_offset`-style defs combining
    // a frame-ish register with another register. Dereferencing one (even
    // at a constant offset) walks the save area.
    std::unordered_set<uint32_t> computedFrame;
    const auto isFrameBin = [](const ExprPtr& e) {
        return e && e->kind == Expr::Kind::Bin &&
               (e->binOp == BinOp::Add || e->binOp == BinOp::Sub);
    };
    for (const auto& [d, es] : defs) {
        for (const ExprPtr& e : es) {
            if (!isFrameBin(e)) continue;
            // The combined operand must be memory-derived (a va_list
            // field); `sp + i` stack indexing has a computed index instead.
            if (!readsLoadDerived(e)) continue;
            std::unordered_set<uint32_t> r;
            collectReads(e, r);
            if (r.size() < 2) continue;
            bool hit = r.count(arch.conv.stackPointer) != 0;
            if (!hit)
                for (uint32_t q : r)
                    if (frameRegs.count(q)) { hit = true; break; }
            if (hit) {
                computedFrame.insert(d);
                break;
            }
        }
    }

    bool vaWalk = false;
    const auto checkAddr = [&](const ExprPtr& addr) {
        if (vaWalk || !addr) return;
        std::unordered_set<uint32_t> r;
        collectReads(addr, r);
        if (r.empty()) return;
        if (r.size() >= 2) {
            // Two-register frame address only counts as a va_list walk
            // when the non-frame operand is memory-derived.
            if (!readsLoadDerived(addr)) return;
            if (r.count(arch.conv.stackPointer)) { vaWalk = true; return; }
            for (uint32_t q : r)
                if (frameRegs.count(q)) { vaWalk = true; return; }
        }
        for (uint32_t q : r)
            if (computedFrame.count(q)) { vaWalk = true; return; }
    };
    const auto walkExpr = [&](const auto& self, const ExprPtr& e) {
        if (!e || vaWalk) return;
        switch (e->kind) {
            case Expr::Kind::Load:
                checkAddr(e->lhs);
                self(self, e->lhs);
                break;
            case Expr::Kind::Bin:
                self(self, e->lhs);
                self(self, e->rhs);
                break;
            case Expr::Kind::Un:
                self(self, e->lhs);
                break;
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                self(self, e->lhs);
                self(self, e->rhs);
                self(self, e->selElse);
                break;
            default:
                break;
        }
    };

    for (const auto& block : fn.blocks) {
        for (const auto& s : block.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    walkExpr(walkExpr, s.value);
                    break;
                case StmtKind::Store:
                    checkAddr(s.addr);
                    walkExpr(walkExpr, s.addr);
                    walkExpr(walkExpr, s.value);
                    walkExpr(walkExpr, s.mask);
                    break;
                case StmtKind::Call:
                    walkExpr(walkExpr, s.cond);
                    walkExpr(walkExpr, s.callee);
                    for (const auto& a : s.args) walkExpr(walkExpr, a);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        const Terminator& t = block.term;
        walkExpr(walkExpr, t.cond);
        walkExpr(walkExpr, t.targetExpr);
        walkExpr(walkExpr, t.switchIndex);
        walkExpr(walkExpr, t.retVal);
        for (const auto& a : t.tailArgs) walkExpr(walkExpr, a);
    }

    // Self-stepping frame pointer: `p = p +/- k` / `p = p +/- r` where p is
    // sp-derived — the gp/fp offset walk of a va_list.
    if (!vaWalk) {
        for (const auto& [d, es] : defs) {
            if (!frameRegs.count(d)) continue;
            for (const ExprPtr& e : es) {
                if (!isFrameBin(e)) continue;
                // `p = p +/- memDerived` walks a va_list; `p = p + 4`
                // stepping a frame pointer is ordinary array/code motion.
                if (!readsLoadDerived(e)) continue;
                std::unordered_set<uint32_t> r;
                collectReads(e, r);
                if (r.count(d)) { vaWalk = true; break; }
            }
            if (vaWalk) break;
        }
    }

    return vaWalk;
}

// True when `e` produces a floating-point value — the result lives in an FP
// register file / is an FP immediate. FP ops whose RESULT is integral
// (fcvt.* to int, fmv.x, fclass, FP compares) return false even though
// their operands are FP.
bool exprFpResult(const ExprPtr& e, int depth, const ArchInfo& arch) {
    if (!e || depth > 16) return false;
    switch (e->kind) {
        case Expr::Kind::Reg:
            return arch.regs.isFp(e->reg);
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return true;
        case Expr::Kind::Load:
            return e->fpSize != 0;
        case Expr::Kind::Bin:
            return isFpBinOp(e->binOp) && !isFpCompare(e->binOp);
        case Expr::Kind::Un:
            if (!isFpUnOp(e->unOp)) return false;
            switch (e->unOp) {
                case UnOp::FClassS:
                case UnOp::FClassD:
                case UnOp::FMvXW:
                case UnOp::FCvtWS:
                case UnOp::FCvtWUS:
                case UnOp::FCvtWD:
                case UnOp::FCvtWUD:
                    return false;  // result is an integer register value
                default:
                    return true;
            }
        case Expr::Kind::Select:
            return exprFpResult(e->rhs, depth + 1) &&
                   exprFpResult(e->selElse, depth + 1);
        default:
            return false;
    }
}

// Positive scalar-FP semantic evidence anywhere in the tree: an FP-typed
// load, an FP arithmetic bit manipulation with an FP result, or an FP
// immediate/fma. Bit-container manipulation (extract/concat/plain integer
// loads) carries no scalar-FP meaning even when the value ultimately lands
// in a vector register.
bool hasScalarFpEvidence(const ExprPtr& e, int depth, const ArchInfo& arch) {
    if (!e || depth > 16) return false;
    switch (e->kind) {
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return true;
        case Expr::Kind::Load:
            if (e->fpSize != 0) return true;
            return hasScalarFpEvidence(e->lhs, depth + 1, arch);
        case Expr::Kind::Bin:
            if (isFpBinOp(e->binOp) && !isFpCompare(e->binOp)) return true;
            return hasScalarFpEvidence(e->lhs, depth + 1, arch) ||
                   hasScalarFpEvidence(e->rhs, depth + 1, arch);
        case Expr::Kind::Un:
            if (isFpUnOp(e->unOp)) {
                switch (e->unOp) {
                    case UnOp::FClassS:
                    case UnOp::FClassD:
                    case UnOp::FMvXW:
                    case UnOp::FCvtWS:
                    case UnOp::FCvtWUS:
                    case UnOp::FCvtWD:
                    case UnOp::FCvtWUD:
                        break;  // integer result — keep looking in operands
                    default:
                        return true;
                }
            }
            return hasScalarFpEvidence(e->lhs, depth + 1, arch);
        case Expr::Kind::Select:
            return hasScalarFpEvidence(e->lhs, depth + 1, arch) ||
                   hasScalarFpEvidence(e->rhs, depth + 1, arch) ||
                   hasScalarFpEvidence(e->selElse, depth + 1, arch);
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return hasScalarFpEvidence(e->lhs, depth + 1, arch);
        case Expr::Kind::Concat:
            return hasScalarFpEvidence(e->lhs, depth + 1, arch) ||
                   hasScalarFpEvidence(e->rhs, depth + 1, arch);
        default:
            return false;
    }
}

// True when a value written to the FP result register is wide vector data
// rather than a scalar floating-point result — the memcpy/vmovdqu shape
// that made void vector-copying functions masquerade as double-returning.
// All three properties must hold (each is necessary, conservative together):
//  1. The root shape is plainly wider than a scalar double: an Extract of
//     more than 64 bits, a Concat totaling more than 64 bits, or a memory
//     load wider than 8 bytes. Scalar-FP writes never exceed 64 bits of
//     fresh data; the rest is merge structure.
//  2. No scalar-FP semantic operations anywhere — genuine FP returns are
//     produced by FP arithmetic or FP-typed loads.
//  3. No FP/vector register reads anywhere — scalar SSE moves merge-preserve
//     the destination lane (movsd reads its own xmm), and bitwise FP idioms
//     (xorpd negation, andpd masking) operate on FP registers; vector
//     memory copies read only integer addresses and memory.
bool wideVectorDataShape(const ExprPtr& e, const ArchInfo& arch) {
    if (!e) return false;
    bool wide = false;
    switch (e->kind) {
        case Expr::Kind::Extract:
            wide = e->bits > 64;
            break;
        case Expr::Kind::Concat: {
            const unsigned total =
                static_cast<unsigned>(concatHiWidth(e)) + concatLoWidth(e);
            wide = total > 64;
            break;
        }
        case Expr::Kind::Load:
            wide = e->width > 8;
            break;
        default:
            return false;
    }
    if (!wide) return false;
    if (hasScalarFpEvidence(e, 0, arch)) return false;
    std::unordered_set<uint32_t> reads;
    collectReads(e, reads);
    for (uint32_t r : reads) {
        if (arch.regs.isFp(r)) return false;
    }
    return true;
}

// Classifies one function exit as integer-valued, FP-valued, or unknown.
// A folded retVal decides by its result type; retIsFp (set by
// foldReturnValues from an `fa0 = ...` definition) is authoritative; a bare
// return / fall-off-end takes the register of the latest result-register
// definition in the block; a `call; return` tail is unknown (the callee's
// signature decides, resolved later through CalleeTypes).

RetClass classifyExit(const BasicBlock& block, const ArchInfo& arch) {
    const Terminator& t = block.term;
    if (t.kind != TermKind::Return &&
        !(t.kind == TermKind::Fall && block.succ.empty()))
        return RetClass::Unknown;
    if (t.kind == TermKind::Return && t.trap) return RetClass::Unknown;
    if (t.kind == TermKind::Return && t.retVal) {
        // Vector data in the FP result register is neither scalar-FP nor
        // integer evidence: void memcpy-shaped functions leave vmovdqu
        // lanes in xmm0, and honest classification is unknown.
        if (wideVectorDataShape(t.retVal, arch)) return RetClass::Unknown;
        return t.retIsFp || exprFpResult(t.retVal) ? RetClass::Fp
                                                 : RetClass::Int;
    }
    if (t.kind == TermKind::Return && t.retIsFp) return RetClass::Fp;
    // Bare return / fall off the end: find the latest definition of either
    // result register. Calls and syscalls clobber both — stop there.
    for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
        const Stmt& s = block.stmts[i];
        if (s.kind == StmtKind::Assign) {
            if (s.dst == arch.conv.fpRetReg) {
                // The latest FP-result-register definition decides what is
                // in the register at the exit. Vector data (vmovdqu memcpy
                // lanes) is not scalar-FP evidence — most such functions
                // are void, so the honest answer is unknown.
                if (wideVectorDataShape(s.value, arch))
                    return RetClass::Unknown;
                return RetClass::Fp;
            }
            if (s.dst == arch.conv.retReg) return RetClass::Int;
            continue;
        }
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall)
            return RetClass::Unknown;
    }
    return RetClass::Unknown;
}



// ---------------------------------------------------------------------------
// Parameter-use ranking (Ghidra paramid-inspired)
// ---------------------------------------------------------------------------
// Forward may-analysis tracking whether each ABI argument register still
// holds its function-entry (incoming argument) value. Two bits per register
// form the flow state: `live` — the incoming value may still be present —
// and `rd` — it may already have been read while live (latched; cleared
// with `live` on redefinition so rd ⊆ live always holds). A read while
// live is an input use; a definition while live-and-unread is
// written-before-read (output) evidence. The analysis mirrors the read/def
// model of analyzeSignature exactly — collectStmtReadsAll /
// collectStmtDefs / collectTermReadsAll — so `input` coincides with
// register liveness at entry and sig.params stays authoritative.


// Bit index of an ABI argument register inside the flow masks:
// a0..a7 -> 0..7, fa0..fa7 -> 8..15. -1 for non-argument registers.
int paramUseBit(uint32_t r, const ArchInfo& arch) {
    int j = -1;
    if (arch.conv.argRegIndex(r, j)) return j;
    int fi = -1;
    if (arch.conv.fpArgRegIndex(r, fi))
        return static_cast<int>(arch.conv.intArgRegs.size()) + fi;
    return -1;
}

uint32_t paramUseReg(int bit, const ArchInfo& arch) {
    const int nInt = static_cast<int>(arch.conv.intArgRegs.size());
    return bit < nInt ? arch.conv.intArgRegAt(bit)
                      : arch.conv.fpArgRegAt(bit - nInt);
}

// Registers read in memory-address position inside `e`: a Load's whole
// address operand is address context; every other node recurses as value
// context (a nested Load contributes its own address reads).
void collectAddrReads(const ExprPtr& e, std::unordered_set<uint32_t>& out,
                      int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return;
    switch (e->kind) {
        case Expr::Kind::Load:
            collectReads(e->lhs, out);
            return;
        case Expr::Kind::Bin:
            collectAddrReads(e->lhs, out, depth + 1);
            collectAddrReads(e->rhs, out, depth + 1);
            return;
        case Expr::Kind::Un:
            collectAddrReads(e->lhs, out, depth + 1);
            return;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            collectAddrReads(e->lhs, out, depth + 1);
            collectAddrReads(e->rhs, out, depth + 1);
            collectAddrReads(e->selElse, out, depth + 1);
            return;
        default:
            return;
    }
}

// Expression reads minus address-position reads — the value-position
// remainder used for escape classification.
void valueReadsOf(const ExprPtr& e, std::unordered_set<uint32_t>& out, const ArchInfo& /*arch*/) {
    std::unordered_set<uint32_t> all, addr;
    collectReads(e, all);
    collectAddrReads(e, addr);
    for (uint32_t r : all)
        if (!addr.count(r)) out.insert(r);
}

// Position context for one statement's expression reads. `addr` collects
// registers read as (part of) a memory address; `esc` collects registers
// whose value crosses a boundary — store values and call arguments /
// callee operands. Implicit ABI reads (uncovered call slots, syscall
// a0..a7) are added by the caller as escapes.
void stmtUseContexts(const Stmt& s, std::unordered_set<uint32_t>& addr,
                     std::unordered_set<uint32_t>& esc, const ArchInfo& arch) {
    switch (s.kind) {
        case StmtKind::Assign:
            collectAddrReads(s.value, addr);
            break;
        case StmtKind::Store:
            if (s.addr) collectReads(s.addr, addr);
            if (s.value) {
                std::unordered_set<uint32_t> va;
                collectAddrReads(s.value, va);
                addr.insert(va.begin(), va.end());
                valueReadsOf(s.value, esc, arch);
            }
            if (s.mask) valueReadsOf(s.mask, esc, arch);
            break;
        case StmtKind::Call:
            if (s.cond) {
                // The call condition is an internal predicate read —
                // same position context as a terminator condition.
                collectAddrReads(s.cond, addr);
            }
            if (s.callee) {
                // The callee operand is a control-flow boundary use.
                std::unordered_set<uint32_t> cr;
                collectReads(s.callee, cr);
                esc.insert(cr.begin(), cr.end());
                collectAddrReads(s.callee, addr);
            }
            {
                // Mirror collectStmtReads' coverage: argCount bounds the
                // explicit argument expressions actually read.
                const int count = s.argCount >= 0
                    ? std::min(s.argCount, static_cast<int>(s.args.size()))
                    : static_cast<int>(s.args.size());
                for (int j = 0; j < count; ++j) {
                    if (!s.args[j]) continue;
                    std::unordered_set<uint32_t> va;
                    collectAddrReads(s.args[j], va);
                    addr.insert(va.begin(), va.end());
                    valueReadsOf(s.args[j], esc, arch);
                }
            }
            break;
        case StmtKind::Syscall:
            break;
    }
}

// Same position context for a terminator: condition/target/switch
// expressions stay internal (address reads only), while the return value
// and folded tail-call arguments escape to the caller/callee.
void termUseContexts(const Terminator& t, std::unordered_set<uint32_t>& addr,
                     std::unordered_set<uint32_t>& esc, const ArchInfo& arch) {
    collectAddrReads(t.cond, addr);
    collectAddrReads(t.targetExpr, addr);
    collectAddrReads(t.switchIndex, addr);
    valueReadsOf(t.retVal, esc, arch);
    collectAddrReads(t.retVal, addr);
    for (const auto& a : t.tailArgs) {
        if (!a) continue;
        std::unordered_set<uint32_t> va;
        collectAddrReads(a, va);
        addr.insert(va.begin(), va.end());
        valueReadsOf(a, esc, arch);
    }
}


}  // namespace detail
}  // namespace dc
