#include "passes_internal.hpp"

namespace dc {
namespace detail {


// CSE temporaries are pseudo-registers 0x1000+ (see regName); each is
// defined immediately before the statement that reads it, so the temps
// need no SSA version, liveness, or type-map entry of their own.

// Replaces every occurrence of `target` in `e` with Reg(temp). Load
// addresses are not descended into: their shape feeds the address printer
// (a1[i], &name, byte arithmetic), so occurrences there must not be
// rewritten — and are never counted either (see cseCollect/cseCount).
ExprPtr cseReplace(const ExprPtr& e, const ExprPtr& target, uint32_t temp, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return e;
    if (sameExpr(e, target)) return Expr::makeReg(temp);
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp,
                                 cseReplace(e->lhs, target, temp, depth + 1),
                                 cseReplace(e->rhs, target, temp, depth + 1));
        case Expr::Kind::Un:
            return remakeUn(e, cseReplace(e->lhs, target, temp, depth + 1));
        case Expr::Kind::Select:
            return Expr::makeSelect(cseReplace(e->lhs, target, temp, depth + 1),
                                    cseReplace(e->rhs, target, temp, depth + 1),
                                    cseReplace(e->selElse, target, temp, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                cseReplace(e->lhs, target, temp, depth + 1),
                cseReplace(e->rhs, target, temp, depth + 1),
                cseReplace(e->selElse, target, temp, depth + 1));
        case Expr::Kind::Load:
            return e;  // address untouched; the Load itself is impure anyway
        default:
            return e;
    }
}

// Counts occurrences of `target` in `e`, again skipping load addresses.
// A match cannot contain another match (a tree is never equal to a proper
// subterm), so matched nodes need no descent.
int cseCount(const ExprPtr& e, const ExprPtr& target, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return 0;
    if (sameExpr(e, target)) return 1;
    switch (e->kind) {
        case Expr::Kind::Bin:
            return cseCount(e->lhs, target, depth + 1) + cseCount(e->rhs, target, depth + 1);
        case Expr::Kind::Un:
            return cseCount(e->lhs, target, depth + 1);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return cseCount(e->lhs, target, depth + 1) + cseCount(e->rhs, target, depth + 1) +
                   cseCount(e->selElse, target, depth + 1);
        default:
            return 0;
    }
}

// Collects every pure subtree worth extracting (cost >= CSE_MIN_COST),
// descending through impure parents so e.g. `load + (a+b)` still yields
// `(a+b)` but never anything inside a load address.
void cseCollect(const ExprPtr& e, std::vector<ExprPtr>& out, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return;
    if (e->kind == Expr::Kind::Load) return;
    // FP-valued exprs are never candidates: CSE temps are pseudo-regs that
    // type as int32_t, so `tmp = fadd(...)` would truncate the double.
    // Int-valued FP ops (fcvt/fclass/compares) still qualify, and descent
    // continues so int subexpressions (e.g. a Select condition) can CSE.
    if (isPure(e) && exprCost(e) >= CSE_MIN_COST && !exprFpResult(e))
        out.push_back(e);
    switch (e->kind) {
        case Expr::Kind::Bin:
            cseCollect(e->lhs, out, depth + 1);
            cseCollect(e->rhs, out, depth + 1);
            break;
        case Expr::Kind::Un:
            cseCollect(e->lhs, out, depth + 1);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            cseCollect(e->lhs, out, depth + 1);
            cseCollect(e->rhs, out, depth + 1);
            cseCollect(e->selElse, out, depth + 1);
            break;
        default:
            break;
    }
}

// Extracts repeated pure subexpressions inside one statement's value
// positions into temporaries defined just before it. Largest candidates
// win each round; every extraction strictly shrinks the forest, so the
// loop terminates (CSE_MAX_ROUNDS is only a safety bound).
void cseForest(std::vector<ExprPtr>& forest, std::vector<Stmt>& temps, uint32_t& nextTemp, const ArchInfo& /*arch*/) {
    for (int round = 0; round < CSE_MAX_ROUNDS; ++round) {
        std::vector<ExprPtr> nodes;
        for (const auto& e : forest) cseCollect(e, nodes);
        if (nodes.empty()) return;

        ExprPtr best;
        int bestCost = CSE_MIN_COST - 1;
        // Count all collected occurrences in O(N) using hash-consed pointer identity.
        // Preserves `nodes` order for deterministic tie-breaking (strict `>`).
        std::unordered_map<const Expr*, int> counts;
        counts.reserve(nodes.size() * 2);
        for (const auto& u : nodes) ++counts[u.get()];
        for (const auto& u : nodes) {
            auto it = counts.find(u.get());
            if (it == counts.end()) continue;
            const int total = it->second;
            counts.erase(it);  // evaluate each unique candidate once
            const int cost = exprCost(u);
            if (total >= 2 && cost > bestCost) {
                best = u;
                bestCost = cost;
            }
        }
        if (!best) return;

        const uint32_t temp = CSE_REG_BASE + nextTemp++;
        for (auto& e : forest) e = cseReplace(e, best, temp);
        temps.push_back(Stmt::makeAssign(temp, best));
    }
}

// ---- Cross-block CSE -----------------------------------------------------
// A pure subexpression computed into a register stays available on every
// path until that register or any register the expression reads is
// redefined (calls/syscalls clobber caller-saved registers). Availability
// is a must-analysis: a candidate is usable at a program point only when
// every predecessor agrees on the same bound register.


void xcseCollectForests(const Function& fn, std::vector<ExprPtr>& nodes, const ArchInfo& /*arch*/) {
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    cseCollect(stmt.value, nodes);
                    break;
                case StmtKind::Store:
                    cseCollect(stmt.value, nodes);  // addr keeps its shape
                    cseCollect(stmt.mask, nodes);
                    break;
                case StmtKind::Call:
                    cseCollect(stmt.cond, nodes);
                    for (const auto& arg : stmt.args) cseCollect(arg, nodes);
                    break;
                default:
                    break;
            }
        }
        if (block.term.retVal) cseCollect(block.term.retVal, nodes);
        if (block.term.cond) cseCollect(block.term.cond, nodes);
    }
}

// Unique candidates occurring at least twice function-wide, best first.
std::vector<ExprPtr> xcseCandidates(const Function& fn, const ArchInfo& arch) {
    std::vector<ExprPtr> nodes;
    xcseCollectForests(fn, nodes, arch);
    std::vector<ExprPtr> uniq;
    std::vector<int> counts;
    std::unordered_map<const Expr*, size_t> uniqIdx;
    uniqIdx.reserve(nodes.size() * 2);
    for (const auto& e : nodes) {
        auto [it, inserted] = uniqIdx.emplace(e.get(), uniq.size());
        if (inserted) {
            uniq.push_back(e);
            counts.push_back(1);
        } else {
            ++counts[it->second];
        }
    }
    std::vector<size_t> order(uniq.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return counts[a] * exprCost(uniq[a]) > counts[b] * exprCost(uniq[b]);
    });
    std::vector<ExprPtr> out;
    for (size_t i : order) {
        if (counts[i] < 2) break;
        out.push_back(uniq[i]);
        if (static_cast<int>(out.size()) >= XG_MAX_CANDIDATES) break;
    }
    return out;
}


void xcseKillReg(XcseAvail& avail, const std::vector<std::unordered_set<uint32_t>>& reads,
                 uint32_t reg, const ArchInfo& /*arch*/) {
    for (size_t i = 0; i < avail.size(); ++i) {
        if (avail[i] < 0) continue;
        if (static_cast<uint32_t>(avail[i]) == reg || reads[i].count(reg)) avail[i] = -1;
    }
}

void xcseKillClobbered(XcseAvail& avail,
                       const std::vector<std::unordered_set<uint32_t>>& reads, const ArchInfo& arch) {
    for (uint32_t r : arch.regs.intIds())
        if (isCallerSaved(r, arch)) xcseKillReg(avail, reads, r, arch);
    for (uint32_t r : arch.regs.fpIds())
        if (isCallerSaved(r, arch)) xcseKillReg(avail, reads, r, arch);
}

// Updates availability for one statement. `matchValue` is the statement's
// value before rewriting: `dst = matchValue` binds a candidate to dst even
// when the emitted value was rewritten to the already-available register.
void xcseStep(const Stmt& stmt, const ExprPtr& matchValue, XcseAvail& avail,
              const std::vector<ExprPtr>& cand,
              const std::vector<std::unordered_set<uint32_t>>& reads, const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign: {
            if (stmt.dst != arch.conv.zeroReg) xcseKillReg(avail, reads, stmt.dst, arch);
            if (matchValue) {
                for (size_t i = 0; i < cand.size(); ++i) {
                    if (stmt.dst != arch.conv.zeroReg && sameExpr(matchValue, cand[i]) &&
                        !exprReadsReg(matchValue, stmt.dst)) {
                        avail[i] = static_cast<int32_t>(stmt.dst);
                        break;
                    }
                }
            }
            break;
        }
        case StmtKind::Call:
            xcseKillClobbered(avail, reads, arch);
            break;
        case StmtKind::Syscall: {
            std::unordered_set<uint32_t> sysDefs;
            collectSyscallDefs(stmt.syscallNum, sysDefs, arch);
            for (uint32_t r : sysDefs) xcseKillReg(avail, reads, r, arch);
            break;
        }
        default:
            break;
    }
}

XcseAvail xcseTransfer(const BasicBlock& block, const XcseAvail& in,
                       const std::vector<ExprPtr>& cand,
                       const std::vector<std::unordered_set<uint32_t>>& reads, const ArchInfo& arch) {
    XcseAvail out = in;
    for (const auto& stmt : block.stmts) xcseStep(stmt, stmt.value, out, cand, reads, arch);
    return out;
}

static ExprPtr xcseRewriteIndexed(
    const ExprPtr& e, const XcseAvail& avail,
    const std::unordered_map<const Expr*, size_t>& candIdx, int depth) {
    if (!e || depth > 16) return e;
    if (e->kind == Expr::Kind::Load) return e;  // addresses keep their shape
    auto it = candIdx.find(e.get());
    if (it != candIdx.end() && avail[it->second] >= 0)
        return Expr::makeReg(static_cast<uint32_t>(avail[it->second]));
    switch (e->kind) {
        case Expr::Kind::Bin: {
            ExprPtr l = xcseRewriteIndexed(e->lhs, avail, candIdx, depth + 1);
            ExprPtr r = xcseRewriteIndexed(e->rhs, avail, candIdx, depth + 1);
            if (l == e->lhs && r == e->rhs) return e;
            return Expr::makeBin(e->binOp, l, r);
        }
        case Expr::Kind::Un: {
            ExprPtr l = xcseRewriteIndexed(e->lhs, avail, candIdx, depth + 1);
            if (l == e->lhs) return e;
            return remakeUn(e, l);
        }
        case Expr::Kind::Select: {
            ExprPtr c = xcseRewriteIndexed(e->lhs, avail, candIdx, depth + 1);
            ExprPtr t = xcseRewriteIndexed(e->rhs, avail, candIdx, depth + 1);
            ExprPtr el = xcseRewriteIndexed(e->selElse, avail, candIdx, depth + 1);
            if (c == e->lhs && t == e->rhs && el == e->selElse) return e;
            return Expr::makeSelect(c, t, el);
        }
        case Expr::Kind::Fma: {
            ExprPtr a = xcseRewriteIndexed(e->lhs, avail, candIdx, depth + 1);
            ExprPtr b = xcseRewriteIndexed(e->rhs, avail, candIdx, depth + 1);
            ExprPtr c = xcseRewriteIndexed(e->selElse, avail, candIdx, depth + 1);
            if (a == e->lhs && b == e->rhs && c == e->selElse) return e;
            return Expr::makeFma(e->fmaOp, e->width, a, b, c);
        }
        default:
            return e;
    }
}

ExprPtr xcseRewrite(const ExprPtr& e, const XcseAvail& avail,
                    const std::vector<ExprPtr>& cand, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16 || cand.empty()) return e;
    if (e->kind == Expr::Kind::Load) return e;  // addresses keep their shape
    std::unordered_map<const Expr*, size_t> candIdx;
    candIdx.reserve(cand.size() * 2);
    for (size_t i = 0; i < cand.size(); ++i)
        candIdx.emplace(cand[i].get(), i);  // keep first index on duplicates
    return xcseRewriteIndexed(e, avail, candIdx, depth);
}



}  // namespace detail
}  // namespace dc
