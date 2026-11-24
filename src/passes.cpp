#include "dc/passes.hpp"

#include "dc/ssa.hpp"

#include <algorithm>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// Expression size in AST nodes; used to decide whether inlining a
// multi-use definition is cheaper than keeping its temporary.
int exprCost(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 16) return 1;
    switch (e->kind) {
        case Expr::Kind::Bin:
            return 1 + exprCost(e->lhs, depth + 1) + exprCost(e->rhs, depth + 1);
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            return 1 + exprCost(e->lhs, depth + 1);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return 1 + exprCost(e->lhs, depth + 1) + exprCost(e->rhs, depth + 1) +
                   exprCost(e->selElse, depth + 1);
        default:
            return 1;
    }
}

// Count how many times each SSA version is read, keyed by version id.
// stmtIdx follows the SsaForm convention: block.stmts.size() for terminator
// reads. Runs before simplification mutates the function.
void countVersionUses(const ExprPtr& e, int block, int stmtIdx, const SsaForm& ssa,
                      std::unordered_map<uint32_t, int>& counts,
                      std::unordered_set<uint32_t>* unresolved = nullptr,
                      std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads = nullptr,
                      int depth = 0) {
    if (!e || depth > 16) return;
    switch (e->kind) {
        case Expr::Kind::Reg: {
            if (e->reg == rv::X0) return;
            auto it = ssa.readVersion.find(std::make_tuple(block, stmtIdx, e->reg));
            if (it == ssa.readVersion.end()) {
                if (unresolved) unresolved->insert(e->reg);
                return;
            }
            const SsaVersion& v = ssa.version(it->second);
            // A call/syscall clobber version is not a real def in register-IR
            // semantics (locals survive calls in the emitted code), so the
            // read is reported separately for reaching-def resolution.
            if (!v.isPhi && v.stmt >= 0 && !v.value) {
                if (clobberReads)
                    clobberReads->emplace_back(e->reg, block, it->second);
            } else {
                ++counts[it->second];
            }
            return;
        }
        case Expr::Kind::Bin:
            countVersionUses(e->lhs, block, stmtIdx, ssa, counts, unresolved, clobberReads, depth + 1);
            countVersionUses(e->rhs, block, stmtIdx, ssa, counts, unresolved, clobberReads, depth + 1);
            return;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            countVersionUses(e->lhs, block, stmtIdx, ssa, counts, unresolved, clobberReads, depth + 1);
            return;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            countVersionUses(e->lhs, block, stmtIdx, ssa, counts, unresolved, clobberReads, depth + 1);
            countVersionUses(e->rhs, block, stmtIdx, ssa, counts, unresolved, clobberReads, depth + 1);
            countVersionUses(e->selElse, block, stmtIdx, ssa, counts, unresolved, clobberReads, depth + 1);
            return;
        default:
            return;
    }
}

void countStmtUses(const Stmt& stmt, int block, int stmtIdx, const SsaForm& ssa,
                   std::unordered_map<uint32_t, int>& counts,
                   std::unordered_set<uint32_t>* unresolved = nullptr,
                   std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads = nullptr) {
    // Implicit ABI reads have no expression slot: a Syscall consumes
    // a0..a7, and a Call reads every argument slot its args vector does not
    // cover (including null entries). They resolve through readVersion like
    // expression reads so use counts match what the machine observes.
    const auto bumpImplicit = [&](uint32_t reg) {
        if (reg == rv::X0) return;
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
            break;
        case StmtKind::Call: {
            countVersionUses(stmt.callee, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            for (const auto& arg : stmt.args)
                countVersionUses(arg, block, stmtIdx, ssa, counts, unresolved, clobberReads);
            const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                                : static_cast<int>(stmt.args.size());
            const size_t covered = std::min<size_t>(stmt.args.size(),
                                                    static_cast<size_t>(std::max(count, 0)));
            for (size_t j = 0; j < covered; ++j)
                if (!stmt.args[j]) bumpImplicit(rv::A0 + static_cast<uint32_t>(j));
            for (int j = static_cast<int>(covered); j < count; ++j)
                bumpImplicit(rv::A0 + static_cast<uint32_t>(j));
            const int fcount = stmt.fpArgCount >= 0
                ? std::min(stmt.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                bumpImplicit(rv::fpArgRegAt(static_cast<uint32_t>(j)));
            break;
        }
        case StmtKind::Syscall:
            if (stmt.syscallNum <= 1)
                for (uint32_t r = rv::A0; r <= rv::A7; ++r) bumpImplicit(r);
            break;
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
ExprPtr substituteSsa(const ExprPtr& expr, int block, int stmtIdx, const SsaForm& ssa,
                      const std::unordered_map<uint32_t, int>* useCounts = nullptr,
                      const std::vector<char>* memBarriers = nullptr,
                      int depth = 0) {
    if (!expr || depth > 16) return expr;
    switch (expr->kind) {
        case Expr::Kind::Reg: {
            const uint32_t r = expr->reg;
            if (r == rv::X0) return expr;
            auto it = ssa.readVersion.find(std::make_tuple(block, stmtIdx, r));
            if (it == ssa.readVersion.end()) return expr;
            const SsaVersion& v = ssa.version(it->second);
            if (v.block != block || v.stmt < 0 || v.isPhi || v.stmt >= stmtIdx || !v.value)
                return expr;
            const ExprPtr sub = substituteSsa(v.value, block, v.stmt, ssa, useCounts, memBarriers, depth + 1);
            if (exprReadsReg(sub, r)) return expr;
            if (!isPure(sub)) {
                // Impure values (contain loads) inline only when the version
                // is read exactly once and no memory clobber sits between the
                // def and this use — moving the load later must not change
                // what it observes. Each use site is checked independently,
                // so a missed use count costs code size, never correctness.
                if (!useCounts || !memBarriers) return expr;
                const auto uit = useCounts->find(it->second);
                if (uit == useCounts->end() || uit->second != 1) return expr;
                const int lim = std::min<int>(stmtIdx,
                                              static_cast<int>(memBarriers->size()));
                for (int k = v.stmt + 1; k < lim; ++k)
                    if ((*memBarriers)[static_cast<size_t>(k)]) return expr;
            } else if (useCounts && exprCost(sub) >= 3) {
                // Multi-use non-trivial values keep their temporary: inlining
                // would duplicate the expression at every read site.
                const auto uit = useCounts->find(it->second);
                if (uit != useCounts->end() && uit->second > 1) return expr;
            }
            // Invalidation: if any register the resolved value reads was
            // redefined between the definition and this use, the value is stale.
            std::unordered_set<uint32_t> reads;
            collectReads(sub, reads);
            for (uint32_t q : reads) {
                auto dit = ssa.defStmts.find(std::make_pair(block, q));
                if (dit != ssa.defStmts.end()) {
                    const auto& ds = dit->second;
                    auto ub = std::upper_bound(ds.begin(), ds.end(), v.stmt);
                    if (ub != ds.end() && *ub < stmtIdx) return expr;
                }
            }
            return sub;
        }
        case Expr::Kind::Bin:
            return Expr::makeBin(expr->binOp,
                                 substituteSsa(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1),
                                 substituteSsa(expr->rhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1));
        case Expr::Kind::Un:
            return Expr::makeUn(expr->unOp, substituteSsa(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1));
        case Expr::Kind::Load:
            return Expr::makeLoad(substituteSsa(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1),
                                  expr->width, expr->signExt, expr->fpSize);
        case Expr::Kind::Select:
            return Expr::makeSelect(
                substituteSsa(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1),
                substituteSsa(expr->rhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1),
                substituteSsa(expr->selElse, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(expr->fmaOp, expr->width,
                substituteSsa(expr->lhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1),
                substituteSsa(expr->rhs, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1),
                substituteSsa(expr->selElse, block, stmtIdx, ssa, useCounts, memBarriers, depth + 1));
        default:
            return expr;
    }
}

// ---------------------------------------------------------------------------
// Store-to-load forwarding facts
// ---------------------------------------------------------------------------

// Decompose an address expression into a root expression plus a constant byte
// offset: `p + 4`, `4 + p`, and `p - 4` all yield (p, +/-4). Anything not
// shaped like base +/- const keeps the whole expression as the root with
// offset 0, which degrades to exact-expression matching.
std::pair<ExprPtr, int64_t> addrBaseOffset(const ExprPtr& e, int depth = 0) {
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
struct MemFact {
    ExprPtr addr;
    int64_t offset = 0;
    ExprPtr value;
    uint32_t width = 4;
};

void factReads(const MemFact& f, std::unordered_set<uint32_t>& out) {
    collectReads(f.addr, out);
    collectReads(f.value, out);
}

bool sameFact(const MemFact& a, const MemFact& b) {
    return a.width == b.width && a.offset == b.offset &&
           sameExpr(a.addr, b.addr) && sameExpr(a.value, b.value);
}

bool sameFacts(const std::vector<MemFact>& a, const std::vector<MemFact>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (!sameFact(a[i], b[i])) return false;
    return true;
}

// Extract `width` bytes starting `byteOff` bytes into a stored value,
// extended per the load's signedness. The stored value's low bytes are the
// bytes written to memory in little-endian order.
ExprPtr extractStoredBytes(const ExprPtr& stored, int64_t byteOff, uint32_t width,
                           bool signExt) {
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
                           const std::vector<MemFact>& facts) {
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
ExprPtr extendLoadedValue(ExprPtr v, uint32_t width, bool signExt) {
    if (width >= 4 || !signExt) return v;
    const int shift = 32 - static_cast<int>(width) * 8;
    return Expr::makeBin(BinOp::Sar,
                         Expr::makeBin(BinOp::Shl, v, Expr::makeImm(shift)),
                         Expr::makeImm(shift));
}

// Replace Load nodes whose byte range is covered by fact(s) with the
// corresponding bytes of the stored value(s).
ExprPtr forwardLoadsWithFacts(const ExprPtr& e, const std::vector<MemFact>& facts,
                              int depth = 0) {
    if (!e || depth > 32) return e;
    if (e->kind == Expr::Kind::Load) {
        // FP loads never forward: the fact value is an integer expression
        // and int/FP bit patterns are not interchangeable (see
        // applyStoreFact). The address expression still forwards below.
        if (!e->fpSize) {
            auto [lroot, loff] = addrBaseOffset(e->lhs);
            for (auto it = facts.rbegin(); it != facts.rend(); ++it) {
                if (!sameExpr(it->addr, lroot)) continue;
                const int64_t rel = loff - it->offset;
                if (rel >= 0 && rel + e->width <= it->width)
                    return extractStoredBytes(it->value, rel, e->width, e->signExt);
            }
            if (ExprPtr combined = concatFactsForLoad(lroot, loff, e->width, facts))
                return extendLoadedValue(combined, e->width, e->signExt);
        }
    }
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp, forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                                 forwardLoadsWithFacts(e->rhs, facts, depth + 1));
        case Expr::Kind::Un:
            return Expr::makeUn(e->unOp, forwardLoadsWithFacts(e->lhs, facts, depth + 1));
        case Expr::Kind::Load:
            return Expr::makeLoad(forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                                  e->width, e->signExt, e->fpSize);
        case Expr::Kind::Select:
            return Expr::makeSelect(
                forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                forwardLoadsWithFacts(e->rhs, facts, depth + 1),
                forwardLoadsWithFacts(e->selElse, facts, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                forwardLoadsWithFacts(e->lhs, facts, depth + 1),
                forwardLoadsWithFacts(e->rhs, facts, depth + 1),
                forwardLoadsWithFacts(e->selElse, facts, depth + 1));
        default:
            return e;
    }
}

void killFactReads(std::vector<MemFact>& facts, uint32_t dst) {
    if (dst == rv::X0) return;
    facts.erase(std::remove_if(facts.begin(), facts.end(), [&](const MemFact& f) {
                    std::unordered_set<uint32_t> reads;
                    factReads(f, reads);
                    return reads.count(dst) != 0;
                }),
                facts.end());
}

// Two facts/stores are provably disjoint only when both roots are absolute
// Imm addresses whose byte ranges do not overlap; every other root pairing
// may alias at runtime, so the older fact must be killed.
bool storeFactDisjoint(const MemFact& f, const ExprPtr& root, int64_t off,
                       int64_t width) {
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
                    uint32_t width, uint32_t fpSize = 0, bool recordFact = true) {
    auto [root, off] = addrBaseOffset(addr);
    const int64_t no = off, nw = width;
    std::vector<MemFact> kept;
    kept.reserve(facts.size() + 1);
    for (const MemFact& f : facts) {
        const int64_t fo = f.offset, fw = f.width;
        if (!sameExpr(f.addr, root)) {
            if (storeFactDisjoint(f, root, no, nw)) kept.push_back(f);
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
void transferStoreFacts(const BasicBlock& block, std::vector<MemFact>& facts) {
    for (const auto& stmt : block.stmts) {
        switch (stmt.kind) {
            case StmtKind::Assign:
                killFactReads(facts, stmt.dst);
                break;
            case StmtKind::Store:
                applyStoreFact(facts, stmt.addr, stmt.value, stmt.width,
                               stmt.fpSize, !stmt.atomic);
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
std::vector<MemFact> meetFacts(const std::vector<const std::vector<MemFact>*>& sets) {
    if (sets.empty()) return {};
    std::vector<MemFact> out = *sets[0];
    for (size_t i = 1; i < sets.size() && !out.empty(); ++i) {
        std::vector<MemFact> next;
        for (const auto& f : out) {
            for (const auto& g : *sets[i]) {
                if (sameFact(f, g)) {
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
void forwardStoresAcrossBlocks(Function& fn) {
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
            std::vector<MemFact> in = b == fn.entry ? std::vector<MemFact>{} : meetFacts(sets);
            std::vector<MemFact> out = in;
            transferStoreFacts(fn.blocks[b], out);
            if (!sameFacts(in, inFacts[b]) || !sameFacts(out, outFacts[b])) {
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
                    killFactReads(facts, stmt.dst);
                    break;
                case StmtKind::Store:
                    stmt.addr = forwardLoadsWithFacts(stmt.addr, facts);
                    stmt.value = forwardLoadsWithFacts(stmt.value, facts);
                    applyStoreFact(facts, stmt.addr, stmt.value, stmt.width,
                                   stmt.fpSize, !stmt.atomic);
                    break;
                case StmtKind::Call:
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

}  // namespace

namespace {

// ---------------------------------------------------------------------------
// Variadic (`...`) detection
// ---------------------------------------------------------------------------

// `base`, `base + k`, `base - k` address shapes yield the constant offset.
bool frameBaseOffset(const ExprPtr& addr, uint32_t base, int64_t& off) {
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
struct ArgSave {
    int idx;        // a0..a7 -> 0..7
    int64_t off;    // slot offset (or pseudo-slot depth for promoted frames)
};

// True when `saves` holds >= 4 distinct argument registers at consecutive
// 4-byte offsets — the shape of the ABI register save area a variadic
// prologue writes (`sw a0..a7, 0..28(base)`).
bool hasArgSaveRun(const std::vector<ArgSave>& saves) {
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
bool detectVarArgs(const Function& fn) {
    constexpr uint32_t kSlotBase = 0x100;
    constexpr uint32_t kSlotLimit = 0x100 + 1024;
    // Save-area bases: sp plus the callee-saved frame-pointer candidates
    // (s0=8, s1=9, s2..s11=18..27 — the rv namespace only names S0/S1/S2/
    // S11, so the range is spelled numerically).
    std::vector<uint32_t> saveBases = {rv::SP, rv::S0, rv::S1};
    for (uint32_t r = rv::S2; r <= rv::S11; ++r) saveBases.push_back(r);

    std::map<uint32_t, std::vector<ArgSave>> memSaves;
    std::vector<ArgSave> slotSaves;
    std::unordered_map<uint32_t, std::vector<ExprPtr>> defs;

    const auto argIdxOf = [](const ExprPtr& v, int& idx) {
        return v && v->kind == Expr::Kind::Reg &&
               argRegIndex(v->reg, idx);
    };

    for (const auto& block : fn.blocks) {
        for (const auto& s : block.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    if (s.dst != rv::X0 && s.value)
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
                    if (!s.fpSize && s.width == 4 && s.addr) {
                        int idx;
                        if (argIdxOf(s.value, idx)) {
                            for (uint32_t base : saveBases) {
                                int64_t off;
                                if (frameBaseOffset(s.addr, base, off)) {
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

    bool saved = hasArgSaveRun(slotSaves);
    for (const auto& [base, saves] : memSaves)
        if (!saved && hasArgSaveRun(saves)) saved = true;
    if (!saved) return false;

    // Memory-derived registers: a va_list walk is driven by fields loaded
    // from the va_list struct itself (gp_offset, fp_offset,
    // overflow_arg_area). Ordinary stack indexing `p = sp + i` uses a
    // register-computed index, so requiring a load-derived operand keeps
    // plain frame arrays from false-positiving.
    const std::function<bool(const ExprPtr&, int)> containsLoad =
        [&](const ExprPtr& e, int depth) -> bool {
        if (!e || depth > 16) return false;
        if (e->kind == Expr::Kind::Load) return true;
        return containsLoad(e->lhs, depth + 1) ||
               containsLoad(e->rhs, depth + 1) ||
               containsLoad(e->selElse, depth + 1);
    };
    std::unordered_set<uint32_t> loadRegs;
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [d, es] : defs) {
            if (loadRegs.count(d)) continue;
            for (const ExprPtr& e : es) {
                std::unordered_set<uint32_t> r;
                collectReads(e, r);
                bool hit = containsLoad(e, 0);
                if (!hit)
                    for (uint32_t q : r)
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
        for (const auto& [d, es] : defs) {
            if (frameRegs.count(d)) continue;
            for (const ExprPtr& e : es) {
                std::unordered_set<uint32_t> r;
                collectReads(e, r);
                bool hit = r.count(rv::SP) != 0;
                if (!hit)
                    for (uint32_t q : r)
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
            bool hit = r.count(rv::SP) != 0;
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
            if (r.count(rv::SP)) { vaWalk = true; return; }
            for (uint32_t q : r)
                if (frameRegs.count(q)) { vaWalk = true; return; }
        }
        for (uint32_t q : r)
            if (computedFrame.count(q)) { vaWalk = true; return; }
    };
    const std::function<void(const ExprPtr&)> walkExpr =
        [&](const ExprPtr& e) {
        if (!e || vaWalk) return;
        switch (e->kind) {
            case Expr::Kind::Load:
                checkAddr(e->lhs);
                walkExpr(e->lhs);
                break;
            case Expr::Kind::Bin:
                walkExpr(e->lhs);
                walkExpr(e->rhs);
                break;
            case Expr::Kind::Un:
                walkExpr(e->lhs);
                break;
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                walkExpr(e->lhs);
                walkExpr(e->rhs);
                walkExpr(e->selElse);
                break;
            default:
                break;
        }
    };

    for (const auto& block : fn.blocks) {
        for (const auto& s : block.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    walkExpr(s.value);
                    break;
                case StmtKind::Store:
                    checkAddr(s.addr);
                    walkExpr(s.addr);
                    walkExpr(s.value);
                    break;
                case StmtKind::Call:
                    walkExpr(s.callee);
                    for (const auto& a : s.args) walkExpr(a);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        const Terminator& t = block.term;
        walkExpr(t.cond);
        walkExpr(t.targetExpr);
        walkExpr(t.switchIndex);
        walkExpr(t.retVal);
        for (const auto& a : t.tailArgs) walkExpr(a);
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
bool exprFpResult(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 16) return false;
    switch (e->kind) {
        case Expr::Kind::Reg:
            return rv::isFpReg(e->reg);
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

// Classifies one function exit as integer-valued, FP-valued, or unknown.
// A folded retVal decides by its result type; retIsFp (set by
// foldReturnValues from an `fa0 = ...` definition) is authoritative; a bare
// return / fall-off-end takes the register of the latest result-register
// definition in the block; a `call; return` tail is unknown (the callee's
// signature decides, resolved later through CalleeTypes).
enum class RetClass { Int, Fp, Unknown };

RetClass classifyExit(const BasicBlock& block) {
    const Terminator& t = block.term;
    if (t.kind != TermKind::Return &&
        !(t.kind == TermKind::Fall && block.succ.empty()))
        return RetClass::Unknown;
    if (t.kind == TermKind::Return && t.retVal)
        return t.retIsFp || exprFpResult(t.retVal) ? RetClass::Fp
                                                 : RetClass::Int;
    if (t.kind == TermKind::Return && t.retIsFp) return RetClass::Fp;
    // Bare return / fall off the end: find the latest definition of either
    // result register. Calls and syscalls clobber both — stop there.
    for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
        const Stmt& s = block.stmts[i];
        if (s.kind == StmtKind::Assign) {
            if (s.dst == rv::FA0) return RetClass::Fp;
            if (s.dst == rv::A0) return RetClass::Int;
            continue;
        }
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall)
            return RetClass::Unknown;
    }
    return RetClass::Unknown;
}

}  // namespace

Signature analyzeSignature(const Function& fn) {
    const size_t n = fn.blocks.size();
    Signature sig;
    sig.returnsValue = false;
    if (n == 0) return sig;

    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;

    // FP-return pre-scan: classify every function exit. fpReturn requires
    // positive FP evidence and no integer evidence — mixed or ambiguous
    // signatures keep the conservative a0 model.
    bool sawFpRet = false, sawIntRet = false;
    for (const auto& block : fn.blocks) {
        switch (classifyExit(block)) {
            case RetClass::Fp: sawFpRet = true; break;
            case RetClass::Int: sawIntRet = true; break;
            default: break;
        }
    }
    const bool fpReturn = sawFpRet && !sawIntRet;

    // Per-block use/def sets over registers. `touched` collects explicit reads
    // and assignments for the locals list; implicit call clobbers do not count.
    std::vector<std::set<uint32_t>> use(n), def(n);
    std::set<uint32_t> touched;
    // Whether a0 is read anywhere other than the fabricated `return a0;`.
    bool a0Used = false;
    for (size_t i = 0; i < n; ++i) {
        const auto& block = fn.blocks[i];
        const auto noteRead = [&](const ExprPtr& expr) {
            std::unordered_set<uint32_t> reads;
            collectReads(expr, reads);
            for (uint32_t r : reads) {
                if (r == rv::X0) continue;
                if (r == rv::A0) a0Used = true;
                touched.insert(r);
                if (!def[i].count(r)) use[i].insert(r);
            }
        };
        const auto noteWrite = [&](uint32_t r) {
            if (r != rv::X0) def[i].insert(r);
        };
        const auto noteArgReads = [&](int argCount) {
            const int count = argCount >= 0 ? std::min(argCount, 8) : 8;
            for (int j = 0; j < count; ++j) noteRead(Expr::makeReg(rv::A0 + static_cast<uint32_t>(j)));
        };
        const auto noteFpArgReads = [&](int fpArgCount) {
            const int count = fpArgCount >= 0 ? std::min(fpArgCount, 8) : 0;
            for (int j = 0; j < count; ++j)
                noteRead(Expr::makeReg(rv::fpArgRegAt(static_cast<uint32_t>(j))));
        };
        for (const auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    noteRead(stmt.value);
                    noteWrite(stmt.dst);
                    if (stmt.dst != rv::X0) touched.insert(stmt.dst);
                    if (stmt.dst == rv::A0) sig.returnsValue = true;
                    break;
                case StmtKind::Store:
                    noteRead(stmt.addr);
                    noteRead(stmt.value);
                    break;
                case StmtKind::Call:
                    noteRead(stmt.callee);
                    // Argument exprs carry the real reads; only slots the
                    // args vector does not cover read their ABI register.
                    {
                        const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                                            : static_cast<int>(stmt.args.size());
                        const size_t na = std::min<size_t>(
                            static_cast<size_t>(std::max(count, 0)), stmt.args.size());
                        for (size_t j = 0; j < na; ++j) {
                            if (stmt.args[j]) noteRead(stmt.args[j]);
                            else noteRead(Expr::makeReg(rv::A0 + static_cast<uint32_t>(j)));
                        }
                        for (int j = static_cast<int>(na); j < count; ++j)
                            noteRead(Expr::makeReg(rv::A0 + static_cast<uint32_t>(j)));
                        noteFpArgReads(stmt.fpArgCount);
                    }
                    // A call clobbers exactly the caller-saved registers —
                    // integer and FP argument registers alike.
                    for (uint32_t r = 1; r < 32; ++r) {
                        if (isCallerSaved(r)) noteWrite(r);
                    }
                    for (uint32_t r = rv::F0; r <= rv::F31; ++r) {
                        if (isCallerSaved(r)) noteWrite(r);
                    }
                    // a0 may hold the callee's result at a return.
                    sig.returnsValue = true;
                    break;
                case StmtKind::Syscall:
                    // Only ecall/ebreak model the ABI clobber/return-value
                    // contract; privileged pseudo-syscalls (mret/sret/uret/
                    // wfi/sfence.vma/fence.i) preserve registers and produce
                    // no result (matches collectStmtDefs/collectStmtReadsAll).
                    if (stmt.syscallNum <= 1) {
                        // ecall/ebreak read a0..a7 as trap arguments —
                        // without these reads a syscall-only function's
                        // params look dead and its signature collapses.
                        for (uint32_t r = rv::A0; r <= rv::A7; ++r) {
                            noteRead(Expr::makeReg(r));
                            noteWrite(r);
                        }
                        for (uint32_t r = rv::T0; r <= rv::T2; ++r) noteWrite(r);
                        for (uint32_t r = rv::T3; r <= rv::T6; ++r) noteWrite(r);
                        sig.returnsValue = true;
                    }
                    break;
            }
        }
        noteRead(block.term.cond);
        noteRead(block.term.targetExpr);
        noteRead(block.term.switchIndex);
        noteRead(block.term.retVal);
        if (block.term.kind == TermKind::Return) {
            if (block.term.retVal) {
                // The folded return value is explicit: the function returns
                // whatever it computes, and the result register is no
                // longer read implicitly.
                sig.returnsValue = true;
            } else if (fpReturn) {
                // FP return: the bare `return fa0` reads fa0, not a0.
                if (!def[i].count(rv::FA0)) use[i].insert(rv::FA0);
            } else if (!def[i].count(rv::A0)) {
                // Liveness only: the return reads whatever a0 holds, but that
                // is not a genuine use for type recovery (see the phantom
                // check below). Read-before-write still applies: a block that
                // defines a0 before returning does not expose it upward.
                use[i].insert(rv::A0);
            }
        } else if (block.term.kind == TermKind::TailCall) {
            if (!block.term.tailArgs.empty()) {
                for (const auto& a : block.term.tailArgs)
                    if (a) noteRead(a);
            } else {
                noteArgReads(block.term.argCount);
            }
            noteFpArgReads(block.term.fpArgCount);
            sig.returnsValue = true;
        } else if (block.term.kind == TermKind::IndirectJump) {
            // Unknown control flow: stay conservative about the return type.
            sig.returnsValue = true;
        } else if (block.term.kind == TermKind::CondJump) {
            // A branch leaving the function is emitted as a conditional tail
            // call, so its argument registers are read here.
            if (!blockAt.count(block.term.target) || !blockAt.count(block.term.fallthrough)) {
                noteArgReads(block.term.argCount);
                noteFpArgReads(block.term.fpArgCount);
                sig.returnsValue = true;
            }
        }
    }

    // Backward liveness fixpoint: liveIn = use ∪ (liveOut − def). Parameters
    // are the argument registers live at the entry, independent of the order
    // blocks happen to be stored in.
    std::vector<std::set<uint32_t>> liveIn(n), liveOut(n);
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = n; i-- > 0;) {
            liveOut[i].clear();
            for (int succ : fn.blocks[i].succ) {
                if (succ >= 0 && static_cast<size_t>(succ) < n) {
                    liveOut[i].insert(liveIn[succ].begin(), liveIn[succ].end());
                }
            }
            std::set<uint32_t> newIn = use[i];
            for (uint32_t r : liveOut[i]) {
                if (!def[i].count(r)) newIn.insert(r);
            }
            if (newIn != liveIn[i]) {
                liveIn[i] = std::move(newIn);
                changed = true;
            }
        }
    }

    const size_t entry = (fn.entry >= 0 && static_cast<size_t>(fn.entry) < n) ? static_cast<size_t>(fn.entry) : 0;
    for (uint32_t r : liveIn[entry]) {
        // Integer a0..a7 and FP fa0..fa7 are both ABI argument registers;
        // sorting below places every FP register after the integer ones,
        // matching the independent-sequence ABI layout.
        if (isArgReg(r) || rv::isFpArgReg(r)) sig.params.push_back(r);
    }
    // Return-type recovery. During the scan sig.returnsValue accumulated
    // "a0 is defined here" (explicit write, call, syscall, tail call). If a0
    // is never defined and its only read is the return itself, the function
    // returns void: the live-in a0 is a phantom parameter, so drop it. Any
    // other genuine use of a0 keeps the conservative int32_t type. An
    // FP-returning function (fa0 carries the result) is a value return too.
    sig.fpReturn = fpReturn;
    if (fpReturn) sig.returnsValue = true;
    if (sig.returnsValue || a0Used) {
        sig.returnsValue = true;
    } else {
        sig.params.erase(std::remove(sig.params.begin(), sig.params.end(), rv::A0),
                         sig.params.end());
    }

    // Locals: every other register explicitly read or assigned in the function.
    for (uint32_t r : touched) {
        if (std::find(sig.params.begin(), sig.params.end(), r) == sig.params.end()) {
            sig.locals.push_back(r);
        }
    }
    // a0 can be referenced only implicitly — a call result (`a0 = f()`) or
    // the bare `return a0` / fall-off-end return — with no explicit assign
    // or read to mark it touched. It still needs a declaration.
    if (sig.returnsValue &&
        std::find(sig.params.begin(), sig.params.end(), rv::A0) == sig.params.end() &&
        std::find(sig.locals.begin(), sig.locals.end(), rv::A0) == sig.locals.end()) {
        for (const auto& block : fn.blocks) {
            const bool viaCall =
                !block.stmts.empty() && block.stmts.back().retResult;
            bool need = !viaCall &&
                        ((block.term.kind == TermKind::Return && !block.term.retVal) ||
                         block.term.kind == TermKind::Fall ||
                         block.term.kind == TermKind::TailCall ||
                         (block.term.kind == TermKind::CondJump &&
                          (!blockAt.count(block.term.target) ||
                           !blockAt.count(block.term.fallthrough))));
            for (const auto& s : block.stmts)
                if (s.kind == StmtKind::Call && s.resultUsed && !s.retResult) need = true;
            if (need) {
                sig.locals.push_back(rv::A0);
                break;
            }
        }
    }
    // fa0 gets the same treatment for FP returns: referenced only implicitly
    // (a `fa0 = f()` FP call result or the bare `return fa0`), it still needs
    // a declaration.
    if (sig.fpReturn &&
        std::find(sig.params.begin(), sig.params.end(), rv::FA0) == sig.params.end() &&
        std::find(sig.locals.begin(), sig.locals.end(), rv::FA0) == sig.locals.end()) {
        for (const auto& block : fn.blocks) {
            const bool viaCall =
                !block.stmts.empty() && block.stmts.back().retResult;
            bool need = !viaCall &&
                        ((block.term.kind == TermKind::Return && !block.term.retVal) ||
                         block.term.kind == TermKind::Fall);
            for (const auto& s : block.stmts)
                if (s.kind == StmtKind::Call && s.fpResultUsed && !s.retResult)
                    need = true;
            if (need) {
                sig.locals.push_back(rv::FA0);
                break;
            }
        }
    }
    std::sort(sig.params.begin(), sig.params.end());
    std::sort(sig.locals.begin(), sig.locals.end());
    sig.variadic = detectVarArgs(fn);
    // Ghidra-paramid-style use ranking: input/output/address/escape facts
    // per ABI argument register. params stays the authoritative input list
    // (paramUse.input coincides with entry liveness); the extra flags let
    // consumers rank hidden output params and pointer-likely arguments.
    sig.paramUse = classifyParamUses(fn);
    return sig;
}

bool detectSretReturn(
    const Function& fn, const Signature& sig,
    const std::unordered_map<uint32_t, std::string>* types) {
    if (!sig.returnsValue || !types) return false;
    // a0 must arrive as an argument (live-in at entry).
    if (std::find(sig.params.begin(), sig.params.end(), rv::A0) ==
        sig.params.end())
        return false;
    // Pointer-typed a0: inferRegTypes only recovers a pointer when every
    // read is address-compatible, which doubles as the "never read as a
    // scalar" veto.
    const auto tit = types->find(rv::A0);
    if (tit == types->end() ||
        tit->second.find('*') == std::string::npos)
        return false;

    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);

    // Register definitions (Assign only) feed the a0-derived set: pointer
    // copies and `+`/`-` offsets of a derived register stay derived.
    // entryOk[d] is true only when EVERY definition of d sits in the entry
    // block — entry dominates every return, so such a register provably
    // holds its entry-block value on all paths (a conditional copy like
    // `if (c) a1 = a0` must not qualify `a1` as "same as a0").
    const BasicBlock* entryBlock =
        (fn.entry >= 0 && fn.entry < static_cast<int>(fn.blocks.size()))
            ? &fn.blocks[fn.entry]
            : nullptr;
    std::unordered_map<uint32_t, std::vector<ExprPtr>> defs;
    std::unordered_map<uint32_t, bool> entryOk;
    for (const auto& b : fn.blocks) {
        const bool inEntry = entryBlock && &b == entryBlock;
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign && s.dst != rv::X0 && s.value) {
                defs[s.dst].push_back(s.value);
                auto [it, ins] = entryOk.emplace(s.dst, inEntry);
                if (!ins) it->second = it->second && inEntry;
            }
        }
    }

    // Any call/syscall/tail-call/escaping jump clobbers or replaces a0, so
    // the returned a0 can no longer be the incoming sret pointer.
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall)
                return false;
        }
        const Terminator& t = b.term;
        if (t.kind == TermKind::TailCall ||
            (t.kind == TermKind::IndirectJump && !t.isSwitch))
            return false;
        if (t.kind == TermKind::CondJump &&
            (!blockStarts.count(t.target) ||
             !blockStarts.count(t.fallthrough)))
            return false;
    }

    const auto addrShape = [](const ExprPtr& e) {
        if (!e) return false;
        if (e->kind == Expr::Kind::Reg) return true;
        if (e->kind == Expr::Kind::Bin)
            return e->binOp == BinOp::Add || e->binOp == BinOp::Sub;
        return false;
    };
    const auto readsSet = [&](const ExprPtr& e,
                              const std::unordered_set<uint32_t>& set) {
        std::unordered_set<uint32_t> r;
        collectReads(e, r);
        for (uint32_t q : r)
            if (q != rv::X0 && set.count(q)) return true;
        return false;
    };

    // `same`: registers provably holding the *incoming* a0 value — bare
    // Reg copies only, and ORDER matters inside the entry block: the swap
    // `a0 = a1; a1 = a0` must not qualify `a1` (its "copy of a0" executes
    // after a0 already holds arg1). Since every qualifying def sits in the
    // entry block (entryOk) and entry dominates all returns, simulate the
    // block forward tracking which registers currently hold incoming a0.
    // `a0 = s0` restores and `s0 = a0` callee-saved copies qualify;
    // `p += 1` does not, so a function returning an advanced pointer
    // (retp) is rejected.
    std::unordered_set<uint32_t> same{rv::A0};
    if (entryBlock) {
        for (const Stmt& s : entryBlock->stmts) {
            if (s.kind != StmtKind::Assign || s.dst == rv::X0 || !s.value)
                continue;
            const bool keeps =
                s.value->kind == Expr::Kind::Reg &&
                same.count(s.value->reg) != 0;
            if (keeps) same.insert(s.dst);
            else same.erase(s.dst);
        }
    }
    // The simulation only saw the entry block — a register also defined
    // elsewhere can hold a foreign value on other paths, so membership is
    // restricted to registers whose EVERY definition is in the entry
    // block (a0 itself is exempt: its out-of-entry defs are vetted by the
    // all-defs-Reg-same check below).
    for (auto it = same.begin(); it != same.end();) {
        if (*it != rv::A0) {
            const auto eok = entryOk.find(*it);
            if (eok == entryOk.end() || !eok->second) {
                it = same.erase(it);
                continue;
            }
        }
        ++it;
    }

    // `derived`: registers holding an a0-derived *address* — copies plus
    // `+`/`-` offsets (`p + 4`, `end = p + n`). Store-base evidence only;
    // the return value itself must stay in `same`.
    std::unordered_set<uint32_t> derived{rv::A0};
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [d, es] : defs) {
            if (derived.count(d) || es.empty()) continue;
            const auto eok = entryOk.find(d);
            if (eok == entryOk.end() || !eok->second) continue;
            // EVERY definition must stay a0-derived — a single foreign def
            // means the register can hold a non-sret address on some path.
            bool all = true;
            for (const ExprPtr& e : es) {
                if (!addrShape(e) || !readsSet(e, derived)) {
                    all = false;
                    break;
                }
            }
            if (all) {
                derived.insert(d);
                changed = true;
            }
        }
    }

    // Every a0 definition must preserve the incoming value: a bare copy
    // of a `same` register (`a0 = s0` restore). `a0 = a0 + 1`, loads, or
    // foreign values all break the sret contract.
    const auto ait = defs.find(rv::A0);
    if (ait != defs.end()) {
        for (const ExprPtr& e : ait->second) {
            if (!e || e->kind != Expr::Kind::Reg || !same.count(e->reg))
                return false;
        }
    }

    // Store-base evidence: some store address reads a derived register.
    bool storeThrough = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Store) continue;
            std::unordered_set<uint32_t> r;
            collectReads(s.addr, r);
            for (uint32_t q : r)
                if (derived.count(q)) { storeThrough = true; break; }
            if (storeThrough) break;
        }
        if (storeThrough) break;
    }
    if (!storeThrough) return false;

    // Every return must yield the *same* pointer: a bare `return` reads
    // a0 (kept value-identical by the def check above), a folded retVal
    // must be a bare Reg copy of a `same` register. `return *p`,
    // `return p + 4`, `return 0` all fail — the callee returns something
    // other than the hidden pointer.
    for (const auto& b : fn.blocks) {
        if (b.term.kind != TermKind::Return || !b.term.retVal) continue;
        if (b.term.retVal->kind != Expr::Kind::Reg ||
            !same.count(b.term.retVal->reg))
            return false;
    }
    return true;
}

namespace {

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

constexpr uint32_t kParamLiveAll = 0xFFFF;  // a0..a7 | fa0..fa7

// Bit index of an ABI argument register inside the flow masks:
// a0..a7 -> 0..7, fa0..fa7 -> 8..15. -1 for non-argument registers.
int paramUseBit(uint32_t r) {
    if (r >= rv::A0 && r <= rv::A7) return static_cast<int>(r - rv::A0);
    int fi = -1;
    if (rv::fpArgRegIndex(r, fi)) return 8 + fi;
    return -1;
}

uint32_t paramUseReg(int bit) {
    return bit < 8 ? rv::A0 + static_cast<uint32_t>(bit)
                   : rv::fpArgRegAt(static_cast<uint32_t>(bit - 8));
}

// Registers read in memory-address position inside `e`: a Load's whole
// address operand is address context; every other node recurses as value
// context (a nested Load contributes its own address reads).
void collectAddrReads(const ExprPtr& e, std::unordered_set<uint32_t>& out,
                      int depth = 0) {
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
void valueReadsOf(const ExprPtr& e, std::unordered_set<uint32_t>& out) {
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
                     std::unordered_set<uint32_t>& esc) {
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
                valueReadsOf(s.value, esc);
            }
            break;
        case StmtKind::Call:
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
                    valueReadsOf(s.args[j], esc);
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
                     std::unordered_set<uint32_t>& esc) {
    collectAddrReads(t.cond, addr);
    collectAddrReads(t.targetExpr, addr);
    collectAddrReads(t.switchIndex, addr);
    valueReadsOf(t.retVal, esc);
    collectAddrReads(t.retVal, addr);
    for (const auto& a : t.tailArgs) {
        if (!a) continue;
        std::unordered_set<uint32_t> va;
        collectAddrReads(a, va);
        addr.insert(va.begin(), va.end());
        valueReadsOf(a, esc);
    }
}

}  // namespace

ParamUseMap classifyParamUses(const Function& fn) {
    ParamUseMap result;
    for (int i = 0; i < 16; ++i) result[paramUseReg(i)] = ParamUseInfo{};
    const size_t n = fn.blocks.size();
    if (n == 0) return result;

    // FP-return pre-scan (same classifyExit model as analyzeSignature): a
    // bare `return` reads fa0 for FP returns and a0 otherwise.
    bool sawFpRet = false, sawIntRet = false;
    for (const auto& block : fn.blocks) {
        switch (classifyExit(block)) {
            case RetClass::Fp: sawFpRet = true; break;
            case RetClass::Int: sawIntRet = true; break;
            default: break;
        }
    }
    const bool fpReturn = sawFpRet && !sawIntRet;

    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const int entryIdx =
        (fn.entry >= 0 && static_cast<size_t>(fn.entry) < n)
            ? fn.entry : 0;

    // CFG predecessors in block-index space (succ holds indices).
    std::vector<std::vector<int>> preds(n);
    for (size_t i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ)
            if (s >= 0 && static_cast<size_t>(s) < n)
                preds[static_cast<size_t>(s)].push_back(static_cast<int>(i));

    struct PState { uint32_t live = 0, rd = 0; };
    std::vector<PState> inS(n), outS(n);

    // Per-block transfer: scans statements in order, then the terminator.
    // Records may-events into `result` (idempotent — flags only latch).
    const auto transfer = [&](int b, const PState& in) -> PState {
        PState cur = in;
        const BasicBlock& blk = fn.blocks[b];
        const auto noteRead = [&](uint32_t r, bool addrPos, bool escPos) {
            const int i = paramUseBit(r);
            if (i < 0 || !(cur.live & (1u << i))) return;
            ParamUseInfo& pi = result[paramUseReg(i)];
            pi.input = true;
            pi.address = pi.address || addrPos;
            pi.escapes = pi.escapes || escPos;
            cur.rd |= (1u << i);
        };
        const auto noteStmt = [&](const Stmt& s) {
            std::unordered_set<uint32_t> all, expl, addr, esc;
            collectStmtReadsAll(s, all);
            collectStmtReads(s, expl);
            stmtUseContexts(s, addr, esc);
            // Implicit ABI reads (uncovered call arg slots, FP arg slots,
            // syscall a0..a7) are boundary uses: the value leaves through
            // the call/trap interface.
            for (uint32_t r : all)
                if (!expl.count(r)) esc.insert(r);
            for (uint32_t r : all)
                noteRead(r, addr.count(r) != 0, esc.count(r) != 0);
            std::unordered_set<uint32_t> defs;
            collectStmtDefs(s, defs);
            for (uint32_t r : defs) {
                const int i = paramUseBit(r);
                if (i < 0) continue;
                const uint32_t bit = 1u << i;
                if (cur.live & bit) {
                    // Overwriting a param value no path has read yet is
                    // written-before-read (output-param) evidence. When
                    // `rd` is set the read/write order is path-ambiguous —
                    // stay conservative and claim nothing.
                    if (!(cur.rd & bit))
                        result[paramUseReg(i)].output = true;
                    cur.live &= ~bit;
                    cur.rd &= ~bit;
                }
            }
        };
        for (const auto& s : blk.stmts) noteStmt(s);

        const Terminator& t = blk.term;
        std::unordered_set<uint32_t> all, expl, addr, esc;
        const bool leaves = !blockStarts.count(t.target) ||
                            !blockStarts.count(t.fallthrough);
        collectTermReadsAll(t, all, leaves);
        collectReads(t.cond, expl);
        collectReads(t.targetExpr, expl);
        collectReads(t.retVal, expl);
        collectReads(t.switchIndex, expl);
        for (const auto& a : t.tailArgs) collectReads(a, expl);
        termUseContexts(t, addr, esc);
        for (uint32_t r : all)
            if (!expl.count(r)) esc.insert(r);
        if (t.kind == TermKind::Return && !t.retVal) {
            // collectTermReadsAll conservatively reports BOTH a0 and fa0
            // for a bare return; mirror analyzeSignature's choice — fa0
            // for FP returns, a0 otherwise.
            all.clear();
            all.insert(fpReturn ? rv::FA0 : rv::A0);
            expl.clear();
            esc.clear();
            esc.insert(fpReturn ? rv::FA0 : rv::A0);
        }
        for (uint32_t r : all)
            noteRead(r, addr.count(r) != 0, esc.count(r) != 0);
        return cur;
    };

    // Forward fixpoint: in[b] = entry-init (entry block only) union
    // out[preds]. Masks only grow, so this converges; the cap is a
    // safety valve — partial flags remain valid may-facts.
    for (int iter = 0; iter < 4096; ++iter) {
        bool changed = false;
        for (size_t b = 0; b < n; ++b) {
            PState in;
            if (b == static_cast<size_t>(entryIdx)) in.live = kParamLiveAll;
            for (int p : preds[b]) {
                in.live |= outS[p].live;
                in.rd |= outS[p].rd;
            }
            if (in.live == inS[b].live && in.rd == inS[b].rd) continue;
            inS[b] = in;
            const PState o = transfer(static_cast<int>(b), in);
            if (o.live != outS[b].live || o.rd != outS[b].rd) {
                outS[b] = o;
                changed = true;
            }
        }
        if (!changed) break;
    }
    return result;
}

// Fold `a0 = expr; return` into Terminator::retVal so the emitter prints
// `return expr` directly — Return has no expression slot, so without this
// the copy assignment can never be propagated away. The assign is erased
// only when a0 has no other reads between it and the return; otherwise it
// stays for its remaining readers while the return still prints the expr.
void foldReturnValues(BasicBlock& block) {
    if (block.term.kind != TermKind::Return || block.term.retVal) return;
    // `call; return` -> `return f(...)`: the call leaves its result in a0,
    // which the return reads immediately after — nothing can intervene.
    if (!block.stmts.empty() && block.stmts.back().kind == StmtKind::Call) {
        block.stmts.back().retResult = true;
        return;
    }
    // Latest return-register definition wins; a call/syscall defines the
    // result registers implicitly and cannot fold (its result is not an
    // Assign value). Both a0 (integer) and fa0 (float/double) are scanned —
    // whichever is defined closest to the return carries the result.
    int defIdx = -1;
    uint32_t retReg = rv::A0;
    for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
        const Stmt& s = block.stmts[i];
        if (s.kind == StmtKind::Assign &&
            (s.dst == rv::A0 || s.dst == rv::FA0)) {
            defIdx = i;
            retReg = s.dst;
            break;
        }
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) break;
    }
    if (defIdx < 0 || !block.stmts[defIdx].value) return;
    const ExprPtr& value = block.stmts[defIdx].value;
    // retVal is evaluated at the return, so every register the value reads
    // must be unchanged between the assign and the terminator. A call or
    // syscall cannot appear here (it would define the result registers and
    // have stopped the backward scan), leaving plain Assign redefinitions
    // as the hazard.
    std::unordered_set<uint32_t> vreads;
    collectReads(value, vreads);
    bool retReadAfter = false;
    bool storeBetween = false;
    for (int j = defIdx + 1; j < static_cast<int>(block.stmts.size()); ++j) {
        const Stmt& t = block.stmts[j];
        if (t.kind == StmtKind::Assign) {
            if (vreads.count(t.dst)) return;  // value would read a new value
            std::unordered_set<uint32_t> reads;
            collectStmtReadsAll(t, reads);
            if (reads.count(retReg)) retReadAfter = true;
        } else if (t.kind == StmtKind::Store) {
            storeBetween = true;
            std::unordered_set<uint32_t> reads;
            collectStmtReadsAll(t, reads);
            if (reads.count(retReg)) retReadAfter = true;
        }
    }
    // retVal re-evaluates `value` at the return: an intervening Store may
    // clobber memory a Load inside `value` observes (`t = *p; *p = k;
    // return t` must return the OLD *p). Impure values cannot cross a store.
    if (storeBetween && !isPure(value)) return;
    // A self-referential def (`a0 = f(a0)`) may fold only when the assign is
    // erased: retVal evaluates at the return where the register already
    // holds the new value, so `f(a0)` would read it twice. With later
    // result-register reads the assign must stay a statement and the return
    // keeps the implicit `return a0`/`return fa0`.
    if (retReadAfter && vreads.count(retReg)) return;
    block.term.retVal = value;
    block.term.retIsFp = (retReg == rv::FA0);
    if (!retReadAfter) block.stmts.erase(block.stmts.begin() + defIdx);
}

// `r = -r` and `r = ~r` are self-inverse: two adjacent identical assignments
// cancel to a no-op. Returns a cancellation key (dst/op packed) or 0.
uint64_t selfInverseKey(const Stmt& s) {
    if (s.kind != StmtKind::Assign || !s.value ||
        s.value->kind != Expr::Kind::Un) return 0;
    if (s.value->unOp != UnOp::Neg && s.value->unOp != UnOp::BitNot) return 0;
    const ExprPtr& o = s.value->lhs;
    if (!o || o->kind != Expr::Kind::Reg || o->reg != s.dst || s.dst == rv::X0) return 0;
    return (static_cast<uint64_t>(s.dst) << 8) |
           static_cast<uint64_t>(s.value->unOp == UnOp::Neg ? 1 : 2);
}

// Replace every Reg(reg) read in `e` with `repl`, counting occurrences.
// Used by adjacent same-dst assign composition below.
static ExprPtr substRegReads(const ExprPtr& e, uint32_t reg, const ExprPtr& repl,
                      int& count, int depth = 0) {
    if (!e || depth > 16) return e;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == reg) {
                ++count;
                return repl;
            }
            return e;
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp,
                                 substRegReads(e->lhs, reg, repl, count, depth + 1),
                                 substRegReads(e->rhs, reg, repl, count, depth + 1));
        case Expr::Kind::Un:
            return Expr::makeUn(e->unOp,
                                substRegReads(e->lhs, reg, repl, count, depth + 1));
        case Expr::Kind::Load:
            return Expr::makeLoad(substRegReads(e->lhs, reg, repl, count, depth + 1),
                                  e->width, e->signExt, e->fpSize);
        case Expr::Kind::Select:
            return Expr::makeSelect(
                substRegReads(e->lhs, reg, repl, count, depth + 1),
                substRegReads(e->rhs, reg, repl, count, depth + 1),
                substRegReads(e->selElse, reg, repl, count, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                substRegReads(e->lhs, reg, repl, count, depth + 1),
                substRegReads(e->rhs, reg, repl, count, depth + 1),
                substRegReads(e->selElse, reg, repl, count, depth + 1));
        default:
            return e;
    }
}

namespace {
// Entry-block constant propagation, defined below with the const-call
// evaluator: a register with exactly one Assign in the whole function,
// defined in the entry block with a constant value, holds that value at
// every read — the entry block dominates all others, so only earlier
// entry-block statements and the definition's own value are excluded.
// Same-block substitution cannot see these reads when they sit in a
// successor's terminator (e.g. `t1 = 1` feeding a loop header's
// condition). Caller-saved registers are skipped when the function
// contains a call/syscall clobber, and a0..a7 are skipped outright: tail
// calls and function-leaving branches read them implicitly, and an erased
// assign would leave the ABI register unwritten.
void propagateEntryConsts(Function& fn);

// Redundant load elimination (intra-block): a second load of the same
// address with the same width and sign extension can reuse the first
// load's destination register when no store/call/syscall intervenes and
// neither the address registers nor the result register are redefined.
// Only whole-value loads are recorded, so `x = *p + 1` never claims x
// holds *p.
struct LoadFact {
    ExprPtr addr;
    uint32_t width = 0;
    bool signExt = true;
    uint32_t fpSize = 0;  // nonzero = FP-typed load (flw/fld)
    uint32_t dst = 0;
    std::unordered_set<uint32_t> addrReads;
};

ExprPtr dedupLoads(const ExprPtr& e, const std::vector<LoadFact>& facts,
                   int depth = 0) {
    if (!e || depth > 32) return e;
    if (e->kind == Expr::Kind::Load) {
        for (auto it = facts.rbegin(); it != facts.rend(); ++it)
            if (it->width == e->width && it->signExt == e->signExt &&
                it->fpSize == e->fpSize &&
                sameExpr(it->addr, e->lhs))
                return Expr::makeReg(it->dst);
        return Expr::makeLoad(dedupLoads(e->lhs, facts, depth + 1),
                              e->width, e->signExt, e->fpSize);
    }
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp, dedupLoads(e->lhs, facts, depth + 1),
                                 dedupLoads(e->rhs, facts, depth + 1));
        case Expr::Kind::Un:
            return Expr::makeUn(e->unOp, dedupLoads(e->lhs, facts, depth + 1));
        case Expr::Kind::Select:
            return Expr::makeSelect(dedupLoads(e->lhs, facts, depth + 1),
                                    dedupLoads(e->rhs, facts, depth + 1),
                                    dedupLoads(e->selElse, facts, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                                 dedupLoads(e->lhs, facts, depth + 1),
                                 dedupLoads(e->rhs, facts, depth + 1),
                                 dedupLoads(e->selElse, facts, depth + 1));
        default:
            return e;
    }
}

void eliminateRedundantLoads(Function& fn) {
    for (auto& block : fn.blocks) {
        std::vector<LoadFact> facts;
        const auto killForWrite = [&](uint32_t dst) {
            if (dst == rv::X0) return;
            facts.erase(std::remove_if(facts.begin(), facts.end(),
                                       [&](const LoadFact& f) {
                                           return f.dst == dst ||
                                                  f.addrReads.count(dst) != 0;
                                       }),
                        facts.end());
        };
        for (auto& stmt : block.stmts) {
            // Rewrite reads first: the statement's own writes take effect
            // only after its expressions are evaluated.
            switch (stmt.kind) {
                case StmtKind::Assign:
                    stmt.value = dedupLoads(stmt.value, facts);
                    break;
                case StmtKind::Store:
                    stmt.addr = dedupLoads(stmt.addr, facts);
                    stmt.value = dedupLoads(stmt.value, facts);
                    break;
                case StmtKind::Call:
                    stmt.callee = dedupLoads(stmt.callee, facts);
                    for (auto& arg : stmt.args) arg = dedupLoads(arg, facts);
                    break;
                case StmtKind::Syscall:
                    break;
            }
            switch (stmt.kind) {
                case StmtKind::Assign:
                    killForWrite(stmt.dst);
                    if (stmt.value && stmt.dst != rv::X0 &&
                        stmt.value->kind == Expr::Kind::Load) {
                        LoadFact f;
                        f.addr = stmt.value->lhs;
                        f.width = stmt.value->width;
                        f.signExt = stmt.value->signExt;
                        f.fpSize = stmt.value->fpSize;
                        f.dst = stmt.dst;
                        collectReads(f.addr, f.addrReads);
                        facts.push_back(std::move(f));
                    }
                    break;
                case StmtKind::Store:
                case StmtKind::Call:
                case StmtKind::Syscall:
                    facts.clear();  // memory may have changed
                    break;
            }
        }
        block.term.cond = dedupLoads(block.term.cond, facts);
        block.term.targetExpr = dedupLoads(block.term.targetExpr, facts);
        block.term.switchIndex = dedupLoads(block.term.switchIndex, facts);
        block.term.retVal = dedupLoads(block.term.retVal, facts);
        for (auto& arg : block.term.tailArgs) arg = dedupLoads(arg, facts);
    }
}
// Tail-merge identical bare returns: two statement-free `return E` blocks
// (or bare `return`s, which both read a0 implicitly) do exactly the same
// thing, so predecessors of the later one are retargeted to the earliest
// match. This collapses `if (c) { ...; return a0; } return a0;` into
// `if (c) { ...; } return a0;` — the guarded body's exit now reaches the
// same continuation as the unguarded path. Only Jump/CondJump edges can be
// retargeted (Fall successors are positional and IndirectJump arms are
// left alone); partial merges are still sound.
void mergeIdenticalReturns(Function& fn) {
    std::vector<int> rets;
    for (const auto& b : fn.blocks)
        if (b.term.kind == TermKind::Return && b.stmts.empty())
            rets.push_back(b.id);
    for (size_t i = 0; i < rets.size(); ++i) {
        BasicBlock& loser = fn.blocks[rets[i]];
        int win = -1;
        for (size_t j = 0; j < i; ++j) {
            const BasicBlock& w = fn.blocks[rets[j]];
            const bool same =
                (!loser.term.retVal && !w.term.retVal) ||
                (loser.term.retVal && w.term.retVal &&
                 sameExpr(loser.term.retVal, w.term.retVal));
            if (same) { win = rets[j]; break; }
        }
        if (win < 0) continue;
        const uint32_t winStart = fn.blocks[win].start;
        for (auto& p : fn.blocks) {
            Terminator& t = p.term;
            bool hit = false;
            if (t.kind == TermKind::Jump && t.target == loser.start) {
                t.target = winStart;
                hit = true;
            } else if (t.kind == TermKind::CondJump) {
                if (t.target == loser.start) { t.target = winStart; hit = true; }
                if (t.fallthrough == loser.start) {
                    t.fallthrough = winStart;
                    hit = true;
                }
            }
            if (hit)
                for (auto& s : p.succ)
                    if (s == loser.id) s = win;
        }
    }
}
}  // namespace

// Arithmetic idiom recovery. Compilers lower signed `x / 2^k` to
// `(x + ((x >> (32-k)) & (2^k-1))) >> k` and small multiplies like `x * 3`
// to `(x << 1) + x`. Both are exact under RV32 wrap-around semantics, so
// rewriting them back is semantics-preserving and far more readable. The
// divide pattern is also matched through a same-block temp
// (`t = x + bias; d = t >> k`) for the multi-use temps inlining keeps.
namespace {

// The rounding bias of a signed divide-by-2^k: `(x >>s 31) & (2^k-1)`
// replicates the sign into the low k bits (0 for x >= 0, 2^k-1 for x < 0).
// A shift by (32-k) is NOT equivalent for k >= 2 — it extracts the top k
// bits of x, which is nonzero for large positive x. The unmasked logical
// `(u32)x >> 31` yields 0/1, which is only the k == 1 bias.
bool sdivBiasMatch(const ExprPtr& bias, const ExprPtr& x, int64_t k) {
    if (!bias || !x || bias->kind != Expr::Kind::Bin) return false;
    const auto isSignX = [&](const ExprPtr& e, bool arith) {
        return e && e->kind == Expr::Kind::Bin &&
               e->binOp == (arith ? BinOp::Sar : BinOp::Shr) &&
               e->lhs && e->rhs && e->rhs->kind == Expr::Kind::Imm &&
               e->rhs->imm == 31 && sameExpr(e->lhs, x);
    };
    if (bias->binOp == BinOp::And && bias->lhs && bias->rhs &&
        bias->rhs->kind == Expr::Kind::Imm && bias->rhs->imm == ((int64_t(1) << k) - 1))
        return isSignX(bias->lhs, true);
    return k == 1 && bias->binOp == BinOp::Shr && isSignX(bias, false);
}

// `x + bias`  ==>  dividend `x` of a signed divide-by-2^k.
bool sdivAddMatch(const ExprPtr& e, ExprPtr& xOut, int64_t k) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add ||
        !e->lhs || !e->rhs)
        return false;
    for (int o = 0; o < 2; ++o) {
        const ExprPtr& x = o ? e->rhs : e->lhs;
        const ExprPtr& bias = o ? e->lhs : e->rhs;
        if (sdivBiasMatch(bias, x, k)) {
            xOut = x;
            return true;
        }
    }
    return false;
}

// `(x + bias) >> k` (arithmetic)  ==>  `x / 2^k`  (signed, truncating).
bool sdivPow2Match(const ExprPtr& e, ExprPtr& xOut, int64_t& kOut) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Sar ||
        !e->rhs || e->rhs->kind != Expr::Kind::Imm)
        return false;
    const int64_t k = e->rhs->imm;
    if (k < 1 || k > 30)
        return false;
    if (!sdivAddMatch(e->lhs, xOut, k)) return false;
    kOut = k;
    return true;
}

// Raw Div node: Expr::makeBin canonicalizes x / 2^k back into the shift
// idiom, which is exactly what this pass is undoing.
ExprPtr makeRawDivPow2(const ExprPtr& x, int64_t k) {
    auto e = std::make_shared<Expr>();
    e->kind = Expr::Kind::Bin;
    e->binOp = BinOp::Div;
    e->lhs = x;
    e->rhs = Expr::makeImm(int64_t(1) << k);
    return e;
}

// Defined below with the other liveness helpers.
std::vector<std::set<uint32_t>> liveOutSets(const Function& fn);

}  // namespace

void recoverArithIdioms(Function& fn) {
    const int nb = static_cast<int>(fn.blocks.size());
    // Per-block Assign defs in program order: reg -> [(stmtIdx, value)].
    std::vector<std::unordered_map<uint32_t, std::vector<std::pair<int, ExprPtr>>>> defs(nb);
    std::vector<std::unordered_map<uint32_t, std::vector<int>>> defIdx(nb);
    std::vector<std::vector<int>> preds(nb);
    for (int i = 0; i < nb; ++i) {
        const auto& b = fn.blocks[static_cast<size_t>(i)];
        for (uint32_t s : b.succ)
            if (s < static_cast<uint32_t>(nb)) preds[s].push_back(i);
        for (int j = 0; j < static_cast<int>(b.stmts.size()); ++j) {
            const Stmt& st = b.stmts[static_cast<size_t>(j)];
            if (st.kind == StmtKind::Assign && st.dst != rv::X0 && st.value) {
                defs[i][st.dst].push_back({j, st.value});
                defIdx[i][st.dst].push_back(j);
            }
        }
    }

    // Latest def of `reg` in block `blk` strictly before statement `at`
    // (at == stmts.size() covers the terminator). at < 0 means the def
    // reaching the block's end (latest overall).
    const auto latestDef = [&](int blk, uint32_t reg, int at)
        -> const std::pair<int, ExprPtr>* {
        const auto mi = defs[blk].find(reg);
        if (mi == defs[blk].end()) return nullptr;
        const auto& v = mi->second;
        for (auto it = v.rbegin(); it != v.rend(); ++it)
            if (at < 0 || it->first < at) return &*it;
        return nullptr;
    };

    // True when def (db, di, dv) of t still describes t's value at the read
    // (ub, at): pure value, no redefinition of t or of any register dv
    // reads inside the (di -> use) window, and no call/syscall when an
    // architectural register is involved (pseudo-regs are immune to ABI
    // clobbers). The window is (di, end-of-db) plus [0, at) of ub — for
    // db == ub it collapses to (di, at). Sound for the cross-block case
    // only because ub has db as its *unique* predecessor: every path to
    // the read passes through db's latest visit, so intermediate blocks
    // cannot leave stale values — they are re-executed through db.
    const auto safeDefUse = [&](int db, int di, uint32_t t, const ExprPtr& dv,
                                int ub, int at) {
        if (!isPure(dv)) return false;
        std::unordered_set<uint32_t> reads;
        collectReads(dv, reads);
        reads.insert(t);
        bool archInvolved = false;
        for (uint32_t q : reads)
            if (q != rv::SP && q < 0x2000) archInvolved = true;
        const auto zoneBad = [&](int blk, int lo, int hi) {
            for (uint32_t q : reads) {
                const auto qi = defIdx[blk].find(q);
                if (qi == defIdx[blk].end()) continue;
                for (int d : qi->second)
                    if (d >= lo && d < hi) return true;
            }
            return false;
        };
        const auto zoneCall = [&](int blk, int lo, int hi) {
            if (!archInvolved) return false;
            const int lim = std::min<int>(
                hi, static_cast<int>(fn.blocks[static_cast<size_t>(blk)].stmts.size()));
            for (int j = std::max(lo, 0); j < lim; ++j) {
                const auto k = fn.blocks[static_cast<size_t>(blk)]
                                   .stmts[static_cast<size_t>(j)].kind;
                if (k == StmtKind::Call || k == StmtKind::Syscall) return true;
            }
            return false;
        };
        const int dn = static_cast<int>(fn.blocks[static_cast<size_t>(db)].stmts.size());
        if (db == ub) {
            if (zoneBad(db, di + 1, at) || zoneCall(db, di + 1, at)) return false;
        } else {
            if (zoneBad(db, di + 1, dn) || zoneCall(db, di + 1, dn) ||
                zoneBad(ub, 0, at) || zoneCall(ub, 0, at))
                return false;
        }
        return true;
    };

    // Temp registers whose defs the split-div rewrite consumed — the only
    // architectural registers eligible for the dead-def sweep below.
    std::unordered_set<uint32_t> orphans;
    // Finds a same-block or unique-predecessor def of `t` whose value is the
    // signed-divide bias sum; returns the dividend expression on success.
    const auto splitDivX = [&](int ub, int at, uint32_t t, int64_t k,
                               ExprPtr& xOut) -> bool {
        if (const auto* d = latestDef(ub, t, at)) {
            if (safeDefUse(ub, d->first, t, d->second, ub, at) &&
                sdivAddMatch(d->second, xOut, k)) {
                orphans.insert(t);
                return true;
            }
        }
        if (preds[ub].size() == 1) {
            const int p = preds[ub][0];
            if (p != ub) {
                if (const auto* d = latestDef(p, t, -1)) {
                    if (safeDefUse(p, d->first, t, d->second, ub, at) &&
                        sdivAddMatch(d->second, xOut, k)) {
                        orphans.insert(t);
                        return true;
                    }
                }
            }
        }
        return false;
    };

    for (int bi = 0; bi < nb; ++bi) {
        auto& b = fn.blocks[static_cast<size_t>(bi)];
        const int n = static_cast<int>(b.stmts.size());
        const std::function<ExprPtr(const ExprPtr&, int)> rw =
            [&](const ExprPtr& e, int at) -> ExprPtr {
            if (!e) return e;
            switch (e->kind) {
                case Expr::Kind::Imm:
                case Expr::Kind::Reg:
                case Expr::Kind::Ssa:
                case Expr::Kind::Opaque:
                    return e;
                default:
                    break;
            }
            // Rebuild by shallow copy, not Expr::makeBin: the makers
            // canonicalize (x / 2^k -> shift idiom, x * 2^k -> shl), which
            // would undo foldPow2DivRem's raw Div/Rem nodes.
            ExprPtr out = e;
            switch (e->kind) {
                case Expr::Kind::Bin: {
                    auto m = std::make_shared<Expr>(*e);
                    m->lhs = rw(e->lhs, at);
                    m->rhs = rw(e->rhs, at);
                    out = m;
                    break;
                }
                case Expr::Kind::Un: {
                    auto m = std::make_shared<Expr>(*e);
                    m->lhs = rw(e->lhs, at);
                    out = m;
                    break;
                }
                case Expr::Kind::Load: {
                    auto m = std::make_shared<Expr>(*e);
                    m->lhs = rw(e->lhs, at);
                    out = m;
                    break;
                }
                case Expr::Kind::Select:
                case Expr::Kind::Fma: {
                    auto m = std::make_shared<Expr>(*e);
                    m->lhs = rw(e->lhs, at);
                    m->rhs = rw(e->rhs, at);
                    m->selElse = rw(e->selElse, at);
                    out = m;
                    break;
                }
                default:
                    break;
            }
            if (!out || out->kind != Expr::Kind::Bin) return out;
            // `(x << k) + x`  ==>  `x * (2^k + 1)`
            if (out->binOp == BinOp::Add) {
                for (int o = 0; o < 2; ++o) {
                    const ExprPtr& s = o ? out->rhs : out->lhs;
                    const ExprPtr& x = o ? out->lhs : out->rhs;
                    if (s && s->kind == Expr::Kind::Bin &&
                        s->binOp == BinOp::Shl && s->rhs &&
                        s->rhs->kind == Expr::Kind::Imm &&
                        s->rhs->imm >= 1 && s->rhs->imm <= 4 && s->lhs &&
                        sameExpr(s->lhs, x)) {
                        out = Expr::makeBin(BinOp::Mul, x,
                            Expr::makeImm((int64_t(1) << s->rhs->imm) + 1));
                        break;
                    }
                }
                return out;
            }
            // `(x + bias) >> k`  ==>  `x / 2^k`, directly or through a temp.
            if (out->binOp == BinOp::Sar) {
                ExprPtr x;
                int64_t k = 0;
                if (sdivPow2Match(out, x, k)) {
                    return makeRawDivPow2(x, k);
                }
                if (out->lhs && out->lhs->kind == Expr::Kind::Reg &&
                    out->rhs && out->rhs->kind == Expr::Kind::Imm &&
                    out->rhs->imm >= 1 && out->rhs->imm <= 30 &&
                    splitDivX(bi, at, out->lhs->reg, out->rhs->imm, x)) {
                    return makeRawDivPow2(x, out->rhs->imm);
                }
            }
            return out;
        };

        for (int i = 0; i < n; ++i) {
            Stmt& stmt = b.stmts[static_cast<size_t>(i)];
            switch (stmt.kind) {
                case StmtKind::Assign:
                    stmt.value = rw(stmt.value, i);
                    break;
                case StmtKind::Store:
                    stmt.addr = rw(stmt.addr, i);
                    stmt.value = rw(stmt.value, i);
                    break;
                case StmtKind::Call:
                    stmt.callee = rw(stmt.callee, i);
                    for (auto& a : stmt.args) a = rw(a, i);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        Terminator& t = b.term;
        t.cond = rw(t.cond, n);
        t.targetExpr = rw(t.targetExpr, n);
        t.switchIndex = rw(t.switchIndex, n);
        t.retVal = rw(t.retVal, n);
        for (auto& a : t.tailArgs) a = rw(a, n);
    }

    // Drop assigns whose pure value is dead — idiom rewrites can orphan the
    // temps they replaced (the sdiv bias sum). Candidates are pseudo-registers
    // (never implicitly read or clobbered) plus the specific architectural
    // temps this pass consumed (`orphans`); a backward liveness walk over
    // explicit reads plus the same implicit ABI reads liveOutSets models
    // (bare `return` reads a0; a tail call or function-leaving CondJump with
    // no folded tailArgs reads a0..a{argCount-1}) keeps those exact.
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const auto liveOut = liveOutSets(fn);
    for (int bi = 0; bi < nb; ++bi) {
        auto& b = fn.blocks[static_cast<size_t>(bi)];
        auto& stmts = b.stmts;
        std::unordered_set<uint32_t> live(liveOut[static_cast<size_t>(bi)].begin(),
                                          liveOut[static_cast<size_t>(bi)].end());
        const Terminator& t = b.term;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            collectReads(e, live);
        for (const auto& a : t.tailArgs) collectReads(a, live);
        if (t.kind == TermKind::Return && !t.retVal) {
            live.insert(rv::A0);
            live.insert(rv::FA0);
        }
        if (t.tailArgs.empty() &&
            (t.kind == TermKind::TailCall ||
             (t.kind == TermKind::CondJump &&
              (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough))))) {
            const int count = t.argCount >= 0 ? std::min(t.argCount, 8) : 8;
            for (int j = 0; j < count; ++j)
                live.insert(rv::A0 + static_cast<uint32_t>(j));
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                live.insert(rv::fpArgRegAt(static_cast<uint32_t>(j)));
        } else if (!t.tailArgs.empty() &&
                   (t.kind == TermKind::TailCall ||
                    (t.kind == TermKind::CondJump &&
                     (!blockStarts.count(t.target) ||
                      !blockStarts.count(t.fallthrough))))) {
            // Folded integer args are explicit exprs; FP args stay implicit.
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                live.insert(rv::fpArgRegAt(static_cast<uint32_t>(j)));
        }
        for (int i = static_cast<int>(stmts.size()) - 1; i >= 0; --i) {
            Stmt& s = stmts[static_cast<size_t>(i)];
            if (s.kind == StmtKind::Assign && s.value &&
                (s.dst >= 0x2000 || orphans.count(s.dst)) &&
                isPure(s.value) && !live.count(s.dst)) {
                stmts.erase(stmts.begin() + i);
                continue;
            }
            switch (s.kind) {
                case StmtKind::Assign:
                    live.erase(s.dst);
                    collectReads(s.value, live);
                    break;
                case StmtKind::Store:
                    collectReads(s.addr, live);
                    collectReads(s.value, live);
                    break;
                case StmtKind::Call:
                case StmtKind::Syscall: {
                    // Canonical models: defs clobber first, then ALL reads
                    // count — explicit args plus implicit ABI slots
                    // (uncovered/null call args, syscall a0..a7). Using
                    // collectStmtReadsAll keeps implicit-read-only values
                    // live; collectStmtDefs avoids over-erasing regs the
                    // statement does not actually write (e.g. ra on syscall).
                    std::unordered_set<uint32_t> defs;
                    collectStmtDefs(s, defs);
                    for (uint32_t r : defs) live.erase(r);
                    collectStmtReadsAll(s, live);
                    break;
                }
            }
        }
    }
}

// SSA-snapshot propagation sweep: rebuild SSA + per-version use
// counts, then substitute same-block reaching definitions into their
// uses (substituteSsa) and forward intra-block store-to-load facts.
// Kept as a self-contained unit so simplifyFunctionOnce can re-run it
// on a fresh snapshot after cross-block forwarding mutates the IR —
// stale pre-pass use counts otherwise keep now-single-use defs alive.
static void ssaPropagateSweep(Function& fn) {
    const SsaForm ssa = constructSsa(fn);
    // Per-version read counts (pre-simplification) gate multi-use inlining:
    // a non-trivial value read more than once keeps its named temporary.
    std::unordered_map<uint32_t, int> useCounts;
    for (const auto& block : fn.blocks) {
        for (int i = 0; i < static_cast<int>(block.stmts.size()); ++i)
            countStmtUses(block.stmts[i], block.id, i, ssa, useCounts);
        countVersionUses(block.term.cond, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts);
        countVersionUses(block.term.targetExpr, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts);
        countVersionUses(block.term.switchIndex, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts);
        countVersionUses(block.term.retVal, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts);
        for (const auto& a : block.term.tailArgs)
            countVersionUses(a, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts);
    }
    for (auto& block : fn.blocks) {
        const int origSize = static_cast<int>(block.stmts.size());
        std::vector<Stmt> kept;
        kept.reserve(block.stmts.size());

        // Memory clobber positions for impure (load-containing) inlining:
        // stores, calls, and syscalls may change what a later load observes.
        std::vector<char> memBarriers(block.stmts.size(), 0);
        for (size_t i = 0; i < block.stmts.size(); ++i) {
            const auto k = block.stmts[i].kind;
            memBarriers[i] = (k == StmtKind::Store || k == StmtKind::Call ||
                              k == StmtKind::Syscall) ? 1 : 0;
        }

        // Store-to-load forwarding facts for this block. A store makes its
        // (pure) value available to later loads from the same address; the
        // load observes the low bytes of the stored value, extended per its
        // own width/sign. Calls/syscalls and register redefinitions invalidate.
        std::vector<MemFact> mem;
        const std::function<ExprPtr(const ExprPtr&)> forwardLoads = [&](const ExprPtr& e) -> ExprPtr {
            return forwardLoadsWithFacts(e, mem);
        };
        const auto invalidate = [&](uint32_t dst) { killFactReads(mem, dst); };

        for (int i = 0; i < origSize; ++i) {
            Stmt& stmt = block.stmts[i];
            switch (stmt.kind) {
                case StmtKind::Assign: {
                    ExprPtr value = substituteSsa(stmt.value, block.id, i, ssa, &useCounts, &memBarriers);
                    value = forwardLoads(value);
                    if (stmt.dst == rv::X0) break;
                    if (value && value->kind == Expr::Kind::Reg && value->reg == stmt.dst) {
                        break;  // x = x is a no-op; dropping it also drops
                                // its self-read so dead defs can be swept
                    }
                    stmt.value = value;
                    const uint64_t inv = selfInverseKey(stmt);
                    if (inv != 0 && !kept.empty() && selfInverseKey(kept.back()) == inv) {
                        kept.pop_back();  // adjacent self-inverse pair: net no-op
                        break;
                    }
                    kept.push_back(std::move(stmt));
                    invalidate(stmt.dst);
                    break;
                }
                case StmtKind::Store:
                    stmt.addr = forwardLoads(substituteSsa(stmt.addr, block.id, i, ssa, &useCounts, &memBarriers));
                    stmt.value = forwardLoads(substituteSsa(stmt.value, block.id, i, ssa, &useCounts, &memBarriers));
                    applyStoreFact(mem, stmt.addr, stmt.value, stmt.width,
                                   stmt.fpSize, !stmt.atomic);
                    kept.push_back(std::move(stmt));
                    break;
                case StmtKind::Call:
                    stmt.callee = forwardLoads(substituteSsa(stmt.callee, block.id, i, ssa, &useCounts, &memBarriers));
                    for (auto& arg : stmt.args) arg = forwardLoads(substituteSsa(arg, block.id, i, ssa, &useCounts, &memBarriers));
                    mem.clear();  // the callee may read or write any memory
                    kept.push_back(std::move(stmt));
                    break;
                case StmtKind::Syscall:
                    mem.clear();
                    kept.push_back(std::move(stmt));
                    break;
            }
        }

        block.term.cond = forwardLoads(substituteSsa(block.term.cond, block.id, origSize, ssa, &useCounts, &memBarriers));
        block.term.targetExpr = forwardLoads(substituteSsa(block.term.targetExpr, block.id, origSize, ssa, &useCounts, &memBarriers));
        block.term.switchIndex = forwardLoads(substituteSsa(block.term.switchIndex, block.id, origSize, ssa, &useCounts, &memBarriers));
        block.term.retVal = forwardLoads(substituteSsa(block.term.retVal, block.id, origSize, ssa, &useCounts, &memBarriers));
        for (auto& a : block.term.tailArgs)
            a = forwardLoads(substituteSsa(a, block.id, origSize, ssa, &useCounts, &memBarriers));
        block.stmts = std::move(kept);
        foldReturnValues(block);
    }
}

static void simplifyFunctionOnce(Function& fn) {
    propagateEntryConsts(fn);
    mergeIdenticalReturns(fn);

    // Jump/fall-to-shared-return folding: a block unconditionally transferring
    // to J (`goto J` or fallthrough) where J is a statement-free `return`
    // block can execute the return directly — J does nothing, so its
    // terminator evaluated with this block's final register state is
    // identical. This turns `case N: a0 = K; goto join` /
    // `join: return a0` shapes into per-arm `return a0`, which propagation
    // then folds to `return K`. J stays for any predecessors not rewritten.
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        auto& b = fn.blocks[bi];
        if ((b.term.kind != TermKind::Jump && b.term.kind != TermKind::Fall) ||
            b.succ.size() != 1)
            continue;
        const int t = b.succ[0];
        if (t < 0 || t >= static_cast<int>(fn.blocks.size()) ||
            static_cast<size_t>(t) == bi) continue;
        BasicBlock& j = fn.blocks[t];
        if (!j.stmts.empty() || j.term.kind != TermKind::Return) continue;
        b.term = j.term;
        b.succ.clear();
    }

    // Adjacent same-dst assign composition: `r = E1; r = E2` where E2 reads
    // r collapses to `r = E2[E1/r]`. substituteSsa cannot do this — the
    // inlined value would carry an unversioned Reg(r) that reads the wrong
    // SSA version — but positional adjacency makes the merge exact: every
    // Reg(r) left inside E1 resolves to the definition that reached stmt i,
    // exactly as before. A multi-read E2 may duplicate E1, so that case
    // requires E1 pure (no loads to duplicate). sp is excluded: frame
    // recovery pattern-matches explicit `sp = sp +/- const` adjusts.
    for (auto& block : fn.blocks) {
        auto& stmts = block.stmts;
        for (size_t i = 0; i + 1 < stmts.size();) {
            const Stmt& a = stmts[i];
            const Stmt& b = stmts[i + 1];
            if (a.kind == StmtKind::Assign && b.kind == StmtKind::Assign &&
                a.dst == b.dst && a.dst != rv::X0 && a.dst != rv::SP &&
                a.value && b.value && exprReadsReg(b.value, a.dst)) {
                int reads = 0;
                ExprPtr merged = substRegReads(b.value, a.dst, a.value, reads);
                if (reads > 0 && (reads == 1 || isPure(a.value))) {
                    stmts[i + 1].value = merged;
                    stmts.erase(stmts.begin() + static_cast<std::ptrdiff_t>(i));
                    continue;  // re-check the merged stmt against its successor
                }
            }
            ++i;
        }
    }

    // Intra-block redundant load elimination: `d = *A; ...; e = *A` reuses d.
    // Runs before SSA construction so the inliner sees the deduplicated
    // form rather than re-materializing the earlier load's destination.
    eliminateRedundantLoads(fn);

    ssaPropagateSweep(fn);

    // Cross-block store-to-load forwarding: propagate the last stored value
    // to loads in successor blocks when every path agrees on it.
    forwardStoresAcrossBlocks(fn);

    // Re-run the sweep on a fresh SSA snapshot (heritage.cc-style re-SSA
    // between stages): inlining and cross-block forwarding above change
    // which versions are single-use, but the first sweep's useCounts/ssa
    // were snapshotted before those mutations, so substituteSsa kept
    // now-single-use defs alive. The rebuilt snapshot lets it inline them.
    // Semantics-preserving like the first sweep; bounded to one extra round
    // per call — the outer simplifyFunction fixpoint iterates further when
    // the statement count still shrinks.
    ssaPropagateSweep(fn);
    forwardStoresAcrossBlocks(fn);

    // Global dead-assignment elimination. This is conservative (a register is
    // kept if it is read anywhere), but removes most prologue/epilogue noise.
    // Call-site argument reads follow the finalized argCount (see prepareCalls);
    // tail calls and conditional branches leaving the function read their
    // argument registers as well.
    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    const auto markTermArgs = [&](const Terminator& term, std::unordered_set<uint32_t>& used) {
        // FP argument registers are always implicit reads — tailArgs holds
        // integer expressions only.
        const int fcount = term.fpArgCount >= 0 ? std::min(term.fpArgCount, 8) : 0;
        for (int i = 0; i < fcount; ++i)
            used.insert(rv::fpArgRegAt(static_cast<uint32_t>(i)));
        // Folded tail-call argument exprs carry the real reads; only an
        // unfolded tail call reads its ABI argument registers implicitly.
        if (!term.tailArgs.empty()) {
            for (const auto& a : term.tailArgs) collectReads(a, used);
            return;
        }
        const int count = term.argCount >= 0 ? std::min(term.argCount, 8) : 8;
        for (int i = 0; i < count; ++i) used.insert(rv::A0 + static_cast<uint32_t>(i));
    };
    for (int iteration = 0; iteration < 8; ++iteration) {
        std::unordered_set<uint32_t> used;
        for (const auto& block : fn.blocks) {
            collectReads(block.term.cond, used);
            collectReads(block.term.targetExpr, used);
            collectReads(block.term.switchIndex, used);
            collectReads(block.term.retVal, used);
            if (block.term.kind == TermKind::Return) {
                if (!block.term.retVal) {
                    used.insert(rv::A0);
                    used.insert(rv::FA0);
                }
            } else if (block.term.kind == TermKind::TailCall) {
                markTermArgs(block.term, used);
            } else if (block.term.kind == TermKind::CondJump) {
                if (!blockAt.count(block.term.target) || !blockAt.count(block.term.fallthrough)) {
                    markTermArgs(block.term, used);
                }
            }
            for (const auto& stmt : block.stmts) {
                collectStmtReadsAll(stmt, used);
            }
        }

        bool changed = false;

        // ------------------------------------------------------------------
        // Memory-store DCE: remove a store whose bytes are fully overwritten
        // by a later store to the same address, with no intervening memory
        // read/call/syscall. Scans each block backward, tracking covering
        // stores (address + width). Only pure-value stores cover: a store
        // whose value reads memory (e.g. a load) observes the old value
        // before overwriting, so it does not cover earlier stores. A
        // load/call/syscall (or an assign whose value reads memory) clears
        // the covers because it may observe memory written by an earlier
        // store. Surviving store addresses are recorded so DAE can keep
        // memory-reading assigns that observe them.
        // ------------------------------------------------------------------
        std::vector<ExprPtr> survivingAddrs;
        std::vector<uint32_t> survivingWidths;
        for (auto& block : fn.blocks) {
            std::vector<ExprPtr> coverAddrs;
            std::vector<uint32_t> coverWidths;
            std::vector<size_t> deadIdx;
            for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
                const Stmt& stmt = block.stmts[i];
                if (stmt.kind == StmtKind::Store) {
                    if (stmt.atomic) {
                        // Atomics observe memory (and sc.w/AMOs write it):
                        // never dead, never a cover for earlier stores, and
                        // their read keeps earlier stores alive — so the
                        // cover set must not survive them.
                        coverAddrs.clear();
                        coverWidths.clear();
                        continue;
                    }
                    // Impure value (contains a load) reads memory: it cannot
                    // cover earlier stores — its load may observe their
                    // bytes — but it can itself be dead when a later store
                    // covers its range; removing it drops the dead load too.
                    if (!isPure(stmt.value)) {
                        bool covered = false;
                        for (size_t c = 0; c < coverAddrs.size(); ++c) {
                            if (sameExpr(stmt.addr, coverAddrs[c]) &&
                                coverWidths[c] >= stmt.width) {
                                covered = true;
                                break;
                            }
                        }
                        if (covered) {
                            deadIdx.push_back(static_cast<size_t>(i));
                            changed = true;
                        } else {
                            coverAddrs.clear();
                            coverWidths.clear();
                        }
                        continue;
                    }
                    bool fullyCovered = false;
                    for (size_t c = 0; c < coverAddrs.size(); ++c) {
                        if (sameExpr(stmt.addr, coverAddrs[c]) && coverWidths[c] >= stmt.width) {
                            fullyCovered = true;
                            break;
                        }
                    }
                    if (fullyCovered) {
                        deadIdx.push_back(static_cast<size_t>(i));
                        changed = true;
                        continue;
                    }
                    coverAddrs.push_back(stmt.addr);
                    coverWidths.push_back(stmt.width);
                } else if (stmt.kind == StmtKind::Call ||
                           stmt.kind == StmtKind::Syscall ||
                           (stmt.kind == StmtKind::Assign && stmt.value && !isPure(stmt.value))) {
                    coverAddrs.clear();
                    coverWidths.clear();
                } else if (stmt.kind == StmtKind::Assign) {
                    // Register redefinition between stores invalidates covers:
                    // the earlier store writes to a different value of the
                    // address register.
                    std::unordered_set<uint32_t> addrReads;
                    for (const auto& addr : coverAddrs) collectReads(addr, addrReads);
                    if (addrReads.count(stmt.dst)) {
                        coverAddrs.clear();
                        coverWidths.clear();
                    }
                }
            }
            if (!deadIdx.empty()) {
                std::vector<Stmt> kept;
                kept.reserve(block.stmts.size() - deadIdx.size());
                size_t di = 0;
                for (size_t i = 0; i < block.stmts.size(); ++i) {
                    if (di < deadIdx.size() && deadIdx[di] == i) {
                        ++di;
                        continue;
                    }
                    kept.push_back(std::move(block.stmts[i]));
                }
                block.stmts = std::move(kept);
            }
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Store && isPure(stmt.value)) {
                    survivingAddrs.push_back(stmt.addr);
                    survivingWidths.push_back(stmt.width);
                }
            }
        }

        // ------------------------------------------------------------------
        // Dead-assignment elimination. A memory-reading assign (e.g. a load)
        // whose result is otherwise dead is still kept when it reads from an
        // address that a surviving store writes to: the load observes the
        // store's write, keeping it alive.
        // ------------------------------------------------------------------
        for (auto& block : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign && stmt.dst != rv::X0 && !used.count(stmt.dst)) {
                    bool observesSurvivingStore = false;
                    if (stmt.value && !isPure(stmt.value)) {
                        // Recursive check: does stmt.value contain a load from
                        // a surviving store address?
                        const auto readsAddr = [&](const ExprPtr& e, auto& self) -> bool {
                            if (!e) return false;
                            if (e->kind == Expr::Kind::Load) {
                                for (const auto& sa : survivingAddrs)
                                    if (sameExpr(e->lhs, sa)) return true;
                            }
                            if (e->kind == Expr::Kind::Bin)
                                return self(e->lhs, self) || self(e->rhs, self);
                            if (e->kind == Expr::Kind::Un)
                                return self(e->lhs, self);
                            return false;
                        };
                        observesSurvivingStore = readsAddr(stmt.value, readsAddr);
                    }
                    if (observesSurvivingStore) {
                        kept.push_back(std::move(stmt));
                        continue;
                    }
                    changed = true;
                    continue;
                }
                kept.push_back(std::move(stmt));
            }
            block.stmts = std::move(kept);
        }

        if (!changed) break;
    }

    // Version-precise dead-definition sweep. The register-level DCE above
    // keeps every def of a register that is read anywhere, so a def whose
    // value is overwritten before any use survives (e.g. `a0 = t0 + t1`
    // when the next statement redefines a0 after inlining). SSA versions
    // separate those defs: an Assign whose version has no uses and a pure
    // value is dead. SSA is rebuilt each round because removals shift
    // statement indices.
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    for (int round = 0; round < 8; ++round) {
        const SsaForm vssa = constructSsa(fn);
        std::unordered_map<uint32_t, int> vcounts;
        std::unordered_set<uint32_t> unresolved;
        std::vector<std::tuple<uint32_t, int, uint32_t>> clobberReads;

        // (block, stmt) -> version id for statement definitions, and block
        // lookup by id. Call/syscall clobbers carry no value and are never
        // removal candidates anyway.
        std::map<std::pair<int, int>, uint32_t> defVersion;
        std::unordered_map<int, const BasicBlock*> blockById;
        for (const auto& b : fn.blocks) blockById[b.id] = &b;
        for (const auto& v : vssa.versions) {
            if (v.isPhi || v.stmt < 0 || !v.value) continue;
            const auto key = std::make_pair(v.block, v.stmt);
            if (!defVersion.emplace(key, v.id).second) defVersion[key] = UINT32_MAX;
        }

        const auto bumpImplicit = [&](int b, int stmtIdx, uint32_t reg) {
            if (reg == rv::X0) return;
            auto it = vssa.readVersion.find(std::make_tuple(b, stmtIdx, reg));
            if (it == vssa.readVersion.end()) {
                unresolved.insert(reg);
                return;
            }
            const SsaVersion& v = vssa.version(it->second);
            if (!v.isPhi && v.stmt >= 0 && !v.value)
                clobberReads.emplace_back(reg, b, it->second);
            else
                ++vcounts[it->second];
        };
        for (const auto& block : fn.blocks) {
            for (int i = 0; i < static_cast<int>(block.stmts.size()); ++i) {
                const Stmt& stmt = block.stmts[i];
                countStmtUses(stmt, block.id, i, vssa, vcounts, &unresolved, &clobberReads);
            }
            const int ts = static_cast<int>(block.stmts.size());
            countVersionUses(block.term.cond, block.id, ts, vssa, vcounts, &unresolved, &clobberReads);
            countVersionUses(block.term.targetExpr, block.id, ts, vssa, vcounts, &unresolved, &clobberReads);
            countVersionUses(block.term.switchIndex, block.id, ts, vssa, vcounts, &unresolved, &clobberReads);
            countVersionUses(block.term.retVal, block.id, ts, vssa, vcounts, &unresolved, &clobberReads);
            const Terminator& t = block.term;
            const auto bumpTermArgs = [&](int n) {
                for (int j = 0; j < n; ++j)
                    bumpImplicit(block.id, ts, rv::A0 + static_cast<uint32_t>(j));
            };
            const auto bumpTermFpArgs = [&]() {
                const int fcount = t.fpArgCount >= 0
                    ? std::min(t.fpArgCount, 8) : 0;
                for (int j = 0; j < fcount; ++j)
                    bumpImplicit(block.id, ts,
                                 rv::fpArgRegAt(static_cast<uint32_t>(j)));
            };
            if (t.kind == TermKind::Return) {
                // Bare return reads the result register: a0 for integer,
                // fa0 for FP returns — count both (no signature here).
                if (!t.retVal) {
                    bumpImplicit(block.id, ts, rv::A0);
                    bumpImplicit(block.id, ts, rv::FA0);
                }
            } else if (t.kind == TermKind::TailCall) {
                if (!t.tailArgs.empty()) {
                    for (const auto& a : t.tailArgs)
                        countVersionUses(a, block.id, ts, vssa, vcounts,
                                         &unresolved, &clobberReads);
                } else {
                    bumpTermArgs(t.argCount >= 0 ? std::min(t.argCount, 8) : 8);
                }
                bumpTermFpArgs();
            } else if (t.kind == TermKind::CondJump &&
                       (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough))) {
                bumpTermArgs(t.argCount >= 0 ? std::min(t.argCount, 8) : 8);
                bumpTermFpArgs();
            }
        }
        // Phi incoming versions are uses.
        for (const auto& v : vssa.versions) {
            if (v.isPhi)
                for (uint32_t arg : v.phiArgs) ++vcounts[arg];
        }
        // Reads that resolved to a call/syscall clobber actually observe the
        // register-IR reaching def: locals survive calls in the emitted code.
        // When the read and the clobber share a block, the latest earlier
        // Assign to that register provably reaches it; anything else (the
        // def lives in another block, or there is none) taints the register.
        for (const auto& [reg, rblock, cvid] : clobberReads) {
            const SsaVersion& cv = vssa.version(cvid);
            bool resolved = false;
            if (cv.block == rblock) {
                const auto bit = blockById.find(rblock);
                if (bit != blockById.end()) {
                    const auto& stmts = bit->second->stmts;
                    // The clobbering statement itself is the reaching def
                    // when it defines this register: a call produces a0, and
                    // a syscall produces only a0 (the ecall result). Earlier
                    // assigns to a1..a7/t0..t6 still reach post-syscall
                    // reads — locals survive calls in the emitted code — so
                    // they fall through to the reaching-def scan below.
                    if (cv.stmt >= 0 && cv.stmt < static_cast<int>(stmts.size())) {
                        const Stmt& cs = stmts[static_cast<size_t>(cv.stmt)];
                        if ((cs.kind == StmtKind::Call && reg == rv::A0) ||
                            (cs.kind == StmtKind::Syscall && cs.syscallNum <= 1 &&
                             reg == rv::A0)) {
                            resolved = true;
                        }
                    }
                    for (int i = cv.stmt - 1; !resolved && i >= 0; --i) {
                        const Stmt& s = stmts[static_cast<size_t>(i)];
                        if (s.kind == StmtKind::Assign && s.dst == reg) {
                            const auto dit = defVersion.find(std::make_pair(rblock, i));
                            if (dit != defVersion.end() && dit->second != UINT32_MAX) {
                                ++vcounts[dit->second];
                                resolved = true;
                            }
                            break;
                        }
                    }
                }
            }
            if (!resolved) unresolved.insert(reg);
        }
        // Reads that failed to resolve keep every version of that register
        // alive.
        for (uint32_t r : unresolved)
            for (const auto& v : vssa.versions)
                if (v.reg == r) ++vcounts[v.id];

        bool changed = false;
        for (auto& block : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (int i = 0; i < static_cast<int>(block.stmts.size()); ++i) {
                const Stmt& stmt = block.stmts[i];
                bool dead = false;
                if (stmt.kind == StmtKind::Assign && stmt.dst != rv::X0 &&
                    stmt.value && isPure(stmt.value)) {
                    const auto it = defVersion.find(std::make_pair(block.id, i));
                    if (it != defVersion.end() && it->second != UINT32_MAX) {
                        const auto uc = vcounts.find(it->second);
                        if (uc == vcounts.end() || uc->second == 0) dead = true;
                    }
                }
                if (dead) {
                    changed = true;
                    continue;
                }
                kept.push_back(std::move(block.stmts[i]));
            }
            block.stmts = std::move(kept);
        }
        if (!changed) break;
    }

    foldPathConditions(fn);
}

namespace {

// Counts Reg(r) occurrences in an expression.
int countRegReads(const ExprPtr& e, uint32_t r) {
    if (!e) return 0;
    if (e->kind == Expr::Kind::Reg) return e->reg == r ? 1 : 0;
    int n = countRegReads(e->lhs, r) + countRegReads(e->rhs, r);
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma)
        n += countRegReads(e->selElse, r);
    return n;
}

// Reg reads in a statement's expression positions, in a fixed order shared
// with replaceRegReadStmt so counting and substitution agree.
int countStmtRegReads(const Stmt& stmt, uint32_t r) {
    switch (stmt.kind) {
        case StmtKind::Assign: return countRegReads(stmt.value, r);
        case StmtKind::Store: return countRegReads(stmt.addr, r) + countRegReads(stmt.value, r);
        case StmtKind::Call: {
            int n = countRegReads(stmt.callee, r);
            for (const auto& a : stmt.args) n += countRegReads(a, r);
            return n;
        }
        case StmtKind::Syscall: return 0;
    }
    return 0;
}

// Implicit ABI reads with no expression slot (mirrors countTermRegReads and
// the liveness model): a Syscall consumes a0..a7, and a Call reads the
// a-registers for argument slots its args vector does not cover — including
// null arg exprs, which read their ABI register implicitly.
bool stmtImplicitRegRead(const Stmt& stmt, uint32_t r) {
    if (stmt.kind == StmtKind::Syscall)
        return stmt.syscallNum <= 1 && r >= rv::A0 && r <= rv::A7;
    if (stmt.kind != StmtKind::Call) return false;
    if (rv::isFpArgReg(r)) {
        int fidx = -1;
        if (!rv::fpArgRegIndex(r, fidx)) return false;
        return stmt.fpArgCount >= 0 && fidx < stmt.fpArgCount;
    }
    const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                        : static_cast<int>(stmt.args.size());
    if (r < rv::A0 || r >= rv::A0 + count) return false;
    const int j = static_cast<int>(r - rv::A0);
    return j >= static_cast<int>(stmt.args.size()) || !stmt.args[j];
}

// Replaces every Reg(r) read inside `e` with `repl`, rebuilding parents.
ExprPtr replaceRegReads(const ExprPtr& e, uint32_t r, const ExprPtr& repl) {
    if (!e) return e;
    if (e->kind == Expr::Kind::Reg) return e->reg == r ? repl : e;
    if (e->kind == Expr::Kind::Bin)
        return Expr::makeBin(e->binOp, replaceRegReads(e->lhs, r, repl),
                             replaceRegReads(e->rhs, r, repl));
    if (e->kind == Expr::Kind::Un)
        return Expr::makeUn(e->unOp, replaceRegReads(e->lhs, r, repl));
    if (e->kind == Expr::Kind::Load)
        return Expr::makeLoad(replaceRegReads(e->lhs, r, repl), e->width, e->signExt, e->fpSize);
    if (e->kind == Expr::Kind::Select)
        return Expr::makeSelect(replaceRegReads(e->lhs, r, repl),
                                replaceRegReads(e->rhs, r, repl),
                                replaceRegReads(e->selElse, r, repl));
    if (e->kind == Expr::Kind::Fma)
        return Expr::makeFma(e->fmaOp, e->width,
                             replaceRegReads(e->lhs, r, repl),
                             replaceRegReads(e->rhs, r, repl),
                             replaceRegReads(e->selElse, r, repl));
    return e;
}

// Substitutes the single Reg(r) read in a statement's expression positions.
// Precondition: the statement contains exactly one such read.
void replaceStmtRegRead(Stmt& stmt, uint32_t r, const ExprPtr& repl) {
    switch (stmt.kind) {
        case StmtKind::Assign: stmt.value = replaceRegReads(stmt.value, r, repl); break;
        case StmtKind::Store:
            stmt.addr = replaceRegReads(stmt.addr, r, repl);
            stmt.value = replaceRegReads(stmt.value, r, repl);
            break;
        case StmtKind::Call:
            stmt.callee = replaceRegReads(stmt.callee, r, repl);
            for (auto& a : stmt.args) a = replaceRegReads(a, r, repl);
            break;
        case StmtKind::Syscall: break;
    }
}

void replaceTermRegRead(Terminator& term, uint32_t r, const ExprPtr& repl) {
    term.cond = replaceRegReads(term.cond, r, repl);
    term.targetExpr = replaceRegReads(term.targetExpr, r, repl);
    term.retVal = replaceRegReads(term.retVal, r, repl);
    term.switchIndex = replaceRegReads(term.switchIndex, r, repl);
    for (auto& a : term.tailArgs) a = replaceRegReads(a, r, repl);
}

int countTermRegReads(const Terminator& term, uint32_t r) {
    int n = countRegReads(term.cond, r) + countRegReads(term.targetExpr, r) +
            countRegReads(term.retVal, r) + countRegReads(term.switchIndex, r);
    for (const auto& a : term.tailArgs) n += countRegReads(a, r);
    // Implicit ABI reads with no expression slot: a bare `return` reads the
    // result register (a0 for integer, fa0 for FP returns — report both),
    // and a tail call (or CondJump marked as a conditional tail call via
    // argCount >= 0) reads the ABI argument registers — or argCount
    // registers when the arity is known, all eight when it is not. FP args
    // read fa0..fa{fpArgCount-1} implicitly.
    if (term.kind == TermKind::Return && !term.retVal &&
        (r == rv::A0 || r == rv::FA0)) ++n;
    const bool tailish = term.kind == TermKind::TailCall ||
        (term.kind == TermKind::CondJump && term.argCount >= 0);
    if (tailish && term.tailArgs.empty()) {
        const int count = term.argCount >= 0 ? std::min(term.argCount, 8) : 8;
        if (r >= rv::A0 && r < rv::A0 + count) ++n;
        const int fcount = term.fpArgCount >= 0 ? std::min(term.fpArgCount, 8) : 0;
        if (r >= rv::FA0 && r < rv::FA0 + fcount) ++n;
    } else if (tailish && !term.tailArgs.empty()) {
        // Folded integer args are explicit exprs; FP args stay implicit.
        const int fcount = term.fpArgCount >= 0 ? std::min(term.fpArgCount, 8) : 0;
        if (r >= rv::FA0 && r < rv::FA0 + fcount) ++n;
    }
    return n;
}

// Per-block live-out register sets: registers read on some path after the
// block before being redefined. Models the same read/def scan as
// analyzeSignature — terminator exprs count as reads, assigns and
// call/syscall clobbers as defs.
std::vector<std::set<uint32_t>> liveOutSets(const Function& fn) {
    const size_t n = fn.blocks.size();
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    std::vector<std::set<uint32_t>> use(n), blkDef(n), liveIn(n), liveOut(n);
    for (size_t i = 0; i < n; ++i) {
        std::set<uint32_t> defined;
        const auto noteReads = [&](const ExprPtr& e) {
            std::unordered_set<uint32_t> rs;
            collectReads(e, rs);
            for (uint32_t r : rs) {
                if (!defined.count(r)) use[i].insert(r);
            }
        };
        for (const auto& s : fn.blocks[i].stmts) {
            // ABI-complete reads: Syscall consumes a0..a7 and a Call reads
            // uncovered/null argument slots implicitly — both before the
            // statement's clobbers, so they count as upward-exposed uses.
            std::unordered_set<uint32_t> stmtReads;
            collectStmtReadsAll(s, stmtReads);
            for (uint32_t r : stmtReads) {
                if (!defined.count(r)) use[i].insert(r);
            }
            switch (s.kind) {
                case StmtKind::Assign:
                    defined.insert(s.dst);
                    blkDef[i].insert(s.dst);
                    break;
                case StmtKind::Store:
                    break;
                case StmtKind::Call: {
                    for (uint32_t r = 0; r < 32; ++r)
                        if (isCallerSaved(r)) defined.insert(r), blkDef[i].insert(r);
                    for (uint32_t r = rv::F0; r <= rv::F31; ++r)
                        if (isCallerSaved(r)) defined.insert(r), blkDef[i].insert(r);
                    break;
                }
                case StmtKind::Syscall:
                    if (s.syscallNum <= 1) {
                        // Match collectStmtDefs: ecall/ebreak define only
                        // a0..a7 and t0..t6 — not ra or other caller-saved
                        // registers the ABI model doesn't clobber here.
                        for (uint32_t r = rv::A0; r <= rv::A7; ++r)
                            defined.insert(r), blkDef[i].insert(r);
                        for (uint32_t r = rv::T0; r <= rv::T2; ++r)
                            defined.insert(r), blkDef[i].insert(r);
                        for (uint32_t r = rv::T3; r <= rv::T6; ++r)
                            defined.insert(r), blkDef[i].insert(r);
                    }
                    // ecall preserves FP registers (the kernel saves them),
                    // matching collectStmtDefs which leaves them untouched.
                    break;
            }
        }
        const Terminator& t = fn.blocks[i].term;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            noteReads(e);
        for (const auto& a : t.tailArgs) noteReads(a);
        // Implicit ABI reads with no expression slot (see countTermRegReads):
        // a bare `return` reads a0 and fa0 (the result register depends on
        // the function's return type); a tail call / conditional tail call
        // with no folded tailArgs reads a0..a7 (or argCount registers) plus
        // fa0..fa{fpArgCount-1}.
        if (t.kind == TermKind::Return && !t.retVal &&
            (!defined.count(rv::A0) || !defined.count(rv::FA0))) {
            if (!defined.count(rv::A0)) use[i].insert(rv::A0);
            if (!defined.count(rv::FA0)) use[i].insert(rv::FA0);
        }
        if ((t.kind == TermKind::TailCall ||
             (t.kind == TermKind::CondJump && t.tailArgs.empty() &&
              (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough)))) &&
            t.tailArgs.empty()) {
            const int count = t.argCount >= 0 ? std::min(t.argCount, 8) : 8;
            for (int j = 0; j < count; ++j) {
                const uint32_t r = rv::A0 + static_cast<uint32_t>(j);
                if (!defined.count(r)) use[i].insert(r);
            }
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = rv::fpArgRegAt(static_cast<uint32_t>(j));
                if (!defined.count(r)) use[i].insert(r);
            }
        } else if ((t.kind == TermKind::TailCall ||
                    (t.kind == TermKind::CondJump &&
                     (!blockStarts.count(t.target) ||
                      !blockStarts.count(t.fallthrough)))) &&
                   !t.tailArgs.empty()) {
            // Folded integer args are explicit exprs; FP args stay implicit.
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = rv::fpArgRegAt(static_cast<uint32_t>(j));
                if (!defined.count(r)) use[i].insert(r);
            }
        }
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = n; i-- > 0;) {
            liveOut[i].clear();
            for (int succ : fn.blocks[i].succ) {
                if (succ >= 0 && static_cast<size_t>(succ) < n)
                    liveOut[i].insert(liveIn[succ].begin(), liveIn[succ].end());
            }
            std::set<uint32_t> newIn = use[i];
            for (uint32_t r : liveOut[i])
                if (!blkDef[i].count(r)) newIn.insert(r);
            if (newIn != liveIn[i]) {
                liveIn[i] = std::move(newIn);
                changed = true;
            }
        }
    }
    return liveOut;
}

// Post-fixpoint self-referential inlining. `r = E` where E reads r can fold
// into a later same-block use only outside the SSA fixpoint: the Reg(r)
// reads left inside E mean the pre-definition value, which is exactly what
// the emitted C variable holds at the use site provided no redefinition of
// r intervenes — the scan below guarantees that. Inside substituteSsa the
// leftover reads would re-resolve to the same def on the next round.
void inlineSelfRefAssigns(Function& fn) {
    const size_t n = fn.blocks.size();
    // A self-ref def may only inline when its register is not live-out —
    // otherwise successor blocks read the same version and the same-block
    // use scan would miss them.
    const auto liveOut = liveOutSets(fn);
    for (size_t bi = 0; bi < n; ++bi) {
        auto& block = fn.blocks[bi];
        auto& stmts = block.stmts;
        for (size_t i = 0; i < stmts.size(); ++i) {
            Stmt& def = stmts[i];
            if (def.kind != StmtKind::Assign || !def.value ||
                !exprReadsReg(def.value, def.dst) || def.dst == rv::SP ||
                def.dst == rv::X0 || liveOut[bi].count(def.dst)) {
                continue;
            }
            const uint32_t r = def.dst;
            const ExprPtr sub = def.value;
            const bool impure = !isPure(sub);
            // Operand registers E reads (other than r itself) must be
            // unchanged between the def and the use.
            std::unordered_set<uint32_t> operands;
            collectReads(sub, operands);
            operands.erase(r);
            // Scan forward until r's version dies: reads inside a redefining
            // stmt's value still belong to the old version; a call/syscall
            // clobbering r ends it; the terminator is the last chance.
            int uses = 0;
            for (size_t j = i + 1; j <= stmts.size(); ++j) {
                if (j == stmts.size()) {
                    uses += countTermRegReads(block.term, r);
                    break;
                }
                const Stmt& s = stmts[j];
                uses += countStmtRegReads(s, r);
                // Implicit ABI reads (syscall a0..a7, uncovered call arg
                // slots) observe r but have no expression slot to substitute
                // — folding would erase the def and leave them stale.
                if (stmtImplicitRegRead(s, r)) uses = 2;
                if (uses > 1) break;
                if (s.kind == StmtKind::Assign && s.dst == r) break;
                if ((s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) &&
                    isCallerSaved(r)) {
                    break;
                }
            }
            if (uses != 1) continue;
            // Locate the use: the first stmt after i still holding a Reg(r)
            // read, or the terminator when none do.
            size_t j = i + 1;
            for (; j < stmts.size(); ++j) {
                if (countStmtRegReads(stmts[j], r) > 0) break;
            }
            const bool inTerm = j == stmts.size();
            const size_t betweenEnd = inTerm ? stmts.size() : j;
            // Operand safety: nothing strictly between def and use may
            // redefine an operand, clobber one via call/syscall, or act as
            // a memory barrier for an impure E.
            bool blocked = false;
            for (size_t k = i + 1; k < betweenEnd && !blocked; ++k) {
                const Stmt& s = stmts[k];
                if (s.kind == StmtKind::Assign && operands.count(s.dst)) {
                    blocked = true;
                } else if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                    for (uint32_t x : operands) {
                        if (isCallerSaved(x)) { blocked = true; break; }
                    }
                    if (impure) blocked = true;
                } else if (impure && s.kind == StmtKind::Store) {
                    blocked = true;
                }
            }
            if (blocked) continue;
            if (inTerm) {
                // countTermRegReads also counts implicit ABI reads (bare
                // `return` a0, unfolded tail-call arg registers) that
                // replaceTermRegRead cannot rewrite — folding there would
                // erase the def and leave the implicit reader stale.
                int explicitReads =
                    countRegReads(block.term.cond, r) +
                    countRegReads(block.term.targetExpr, r) +
                    countRegReads(block.term.retVal, r) +
                    countRegReads(block.term.switchIndex, r);
                for (const auto& a : block.term.tailArgs)
                    explicitReads += countRegReads(a, r);
                if (explicitReads == 0) continue;
                replaceTermRegRead(block.term, r, sub);
            } else {
                replaceStmtRegRead(stmts[j], r, sub);
            }
            stmts.erase(stmts.begin() + static_cast<long>(i));
            --i;  // rescan the same slot: chains like a=f(a); a=g(a) collapse
        }
    }
}

}  // namespace

void simplifyFunction(Function& fn) {
    // Store-to-load forwarding can eliminate the last read of a register
    // (e.g. `p = base + off; *p = v; x = *p` forwards the load to `v`, leaving
    // `p` single-use), which only becomes visible to the multi-use inlining
    // guard on a fresh SSA/use-count snapshot. Iterate while the statement
    // count still shrinks; each round is independently semantics-preserving.
    for (int round = 0; round < 4; ++round) {
        size_t before = 0;
        for (const auto& b : fn.blocks) before += b.stmts.size();
        simplifyFunctionOnce(fn);
        size_t after = 0;
        for (const auto& b : fn.blocks) after += b.stmts.size();
        if (after >= before) break;
    }
    inlineSelfRefAssigns(fn);
    // The fixpoint only re-runs while the statement count shrinks, so
    // expression-only rewrites from the last round — substituteSsa inlining
    // a single-use load into a terminator condition, or
    // inlineSelfRefAssigns doing the same — never see another dedup pass.
    // One final sweep folds those re-materialized loads back to their
    // defining register (`a5 = *p; ...; if (*p)` -> `if (a5)`).
    eliminateRedundantLoads(fn);
}

namespace {

// Path-sensitive condition folding. Facts are per-register signed
// comparisons `reg <op> imm` (Eq/Ne/Lt/Le/Gt/Ge). A CondJump's taken edge
// contributes its condition, the not-taken edge its negation; a recovered
// switch's case edges contribute `index == case` and the default edge
// `index != case` for every case. Facts are intersected across predecessors
// (must-analysis: a fact survives only when every path agrees), killed by
// redefinition of the register, and call/syscall results kill a0..a7/t-regs
// as modeled by stmtDefs. A CondJump whose condition evaluates definitively
// under the block's exit facts becomes an unconditional Jump.

using PathFact = std::pair<BinOp, int64_t>;  // (comparison, immediate)
using RegFacts = std::map<uint32_t, std::set<PathFact>>;

BinOp negateCmp(BinOp op) {
    switch (op) {
        case BinOp::Eq: return BinOp::Ne;
        case BinOp::Ne: return BinOp::Eq;
        case BinOp::Lt: return BinOp::Ge;
        case BinOp::Le: return BinOp::Gt;
        case BinOp::Gt: return BinOp::Le;
        case BinOp::Ge: return BinOp::Lt;
        default: return op;
    }
}

BinOp swapCmp(BinOp op) {  // for immediates on the left: x < k  ==  k > x
    switch (op) {
        case BinOp::Lt: return BinOp::Gt;
        case BinOp::Le: return BinOp::Ge;
        case BinOp::Gt: return BinOp::Lt;
        case BinOp::Ge: return BinOp::Le;
        default: return op;
    }
}

bool isSignedCmp(BinOp op) {
    return op == BinOp::Eq || op == BinOp::Ne || op == BinOp::Lt ||
           op == BinOp::Le || op == BinOp::Gt || op == BinOp::Ge;
}

// Facts implied by taking (polarity=true) or not taking a branch on `cond`.
void condFacts(const ExprPtr& e, bool polarity,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out) {
    if (!e) return;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) {
        condFacts(e->lhs, !polarity, out);
        return;
    }
    if (e->kind == Expr::Kind::Reg) {  // `if (r)` means r != 0
        if (polarity) out.emplace_back(e->reg, BinOp::Ne, 0);
        else out.emplace_back(e->reg, BinOp::Eq, 0);
        return;
    }
    if (e->kind != Expr::Kind::Bin || !isSignedCmp(e->binOp)) return;
    BinOp op = polarity ? e->binOp : negateCmp(e->binOp);
    const ExprPtr* regSide = nullptr;
    const ExprPtr* immSide = nullptr;
    if (e->lhs->kind == Expr::Kind::Reg && e->rhs->kind == Expr::Kind::Imm) {
        regSide = &e->lhs;
        immSide = &e->rhs;
    } else if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind == Expr::Kind::Reg) {
        regSide = &e->rhs;
        immSide = &e->lhs;
        op = swapCmp(op);
    } else {
        return;
    }
    out.emplace_back((*regSide)->reg, op, (*immSide)->imm);
}

// Facts contributed by the edge from `term`'s block to successor `succId`.
void edgeFacts(const Terminator& term, int succId,
               const std::unordered_map<uint32_t, int>& blockAt,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out) {
    if (term.kind == TermKind::CondJump) {
        if (blockAt.count(term.target) && blockAt.at(term.target) == succId) {
            condFacts(term.cond, true, out);
        } else if (blockAt.count(term.fallthrough) &&
                   blockAt.at(term.fallthrough) == succId) {
            condFacts(term.cond, false, out);
        }
        return;
    }
    if (term.kind == TermKind::IndirectJump && term.isSwitch &&
        term.switchIndex && term.switchIndex->kind == Expr::Kind::Reg) {
        const uint32_t r = term.switchIndex->reg;
        // Partition case values by whether their target is this successor.
        // A multi-value disjunction (several cases -> one block) cannot be
        // expressed as RegFacts, and a case+default merge must emit Ne facts
        // only for the cases that do NOT reach this successor — emitting Eq
        // per matching case or Ne for all cases produces contradictions
        // that foldPathConditions resolves on the first (wrong) fact.
        std::vector<int64_t> toSucc, notToSucc;
        bool ambiguous = false;
        {
            std::unordered_set<int64_t> seenVals;
            for (const auto& [val, tgt] : term.switchCases) {
                if (!seenVals.insert(val).second) { ambiguous = true; break; }
                auto it = blockAt.find(tgt);
                if (it != blockAt.end() && it->second == succId)
                    toSucc.push_back(val);
                else
                    notToSucc.push_back(val);
            }
        }
        if (ambiguous) return;
        auto dit = blockAt.find(term.switchDefault);
        const bool defToSucc = dit != blockAt.end() && dit->second == succId;
        if (defToSucc) {
            // Edge = matching cases + every non-case value: r is none of
            // the case values that lead elsewhere.
            for (int64_t v : notToSucc) out.emplace_back(r, BinOp::Ne, v);
        } else if (toSucc.size() == 1) {
            out.emplace_back(r, BinOp::Eq, toSucc.front());
        }
        // toSucc.size() > 1 without the default: an inexpressible
        // disjunction — emit no facts rather than a wrong Eq.
    }
}

// Transfer function: kill facts for redefined registers, then add facts
// established by constant assignments. TOP (nullopt) stays TOP.
std::optional<RegFacts> transferFacts(const std::optional<RegFacts>& in,
                                      const BasicBlock& block) {
    if (!in) return std::nullopt;
    RegFacts f = *in;
    const auto kill = [&](uint32_t r) { f.erase(r); };
    for (const auto& s : block.stmts) {
        switch (s.kind) {
            case StmtKind::Assign:
                kill(s.dst);
                if (s.value && s.value->kind == Expr::Kind::Imm)
                    f[s.dst].insert({BinOp::Eq, s.value->imm});
                break;
            case StmtKind::Call:
                // A call clobbers every caller-saved register, not just the
                // a0 result — facts about a1..a7/t0..t6/ra must not survive
                // it or foldPathConditions can fold on a stale value.
                for (uint32_t r = 0; r < 32; ++r)
                    if (isCallerSaved(r)) kill(r);
                break;
            case StmtKind::Syscall:
                if (s.syscallNum <= 1) {
                    for (uint32_t r = rv::A0; r <= rv::A7; ++r) kill(r);
                    for (uint32_t r : {rv::T0, rv::T1, rv::T2, rv::T3, rv::T4, rv::T5, rv::T6})
                        kill(r);
                }
                break;
            case StmtKind::Store:
                break;
        }
    }
    for (auto it = f.begin(); it != f.end();) {
        if (it->second.empty()) it = f.erase(it);
        else ++it;
    }
    return f;
}

// Evaluate `r <op> k` under the known facts for r. Returns 1 true, -1 false,
// 0 unknown.
int evalRegCmp(uint32_t r, BinOp op, int64_t k, const RegFacts& facts) {
    const auto it = facts.find(r);
    if (it == facts.end()) return 0;
    const auto& set = it->second;
    // An equality fact decides every comparison outright.
    for (const auto& [fop, fv] : set) {
        if (fop != BinOp::Eq) continue;
        switch (op) {
            case BinOp::Eq: return fv == k ? 1 : -1;
            case BinOp::Ne: return fv != k ? 1 : -1;
            case BinOp::Lt: return fv < k ? 1 : -1;
            case BinOp::Le: return fv <= k ? 1 : -1;
            case BinOp::Gt: return fv > k ? 1 : -1;
            case BinOp::Ge: return fv >= k ? 1 : -1;
            default: return 0;
        }
    }
    // Interval bounds from range facts plus a not-equal set.
    bool hasLo = false, hasHi = false;
    int64_t lo = 0, hi = 0;
    std::set<int64_t> ne;
    for (const auto& [fop, fv] : set) {
        switch (fop) {
            case BinOp::Lt:
                if (!hasHi || fv - 1 < hi) { hi = fv - 1; hasHi = true; }
                break;
            case BinOp::Le:
                if (!hasHi || fv < hi) { hi = fv; hasHi = true; }
                break;
            case BinOp::Gt:
                if (!hasLo || fv + 1 > lo) { lo = fv + 1; hasLo = true; }
                break;
            case BinOp::Ge:
                if (!hasLo || fv > lo) { lo = fv; hasLo = true; }
                break;
            case BinOp::Ne:
                ne.insert(fv);
                break;
            default:
                break;
        }
    }
    const bool below = hasLo && lo > k;   // r > k certainly
    const bool above = hasHi && hi < k;   // r < k certainly... (strict side)
    const bool atBest = hasLo && hasHi && lo == hi;  // r is a single value
    switch (op) {
        case BinOp::Lt:
            if (hasHi && hi < k) return 1;
            if (hasLo && lo >= k) return -1;
            return 0;
        case BinOp::Le:
            if (hasHi && hi <= k) return 1;
            if (hasLo && lo > k) return -1;
            return 0;
        case BinOp::Gt:
            if (hasLo && lo > k) return 1;
            if (hasHi && hi <= k) return -1;
            return 0;
        case BinOp::Ge:
            if (hasLo && lo >= k) return 1;
            if (hasHi && hi < k) return -1;
            return 0;
        case BinOp::Eq:
            if (atBest) return lo == k ? 1 : -1;
            if (ne.count(k)) return -1;
            if (below || above) return -1;
            return 0;
        case BinOp::Ne:
            if (ne.count(k)) return 1;
            if (atBest) return lo == k ? -1 : 1;
            if (below || above) return 1;
            return 0;
        default:
            return 0;
    }
}

// Boolean-shaped expressions: comparisons and negations thereof — the only
// shapes whose truth value is a clean 0/1.
bool isBoolExpr(const ExprPtr& e) {
    if (!e) return false;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) return isBoolExpr(e->lhs);
    return e->kind == Expr::Kind::Bin && isSignedCmp(e->binOp);
}

bool syscallClobbers(uint32_t r) {
    if (r >= rv::A0 && r <= rv::A7) return true;
    return (r >= rv::T0 && r <= rv::T2) || (r >= rv::T3 && r <= rv::T6);
}

int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth);

// Evaluate a register's boolean value through its latest same-block pure
// boolean def (`t = a < b; ...; if (t != 0)`), provided nothing the def
// reads was redefined before the terminator. Returns 1/0/-1 or 0 unknown.
int evalLocalBoolDef(uint32_t reg, const BasicBlock& b, const RegFacts& facts,
                     int depth) {
    for (int i = static_cast<int>(b.stmts.size()) - 1; i >= 0; --i) {
        const Stmt& s = b.stmts[i];
        const bool defines =
            (s.kind == StmtKind::Assign && s.dst == reg) ||
            (s.kind == StmtKind::Call && reg == rv::A0) ||
            (s.kind == StmtKind::Syscall && s.syscallNum <= 1 && syscallClobbers(reg));
        if (!defines) continue;
        if (s.kind != StmtKind::Assign || !s.value || !isPure(s.value) ||
            !isBoolExpr(s.value))
            return 0;
        std::unordered_set<uint32_t> reads;
        collectReads(s.value, reads);
        for (int j = i + 1; j < static_cast<int>(b.stmts.size()); ++j) {
            const Stmt& t = b.stmts[j];
            if (t.kind == StmtKind::Assign && reads.count(t.dst)) return 0;
            // A call clobbers every caller-saved register the def reads —
            // not just a0 (the result register).
            if (t.kind == StmtKind::Call) {
                for (uint32_t r2 : reads)
                    if (r2 < 32 && isCallerSaved(r2)) return 0;
            }
            if (t.kind == StmtKind::Syscall && t.syscallNum <= 1) {
                for (uint32_t r2 : reads)
                    if (syscallClobbers(r2)) return 0;
            }
        }
        return evalBoolExpr(s.value, b, facts, depth + 1);
    }
    return 0;
}

// Three-valued boolean evaluation under facts. Comparisons on plain
// reg-vs-imm operands consult the fact set; a `reg != 0` / bare `reg` read
// whose facts are silent resolves through evalLocalBoolDef.
int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth = 0) {
    if (!e || depth > 12) return 0;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) {
        const int r = evalBoolExpr(e->lhs, b, facts, depth + 1);
        return r == 0 ? 0 : -r;
    }
    if (e->kind == Expr::Kind::Imm) return e->imm != 0 ? 1 : -1;
    if (e->kind == Expr::Kind::Reg) {
        const int v = evalRegCmp(e->reg, BinOp::Ne, 0, facts);
        if (v != 0) return v;
        return evalLocalBoolDef(e->reg, b, facts, depth);
    }
    if (e->kind != Expr::Kind::Bin) return 0;
    // `boolExpr != 0` / `boolExpr == 0` over a comparison-shaped operand.
    if ((e->binOp == BinOp::Ne || e->binOp == BinOp::Eq) &&
        e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 &&
        isBoolExpr(e->lhs)) {
        const int v = evalBoolExpr(e->lhs, b, facts, depth + 1);
        if (v == 0) return 0;
        return e->binOp == BinOp::Ne ? v : -v;
    }
    if ((e->binOp == BinOp::Ne || e->binOp == BinOp::Eq) &&
        e->lhs->kind == Expr::Kind::Imm && e->lhs->imm == 0 &&
        isBoolExpr(e->rhs)) {
        const int v = evalBoolExpr(e->rhs, b, facts, depth + 1);
        if (v == 0) return 0;
        return e->binOp == BinOp::Ne ? v : -v;
    }
    if (!isSignedCmp(e->binOp)) return 0;
    // Normalize to (reg, op, imm); reg-vs-0 comparisons may also resolve
    // through a local boolean def when facts are silent.
    if (e->lhs->kind == Expr::Kind::Reg && e->rhs->kind == Expr::Kind::Imm) {
        int v = evalRegCmp(e->lhs->reg, e->binOp, e->rhs->imm, facts);
        if (v == 0 && e->rhs->imm == 0 &&
            (e->binOp == BinOp::Ne || e->binOp == BinOp::Eq)) {
            const int d = evalLocalBoolDef(e->lhs->reg, b, facts, depth);
            if (d != 0) v = e->binOp == BinOp::Ne ? d : -d;
        }
        return v;
    }
    if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind == Expr::Kind::Reg) {
        const BinOp op = swapCmp(e->binOp);
        int v = evalRegCmp(e->rhs->reg, op, e->lhs->imm, facts);
        if (v == 0 && e->lhs->imm == 0 &&
            (op == BinOp::Ne || op == BinOp::Eq)) {
            const int d = evalLocalBoolDef(e->rhs->reg, b, facts, depth);
            if (d != 0) v = op == BinOp::Ne ? d : -d;
        }
        return v;
    }
    if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind == Expr::Kind::Imm) {
        const int64_t a = e->lhs->imm, b = e->rhs->imm;
        bool r = false;
        switch (e->binOp) {
            case BinOp::Eq: r = a == b; break;
            case BinOp::Ne: r = a != b; break;
            case BinOp::Lt: r = a < b; break;
            case BinOp::Le: r = a <= b; break;
            case BinOp::Gt: r = a > b; break;
            case BinOp::Ge: r = a >= b; break;
            default: return 0;
        }
        return r ? 1 : -1;
    }
    return 0;
}

}  // namespace

void foldPathConditions(Function& fn) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;

    std::unordered_map<uint32_t, int> blockAt;   // start addr -> block id
    std::unordered_map<int, int> posOfId;       // block id -> position
    for (int i = 0; i < n; ++i) {
        blockAt[fn.blocks[i].start] = fn.blocks[i].id;
        posOfId[fn.blocks[i].id] = i;
    }
    const auto idToPos = [&](int id) -> int {
        auto it = posOfId.find(id);
        return it == posOfId.end() ? -1 : it->second;
    };

    std::vector<std::vector<int>> preds(n);
    for (int i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ) {
            const int p = idToPos(s);
            if (p >= 0) preds[p].push_back(i);
        }
    const int entryPos = idToPos(fn.entry);

    // inF[i] = facts known on entry to block i; nullopt = TOP (no info, e.g.
    // unreachable code). outF[i] = facts at the block's terminator.
    std::vector<std::optional<RegFacts>> inF(n), outF(n);
    if (entryPos >= 0) inF[entryPos] = RegFacts{};

    for (int round = 0; round < n + 2; ++round) {
        for (int i = 0; i < n; ++i) outF[i] = transferFacts(inF[i], fn.blocks[i]);

        bool changed = false;
        std::vector<std::optional<RegFacts>> newIn(n);
        for (int i = 0; i < n; ++i) {
            if (i == entryPos) {
                newIn[i] = RegFacts{};
                continue;
            }
            std::optional<RegFacts> acc;
            for (int p : preds[i]) {
                if (!outF[p]) continue;  // TOP predecessor: no constraint
                RegFacts contrib = *outF[p];
                std::vector<std::tuple<uint32_t, BinOp, int64_t>> ef;
                edgeFacts(fn.blocks[p].term, fn.blocks[i].id, blockAt, ef);
                for (const auto& [r, op, imm] : ef) contrib[r].insert({op, imm});
                if (!acc) {
                    acc = std::move(contrib);
                } else {
                    // Intersection: keep only facts present on every path.
                    RegFacts merged;
                    for (const auto& [r, set] : *acc) {
                        auto bit = contrib.find(r);
                        if (bit == contrib.end()) continue;
                        std::set<PathFact> both;
                        std::set_intersection(set.begin(), set.end(),
                                              bit->second.begin(), bit->second.end(),
                                              std::inserter(both, both.begin()));
                        if (!both.empty()) merged[r] = std::move(both);
                    }
                    acc = std::move(merged);
                }
            }
            newIn[i] = acc;
        }
        for (int i = 0; i < n; ++i) {
            const bool same = (inF[i].has_value() == newIn[i].has_value()) &&
                              (!inF[i] || *inF[i] == *newIn[i]);
            if (!same) changed = true;
            inF[i] = std::move(newIn[i]);
        }
        if (!changed) break;
    }

    // Fold terminators whose condition is decided by the exit facts.
    for (int i = 0; i < n; ++i) {
        BasicBlock& block = fn.blocks[i];
        if (block.term.kind != TermKind::CondJump || !block.term.cond) continue;
        if (!outF[i]) continue;
        const int verdict = evalBoolExpr(block.term.cond, block, *outF[i]);
        if (verdict == 0) continue;
        const uint32_t dest = verdict > 0 ? block.term.target : block.term.fallthrough;
        auto dit = blockAt.find(dest);
        if (dit == blockAt.end()) {
            // Leaving the function: model as a tail call.
            block.term.kind = TermKind::TailCall;
        } else {
            block.term.kind = TermKind::Jump;
        }
        block.term.target = dest;
        block.term.fallthrough = 0;
        block.term.cond.reset();
        block.succ.clear();
        if (dit != blockAt.end()) {
            const int dp = idToPos(dit->second);
            if (dp >= 0) block.succ.push_back(fn.blocks[dp].id);
        }
    }
}

void annotateCallArgs(Function& fn) {
    // Forward dataflow over the CFG: the state is the highest argument
    // register index written so far (-1 = none), tracked independently for
    // the integer sequence (a0..a7) and the FP sequence (fa0..fa7) — the ABI
    // allocates the two classes separately. At joins each state is the max
    // over predecessors, iterated to a fixpoint so writes on loop backedges
    // reach calls in the header. The join can overapproximate on paths that
    // wrote fewer registers; that keeps extra argument setup alive rather
    // than dropping it.
    const size_t n = fn.blocks.size();
    if (n == 0) return;
    std::vector<int> entryState(n, -1), exitState(n, -1);
    std::vector<int> entryFState(n, -1), exitFState(n, -1);
    std::vector<bool> queued(n, false);
    std::vector<int> worklist;
    worklist.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        worklist.push_back(static_cast<int>(i));
        queued[i] = true;
    }
    size_t head = 0;
    while (head < worklist.size()) {
        const int id = worklist[head++];
        queued[id] = false;
        auto& block = fn.blocks[id];
        int cur = entryState[id];
        int fcur = entryFState[id];
        for (auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Assign) {
                int index = -1;
                if (argRegIndex(stmt.dst, index)) cur = std::max(cur, index);
                int fidx = -1;
                if (rv::fpArgRegIndex(stmt.dst, fidx))
                    fcur = std::max(fcur, fidx);
            } else if (stmt.kind == StmtKind::Call) {
                // argCount is monotone: a previous annotation may already
                // have materialized stmt.args and let DCE remove the
                // argument-setup assigns, so re-annotating must not shrink
                // the count (indirect calls have no callee arity to restore).
                stmt.argCount = std::max(stmt.argCount, cur + 1);
                stmt.fpArgCount = std::max(stmt.fpArgCount, fcur + 1);
                cur = 0;    // a0 now holds the return value
                // Unlike a0, fa0 is only meaningful when the callee returns
                // float/double — unknowable here. Reset to "no FP args"
                // rather than assuming fa0 is an argument: an integer-only
                // program must never sprout phantom FP call arguments.
                // Direct callees get their real FP arity back from
                // refineCallArgCounts.
                fcur = -1;
            } else if (stmt.kind == StmtKind::Syscall && stmt.syscallNum <= 1) {
                // ecall produces a result in a0 (ebreak clobbers it);
                // either way a0 holds a post-syscall value, matching the
                // Call case. -1 would under-approximate and could drop
                // argument materialization for a following call. FP
                // registers are preserved across ecall, so fcur is
                // unchanged. Privileged pseudo-syscalls (num > 1) preserve
                // every register, so `cur` is likewise unchanged.
                cur = 0;
            }
        }
        if (block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump ||
            block.term.kind == TermKind::Jump) {
            block.term.argCount = std::max(block.term.argCount, cur + 1);
            block.term.fpArgCount = std::max(block.term.fpArgCount, fcur + 1);
        }
        exitState[id] = cur;
        exitFState[id] = fcur;
        for (int succ : block.succ) {
            if (succ < 0 || static_cast<size_t>(succ) >= n) continue;
            const int joined = std::max(entryState[succ], exitState[id]);
            const int joinedF = std::max(entryFState[succ], exitFState[id]);
            if (joined != entryState[succ] || joinedF != entryFState[succ]) {
                entryState[succ] = joined;
                entryFState[succ] = joinedF;
                if (!queued[succ]) {
                    worklist.push_back(succ);
                    queued[succ] = true;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Call-result liveness
// ---------------------------------------------------------------------------

void markCallResults(Function& fn) {
    const size_t n = fn.blocks.size();
    if (n == 0) return;
    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;

    const auto addReads = [](const ExprPtr& e, std::set<uint32_t>& set) {
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        for (uint32_t r : reads) {
            if (r != rv::X0) set.insert(r);
        }
    };
    const auto addArgReads = [](int argCount, std::set<uint32_t>& set) {
        const int count = argCount >= 0 ? std::min(argCount, 8) : 8;
        for (int j = 0; j < count; ++j) set.insert(rv::A0 + static_cast<uint32_t>(j));
    };
    // FP argument slots fa0..fa{fpArgCount-1} read implicitly, parallel to
    // the integer sequence. fpArgCount < 0 means "not annotated": unlike
    // argCount there is no args-vector fallback, so it contributes nothing.
    const auto addFpArgReads = [](int fpArgCount, std::set<uint32_t>& set) {
        const int count = fpArgCount >= 0 ? std::min(fpArgCount, 8) : 0;
        for (int j = 0; j < count; ++j)
            set.insert(rv::fpArgRegAt(static_cast<uint32_t>(j)));
    };
    // Call arguments are explicit exprs (post-propagation): only slots the
    // args vector does not cover still read their ABI register implicitly.
    const auto addCallArgReads = [&](const Stmt& stmt, std::set<uint32_t>& set) {
        const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                            : static_cast<int>(stmt.args.size());
        const size_t n = std::min<size_t>(static_cast<size_t>(std::max(count, 0)),
                                          stmt.args.size());
        for (size_t i = 0; i < n; ++i) {
            if (stmt.args[i]) addReads(stmt.args[i], set);
            else set.insert(rv::A0 + static_cast<uint32_t>(i));
        }
        for (int j = static_cast<int>(n); j < count; ++j)
            set.insert(rv::A0 + static_cast<uint32_t>(j));
        addFpArgReads(stmt.fpArgCount, set);
    };
    // Folded tail-call argument exprs carry the real reads; an unfolded tail
    // call reads its ABI argument registers implicitly. FP arguments are
    // always implicit register reads — tailArgs holds integer exprs only.
    const auto addTailArgReads = [&](const Terminator& term, std::set<uint32_t>& set) {
        if (term.tailArgs.empty()) {
            addArgReads(term.argCount, set);
        } else {
            for (const auto& a : term.tailArgs) addReads(a, set);
        }
        addFpArgReads(term.fpArgCount, set);
    };
    const auto addClobberDefs = [](std::set<uint32_t>& set) {
        for (uint32_t r = 1; r < 32; ++r) {
            if (isCallerSaved(r)) set.insert(r);
        }
        for (uint32_t r = rv::F0; r <= rv::F31; ++r) {
            if (isCallerSaved(r)) set.insert(r);
        }
    };
    const auto addSyscallDefs = [](std::set<uint32_t>& set) {
        for (uint32_t r = rv::A0; r <= rv::A7; ++r) set.insert(r);
        for (uint32_t r = rv::T0; r <= rv::T2; ++r) set.insert(r);
        for (uint32_t r = rv::T3; r <= rv::T6; ++r) set.insert(r);
    };

    // Per-block use/def, plus the terminator-only reads: the reverse walk
    // below starts from liveOut + terminator reads, not the whole use set
    // (a later statement's read must not leak past an intervening write).
    std::vector<std::set<uint32_t>> use(n), def(n), termUse(n);
    for (size_t i = 0; i < n; ++i) {
        const auto& block = fn.blocks[i];
        for (const auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    addReads(stmt.value, use[i]);
                    if (stmt.dst != rv::X0) def[i].insert(stmt.dst);
                    break;
                case StmtKind::Store:
                    addReads(stmt.addr, use[i]);
                    addReads(stmt.value, use[i]);
                    break;
                case StmtKind::Call:
                    addReads(stmt.callee, use[i]);
                    addCallArgReads(stmt, use[i]);
                    addClobberDefs(def[i]);
                    break;
                case StmtKind::Syscall:
                    // ecall reads a0..a7 as arguments and clobbers
                    // a0..a7 + t0..t6 — mirror collectStmtReadsAll/Defs.
                    // Privileged pseudo-syscalls (num > 1) touch no regs.
                    if (stmt.syscallNum <= 1) {
                        addArgReads(8, use[i]);
                        addSyscallDefs(def[i]);
                    }
                    break;
            }
        }
        addReads(block.term.cond, termUse[i]);
        addReads(block.term.targetExpr, termUse[i]);
        addReads(block.term.switchIndex, termUse[i]);
        addReads(block.term.retVal, termUse[i]);
        if (block.term.kind == TermKind::Return) {
            if (!block.term.retVal) {
                termUse[i].insert(rv::A0);
                // FP-returning functions read fa0 at a bare return; keep
                // it live so fpResultUsed is computed for FP call results.
                termUse[i].insert(rv::FA0);
            }
        } else if (block.term.kind == TermKind::TailCall) {
            addTailArgReads(block.term, termUse[i]);
        } else if (block.term.kind == TermKind::CondJump) {
            // A branch leaving the function is emitted as a conditional tail
            // call, so its argument registers are read here.
            if (!blockAt.count(block.term.target) || !blockAt.count(block.term.fallthrough)) {
                addArgReads(block.term.argCount, termUse[i]);
                addFpArgReads(block.term.fpArgCount, termUse[i]);
            }
        } else if (block.term.kind == TermKind::Fall && !blockAt.count(block.end)) {
            // Falling off the end of the function is emitted as `return a0;`
            // (or `return fa0;` for FP returns).
            termUse[i].insert(rv::A0);
            termUse[i].insert(rv::FA0);
        }
        use[i].insert(termUse[i].begin(), termUse[i].end());
    }

    // Backward liveness fixpoint: liveIn = use ∪ (liveOut − def).
    std::vector<std::set<uint32_t>> liveIn(n), liveOut(n);
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = n; i-- > 0;) {
            liveOut[i].clear();
            for (int succ : fn.blocks[i].succ) {
                if (succ >= 0 && static_cast<size_t>(succ) < n) {
                    liveOut[i].insert(liveIn[succ].begin(), liveIn[succ].end());
                }
            }
            std::set<uint32_t> newIn = use[i];
            for (uint32_t r : liveOut[i]) {
                if (!def[i].count(r)) newIn.insert(r);
            }
            if (newIn != liveIn[i]) {
                liveIn[i] = std::move(newIn);
                changed = true;
            }
        }
    }

    for (size_t i = 0; i < n; ++i) {
        std::set<uint32_t> live = liveOut[i];
        live.insert(termUse[i].begin(), termUse[i].end());
        for (size_t s = fn.blocks[i].stmts.size(); s-- > 0;) {
            auto& stmt = fn.blocks[i].stmts[s];
            switch (stmt.kind) {
                case StmtKind::Call:
                    stmt.resultUsed = live.count(rv::A0) != 0;
                    stmt.fpResultUsed = live.count(rv::FA0) != 0;
                    for (uint32_t r = 1; r < 32; ++r) {
                        if (isCallerSaved(r)) live.erase(r);
                    }
                    for (uint32_t r = rv::F0; r <= rv::F31; ++r) {
                        if (isCallerSaved(r)) live.erase(r);
                    }
                    addReads(stmt.callee, live);
                    addCallArgReads(stmt, live);
                    break;
                case StmtKind::Assign:
                    live.erase(stmt.dst);
                    addReads(stmt.value, live);
                    break;
                case StmtKind::Store:
                    addReads(stmt.addr, live);
                    addReads(stmt.value, live);
                    break;
                case StmtKind::Syscall:
                    if (stmt.syscallNum <= 1) {
                        for (uint32_t r = rv::A0; r <= rv::A7; ++r) live.erase(r);
                        for (uint32_t r = rv::T0; r <= rv::T2; ++r) live.erase(r);
                        for (uint32_t r = rv::T3; r <= rv::T6; ++r) live.erase(r);
                        // The syscall reads a0..a7 — defs kill, reads revive.
                        for (uint32_t r = rv::A0; r <= rv::A7; ++r) live.insert(r);
                    }
                    break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Stack-frame recovery (M5)
// ---------------------------------------------------------------------------

namespace {

constexpr uint32_t SLOT_REG_BASE = 0x100;
constexpr int FRAME_BUDGET = 1024;

uint32_t slotReg(int offset) {
    return SLOT_REG_BASE + static_cast<uint32_t>(-offset);
}

// True when v is `sp + constant` (either operand order, and the `sp - c`
// form that negative Add constants canonicalize to); yields the constant.
bool spAdjustOf(const ExprPtr& v, int64_t& c) {
    if (!v || v->kind != Expr::Kind::Bin) return false;
    if (v->binOp == BinOp::Sub &&
        v->lhs && v->lhs->kind == Expr::Kind::Reg && v->lhs->reg == rv::SP &&
        v->rhs && v->rhs->kind == Expr::Kind::Imm &&
        v->rhs->imm != INT64_MIN) {
        c = -v->rhs->imm;
        return true;
    }
    if (v->binOp != BinOp::Add) return false;
    if (v->lhs && v->lhs->kind == Expr::Kind::Reg && v->lhs->reg == rv::SP &&
        v->rhs && v->rhs->kind == Expr::Kind::Imm) {
        c = v->rhs->imm;
        return true;
    }
    if (v->rhs && v->rhs->kind == Expr::Kind::Reg && v->rhs->reg == rv::SP &&
        v->lhs && v->lhs->kind == Expr::Kind::Imm) {
        c = v->lhs->imm;
        return true;
    }
    return false;
}

// True when addr is sp-based; yields the offset relative to the entry sp.
bool spOffsetOf(const ExprPtr& addr, int64_t delta, int64_t& offset) {
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Reg && addr->reg == rv::SP) {
        offset = delta;
        return true;
    }
    int64_t c;
    if (spAdjustOf(addr, c)) {
        offset = delta + c;
        return true;
    }
    return false;
}

// True when addr is `fpReg` or `fpReg ± imm` where fpReg is a proven
// frame-pointer alias holding entry_sp + fpOff; yields the entry-relative
// offset (fpOff + imm). Only single-level reg+imm shapes match — deeper
// arithmetic stays on the raw deref form.
bool fpOffsetOf(const ExprPtr& addr, uint32_t fpReg, int64_t fpOff,
                int64_t& offset) {
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Reg && addr->reg == fpReg) {
        offset = fpOff;
        return true;
    }
    if (addr->kind != Expr::Kind::Bin) return false;
    const auto isFp = [&](const ExprPtr& e) {
        return e && e->kind == Expr::Kind::Reg && e->reg == fpReg;
    };
    const auto isImm = [&](const ExprPtr& e, int64_t& v) {
        if (!e || e->kind != Expr::Kind::Imm) return false;
        v = e->imm;
        return true;
    };
    int64_t k;
    if (addr->binOp == BinOp::Add) {
        if (isFp(addr->lhs) && isImm(addr->rhs, k)) {
            offset = fpOff + k;
            return true;
        }
        if (isFp(addr->rhs) && isImm(addr->lhs, k)) {
            offset = fpOff + k;
            return true;
        }
    } else if (addr->binOp == BinOp::Sub && isFp(addr->lhs) &&
               isImm(addr->rhs, k)) {
        offset = fpOff - k;
        return true;
    }
    return false;
}

}  // namespace

void recoverFrame(Function& fn) {
    const size_t n = fn.blocks.size();
    if (n == 0) return;

    // Phase 1: sp must evolve by constant adjustments only, and the delta
    // from the entry sp must agree at every join (loops included).
    std::vector<std::optional<int64_t>> deltaIn(n);
    std::vector<bool> queued(n, false);
    std::vector<int> worklist;
    const int entry = (fn.entry >= 0 && static_cast<size_t>(fn.entry) < n) ? fn.entry : 0;
    deltaIn[entry] = 0;
    worklist.push_back(entry);
    queued[entry] = true;
    bool ok = true;
    size_t head = 0;
    while (head < worklist.size() && ok) {
        const int b = worklist[head++];
        queued[b] = false;
        int64_t cur = *deltaIn[b];
        for (const auto& stmt : fn.blocks[b].stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.dst == rv::SP) {
                int64_t c;
                if (!spAdjustOf(stmt.value, c)) {
                    ok = false;
                    break;
                }
                cur += c;
            }
        }
        if (!ok) break;
        for (int s : fn.blocks[b].succ) {
            if (s < 0 || static_cast<size_t>(s) >= n) continue;
            if (!deltaIn[s]) {
                deltaIn[s] = cur;
                if (!queued[s]) {
                    worklist.push_back(s);
                    queued[s] = true;
                }
            } else if (*deltaIn[s] != cur) {
                ok = false;
                break;
            }
        }
    }
    if (!ok) return;
    // Blocks unreachable from entry (e.g. a shared return block orphaned by
    // jump/fall-to-return folding) carry no delta and are skipped below.

    // Frame-pointer discovery: `fp = sp` / `fp = sp ± k` in the entry block
    // establishes a register aliasing entry_sp + (delta + k). GCC -O0 frames
    // all locals through it (`s0 - 20`), so without this only sp-relative
    // accesses could promote. A candidate is rejected when the register has
    // any other non-restore definition, when its setup is not in the entry
    // block, or when an fp-relative access precedes the setup inside the
    // entry block.
    struct FpDef {
        int64_t off = 0;
        int block = -1;
        size_t stmt = 0;
    };
    std::map<uint32_t, std::vector<FpDef>> fpDefs;
    std::unordered_set<uint32_t> fpBad;
    const auto isRealReg = [](uint32_t r) {
        return r < 32 && r != rv::X0 && r != rv::SP;
    };
    for (size_t i = 0; i < n; ++i) {
        if (!deltaIn[i]) continue;
        int64_t cur = *deltaIn[i];
        const auto& stmts = fn.blocks[i].stmts;
        for (size_t j = 0; j < stmts.size(); ++j) {
            const Stmt& stmt = stmts[j];
            if (stmt.kind != StmtKind::Assign || stmt.dst == rv::SP) {
                if (stmt.kind == StmtKind::Assign && stmt.dst == rv::SP) {
                    int64_t c;
                    if (spAdjustOf(stmt.value, c)) cur += c;
                }
                continue;
            }
            if (!isRealReg(stmt.dst)) continue;
            int64_t fc;
            if (stmt.value && stmt.value->kind == Expr::Kind::Reg &&
                stmt.value->reg == rv::SP) {
                fpDefs[stmt.dst].push_back({cur, static_cast<int>(i), j});
            } else if (spAdjustOf(stmt.value, fc)) {
                fpDefs[stmt.dst].push_back({cur + fc, static_cast<int>(i), j});
            } else if (stmt.value && stmt.value->kind == Expr::Kind::Load) {
                // Epilogue restore `fp = *(sp + k)` reloads the caller's
                // frame pointer — a legitimate non-fp definition.
                int64_t off;
                if (!spOffsetOf(stmt.value->lhs, cur, off)) fpBad.insert(stmt.dst);
            } else {
                fpBad.insert(stmt.dst);
            }
        }
    }
    std::map<uint32_t, int64_t> validFp;
    for (const auto& [r, defs] : fpDefs) {
        if (fpBad.count(r) || defs.size() != 1) continue;
        const FpDef& d = defs.front();
        if (d.block != entry) continue;
        validFp[r] = d.off;
    }
    // An fp-relative access before the setup stmt inside the entry block
    // would read an uninitialized alias — reject that candidate.
    if (!validFp.empty()) {
        const int eb = entry;
        const auto& estmts = fn.blocks[eb].stmts;
        for (const auto& [r, fpOff] : validFp) {
            const size_t defStmt = fpDefs[r].front().stmt;
            // Only fp-shaped exprs in *address* position matter: `*(s0-20)`
            // before setup would read caller-frame memory yet promote to a
            // slot. Bare `s0` value reads (the callee-save of the caller's
            // frame pointer) and non-dereferenced arithmetic stay faithful.
            std::function<bool(const ExprPtr&, int)> fpUsedBefore =
                [&](const ExprPtr& e, int depth) -> bool {
                if (!e || depth > 16) return false;
                int64_t off;
                switch (e->kind) {
                    case Expr::Kind::Load:
                        return fpOffsetOf(e->lhs, r, fpOff, off) ||
                               fpUsedBefore(e->lhs, depth + 1);
                    case Expr::Kind::Bin:
                        return fpUsedBefore(e->lhs, depth + 1) ||
                               fpUsedBefore(e->rhs, depth + 1);
                    case Expr::Kind::Un:
                        return fpUsedBefore(e->lhs, depth + 1);
                    case Expr::Kind::Select:
                    case Expr::Kind::Fma:
                        return fpUsedBefore(e->lhs, depth + 1) ||
                               fpUsedBefore(e->rhs, depth + 1) ||
                               fpUsedBefore(e->selElse, depth + 1);
                    default:
                        return false;
                }
            };
            for (size_t j = 0; j < defStmt && j < estmts.size(); ++j) {
                const Stmt& s = estmts[j];
                bool bad = false;
                if (s.kind == StmtKind::Assign) bad = fpUsedBefore(s.value, 0);
                else if (s.kind == StmtKind::Store) {
                    int64_t off0;
                    bad = fpOffsetOf(s.addr, r, fpOff, off0) ||
                          fpUsedBefore(s.addr, 0) || fpUsedBefore(s.value, 0);
                } else if (s.kind == StmtKind::Call) {
                    bad = fpUsedBefore(s.callee, 0);
                    for (const auto& a : s.args) bad = bad || fpUsedBefore(a, 0);
                }
                if (bad) { validFp.erase(r); break; }
            }
        }
    }
    // Phase 2: validate every sp/fp use. Reads of sp are allowed only in the
    // address of a stack access, in an sp adjustment, or in a proven
    // frame-pointer setup; anything else (sp escaping into arithmetic,
    // dynamic offsets, conflicting slot widths) aborts recovery.
    // Slot bookkeeping: every matched stack-slot offset records its access
    // width so overlapping accesses at one offset with different widths are
    // rejected. Only word (4-byte) accesses promote to slot registers —
    // narrower fp-relative accesses keep their memory form, which stays
    // faithful because the width survives in the dereference.
    std::map<int, uint32_t> slotWidth;
    int64_t cur = 0;
    // Returns 1 = promote to slot reg, 2 = leave as raw access, 0 = reject.
    const auto slotCheck = [&](int64_t off, uint32_t w) -> int {
        if (off >= 0 || off < -FRAME_BUDGET) return 2;
        const int o = static_cast<int>(off);
        auto it = slotWidth.find(o);
        if (it != slotWidth.end()) {
            if (it->second != w) return 0;
            return w == 4 ? 1 : 2;
        }
        // Reject overlapping-but-not-identical byte ranges: `sw -20` (w4)
        // and `sw -18` (w4) clobber each other's halves on the machine,
        // but would promote to independent slot registers and lose the
        // overlap; a narrow raw access overlapping a promoted word would
        // likewise read/write memory the slot register never sees.
        for (const auto& [o2, w2] : slotWidth) {
            if (off < static_cast<int64_t>(o2) + static_cast<int64_t>(w2) &&
                static_cast<int64_t>(o2) < off + static_cast<int64_t>(w))
                return 0;
        }
        slotWidth[o] = w;
        return w == 4 ? 1 : 2;
    };
    // Classifies a memory address: tries each proven frame pointer first
    // (entry-relative offsets), then the current-sp delta. Returns the
    // slotCheck verdict, or -1 when neither shape matches (plain expr).
    const auto matchAddr = [&](const ExprPtr& addr, uint32_t w,
                               int64_t& off) -> int {
        for (const auto& [r, fo] : validFp) {
            if (fpOffsetOf(addr, r, fo, off)) return slotCheck(off, w);
        }
        if (spOffsetOf(addr, cur, off)) {
            const int v = slotCheck(off, w);
            // A narrow sp-relative access cannot stay raw: stripping the
            // sp adjustments would change what it addresses.
            if (v == 2 && w != 4) return 0;
            return v;
        }
        return -1;
    };
    std::function<bool(const ExprPtr&, bool)> checkExpr = [&](const ExprPtr& e, bool spAllowed) -> bool {
        if (!e) return true;
        switch (e->kind) {
            case Expr::Kind::Reg:
                return e->reg != rv::SP || spAllowed;
            case Expr::Kind::Imm:
            case Expr::Kind::Ssa:
            case Expr::Kind::Opaque:
            case Expr::Kind::FImm:
                return true;
            case Expr::Kind::Bin:
                return checkExpr(e->lhs, spAllowed) && checkExpr(e->rhs, spAllowed);
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                return checkExpr(e->lhs, spAllowed) && checkExpr(e->rhs, spAllowed) &&
                       checkExpr(e->selElse, spAllowed);
            case Expr::Kind::Un:
                return checkExpr(e->lhs, spAllowed);
            case Expr::Kind::Load: {
                int64_t off;
                const int m = matchAddr(e->lhs, e->width, off);
                if (m == 1) return true;
                if (m == 0) return false;
                return checkExpr(e->lhs, false);
            }
        }
        return false;
    };
    for (size_t i = 0; i < n && ok; ++i) {
        if (!deltaIn[i]) continue;
        cur = *deltaIn[i];
        for (const auto& stmt : fn.blocks[i].stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    if (stmt.dst == rv::SP) {
                        int64_t c;
                        if (!spAdjustOf(stmt.value, c)) ok = false;
                        else cur += c;
                    } else {
                        // `fp = sp` / `fp = sp ± k` is the one permitted
                        // non-slot sp read (validated by the pre-pass).
                        int64_t fc;
                        const bool fpSetup =
                            validFp.count(stmt.dst) && stmt.value &&
                            ((stmt.value->kind == Expr::Kind::Reg &&
                              stmt.value->reg == rv::SP) ||
                             spAdjustOf(stmt.value, fc));
                        if (!fpSetup && !checkExpr(stmt.value, false)) ok = false;
                    }
                    break;
                case StmtKind::Store: {
                    int64_t off;
                    const int m = matchAddr(stmt.addr, stmt.width, off);
                    if (m == 1) {
                        if (!checkExpr(stmt.value, false)) ok = false;
                    } else if (m == 0) {
                        ok = false;
                    } else if (!checkExpr(stmt.addr, false) ||
                               !checkExpr(stmt.value, false)) {
                        ok = false;
                    }
                    break;
                }
                case StmtKind::Call:
                    if (!checkExpr(stmt.callee, false)) ok = false;
                    for (const auto& arg : stmt.args) {
                        if (!checkExpr(arg, false)) ok = false;
                    }
                    break;
                case StmtKind::Syscall:
                    break;
            }
            if (!ok) break;
        }
        if (ok && (!checkExpr(fn.blocks[i].term.cond, false) ||
                   !checkExpr(fn.blocks[i].term.targetExpr, false) ||
                   !checkExpr(fn.blocks[i].term.switchIndex, false) ||
                   !checkExpr(fn.blocks[i].term.retVal, false))) {
            ok = false;
        }
    }
    if (!ok) return;

    // Word-sized accesses at in-range negative offsets promote to slot
    // registers; anything else matched stays raw (its width survives).
    const auto promotable = [&](int64_t off, uint32_t w) -> bool {
        return w == 4 && off < 0 && off >= -FRAME_BUDGET &&
               slotWidth.count(static_cast<int>(off)) &&
               slotWidth[static_cast<int>(off)] == 4;
    };
    // Phase 3: rewrite. Stack loads become slot-register reads, stack stores
    // become slot assignments, sp adjustments are stripped (all their readers
    // were promoted above).
    std::function<ExprPtr(const ExprPtr&, int64_t)> rewrite = [&](const ExprPtr& e, int64_t delta) -> ExprPtr {
        if (!e) return e;
        switch (e->kind) {
            case Expr::Kind::Reg:
                // A proven frame pointer aliases entry_sp + fpOff; with the
                // sp adjustments stripped, `sp` *is* entry_sp, so every
                // remaining fp read becomes `sp + fpOff`. This also covers
                // fp-shaped addresses that stayed raw (narrow accesses).
                for (const auto& [r, fo] : validFp) {
                    if (e->reg == r)
                        return fo == 0
                                   ? Expr::makeReg(rv::SP)
                                   : Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP),
                                                   Expr::makeImm(fo));
                }
                // A bare `sp` read evaluates to entry_sp + delta; sp
                // adjustments were stripped, so spell the delta out.
                if (e->reg == rv::SP && delta != 0)
                    return Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP),
                                         Expr::makeImm(delta));
                return e;
            case Expr::Kind::Load: {
                int64_t off;
                for (const auto& [r, fo] : validFp) {
                    if (fpOffsetOf(e->lhs, r, fo, off) && promotable(off, e->width))
                        return Expr::makeReg(slotReg(static_cast<int>(off)));
                }
                if (spOffsetOf(e->lhs, delta, off) && promotable(off, e->width))
                    return Expr::makeReg(slotReg(static_cast<int>(off)));
                return Expr::makeLoad(rewrite(e->lhs, delta), e->width, e->signExt, e->fpSize);
            }
            case Expr::Kind::Bin: {
                // `sp ± k` surviving into a rewrite is the fp-setup value:
                // the machine operand is (entry_sp + delta) + k.
                int64_t ac;
                if (spAdjustOf(e, ac))
                    return Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP),
                                         Expr::makeImm(ac + delta));
                return Expr::makeBin(e->binOp, rewrite(e->lhs, delta), rewrite(e->rhs, delta));
            }
            case Expr::Kind::Un:
                return Expr::makeUn(e->unOp, rewrite(e->lhs, delta));
            default:
                return e;
        }
    };
    // An atomic RMW on a promotable stack slot cannot be expressed with
    // slot registers (they model plain word loads/stores only — the AMO's
    // read-modify-write, lr reservation, and sc conditionality would all be
    // lost). Bail the entire recovery rather than apply it partially:
    // promotion is all-or-nothing across blocks.
    for (size_t i = 0; i < n; ++i) {
        if (!deltaIn[i]) continue;
        int64_t cur = *deltaIn[i];
        for (const auto& stmt : fn.blocks[i].stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.dst == rv::SP) {
                int64_t c;
                if (spAdjustOf(stmt.value, c)) cur += c;
                continue;
            }
            if (stmt.kind == StmtKind::Store && stmt.atomic && stmt.addr) {
                int64_t off;
                for (const auto& [r, fo] : validFp)
                    if (fpOffsetOf(stmt.addr, r, fo, off) &&
                        promotable(off, stmt.width))
                        return;
                if (spOffsetOf(stmt.addr, cur, off) &&
                    promotable(off, stmt.width))
                    return;
            }
        }
    }
    for (size_t i = 0; i < n; ++i) {
        if (!deltaIn[i]) continue;
        cur = *deltaIn[i];
        std::vector<Stmt> kept;
        kept.reserve(fn.blocks[i].stmts.size());
        for (auto& stmt : fn.blocks[i].stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.dst == rv::SP) {
                int64_t c;
                spAdjustOf(stmt.value, c);
                cur += c;
                continue;
            }
            // The fp-setup assign is fully encoded by the alias rewrite:
            // every fp read became `sp + fpOff`, so the def is dead weight.
            if (stmt.kind == StmtKind::Assign && validFp.count(stmt.dst) &&
                stmt.value) {
                int64_t fc;
                if ((stmt.value->kind == Expr::Kind::Reg &&
                     stmt.value->reg == rv::SP) ||
                    spAdjustOf(stmt.value, fc))
                    continue;
            }
            if (stmt.kind == StmtKind::Store) {
                int64_t off;
                bool promoted = false;
                for (const auto& [r, fo] : validFp) {
                    if (fpOffsetOf(stmt.addr, r, fo, off) &&
                        promotable(off, stmt.width)) {
                        kept.push_back(Stmt::makeAssign(
                            slotReg(static_cast<int>(off)), rewrite(stmt.value, cur)));
                        promoted = true;
                        break;
                    }
                }
                if (!promoted && spOffsetOf(stmt.addr, cur, off) &&
                    promotable(off, stmt.width)) {
                    kept.push_back(Stmt::makeAssign(
                        slotReg(static_cast<int>(off)), rewrite(stmt.value, cur)));
                    promoted = true;
                }
                if (promoted) continue;
                stmt.addr = rewrite(stmt.addr, cur);
                stmt.value = rewrite(stmt.value, cur);
            } else if (stmt.kind == StmtKind::Assign) {
                stmt.value = rewrite(stmt.value, cur);
            } else if (stmt.kind == StmtKind::Call) {
                stmt.callee = rewrite(stmt.callee, cur);
                for (auto& arg : stmt.args) arg = rewrite(arg, cur);
            }
            kept.push_back(std::move(stmt));
        }
        fn.blocks[i].stmts = std::move(kept);
        fn.blocks[i].term.cond = rewrite(fn.blocks[i].term.cond, cur);
        fn.blocks[i].term.targetExpr = rewrite(fn.blocks[i].term.targetExpr, cur);
        fn.blocks[i].term.switchIndex = rewrite(fn.blocks[i].term.switchIndex, cur);
        fn.blocks[i].term.retVal = rewrite(fn.blocks[i].term.retVal, cur);
    }

    // Phase 4: eliminate closed save/restore pairs. A slot S and a real
    // register R form one when every write of S is `S = R`, every read of S
    // is `R = S`, every write of R is `R = S`, and every read of R is `S = R`.
    // In C, R is a local that calls do not clobber, so the pair is pure
    // machine-level prologue/epilogue noise. Any other use keeps the slot.
    std::unordered_set<uint32_t> fnStarts;
    for (const auto& b : fn.blocks) fnStarts.insert(b.start);
    for (const auto& [off, width] : slotWidth) {
        const uint32_t S = slotReg(off);
        int R = -1;
        bool closed = true;
        for (const auto& block : fn.blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign && stmt.dst == S) {
                    if (stmt.value && stmt.value->kind == Expr::Kind::Reg &&
                        stmt.value->reg < 32 && stmt.value->reg != rv::SP) {
                        const int r = static_cast<int>(stmt.value->reg);
                        if (R == -1) R = r;
                        else if (R != r) closed = false;
                    } else {
                        closed = false;
                    }
                }
            }
        }
        if (!closed || R == -1) continue;
        const uint32_t Ru = static_cast<uint32_t>(R);
        for (const auto& block : fn.blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign) {
                    const bool valIsS = stmt.value && stmt.value->kind == Expr::Kind::Reg && stmt.value->reg == S;
                    const bool valIsR = stmt.value && stmt.value->kind == Expr::Kind::Reg && stmt.value->reg == Ru;
                    if (stmt.dst == Ru) {
                        if (!valIsS) closed = false;
                    } else if (stmt.dst == S) {
                        if (!valIsR) closed = false;
                    } else if (exprReadsReg(stmt.value, S) || exprReadsReg(stmt.value, Ru)) {
                        closed = false;
                    }
                } else if (stmt.kind == StmtKind::Store) {
                    if (exprReadsReg(stmt.addr, S) || exprReadsReg(stmt.addr, Ru) ||
                        exprReadsReg(stmt.value, S) || exprReadsReg(stmt.value, Ru)) {
                        closed = false;
                    }
                } else if (stmt.kind == StmtKind::Call) {
                    if (exprReadsReg(stmt.callee, S) || exprReadsReg(stmt.callee, Ru)) closed = false;
                    for (const auto& arg : stmt.args) {
                        if (exprReadsReg(arg, S) || exprReadsReg(arg, Ru)) closed = false;
                    }
                    // Implicit ABI reads: arg slots the args vector does
                    // not cover (argCount tail / null exprs) still read a0+j.
                    const int cnt = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                                      : static_cast<int>(stmt.args.size());
                    for (int j = 0; j < cnt; ++j) {
                        if ((j >= static_cast<int>(stmt.args.size()) || !stmt.args[j]) &&
                            (rv::A0 + static_cast<uint32_t>(j) == Ru ||
                             rv::A0 + static_cast<uint32_t>(j) == S)) {
                            closed = false;
                        }
                    }
                } else if (stmt.kind == StmtKind::Syscall && stmt.syscallNum <= 1) {
                    // ecall/ebreak implicitly read a0..a7.
                    for (uint32_t r = rv::A0; r <= rv::A7; ++r) {
                        if (r == Ru || r == S) closed = false;
                    }
                }
            }
            const bool condLeaves =
                block.term.kind == TermKind::CondJump &&
                (!fnStarts.count(block.term.target) ||
                 !fnStarts.count(block.term.fallthrough));
            std::unordered_set<uint32_t> termReads;
            collectTermReadsAll(block.term, termReads, condLeaves);
            if (termReads.count(S) || termReads.count(Ru)) closed = false;
        }
        if (!closed) continue;
        for (auto& block : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign && (stmt.dst == S || stmt.dst == Ru)) continue;
                kept.push_back(std::move(stmt));
            }
            block.stmts = std::move(kept);
        }
    }

    // Phase 5: propagate slot values and sweep what became dead.
    simplifyFunction(fn);
}

namespace {
// Extract (case count, whether cond-true means in-range) from a bounds check
// on `idx`. Handles unsigned comparisons and Eq/Ne-against-0 / LogNot wrappers.
bool parseSwitchBound(const ExprPtr& cond, const ExprPtr& idx, int64_t& count, bool& trueInRange) {
    if (!cond) return false;
    if (cond->kind == Expr::Kind::Un && cond->unOp == UnOp::LogNot) {
        if (!parseSwitchBound(cond->lhs, idx, count, trueInRange)) return false;
        trueInRange = !trueInRange;
        return true;
    }
    if (cond->kind == Expr::Kind::Bin &&
        (cond->binOp == BinOp::Eq || cond->binOp == BinOp::Ne) &&
        cond->rhs && cond->rhs->kind == Expr::Kind::Imm && cond->rhs->imm == 0) {
        if (!parseSwitchBound(cond->lhs, idx, count, trueInRange)) return false;
        if (cond->binOp == BinOp::Eq) trueInRange = !trueInRange;
        return true;
    }
    if (cond->kind == Expr::Kind::Bin && cond->rhs && cond->rhs->kind == Expr::Kind::Imm &&
        sameExpr(cond->lhs, idx)) {
        const int64_t n = cond->rhs->imm;
        switch (cond->binOp) {
            case BinOp::LtU: count = n; trueInRange = true; return true;
            case BinOp::LeU: count = n + 1; trueInRange = true; return true;
            case BinOp::GeU: count = n; trueInRange = false; return true;
            case BinOp::GtU: count = n + 1; trueInRange = false; return true;
            default: return false;
        }
    }
    return false;
}

// Split `idx` into `value + delta` (mod 2^32) when it is an affine +1 form
// (`x - k`, `x + k`, `k + x`). Table slot i then corresponds to switch value
// i - delta, so offset/ranged cases keep their original labels. Non-affine or
// negative-coefficient forms keep idx as the value with delta 0.
void splitSwitchIndex(const ExprPtr& idx, ExprPtr& value, int64_t& delta) {
    value = idx;
    delta = 0;
    if (!idx || idx->kind != Expr::Kind::Bin) return;
    const auto immOf = [](const ExprPtr& e) -> const Expr* {
        return e && e->kind == Expr::Kind::Imm ? e.get() : nullptr;
    };
    if (idx->binOp == BinOp::Add) {
        if (const Expr* r = immOf(idx->rhs)) {
            value = idx->lhs;
            delta = r->imm;
        } else if (const Expr* l = immOf(idx->lhs)) {
            value = idx->rhs;
            delta = l->imm;
        }
    } else if (idx->binOp == BinOp::Sub) {
        if (const Expr* r = immOf(idx->rhs)) {
            value = idx->lhs;
            delta = -r->imm;
        }
    }
}

// `e` is printed at a dispatch terminator but its value was computed
// earlier; printing it is only safe when nothing in the window can change
// it. Requires a pure expr (no Load observing intervening stores), no
// leaf register assigned inside the window (the window includes the def
// statement itself so self-referential defs like `t = t & 3` are caught),
// and no Call/Syscall clobbering a caller-saved leaf. winB==nullptr checks
// only winA[aBegin..end].
bool switchIndexFresh(const ExprPtr& e, const std::vector<Stmt>& winA,
                      size_t aBegin, const std::vector<Stmt>* winB,
                      size_t bBegin) {
    if (!e || !isPure(e)) return false;
    std::unordered_set<uint32_t> leaves;
    collectReads(e, leaves);
    if (leaves.empty()) return true;
    const auto bad = [&leaves](const std::vector<Stmt>& w, size_t b) {
        for (size_t i = b; i < w.size(); ++i) {
            const Stmt& s = w[i];
            if (s.kind == StmtKind::Assign && leaves.count(s.dst)) return true;
            if (s.kind != StmtKind::Call && s.kind != StmtKind::Syscall)
                continue;
            for (uint32_t r : leaves)
                if (isCallerSaved(r)) return true;
        }
        return false;
    };
    return !bad(winA, aBegin) && (!winB || !bad(*winB, bBegin));
}
}  // namespace

// Tableless affine dispatch: `jr base + idx * stride` where idx is a
// bitmask-bounded value (`x & m`, m <= 15) — every possible target
// base + i*stride for i in [0, m] must be a block leader. Recovered as a
// switch on idx with the top index folded into default. Returns true when
// the terminator was converted.
bool tryAffineSwitch(
    BasicBlock& block,
    const std::unordered_map<uint32_t, std::pair<int, ExprPtr>>& defs,
    const std::unordered_map<uint32_t, int>& blockAt) {
    Terminator& term = block.term;
    ExprPtr target = term.targetExpr;
    int targetDefIdx = -1;
    for (int hop = 0; hop < 8 && target && target->kind == Expr::Kind::Reg; ++hop) {
        const auto it = defs.find(target->reg);
        if (it == defs.end() || sameExpr(it->second.second, target)) break;
        target = it->second.second;
        targetDefIdx = it->second.first;
    }
    if (!target || target->kind != Expr::Kind::Bin || target->binOp != BinOp::Add) {
        return false;
    }
    ExprPtr baseE, scaled;
    if (target->lhs && target->lhs->kind == Expr::Kind::Imm) {
        baseE = target->lhs;
        scaled = target->rhs;
    } else if (target->rhs && target->rhs->kind == Expr::Kind::Imm) {
        baseE = target->rhs;
        scaled = target->lhs;
    } else {
        return false;
    }
    if (!scaled) return false;
    ExprPtr idx = scaled;
    uint32_t stride = 1;
    if (scaled->kind == Expr::Kind::Bin && scaled->binOp == BinOp::Shl &&
        scaled->rhs && scaled->rhs->kind == Expr::Kind::Imm &&
        scaled->rhs->imm >= 0 && scaled->rhs->imm < 32) {
        idx = scaled->lhs;
        stride = 1u << scaled->rhs->imm;
    } else if (scaled->kind == Expr::Kind::Bin && scaled->binOp == BinOp::Mul &&
               scaled->rhs && scaled->rhs->kind == Expr::Kind::Imm &&
               scaled->rhs->imm > 0) {
        idx = scaled->lhs;
        stride = static_cast<uint32_t>(scaled->rhs->imm);
    }
    // The index may itself be a same-block temp (`t0 = a0 & 1`). Track the
    // statement index of the assign that produced the resolved index expr:
    // the switch prints it at the terminator, so it must still be fresh
    // there (pure, leaf regs unmodified, no call clobber in between).
    int idxDefIdx = -1;
    for (int hop = 0; hop < 8 && idx && idx->kind == Expr::Kind::Reg; ++hop) {
        const auto it = defs.find(idx->reg);
        if (it == defs.end() || sameExpr(it->second.second, idx)) break;
        idx = it->second.second;
        idxDefIdx = it->second.first;
    }
    // Bounded index: `x & m` covers exactly [0, m].
    if (!idx || idx->kind != Expr::Kind::Bin || idx->binOp != BinOp::And) {
        return false;
    }
    const ExprPtr* maskSide =
        idx->rhs && idx->rhs->kind == Expr::Kind::Imm ? &idx->rhs
        : idx->lhs && idx->lhs->kind == Expr::Kind::Imm ? &idx->lhs : nullptr;
    if (!maskSide) return false;
    const int64_t m = (*maskSide)->imm;
    if (m < 1 || m > 15) return false;
    const int count = static_cast<int>(m) + 1;
    const uint32_t base = static_cast<uint32_t>(baseE->imm);

    std::vector<std::pair<int64_t, uint32_t>> cases;
    std::vector<uint32_t> targets;
    for (int i = 0; i < count; ++i) {
        const uint32_t addr = base + static_cast<uint32_t>(i) * stride;
        if (!blockAt.count(addr)) return false;
        targets.push_back(addr);
        if (i < count - 1) cases.emplace_back(i, addr);
    }
    // Top index becomes the default arm.
    const uint32_t defaultAddr = targets.back();

    // The resolved `x & m` expr is printed at the terminator; it was
    // computed at idxDefIdx — or, when it is already a subexpr of the
    // resolved target expr, at targetDefIdx (-1 = part of targetExpr,
    // already terminator-fresh). Reject when intervening stmts change it.
    const int effDefIdx = idxDefIdx >= 0 ? idxDefIdx : targetDefIdx;
    if (effDefIdx >= 0 &&
        !switchIndexFresh(idx, block.stmts, static_cast<size_t>(effDefIdx),
                          nullptr, 0))
        return false;

    term.isSwitch = true;
    term.switchIndex = idx;
    term.switchCases = std::move(cases);
    term.switchDefault = defaultAddr;
    term.targetExpr = nullptr;
    for (uint32_t t : targets) {
        const int id = blockAt.at(t);
        if (std::find(block.succ.begin(), block.succ.end(), id) == block.succ.end())
            block.succ.push_back(id);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Switch recovery helpers: table classification, guard-chain bounds, and the
// shared commit path used by every recovery attempt.
// ---------------------------------------------------------------------------

namespace {

// Everything recoverSwitches needs once the indirect-jump target has been
// classified as a word-indexed jump-table load.
struct TableDispatch {
    bool offsetTable = false;  // entries are offsets added to `anchor`
    uint32_t anchor = 0;
    uint32_t base = 0;         // byte address of table slot 0
    ExprPtr idx;               // raw table index expression
};

// Matches `Imm base + idx*4` (either operand order; a Mul-by-4 is accepted
// for hand-built IR even though makeBin canonicalizes it to <<2).
bool matchTableAddr(const ExprPtr& addr, uint32_t& base, ExprPtr& idx) {
    if (!addr || addr->kind != Expr::Kind::Bin || addr->binOp != BinOp::Add)
        return false;
    ExprPtr baseE, scaled;
    if (addr->lhs && addr->lhs->kind == Expr::Kind::Imm) {
        baseE = addr->lhs;
        scaled = addr->rhs;
    } else if (addr->rhs && addr->rhs->kind == Expr::Kind::Imm) {
        baseE = addr->rhs;
        scaled = addr->lhs;
    } else {
        return false;
    }
    if (!scaled || scaled->kind != Expr::Kind::Bin) return false;
    ExprPtr index;
    if (scaled->binOp == BinOp::Shl) {
        if (!scaled->rhs || scaled->rhs->kind != Expr::Kind::Imm ||
            scaled->rhs->imm != 2)
            return false;
        index = scaled->lhs;
    } else if (scaled->binOp == BinOp::Mul) {
        const bool rhsImm = scaled->rhs && scaled->rhs->kind == Expr::Kind::Imm &&
                            scaled->rhs->imm == 4;
        const bool lhsImm = scaled->lhs && scaled->lhs->kind == Expr::Kind::Imm &&
                            scaled->lhs->imm == 4;
        if (!rhsImm && !lhsImm) return false;
        index = rhsImm ? scaled->lhs : scaled->rhs;
    } else {
        return false;
    }
    if (!index) return false;
    base = static_cast<uint32_t>(baseE->imm);
    idx = index;
    return true;
}

// Classifies a resolved indirect-jump target: absolute table load
// (`*(base + idx*4)`), PIC/offset table (`anchor + *(base + idx*4)`), or
// neither (tableless affine dispatch is handled by tryAffineSwitch).
bool classifyTableTarget(const ExprPtr& target, TableDispatch& td) {
    if (!target) return false;
    if (target->kind == Expr::Kind::Load) {
        if (target->width != 4 || target->fpSize) return false;
        if (!matchTableAddr(target->lhs, td.base, td.idx)) return false;
        td.offsetTable = false;
        return true;
    }
    if (target->kind == Expr::Kind::Bin && target->binOp == BinOp::Add) {
        const ExprPtr* immE = nullptr;
        const ExprPtr* loadE = nullptr;
        if (target->lhs && target->lhs->kind == Expr::Kind::Imm) {
            immE = &target->lhs;
            loadE = &target->rhs;
        } else if (target->rhs && target->rhs->kind == Expr::Kind::Imm) {
            immE = &target->rhs;
            loadE = &target->lhs;
        }
        if (!immE || !loadE || !*loadE) return false;
        const ExprPtr& load = *loadE;
        if (load->kind != Expr::Kind::Load || load->width != 4 || load->fpSize)
            return false;
        if (!matchTableAddr(load->lhs, td.base, td.idx)) return false;
        td.offsetTable = true;
        td.anchor = static_cast<uint32_t>((*immE)->imm);
        return true;
    }
    return false;
}

// Comparison ops with the immediate moved to the right-hand side.
// (Distinct from the path-facts helpers above: these also cover the
// unsigned comparisons.)
BinOp boundSwapCmp(BinOp op) {
    switch (op) {
        case BinOp::Lt:  return BinOp::Gt;
        case BinOp::Le:  return BinOp::Ge;
        case BinOp::Gt:  return BinOp::Lt;
        case BinOp::Ge:  return BinOp::Le;
        case BinOp::LtU: return BinOp::GtU;
        case BinOp::LeU: return BinOp::GeU;
        case BinOp::GtU: return BinOp::LtU;
        case BinOp::GeU: return BinOp::LeU;
        default: return op;
    }
}

// Comparison that holds when the original condition is false.
BinOp boundNegateCmp(BinOp op) {
    switch (op) {
        case BinOp::Lt:  return BinOp::Ge;
        case BinOp::Le:  return BinOp::Gt;
        case BinOp::Gt:  return BinOp::Le;
        case BinOp::Ge:  return BinOp::Lt;
        case BinOp::LtU: return BinOp::GeU;
        case BinOp::LeU: return BinOp::GtU;
        case BinOp::GtU: return BinOp::LeU;
        case BinOp::GeU: return BinOp::LtU;
        default: return op;
    }
}

// Which proven-range space a guard comparison constrains.
enum class BoundSpace : uint8_t { kIndex, kValue };

// A single comparison extracted from a guard condition. `point` marks an
// exact `expr == imm` equality; otherwise `op`/`imm` is an inclusive range
// bound with the polarity of `cond == truth` already applied.
struct RawBound {
    BoundSpace space = BoundSpace::kIndex;
    BinOp op = BinOp::Eq;
    int64_t imm = 0;
    bool point = false;
};

bool isIntCompare(BinOp op) {
    switch (op) {
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
        case BinOp::Eq: case BinOp::Ne:
            return true;
        default:
            return false;
    }
}

// Extracts the range constraints on the switch index proven when `cond`
// evaluates to `truth`. Handles `!`, `&&` (truth side only), `||` (false
// side only), `==/!= 0` unwrapping, and `x == k` point constraints.
// `idxRaw` is the syntactic table index, `indexExpr` its reg-resolved form,
// and `value`/`delta` come from splitSwitchIndex — comparisons may bind to
// either space. Returns false on any unsupported shape.
bool collectBounds(const ExprPtr& cond, bool truth, const ExprPtr& idxRaw,
                   const ExprPtr& indexExpr, const ExprPtr& value,
                   std::vector<RawBound>& out) {
    if (!cond) return false;
    if (cond->kind == Expr::Kind::Un && cond->unOp == UnOp::LogNot)
        return collectBounds(cond->lhs, !truth, idxRaw, indexExpr, value, out);
    if (cond->kind != Expr::Kind::Bin) return false;
    const BinOp op = cond->binOp;
    if (op == BinOp::And) {
        if (!truth) return false;  // !(a && b) is a disjunction: not splittable
        return collectBounds(cond->lhs, true, idxRaw, indexExpr, value, out) &&
               collectBounds(cond->rhs, true, idxRaw, indexExpr, value, out);
    }
    if (op == BinOp::Or) {
        if (truth) return false;  // a || b being true is a disjunction
        return collectBounds(cond->lhs, false, idxRaw, indexExpr, value, out) &&
               collectBounds(cond->rhs, false, idxRaw, indexExpr, value, out);
    }
    // `(cmp) == 0` / `(cmp) != 0` wrappers around a comparison.
    if ((op == BinOp::Eq || op == BinOp::Ne) &&
        ((cond->rhs && cond->rhs->kind == Expr::Kind::Imm && cond->rhs->imm == 0) ||
         (cond->lhs && cond->lhs->kind == Expr::Kind::Imm && cond->lhs->imm == 0))) {
        const ExprPtr& inner =
            (cond->rhs && cond->rhs->kind == Expr::Kind::Imm && cond->rhs->imm == 0)
                ? cond->lhs
                : cond->rhs;
        // cond == truth  <=>  inner == (op == Ne ? truth : !truth)
        return collectBounds(inner, op == BinOp::Ne ? truth : !truth,
                             idxRaw, indexExpr, value, out);
    }
    if (!isIntCompare(op)) return false;

    // Normal form: expression on the left, immediate on the right.
    const ExprPtr* valSide = nullptr;
    int64_t k = 0;
    BinOp cop = op;
    if (cond->rhs && cond->rhs->kind == Expr::Kind::Imm) {
        valSide = &cond->lhs;
        k = cond->rhs->imm;
    } else if (cond->lhs && cond->lhs->kind == Expr::Kind::Imm) {
        valSide = &cond->rhs;
        k = cond->lhs->imm;
        cop = boundSwapCmp(op);
    } else {
        return false;
    }
    if (!*valSide) return false;

    // Pick the proven-range space. `value` is checked first: when delta == 0
    // it is structurally identical to the index and the value space accepts
    // signed comparisons the raw-index space rejects.
    BoundSpace space;
    if (sameExpr(*valSide, value)) {
        space = BoundSpace::kValue;
    } else if (sameExpr(*valSide, idxRaw) || sameExpr(*valSide, indexExpr)) {
        space = BoundSpace::kIndex;
    } else {
        return false;
    }

    if (cop == BinOp::Eq || cop == BinOp::Ne) {
        // Only equality yields a usable point; disequality cannot bound.
        const bool equal = (cop == BinOp::Eq) == truth;
        if (!equal) return false;
        out.push_back({space, BinOp::Eq, k, true});
        return true;
    }
    if (!truth) cop = boundNegateCmp(cop);
    out.push_back({space, cop, k, false});
    return true;
}

// Folds the raw bounds of one guard chain into an inclusive index interval
// [idxLo, idxHi]. Value-space intervals map through `delta` and must not
// wrap; index-space intervals are unsigned only (signed compares on the raw
// index can be non-contiguous once interpreted as uint32). Returns false
// when the proven range cannot be represented.
bool boundsToIndexRange(const std::vector<RawBound>& bounds, int64_t delta,
                        int64_t& idxLo, int64_t& idxHi) {
    idxLo = 0;
    idxHi = 0xFFFFFFFFll;
    bool iSet = false;
    int64_t ilo = 0, ihi = 0xFFFFFFFFll;
    bool vSet = false, vSigned = false, vInit = false;
    int64_t vlo = 0, vhi = 0;
    for (const RawBound& b : bounds) {
        if (b.space == BoundSpace::kIndex) {
            iSet = true;
            if (b.point) {
                const int64_t p = static_cast<int64_t>(static_cast<uint32_t>(b.imm));
                ilo = std::max(ilo, p);
                ihi = std::min(ihi, p);
            } else {
                const int64_t ku = static_cast<int64_t>(static_cast<uint32_t>(b.imm));
                switch (b.op) {
                    case BinOp::LtU: ihi = std::min(ihi, ku - 1); break;
                    case BinOp::LeU: ihi = std::min(ihi, ku); break;
                    case BinOp::GtU: ilo = std::max(ilo, ku + 1); break;
                    case BinOp::GeU: ilo = std::max(ilo, ku); break;
                    default: return false;  // signed compare on raw index
                }
            }
            continue;
        }
        // kValue
        if (b.point) {
            // value == k  =>  idx = wrap32(k + delta): an exact point.
            const int64_t p = static_cast<int64_t>(static_cast<uint32_t>(
                static_cast<int64_t>(static_cast<uint32_t>(b.imm)) + delta));
            idxLo = std::max(idxLo, p);
            idxHi = std::min(idxHi, p);
            continue;
        }
        const bool sgn = (b.op == BinOp::Lt || b.op == BinOp::Le ||
                          b.op == BinOp::Gt || b.op == BinOp::Ge);
        const bool uns = (b.op == BinOp::LtU || b.op == BinOp::LeU ||
                          b.op == BinOp::GtU || b.op == BinOp::GeU);
        if (!sgn && !uns) return false;
        if (!vInit) {
            vInit = true;
            vSet = true;
            vSigned = sgn;
            vlo = sgn ? -2147483648ll : 0;
            vhi = sgn ? 2147483647ll : 0xFFFFFFFFll;
        } else if (vSigned != sgn) {
            return false;  // cannot mix signed and unsigned domains
        }
        const int64_t k = sgn ? static_cast<int64_t>(static_cast<int32_t>(b.imm))
                              : static_cast<int64_t>(static_cast<uint32_t>(b.imm));
        switch (b.op) {
            case BinOp::Lt: case BinOp::LtU: vhi = std::min(vhi, k - 1); break;
            case BinOp::Le: case BinOp::LeU: vhi = std::min(vhi, k); break;
            case BinOp::Gt: case BinOp::GtU: vlo = std::max(vlo, k + 1); break;
            case BinOp::Ge: case BinOp::GeU: vlo = std::max(vlo, k); break;
            default: return false;
        }
    }
    if (iSet) {
        idxLo = std::max(idxLo, ilo);
        idxHi = std::min(idxHi, ihi);
    }
    if (vSet) {
        // The whole proven value interval must map to idx without wrapping
        // or the covered index set is not contiguous.
        if (vlo + delta < 0 || vhi + delta > 0xFFFFFFFFll) return false;
        idxLo = std::max(idxLo, vlo + delta);
        idxHi = std::min(idxHi, vhi + delta);
    }
    return idxLo <= idxHi;
}

// Result of resolving a possibly-register table index through same-block
// (or guard-block) assigns: `expr` is the pre-split index expression, and
// (seg, stmt) locate the assign that produced it for freshness checks.
struct ResolvedIndex {
    ExprPtr expr;
    int seg = -1;
    size_t stmt = 0;
};

// Resolves `idxRaw` when it is a bare register: scans `order` (innermost
// block first) for the last assign to that register and returns its value.
ResolvedIndex resolveSwitchIndex(const ExprPtr& idxRaw,
                               const std::vector<const std::vector<Stmt>*>& order) {
    ResolvedIndex r;
    r.expr = idxRaw;
    if (!idxRaw || idxRaw->kind != Expr::Kind::Reg) return r;
    for (size_t s = 0; s < order.size(); ++s) {
        const auto& w = *order[s];
        ExprPtr val;
        size_t last = 0;
        bool found = false;
        for (size_t i = 0; i < w.size(); ++i) {
            if (w[i].kind == StmtKind::Assign && w[i].dst == idxRaw->reg) {
                found = true;
                last = i;
                val = w[i].value;
            }
        }
        if (found) {
            r.expr = val;
            r.seg = static_cast<int>(s);
            r.stmt = last;
            return r;
        }
    }
    return r;
}

// One link in a proven guard chain feeding a jump-table dispatch.
struct GuardStep {
    BasicBlock* block = nullptr;
    bool continueOnTaken = false;  // the edge toward the dispatch is term.target
    uint32_t other = 0;            // the default-side successor address
};

// Walks backwards from the dispatch block through CondJump predecessors
// that all share one "other" (default-side) successor, collecting the guard
// chain outermost-first. Every collected guard must have exactly the
// previous guard (or, for the innermost, nothing else) as predecessor so
// the proven bounds actually dominate the dispatch. Returns false when no
// guard exists or the structure is ambiguous.
bool collectGuardChain(Function& fn, BasicBlock& dispatch,
                       const std::unordered_map<uint32_t, int>& blockAt,
                       std::vector<GuardStep>& guards, uint32_t& defaultAddr) {
    std::unordered_map<uint32_t, BasicBlock*> byStart;
    for (auto& b : fn.blocks) byStart[b.start] = &b;

    struct PredEdge { uint32_t from; };
    std::unordered_map<uint32_t, std::vector<PredEdge>> preds;
    auto addPred = [&](uint32_t to, uint32_t from) {
        if (blockAt.count(to)) preds[to].push_back({from});
    };
    for (const auto& p : fn.blocks) {
        switch (p.term.kind) {
            case TermKind::CondJump:
                addPred(p.term.target, p.start);
                addPred(p.term.fallthrough, p.start);
                break;
            case TermKind::Jump:
                addPred(p.term.target, p.start);
                break;
            case TermKind::Fall:
                addPred(p.end, p.start);
                break;
            case TermKind::IndirectJump:
                if (p.term.isSwitch)
                    for (int s : p.succ)
                        if (s >= 0 && s < static_cast<int>(fn.blocks.size()))
                            addPred(fn.blocks[s].start, p.start);
                break;
            default:
                break;
        }
    }

    uint32_t current = dispatch.start;
    uint32_t def = 0;
    std::vector<GuardStep> rev;  // collected innermost-first
    for (int step = 0; step < 4; ++step) {
        const auto it = preds.find(current);
        if (it == preds.end()) break;
        BasicBlock* g = nullptr;
        bool taken = false;
        uint32_t other = 0;
        int nCand = 0;
        for (const auto& e : it->second) {
            const auto bi = byStart.find(e.from);
            if (bi == byStart.end()) continue;
            BasicBlock* p = bi->second;
            if (p->term.kind != TermKind::CondJump) continue;
            const bool toT = p->term.target == current;
            const bool toF = p->term.fallthrough == current;
            if (!toT && !toF) continue;
            ++nCand;
            g = p;
            taken = toT;
            other = toT ? p->term.fallthrough : p->term.target;
        }
        if (nCand != 1 || !g) break;      // 0 or ambiguous: chain ends
        if (other == current) break;      // degenerate: both edges continue
        if (def == 0) {
            def = other;
        } else if (other != def) {
            break;                        // unrelated predecessor: chain ends
        }
        rev.push_back({g, taken, other});
        current = g->start;
    }
    if (rev.empty() || def == 0 || !blockAt.count(def) || def == dispatch.start)
        return false;
    for (const auto& s : rev)
        if (s.block->start == def) return false;

    guards.assign(rev.rbegin(), rev.rend());  // outermost-first
    defaultAddr = def;

    // Structural validation: the dispatch block's only predecessor must be
    // the innermost guard, and each inner guard's only predecessor must be
    // the previous (outer) guard — otherwise some path reaches the dispatch
    // without passing every bound.
    auto solePred = [&](uint32_t start, uint32_t expectFrom) {
        const auto it = preds.find(start);
        return it != preds.end() && it->second.size() == 1 &&
               it->second[0].from == expectFrom;
    };
    {
        const auto it = preds.find(dispatch.start);
        if (it == preds.end() || it->second.size() != 1 ||
            it->second[0].from != guards.back().block->start)
            return false;
    }
    for (size_t i = 1; i < guards.size(); ++i)
        if (!solePred(guards[i].block->start, guards[i - 1].block->start))
            return false;
    return true;
}

}  // namespace

void recoverSwitches(Function& fn, const ElfFile& elf) {
    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;

    bool recoveredAny = false;
    for (auto& block : fn.blocks) {
        Terminator& term = block.term;
        if (term.kind != TermKind::IndirectJump || term.isSwitch) continue;

        // Resolve the target through the block's assignments: propagation does
        // not cache Load results, so targetExpr is usually a bare register.
        // The pair records each reg's last assign statement index — the
        // switch-index freshness check needs the window start.
        std::unordered_map<uint32_t, std::pair<int, ExprPtr>> defs;
        {
            int si = 0;
            for (const auto& s : block.stmts) {
                if (s.kind == StmtKind::Assign) defs[s.dst] = {si, s.value};
                ++si;
            }
        }
        ExprPtr target = term.targetExpr;
        int targetDefIdx = -1;
        for (int hop = 0; hop < 8 && target && target->kind == Expr::Kind::Reg; ++hop) {
            auto it = defs.find(target->reg);
            if (it == defs.end() || sameExpr(it->second.second, target)) break;
            target = it->second.second;
            targetDefIdx = it->second.first;
        }
        TableDispatch td;
        if (!classifyTableTarget(target, td)) {
            // Not a table load — try the tableless affine form.
            if (tryAffineSwitch(block, defs, blockAt)) recoveredAny = true;
            continue;
        }

        // Shared commit for every recovery attempt: validates the proven
        // index interval, resolves/splits the switch index, verifies
        // freshness, reads the table (absolute or anchor-relative entries),
        // rewrites the terminator, wires successors, and collapses the
        // guards that the proven range subsumes.
        auto commitSwitch = [&](int64_t idxLo, int64_t idxHi, uint32_t defaultAddr,
                                const std::vector<std::pair<BasicBlock*, uint32_t>>& collapse,
                                const std::vector<const std::vector<Stmt>*>& resolveOrder,
                                const std::vector<std::pair<const std::vector<Stmt>*, size_t>>& freshWin,
                                bool autoDefault) -> bool {
            const int64_t count = idxHi - idxLo + 1;
            if (idxLo < 0 || idxHi > 0xFFFFFFFFll || count < 1 || count > 1024)
                return false;
            for (const auto& cg : collapse)
                if (!blockAt.count(cg.second)) return false;

            const ResolvedIndex ri = resolveSwitchIndex(td.idx, resolveOrder);
            ExprPtr switchIndex;
            int64_t indexDelta = 0;
            splitSwitchIndex(ri.expr, switchIndex, indexDelta);
            if (!switchIndex) return false;
            for (const auto& w : freshWin)
                if (!switchIndexFresh(switchIndex, *w.first, w.second, nullptr, 0))
                    return false;

            // Read every slot first so an automatic default can be the modal
            // target (the compiler's default-fill entry).
            std::vector<uint32_t> tgts;
            tgts.reserve(static_cast<size_t>(count));
            for (int64_t i = 0; i < count; ++i) {
                // Table address arithmetic in 64 bits: a `base` near the top
                // of the 32-bit space must not wrap into a readable address.
                const uint64_t entryAddr = static_cast<uint64_t>(td.base) +
                                           static_cast<uint64_t>(idxLo + i) * 4;
                if (entryAddr > 0xFFFFFFFFull) return false;
                const auto word = elf.readU32(static_cast<uint32_t>(entryAddr));
                if (!word) return false;
                tgts.push_back(td.offsetTable
                    ? static_cast<uint32_t>(static_cast<uint64_t>(td.anchor) + *word)
                    : *word);
            }

            uint32_t defAddr = defaultAddr;
            if (autoDefault) {
                std::unordered_map<uint32_t, int> freq;
                int bestN = 0;
                for (uint32_t t : tgts) {
                    if (!blockAt.count(t)) continue;
                    const int n = ++freq[t];
                    if (n > bestN) { bestN = n; defAddr = t; }
                }
                if (bestN == 0) return false;
            }
            if (!blockAt.count(defAddr)) return false;

            std::vector<std::pair<int64_t, uint32_t>> cases;
            for (int64_t i = 0; i < count; ++i) {
                const uint32_t tgt = tgts[static_cast<size_t>(i)];
                // Slots already targeting the default arm are covered by it:
                // skipping them keeps sparse/ranged tables from emitting
                // duplicate `case` labels to the same body.
                if (tgt == defAddr) continue;
                if (!blockAt.count(tgt)) return false;
                const uint32_t v = static_cast<uint32_t>(idxLo + i);
                const uint32_t caseBits = v - static_cast<uint32_t>(indexDelta);
                cases.emplace_back(static_cast<int64_t>(static_cast<int32_t>(caseBits)), tgt);
            }
            if (cases.empty()) return false;

            term.isSwitch = true;
            term.switchIndex = switchIndex;
            term.switchCases = std::move(cases);
            term.switchDefault = defAddr;
            // The switch dispatches on the index directly; the table load
            // that fed targetExpr is now dead. Drop the target so the
            // dead-assignment sweep below removes the load (it dereferences
            // an absolute address and must not survive into recompiled
            // output).
            term.targetExpr = nullptr;
            recoveredAny = true;

            // Wire the indirect edges so structuring/emission reaches the arms.
            std::unordered_set<uint32_t> targets;
            for (const auto& c : term.switchCases) targets.insert(c.second);
            targets.insert(defAddr);
            for (uint32_t t : targets) {
                const int id = blockAt[t];
                if (std::find(block.succ.begin(), block.succ.end(), id) == block.succ.end())
                    block.succ.push_back(id);
            }
            for (const auto& cg : collapse) {
                BasicBlock* g = cg.first;
                g->term.kind = TermKind::Jump;
                g->term.target = cg.second;
                g->term.fallthrough = 0;
                g->term.cond.reset();
                g->succ.clear();
                g->succ.push_back(blockAt[cg.second]);
            }
            return true;
        };

        // ---- Attempt A: single guarding CondJump + parseSwitchBound ----
        {
            // The guarding bounds check is a conditional predecessor.
            BasicBlock* guard = nullptr;
            for (auto& p : fn.blocks) {
                if (p.term.kind == TermKind::CondJump &&
                    (p.term.fallthrough == block.start || p.term.target == block.start)) {
                    guard = &p;
                    break;
                }
            }
            if (guard) {
                int64_t count = 0;
                bool trueInRange = false;
                if (parseSwitchBound(guard->term.cond, td.idx, count, trueInRange) &&
                    count >= 2 && count <= 1024) {
                    // The edge into this block is the in-range (table) path;
                    // the other edge of the guard is the default.
                    uint32_t defaultAddr = 0;
                    bool edgeOk = true;
                    if (trueInRange) {
                        if (guard->term.target != block.start) edgeOk = false;
                        else defaultAddr = guard->term.fallthrough;
                    } else {
                        if (guard->term.fallthrough != block.start) edgeOk = false;
                        else defaultAddr = guard->term.target;
                    }
                    if (edgeOk && blockAt.count(defaultAddr)) {
                        const std::vector<const std::vector<Stmt>*> order = {&guard->stmts};
                        const ResolvedIndex ri = resolveSwitchIndex(td.idx, order);
                        std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw;
                        if (ri.seg >= 0) {
                            fw = {{&guard->stmts, ri.stmt}, {&block.stmts, 0}};
                        } else if (targetDefIdx >= 0) {
                            fw = {{&block.stmts, static_cast<size_t>(targetDefIdx)}};
                        }
                        if (commitSwitch(0, count - 1, defaultAddr,
                                         {{guard, block.start}}, order, fw, false))
                            continue;
                    }
                }
            }
        }

        // ---- Attempt B: guard chain proving an index interval ----
        // Compilers emit multi-way range checks as several conditional blocks
        // (`if (a < 5) goto D; if (a >= 9) goto D;`) or as unsigned wraps that
        // parseSwitchBound cannot read. collectBounds proves the index
        // interval across the whole dominating chain; every guard is then
        // redundant and collapses into the dispatch.
        {
            std::vector<GuardStep> guards;
            uint32_t defAddr = 0;
            if (collectGuardChain(fn, block, blockAt, guards, defAddr)) {
                // Reaching-def order for the index register: the dispatch
                // block executes last, then the guards innermost-first.
                std::vector<const std::vector<Stmt>*> order;
                order.push_back(&block.stmts);
                for (auto it = guards.rbegin(); it != guards.rend(); ++it)
                    order.push_back(&it->block->stmts);
                const ResolvedIndex ri = resolveSwitchIndex(td.idx, order);
                ExprPtr value;
                int64_t delta = 0;
                splitSwitchIndex(ri.expr, value, delta);
                std::vector<RawBound> bounds;
                bool ok = value != nullptr;
                if (ok) {
                    for (const GuardStep& gs : guards) {
                        if (!collectBounds(gs.block->term.cond, gs.continueOnTaken,
                                           td.idx, ri.expr, value, bounds)) {
                            ok = false;
                            break;
                        }
                    }
                }
                int64_t lo = 0, hi = -1;
                if (ok) ok = boundsToIndexRange(bounds, delta, lo, hi);
                if (ok) {
                    // Leaf stability is needed from each guard's condition to
                    // the terminator: all guard bodies except the outermost
                    // (whose stmts precede its own condition) plus the
                    // dispatch block.
                    std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw;
                    for (size_t i = 1; i < guards.size(); ++i)
                        fw.push_back({&guards[i].block->stmts, 0});
                    fw.push_back({&block.stmts, 0});
                    std::vector<std::pair<BasicBlock*, uint32_t>> collapse;
                    for (size_t i = 0; i < guards.size(); ++i)
                        collapse.push_back({guards[i].block,
                            i + 1 < guards.size() ? guards[i + 1].block->start
                                                   : block.start});
                    if (commitSwitch(lo, hi, defAddr, collapse, order, fw, false))
                        continue;
                }
            }
        }

        // ---- Attempt C: mask-bounded index ----
        // `idx = x & m` provably lands in [0, m] for any x, so a word table
        // with m+1 slots needs no range proof at all — only a default arm.
        // A guarding CondJump's far edge supplies it when present (the
        // redundant bounds check compilers still emit); otherwise the modal
        // table target stands in, which is always consistent because every
        // filtered slot literally contains that address.
        {
            ExprPtr idxE = td.idx;
            for (int hop = 0; hop < 8 && idxE && idxE->kind == Expr::Kind::Reg; ++hop) {
                const auto it = defs.find(idxE->reg);
                if (it == defs.end() || sameExpr(it->second.second, idxE)) break;
                idxE = it->second.second;
            }
            if (idxE && idxE->kind == Expr::Kind::Bin && idxE->binOp == BinOp::And) {
                const ExprPtr* immSide = nullptr;
                const bool rhsImm = idxE->rhs && idxE->rhs->kind == Expr::Kind::Imm;
                const bool lhsImm = idxE->lhs && idxE->lhs->kind == Expr::Kind::Imm;
                if (rhsImm && !lhsImm) immSide = &idxE->rhs;
                else if (lhsImm && !rhsImm) immSide = &idxE->lhs;
                if (immSide) {
                    const int64_t m = (*immSide)->imm;
                    if (m >= 0 && m <= 1023) {
                        uint32_t guardDef = 0;
                        for (const auto& p : fn.blocks) {
                            if (p.term.kind != TermKind::CondJump) continue;
                            uint32_t other = 0;
                            if (p.term.target == block.start &&
                                p.term.fallthrough != block.start)
                                other = p.term.fallthrough;
                            else if (p.term.fallthrough == block.start &&
                                     p.term.target != block.start)
                                other = p.term.target;
                            if (other && blockAt.count(other)) {
                                guardDef = other;
                                break;
                            }
                        }
                        const bool autoDef = guardDef == 0;
                        const std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw = {
                            {&block.stmts,
                             static_cast<size_t>(targetDefIdx >= 0 ? targetDefIdx : 0)}};
                        if (commitSwitch(0, m, guardDef, {}, {&block.stmts}, fw, autoDef))
                            recoveredAny = true;
                    }
                }
            }
        }
    }

    // Sweep the now-dead table-load chains (targetExpr was cleared above).
    if (recoveredAny) simplifyFunction(fn);
}

// A switch recovered from a two-target dispatch (exactly one case label plus
// the default, distinct targets) reads better as an if/else: `switch (i) {
// case 0: A; default: B; }` becomes `if (i) goto B; else goto A;`, letting
// the structurer fold bare-return arms into a ternary (`computed` recovers
// `return (a0 & 1) ? 222 : 111`). The conversion is semantics-identical —
// the same two edges, evaluated at the same program point.
void foldTwoArmSwitches(Function& fn) {
    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
    for (auto& block : fn.blocks) {
        Terminator& term = block.term;
        if (term.kind != TermKind::IndirectJump || !term.isSwitch) continue;
        if (term.switchCases.size() != 1 || !term.switchIndex) continue;
        const uint32_t caseAddr = term.switchCases[0].second;
        const uint32_t defAddr = term.switchDefault;
        if (caseAddr == defAddr) continue;
        if (!blockAt.count(caseAddr) || !blockAt.count(defAddr)) continue;
        const int64_t caseVal = term.switchCases[0].first;
        ExprPtr idx = term.switchIndex;
        if (caseVal == 0) {
            // `idx == 0 -> case; else -> default` is `if (idx) default
            // else case` — the bare truthy test prints cleaner than `!= 0`.
            term.cond = idx;
            term.target = defAddr;
            term.fallthrough = caseAddr;
        } else {
            term.cond = Expr::makeBin(BinOp::Eq, idx, Expr::makeImm(caseVal));
            term.target = caseAddr;
            term.fallthrough = defAddr;
        }
        term.kind = TermKind::CondJump;
        term.isSwitch = false;
        term.switchIndex.reset();
        term.switchCases.clear();
        term.switchDefault = 0;
        term.targetExpr.reset();
        term.argCount = -1;
        term.fpArgCount = -1;
        term.tailArgs.clear();
        // succ already holds both arm ids from recoverSwitches' wiring.
    }
}

// ---------------------------------------------------------------------------
// Per-register type recovery (M7)
// ---------------------------------------------------------------------------

namespace {

enum class ScalarTy { Unknown, I8, U8, I16, U16, I32, U32 };

const char* scalarName(ScalarTy t) {
    switch (t) {
        case ScalarTy::I8: return "int8_t";
        case ScalarTy::U8: return "uint8_t";
        case ScalarTy::I16: return "int16_t";
        case ScalarTy::U16: return "uint16_t";
        case ScalarTy::I32: return "int32_t";
        case ScalarTy::U32: return "uint32_t";
        default: return "int32_t";
    }
}

// What a definition's root expression contributes to the register's type.
enum class CandKind { Narrow, I32, U32, Wild, Copy };
struct Cand {
    CandKind kind = CandKind::I32;
    ScalarTy narrow = ScalarTy::I32;  // for Narrow
    uint32_t copySrc = 0;             // for Copy
    int64_t imm = 0;                  // for Wild (Imm)
    bool hasImm = false;
};

Cand classifyDef(const ExprPtr& v) {
    Cand c;
    if (!v) return c;
    switch (v->kind) {
        case Expr::Kind::Load:
            if (v->width == 1) {
                c.kind = CandKind::Narrow;
                c.narrow = v->signExt ? ScalarTy::I8 : ScalarTy::U8;
            } else if (v->width == 2) {
                c.kind = CandKind::Narrow;
                c.narrow = v->signExt ? ScalarTy::I16 : ScalarTy::U16;
            }
            return c;
        case Expr::Kind::Imm:
            c.kind = CandKind::Wild;
            c.imm = v->imm;
            c.hasImm = true;
            return c;
        case Expr::Kind::Reg:
            if (v->reg != rv::X0) {
                c.kind = CandKind::Copy;
                c.copySrc = v->reg;
            } else {
                c.kind = CandKind::Wild;  // x0 reads as constant zero
                c.imm = 0;
                c.hasImm = true;
            }
            return c;
        case Expr::Kind::Bin:
            if (v->binOp == BinOp::DivU || v->binOp == BinOp::RemU ||
                v->binOp == BinOp::Shr || v->binOp == BinOp::MulHU ||
                v->binOp == BinOp::MulHSU) {
                c.kind = CandKind::U32;
            }
            return c;
        default:
            return c;
    }
}

// Interprocedural return types arrive as emitter type names; only the scalar
// kinds participate (pointer returns collapse to int32_t at emission anyway).
ScalarTy scalarTyFromName(const std::string& name) {
    if (name == "int8_t") return ScalarTy::I8;
    if (name == "uint8_t") return ScalarTy::U8;
    if (name == "int16_t") return ScalarTy::I16;
    if (name == "uint16_t") return ScalarTy::U16;
    if (name == "uint32_t") return ScalarTy::U32;
    return ScalarTy::I32;
}

Cand scalarTyToCand(ScalarTy s) {
    Cand c;
    if (s == ScalarTy::I8 || s == ScalarTy::U8 || s == ScalarTy::I16 ||
        s == ScalarTy::U16) {
        c.kind = CandKind::Narrow;
        c.narrow = s;
    } else if (s == ScalarTy::U32) {
        c.kind = CandKind::U32;
    }
    return c;
}

bool immFits(ScalarTy t, int64_t v) {
    switch (t) {
        case ScalarTy::I8: return v >= -128 && v <= 127;
        case ScalarTy::U8: return v >= 0 && v <= 255;
        case ScalarTy::I16: return v >= -32768 && v <= 32767;
        case ScalarTy::U16: return v >= 0 && v <= 65535;
        default: return true;
    }
}

struct UseInfo {
    bool addrExact = false;   // read as the whole Load/Store address
    bool other = false;       // any other read
    unsigned reads = 0;       // value-position Reg reads (copy sources count)
    bool signedUse = false;   // read inside a signed-sensitive operand
    bool unsignedUse = false; // read inside an unsigned-semantic operand
    bool signedCastUse = false;  // read inside a Sar/MulH* operand (the
                                 // emitter wraps it in an explicit cast, but
                                 // the operand is still signed-interpreted)
    unsigned addrWidthMask = 0;  // bit `1 << width` per address-access width
    unsigned idxReads = 0;       // value reads as the index operand of a
                                 // `base + index` address (`*(p + i)`)
};

// signedCtx marks operands of operations printed without unsigned casts
// (signed compares, signed div/rem): a uint32_t-typed register there would
// change C semantics, so it must be demoted to int32_t. unsignedCtx marks
// operands of unsigned-semantic ops (divu/remu/srl/unsigned compares):
// evidence that a def-less register may honestly be uint32_t. signedCastCtx
// marks operands of self-casting but signed-interpreted ops (sar, mulh*):
// the printer casts explicitly, but the register is still used signed.
void scanAddrRoot(const ExprPtr& e, std::unordered_map<uint32_t, UseInfo>& uses,
                  int width = 0);

void scanExprUses(const ExprPtr& e, bool signedCtx,
                  std::unordered_map<uint32_t, UseInfo>& uses,
                  bool unsignedCtx = false, bool signedCastCtx = false) {
    if (!e) return;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == rv::X0) return;
            {
                UseInfo& u = uses[e->reg];
                u.other = true;
                ++u.reads;
                if (signedCtx) u.signedUse = true;
                if (unsignedCtx) u.unsignedUse = true;
                if (signedCastCtx) u.signedCastUse = true;
            }
            return;
        case Expr::Kind::Bin: {
            const BinOp op = e->binOp;
            // FP binary ops: operands are FP values — signedness is
            // meaningless and must not mark FP registers as int/pointer.
            if (isFpBinOp(op)) {
                scanExprUses(e->lhs, false, uses);
                scanExprUses(e->rhs, false, uses);
                return;
            }
            // Self-casting ops wrap their operands in explicit (u)int32_t
            // casts (or are sign-insensitive), so operand signedness does not
            // matter there; transparent ops propagate the parent's context.
            bool selfCasting = false;
            switch (op) {
                case BinOp::DivU: case BinOp::RemU: case BinOp::Shr:
                case BinOp::Sar: case BinOp::MulH: case BinOp::MulHU:
                case BinOp::MulHSU:
                case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
                case BinOp::Eq: case BinOp::Ne:
                    selfCasting = true;
                    break;
                default:
                    break;
            }
            const bool signedSensitive = op == BinOp::Lt || op == BinOp::Le ||
                                         op == BinOp::Gt || op == BinOp::Ge ||
                                         op == BinOp::Div || op == BinOp::Rem;
            const bool unsignedOp = op == BinOp::DivU || op == BinOp::RemU ||
                                    op == BinOp::Shr || op == BinOp::LtU ||
                                    op == BinOp::LeU || op == BinOp::GtU ||
                                    op == BinOp::GeU;
            const bool signedCastOp = op == BinOp::Sar || op == BinOp::MulH ||
                                      op == BinOp::MulHU || op == BinOp::MulHSU;
            const bool childSigned = selfCasting
                ? false
                : (signedCtx || signedSensitive);
            // Unsigned-semantic ops mark their whole operand subtree;
            // signed-sensitive and signed-self-cast ops reset the context.
            const bool childUnsigned = unsignedOp ? true
                : (signedSensitive || signedCastOp ? false : unsignedCtx);
            // Signed-cast context propagates conservatively through every op:
            // over-marking only keeps a register int32_t, never the reverse.
            const bool childSignedCast = signedCastOp ? true : signedCastCtx;
            scanExprUses(e->lhs, childSigned, uses, childUnsigned, childSignedCast);
            scanExprUses(e->rhs, childSigned, uses, childUnsigned, childSignedCast);
            return;
        }
        case Expr::Kind::Un:
            // FP unary ops: the operand's signedness is meaningless for FP
            // sources; int-source ops (fmv.w.x, fcvt.s.w) are raw bit moves.
            if (isFpUnOp(e->unOp)) {
                scanExprUses(e->lhs, false, uses);
                return;
            }
            scanExprUses(e->lhs, signedCtx, uses, unsignedCtx, signedCastCtx);
            return;
        case Expr::Kind::Select:
            // The condition is a boolean use (sign-insensitive); the arms
            // inherit the surrounding signedness context.
            scanExprUses(e->lhs, false, uses);
            scanExprUses(e->rhs, signedCtx, uses, unsignedCtx, signedCastCtx);
            scanExprUses(e->selElse, signedCtx, uses, unsignedCtx, signedCastCtx);
            return;
        case Expr::Kind::Fma:
            // All three operands are FP values; mark them sign-insensitive.
            scanExprUses(e->lhs, false, uses);
            scanExprUses(e->rhs, false, uses);
            scanExprUses(e->selElse, false, uses);
            return;
        case Expr::Kind::Load:
            // The address subtree is an address use, not a value use; the
            // loaded value participates in the parent's signedness context.
            scanAddrRoot(e->lhs, uses, static_cast<int>(e->width));
            return;
        default:
            return;
    }
}

// Address-context scan for a load/store address expression. Returns true
// only when every node has an emitter-supported offset shape (Reg, Imm,
// Add/Sub-by-Imm, *scale or <<k index terms); registers forming the single
// base are collected in `bases`, and registers inside index terms are
// ordinary integer uses. Any other node makes the whole address unclean so
// its base registers fall back to integer uses — matching the emitter, which
// only renders these shapes as byte arithmetic on a char* base.
bool scanAddrExpr(const ExprPtr& e, std::vector<uint32_t>& bases,
                  std::unordered_map<uint32_t, UseInfo>& uses, int width,
                  int depth = 0) {
    if (!e || depth > 16) {
        scanExprUses(e, false, uses);
        return false;
    }
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg != rv::X0) bases.push_back(e->reg);
            return true;
        case Expr::Kind::Imm:
            return true;
        case Expr::Kind::Bin: {
            const BinOp op = e->binOp;
            if (op == BinOp::Add) {
                // `p + i` indexed form at byte granularity: two bare
                // registers where the left is the base (compilers emit
                // base + index) and the right is a byte-offset index read
                // covered by idxReads. Restricted to width-1 accesses:
                // wider accesses cannot render a bare register index as
                // element arithmetic, so `p + q` stays unclean there.
                const bool lReg = width == 1 && e->lhs &&
                                  e->lhs->kind == Expr::Kind::Reg &&
                                  e->lhs->reg != rv::X0;
                const bool rReg = e->rhs && e->rhs->kind == Expr::Kind::Reg &&
                                  e->rhs->reg != rv::X0;
                if (lReg && rReg) {
                    bases.push_back(e->lhs->reg);
                    scanExprUses(e->rhs, false, uses);
                    ++uses[e->rhs->reg].idxReads;
                    return true;
                }
                const bool a = scanAddrExpr(e->lhs, bases, uses, width, depth + 1);
                const bool b = scanAddrExpr(e->rhs, bases, uses, width, depth + 1);
                return a && b;
            }
            if (op == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm)
                return scanAddrExpr(e->lhs, bases, uses, width, depth + 1);
            // Scaled-index terms: the non-immediate operand is an integer use.
            if (op == BinOp::Mul &&
                (e->lhs->kind == Expr::Kind::Imm || e->rhs->kind == Expr::Kind::Imm)) {
                scanExprUses(e->lhs->kind == Expr::Kind::Imm ? e->rhs : e->lhs, false, uses);
                return true;
            }
            if (op == BinOp::Shl && e->rhs->kind == Expr::Kind::Imm &&
                e->rhs->imm >= 0 && e->rhs->imm <= 16) {
                scanExprUses(e->lhs, false, uses);
                return true;
            }
            scanExprUses(e, false, uses);
            return false;
        }
        default:
            scanExprUses(e, false, uses);
            return false;
    }
}

void scanAddrRoot(const ExprPtr& e, std::unordered_map<uint32_t, UseInfo>& uses,
                  int width) {
    std::vector<uint32_t> bases;
    const bool clean = scanAddrExpr(e, bases, uses, width);
    // Exactly one base-register occurrence makes a clean pointer offset;
    // zero (pure constant) or several (p + q, p + p) are not pointer uses.
    if (clean && bases.size() == 1) {
        uses[bases[0]].addrExact = true;
        if (width > 0 && width <= 5) uses[bases[0]].addrWidthMask |= 1u << width;
    } else {
        for (uint32_t r : bases) {
            uses[r].other = true;
            ++uses[r].reads;
        }
    }
}

void scanStmtUses(const Stmt& stmt, std::unordered_map<uint32_t, UseInfo>& uses) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            scanExprUses(stmt.value, false, uses);
            break;
        case StmtKind::Store:
            scanAddrRoot(stmt.addr, uses, static_cast<int>(stmt.width));
            scanExprUses(stmt.value, false, uses);
            break;
        case StmtKind::Call:
            scanExprUses(stmt.callee, false, uses);
            for (const auto& arg : stmt.args) scanExprUses(arg, false, uses);
            break;
        case StmtKind::Syscall:
            break;
    }
}

}  // namespace

std::unordered_map<uint32_t, std::string> inferRegTypes(
    const Function& fn, const std::unordered_map<uint32_t, std::string>* callReturns,
    const std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>>* callParams,
    std::unordered_set<uint32_t>* ptrBlocked) {
    std::unordered_map<uint32_t, UseInfo> uses;
    std::unordered_map<uint32_t, std::vector<ExprPtr>> assignDefs;
    // Return-terminator value exprs are pseudo-defs of a0 (`return expr` is
    // `a0 = expr; return a0`). They feed scalar `combine` but must not
    // disqualify pointer candidacy: the def happens at exit and says nothing
    // about how the register is used as an address inside the body.
    std::unordered_map<uint32_t, std::vector<ExprPtr>> retValDefs;
    // a0 definitions contributed by direct calls with known callee return
    // types (interprocedural feedback); merged into `combine` like assignDefs.
    std::unordered_map<uint32_t, std::vector<ScalarTy>> callRetDefs;
    // Bare-Reg call arguments contribute the callee's recovered param type
    // (interprocedural argument feedback): a uint32_t callee param pulls
    // unsigned-ness back through pass-through wrappers.
    std::unordered_map<uint32_t, std::vector<ScalarTy>> callArgDefs;
    std::unordered_set<uint32_t> clobbered;
    std::unordered_set<uint32_t> allRegs;
    // Block start addresses: a CondJump targeting one is an internal branch;
    // a target outside the function is a conditional tail call.
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);

    // Interprocedural argument feedback: for each call argument position i,
    // the callee's recovered param-i type (keyed by ABI reg A0+i) becomes a
    // candidate for the source register when it is uint32_t. argExprs are
    // the explicit argument expressions (Call stmt args / folded tailArgs);
    // implicitArgs > 0 means positions beyond the explicit exprs read
    // Reg(A0+i) implicitly (unfolded tail-call ABI registers).
    const auto argTypeFeedback = [&](uint32_t calleeAddr,
                                     const std::vector<ExprPtr>& argExprs,
                                     int implicitArgs) {
        if (!callParams) return;
        const auto pit = callParams->find(calleeAddr);
        if (pit == callParams->end()) return;
        const int explicitCount = static_cast<int>(argExprs.size());
        const int count = std::max(explicitCount, implicitArgs);
        for (int i = 0; i < count; ++i) {
            const uint32_t paramReg = rv::A0 + static_cast<uint32_t>(i);
            const auto tit = pit->second.find(paramReg);
            if (tit == pit->second.end() || tit->second != "uint32_t") continue;
            uint32_t src = rv::X0;
            if (i < explicitCount) {
                if (argExprs[i] && argExprs[i]->kind == Expr::Kind::Reg)
                    src = argExprs[i]->reg;
            } else {
                src = paramReg;
            }
            if (src != rv::X0) callArgDefs[src].push_back(ScalarTy::U32);
        }
    };

    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            scanStmtUses(stmt, uses);
            switch (stmt.kind) {
                case StmtKind::Assign:
                    if (stmt.dst != rv::X0) {
                        assignDefs[stmt.dst].push_back(stmt.value);
                        allRegs.insert(stmt.dst);
                    }
                    break;
                case StmtKind::Call:
                    for (uint32_t r = 1; r < 32; ++r) {
                        if (isCallerSaved(r)) {
                            clobbered.insert(r);
                            allRegs.insert(r);
                        }
                    }
                    if (callReturns && stmt.callee &&
                        stmt.callee->kind == Expr::Kind::Imm) {
                        const auto it = callReturns->find(
                            static_cast<uint32_t>(stmt.callee->imm));
                        if (it != callReturns->end()) {
                            callRetDefs[rv::A0].push_back(scalarTyFromName(it->second));
                        }
                    }
                    if (stmt.callee && stmt.callee->kind == Expr::Kind::Imm)
                        argTypeFeedback(static_cast<uint32_t>(stmt.callee->imm),
                                        stmt.args, 0);
                    break;
                case StmtKind::Syscall:
                    // Only ecall/ebreak model the ABI clobber set; privileged
                    // pseudo-syscalls (mret/sret/uret/wfi/sfence/fence.i)
                    // preserve all registers (matches collectStmtDefs).
                    if (stmt.syscallNum <= 1) {
                        for (uint32_t r = rv::A0; r <= rv::A7; ++r) {
                            clobbered.insert(r);
                            allRegs.insert(r);
                        }
                        for (uint32_t r = rv::T0; r <= rv::T2; ++r) {
                            clobbered.insert(r);
                            allRegs.insert(r);
                        }
                        for (uint32_t r = rv::T3; r <= rv::T6; ++r) {
                            clobbered.insert(r);
                            allRegs.insert(r);
                        }
                    }
                    break;
                default:
                    break;
            }
        }
        scanExprUses(block.term.cond, false, uses);
        scanExprUses(block.term.targetExpr, false, uses);
        scanExprUses(block.term.switchIndex, false, uses);
        scanExprUses(block.term.retVal, false, uses);
        if (block.term.kind == TermKind::Return) {
            if (block.term.retVal) {
                // `return expr` is `a0 = expr; return a0`: the folded value
                // is still a definition of the return register.
                assignDefs[rv::A0].push_back(block.term.retVal);
                retValDefs[rv::A0].push_back(block.term.retVal);
                allRegs.insert(rv::A0);
            } else {
                uses[rv::A0].other = true;
                ++uses[rv::A0].reads;
                allRegs.insert(rv::A0);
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
                    uses[rv::A0 + static_cast<uint32_t>(j)].other = true;
                    ++uses[rv::A0 + static_cast<uint32_t>(j)].reads;
                    allRegs.insert(rv::A0 + static_cast<uint32_t>(j));
                }
            }
            // FP args arrive in fa0.. regardless of folded tailArgs.
            const int fcount = block.term.fpArgCount >= 0
                ? std::min(block.term.fpArgCount,
                           static_cast<int>(rv::FP_ARG_COUNT)) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = rv::fpArgRegAt(static_cast<uint32_t>(j));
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
                    uses[rv::A0 + static_cast<uint32_t>(j)].other = true;
                    ++uses[rv::A0 + static_cast<uint32_t>(j)].reads;
                    allRegs.insert(rv::A0 + static_cast<uint32_t>(j));
                }
            }
            const int fcount = block.term.fpArgCount >= 0
                ? std::min(block.term.fpArgCount,
                           static_cast<int>(rv::FP_ARG_COUNT)) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = rv::fpArgRegAt(static_cast<uint32_t>(j));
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
        Cand c = classifyDef(v);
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
            for (ScalarTy s : cit->second) cands.push_back(scalarTyToCand(s));
        }
        auto ait = callArgDefs.find(r);
        if (ait != callArgDefs.end()) {
            for (ScalarTy s : ait->second) cands.push_back(scalarTyToCand(s));
        }
        if (cands.empty()) {
            // Live-in or call/syscall-defined only. A parameter consumed
            // exclusively inside unsigned-semantic operands (divu/remu/srl/
            // unsigned compares) with no signed-sensitive or signed-self-cast
            // use may honestly be uint32_t — every signed-sensitive site
            // prints its own cast anyway, and this lets the emitter drop the
            // redundant (uint32_t) wrappers on the unsigned ops themselves.
            const auto uit = uses.find(r);
            if (uit != uses.end()) {
                const UseInfo& u = uit->second;
                if (u.unsignedUse && !u.signedUse && !u.signedCastUse &&
                    !u.addrExact)
                    return ScalarTy::U32;
            }
            return ScalarTy::I32;
        }
        bool sawNarrow = false, sawI32 = false, sawU32 = false, sawI8or16 = false;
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
                    if (narrow == ScalarTy::I32 && !sawI32 && !sawU32) narrow = c.narrow;
                    else if (narrow != c.narrow) narrowConflict = true;
                    break;
                case CandKind::I32:
                    sawI32 = true;
                    break;
                case CandKind::U32:
                    sawU32 = true;
                    break;
                case CandKind::Copy:
                    break;  // unresolved copies act as wild
            }
        }
        ScalarTy result = ScalarTy::I32;
        if (sawNarrow && !narrowConflict && !sawI32 && !sawU32) {
            result = narrow;
            for (int64_t imm : wildImms) {
                if (!immFits(result, imm)) {
                    result = ScalarTy::I32;
                    break;
                }
            }
        } else if (sawU32 && !sawI32 && !sawI8or16) {
            // Unsigned-wide defs; unsigned narrow defs fit inside uint32_t.
            result = ScalarTy::U32;
        } else if (!sawNarrow && !sawI32 && !sawU32) {
            result = ScalarTy::I32;  // only wilds/copies: default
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
    // Signed-sensitive uses demote uint32_t to int32_t.
    for (uint32_t r : allRegs) {
        if (ty[r] == ScalarTy::U32) {
            auto uit = uses.find(r);
            if (uit != uses.end() && uit->second.signedUse) ty[r] = ScalarTy::I32;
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
    // non-r register operand (rv::X0 for immediate steps).
    auto arithDefShape = [](const ExprPtr& v, uint32_t r, uint32_t& otherReg) {
        otherReg = rv::X0;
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
    auto derivedShape = [](const ExprPtr& v, uint32_t dst,
                           std::vector<uint32_t>& need,
                           std::vector<uint32_t>& ops) {
        need.clear();
        ops.clear();
        if (!v || v->kind != Expr::Kind::Bin || dst == rv::X0) return false;
        if (v->binOp != BinOp::Add && v->binOp != BinOp::Sub) return false;
        const ExprPtr& L = v->lhs;
        const ExprPtr& R = v->rhs;
        const bool lReg = L && L->kind == Expr::Kind::Reg && L->reg != rv::X0 && L->reg != dst;
        const bool rReg = R && R->kind == Expr::Kind::Reg && R->reg != rv::X0 && R->reg != dst;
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
            if (e->reg != rv::X0) leaves.push_back(e->reg);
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
            e->lhs->reg != rv::X0 && e->rhs->reg != rv::X0 &&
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
            const bool lok = L && L->kind == Expr::Kind::Reg && L->reg != rv::X0;
            const bool rok = R && R->kind == Expr::Kind::Reg && R->reg != rv::X0;
            if (lok) {
                if (rok) cmpDeps[L->reg].insert(R->reg);
                if (rok || (R && R->kind == Expr::Kind::Imm)) ++cmpReads[L->reg];
            }
            if (rok) {
                if (lok) cmpDeps[R->reg].insert(L->reg);
                if (lok || (L && L->kind == Expr::Kind::Imm)) ++cmpReads[R->reg];
            }
            // Only complex sides can hide nested comparisons.
            if (L && L->kind != Expr::Kind::Reg && L->kind != Expr::Kind::Imm)
                scanCmp(L);
            if (R && R->kind != Expr::Kind::Reg && R->kind != Expr::Kind::Imm)
                scanCmp(R);
            return;
        }
        switch (e->kind) {
            case Expr::Kind::Bin:
                scanCmp(e->lhs);
                scanCmp(e->rhs);
                return;
            case Expr::Kind::Un:
                scanCmp(e->lhs);
                return;
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                scanCmp(e->lhs);
                scanCmp(e->rhs);
                scanCmp(e->selElse);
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
                if (stmt.value->kind == Expr::Kind::Reg && stmt.value->reg != rv::X0) {
                    ++copyReads[stmt.value->reg];
                    copyTargets[stmt.value->reg].push_back(stmt.dst);
                    copySrcs[stmt.dst].push_back(stmt.value->reg);
                } else if (stmt.value->kind == Expr::Kind::Bin) {
                    uint32_t other = rv::X0;
                    if (arithDefShape(stmt.value, stmt.dst, other)) {
                        ++arithReads[stmt.dst];
                        shapeCovered = 1;
                        if (other != rv::X0) {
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
            } else if (stmt.kind == StmtKind::Call) {
                scanCmp(stmt.callee);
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
        if (t.kind == TermKind::Return) {
            if (t.retVal && t.retVal->kind == Expr::Kind::Reg &&
                t.retVal->reg != rv::X0) {
                ++retReads[t.retVal->reg];
            } else if (!t.retVal) {
                ++retReads[rv::A0];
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
                    std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
                    continue;
                if (v && v->kind == Expr::Kind::Reg && v->reg != rv::X0) {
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
                    uint32_t other = rv::X0;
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
        // reads counts every value-position Reg read; the counters cover
        // the pointer-compatible positions (copy source, self-arith
        // operand, arith operand of a self-update, comparison operand,
        // return value, derived-def operand). storeReads and idxReads are
        // deliberately NOT coverage: a bare-register store value lands in
        // an unknown pointee slot, and a byte-index operand of `p + i`
        // must stay scalar — either printing pointer-typed is invalid C.
        // Equality means no other scalar use survives.
        const bool readsOk = u.reads == cr + ar + ao + cm + rr + dr;
        // A register-reg comparison is weak pointer evidence on its own
        // (`end = p + n; p != end`): it seeds candidacy, but the fixpoint
        // requires an anchored partner so `a < b` on ints cannot
        // bootstrap pointer types.
        // find(), not operator[]: a default-inserted empty dep set would
        // make the fixpoint's find() succeed and demote via the
        // empty-partner anchor check.
        const auto cdi = cmpDeps.find(r);
        const auto ddi = diffDeps.find(r);
        const bool hasUse = u.addrExact || cr > 0 || derivedNeed[r] > 0 ||
                            (cdi != cmpDeps.end() && !cdi->second.empty()) ||
                            (ddi != diffDeps.end() && !ddi->second.empty());
        ptrCand[r] = defsOk && !clobbered.count(r) && readsOk && hasUse;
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
                std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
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
                std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
                continue;
            if (v && v->kind == Expr::Kind::Reg && v->reg != rv::X0) {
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
                            std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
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
                    auto dit = assignDefs.find(r);
                    if (dit != assignDefs.end()) {
                        const auto rit = retValDefs.find(r);
                        for (const auto& v : dit->second) {
                            if (rit != retValDefs.end() &&
                                std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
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
        for (uint32_t r : allRegs) effMask[r] = uses[r].addrWidthMask;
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
                            std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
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
                            std::find(rit->second.begin(), rit->second.end(), v) != rit->second.end())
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
        // width-2 -> uint16_t *, otherwise int32_t *. Element arithmetic
        // is then plain indexing; mixed widths stay int32_t *.
        const char* ptrName = "int32_t *";
        if (effMask[r] == (1u << 1)) ptrName = "uint8_t *";
        else if (effMask[r] == (1u << 2)) ptrName = "uint16_t *";
        out[r] = ptrCand[r] ? ptrName : scalarName(ty[r]);
    }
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
            if (r >= 32 || ptrCand[r]) continue;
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
                feedsAddrUse || paramAddrUse)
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
            if (r >= 32 || !ptrCand[r]) continue;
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
    return out;
}

void splitRegVersions(Function& fn, const std::unordered_set<uint32_t>& blocked,
                      bool fpReturn) {
    if (blocked.empty()) return;
    // Indirect jumps keep predecessor-less blocks (unrecovered jump-table
    // arms) that constructSsa never visits: they would stay on architectural
    // registers while the rest of the function moves to 0x2000+ pseudos,
    // so their reads would observe stale values.
    if (fn.hasIndirectJump) return;
    // Idempotence / already-split guard: pseudo-registers use 0x2000+.
    bool already = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            if (s.kind == StmtKind::Assign) rs.insert(s.dst);
            for (uint32_t r : rs) if (r >= 0x2000) { already = true; break; }
            if (already) break;
        }
        if (already) break;
        std::unordered_set<uint32_t> rs;
        collectReads(b.term.cond, rs);
        collectReads(b.term.targetExpr, rs);
        collectReads(b.term.retVal, rs);
        collectReads(b.term.switchIndex, rs);
        for (const auto& a : b.term.tailArgs) collectReads(a, rs);
        for (uint32_t r : rs) if (r >= 0x2000) { already = true; break; }
        if (already) break;
    }
    if (already) return;

    const SsaForm ssa = constructSsa(fn);
    const int n = static_cast<int>(fn.blocks.size());

    // Versions pinned to their architectural register: any version read
    // implicitly through the ABI (bare `return`, tail-call / function-leaving
    // conditional-jump arg slots, or Call argCount slots with no expr) must
    // keep the physical register name so the implicit read still observes it.
    std::unordered_set<uint32_t> pinned;
    // Bare `return` blocks read a0 implicitly at the terminator. Rather
    // than pinning the reaching version to the architectural register
    // (which would keep dual-use scalar reads glued to a0 and defeat the
    // split), the read is materialized as an explicit `retVal` after
    // version resolution — `return <pseudo>` returns the same value.
    std::vector<int> bareReturns;
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    for (int b = 0; b < n; ++b) {
        const auto& blk = fn.blocks[b];
        std::unordered_set<uint32_t> implicit;
        // Per-statement implicit reads, resolved at the stmt's own SSA
        // index: uncovered/null Call arg slots and Syscall a0..a7.
        auto pinStmtImplicit = [&](size_t i, const Stmt& s) {
            if (s.kind == StmtKind::Call) {
                // Canonical count: argCount tail slots when known, else the
                // covered args vector (null exprs still read implicitly).
                const int count = s.argCount >= 0 ? std::min(s.argCount, 8)
                                                  : static_cast<int>(s.args.size());
                for (int j = 0; j < count; ++j) {
                    if (j >= static_cast<int>(s.args.size()) || !s.args[j]) {
                        const auto it = ssa.readVersion.find(
                            std::make_tuple(b, static_cast<int>(i),
                                            rv::A0 + static_cast<uint32_t>(j)));
                        if (it != ssa.readVersion.end()) pinned.insert(it->second);
                    }
                }
                // FP argument slots fa0..fa{fpArgCount-1} read implicitly.
                const int fcount = s.fpArgCount >= 0
                    ? std::min(s.fpArgCount, 8) : 0;
                for (int j = 0; j < fcount; ++j) {
                    const auto it = ssa.readVersion.find(
                        std::make_tuple(b, static_cast<int>(i),
                                        rv::fpArgRegAt(static_cast<uint32_t>(j))));
                    if (it != ssa.readVersion.end()) pinned.insert(it->second);
                }
            } else if (s.kind == StmtKind::Syscall) {
                // ecall/ebreak implicitly read a0..a7 (collectStmtReadsAll).
                for (uint32_t r = rv::A0; r <= rv::A7; ++r) {
                    const auto it = ssa.readVersion.find(
                        std::make_tuple(b, static_cast<int>(i), r));
                    if (it != ssa.readVersion.end()) pinned.insert(it->second);
                }
            }
        };
        for (size_t i = 0; i < blk.stmts.size(); ++i) pinStmtImplicit(i, blk.stmts[i]);
        if (blk.term.kind == TermKind::Return && !blk.term.retVal) {
            bareReturns.push_back(b);
        } else if (blk.term.kind == TermKind::TailCall && blk.term.tailArgs.empty()) {
            const int count = blk.term.argCount >= 0 ? std::min(blk.term.argCount, 8) : 8;
            for (int j = 0; j < count; ++j) implicit.insert(rv::A0 + static_cast<uint32_t>(j));
        } else if (blk.term.kind == TermKind::CondJump &&
                   (!blockStarts.count(blk.term.target) ||
                    !blockStarts.count(blk.term.fallthrough))) {
            const int count = blk.term.argCount >= 0 ? std::min(blk.term.argCount, 8) : 8;
            for (int j = 0; j < count; ++j) implicit.insert(rv::A0 + static_cast<uint32_t>(j));
        }
        // FP tail-call argument slots are implicit reads even when the
        // integer args were folded into tailArgs expressions.
        if (blk.term.kind == TermKind::TailCall ||
            (blk.term.kind == TermKind::CondJump &&
             (!blockStarts.count(blk.term.target) ||
              !blockStarts.count(blk.term.fallthrough)))) {
            const int fcount = blk.term.fpArgCount >= 0
                ? std::min(blk.term.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                implicit.insert(rv::fpArgRegAt(static_cast<uint32_t>(j)));
        }
        const int termIdx = static_cast<int>(blk.stmts.size());
        for (uint32_t r : implicit) {
            const auto it = ssa.readVersion.find(std::make_tuple(b, termIdx, r));
            if (it != ssa.readVersion.end()) pinned.insert(it->second);
        }
    }

    // (block, stmt, reg) -> defining version id (statement defs only).
    std::map<std::tuple<int, int, uint32_t>, uint32_t> defVer;
    for (const auto& v : ssa.versions)
        if (v.block >= 0 && v.stmt >= 0) defVer[std::make_tuple(v.block, v.stmt, v.reg)] = v.id;

    // version id -> target register. Default: the architectural register.
    std::unordered_map<uint32_t, uint32_t> vname;
    std::unordered_map<uint32_t, uint32_t> seq;  // orig reg -> pseudo counter
    const auto pseudoFor = [&](uint32_t orig) -> uint32_t {
        uint32_t& s = seq[orig];
        // Pseudos must stay below the FP register range (0x4000+): at
        // seq == 0x80 the encoding 0x2000 + (0x80<<6) + orig lands on
        // F0..F31 and every isFpReg-keyed walker would misclassify it.
        if (s >= 0x80) return orig;  // safety valve
        return 0x2000u + (s++ << 6) + orig;
    };
    // Capacity check before any mutation: pseudoFor packs 7 bits of
    // sequence into the encoding (0x2000 + seq<<6 + orig, orig < 32),
    // leaving only 0x80 versions per architectural register before the
    // encoding would collide with the FP register file (0x4000+). Rather
    // than let the safety valve alias overflow versions onto the
    // architectural register (silently merging distinct SSA values),
    // count the worst-case pseudo demand per register — every qualifying
    // statement-def version plus every phi version that could resolve
    // mixed — and skip the split entirely when it exceeds the space.
    // fn is still unmodified at this point, so bailing is safe.
    {
        std::unordered_map<uint32_t, uint32_t> demand;
        for (const auto& v : ssa.versions) {
            if (!blocked.count(v.reg)) continue;
            if (v.isPhi) {
                ++demand[v.reg];
                continue;
            }
            if (v.block < 0 || v.stmt < 0 || !v.value || pinned.count(v.id))
                continue;
            ++demand[v.reg];
        }
        bool overflow = false;
        for (const auto& [r, cnt] : demand)
            if (cnt > 0x80) { overflow = true; break; }
        if (overflow) return;
    }
    for (const auto& v : ssa.versions)
        if (blocked.count(v.reg)) vname[v.id] = v.reg;
    // Statement definitions with a real value become pseudo-registers,
    // unless pinned (implicit ABI read) or a call/syscall clobber.
    for (const auto& v : ssa.versions) {
        if (!blocked.count(v.reg) || v.isPhi || v.block < 0 || v.stmt < 0) continue;
        if (!v.value || pinned.count(v.id)) continue;
        vname[v.id] = pseudoFor(v.reg);
    }

    // Phi resolution: a phi takes its args' common target when they all
    // agree, else a fresh pseudo-register materialized by edge copies.
    std::unordered_map<uint32_t, uint32_t> phiRes;
    std::function<uint32_t(uint32_t, int)> res = [&](uint32_t vid, int depth) -> uint32_t {
        const auto it = phiRes.find(vid);
        if (it != phiRes.end()) return it->second;
        const SsaVersion& v = ssa.versions[vid];
        uint32_t result;
        if (!v.isPhi || !blocked.count(v.reg)) {
            const auto ni = vname.find(vid);
            result = ni != vname.end() ? ni->second : v.reg;
        } else if (depth > 16) {
            // Cannot prove this phi's args agree within the depth budget —
            // treat it as mixed rather than silently merging distinct SSA
            // values into the architectural register.
            result = pseudoFor(v.reg);
        } else {
            uint32_t common = UINT32_MAX;
            bool mixed = false;
            for (uint32_t arg : v.phiArgs) {
                const uint32_t t = res(arg, depth + 1);
                if (common == UINT32_MAX) common = t;
                else if (common != t) { mixed = true; break; }
            }
            result = mixed ? pseudoFor(v.reg) : common;
        }
        phiRes[vid] = result;
        return result;
    };
    // Predecessor lists in the same order constructSsa used for phiArgs.
    std::vector<std::vector<int>> pred(n);
    for (int b = 0; b < n; ++b)
        for (int s : fn.blocks[b].succ)
            if (s >= 0 && s < n) pred[s].push_back(b);

    struct PendingCopy { int predBlock; uint32_t dst; uint32_t src; };
    std::vector<PendingCopy> copies;
    // Entry-edge phi copies materialize at the head of the entry block —
    // collected here, inserted after the stmt-index-based rewrites below.
    std::vector<PendingCopy> entryCopies;
    for (const auto& v : ssa.versions) {
        if (!v.isPhi || !blocked.count(v.reg)) continue;
        const uint32_t target = res(v.id, 0);
        vname[v.id] = target;
        if (target == v.reg) continue;  // all args share the arch reg
        const int pb = v.block;
        if (pb < 0 || pb >= n) continue;
        const size_t realPreds = pred[pb].size();
        const size_t slots = std::min(v.phiArgs.size(), realPreds);
        std::unordered_set<int> seenPred;
        for (size_t i = 0; i < slots; ++i) {
            const int predBlock = pred[pb][static_cast<int>(i)];
            // A duplicated CFG successor edge (e.g. a CondJump whose two
            // targets merged onto one block) lists this predecessor twice;
            // constructSsa only filled the first slot, so a copy for the
            // second would clobber the phi value with the live-in version.
            if (!seenPred.insert(predBlock).second) continue;
            const uint32_t src = res(v.phiArgs[i], 0);
            if (src != target) copies.push_back({predBlock, target, src});
        }
        // An entry-block phi carries one extra slot for the virtual
        // function-entry edge (pre-filled with the live-in version in
        // constructSsa). There is no predecessor block to hang the copy
        // on, so materialize `target = liveIn` at the head of the entry
        // block — deferred until after the index-based rewrite passes
        // below (inserting earlier would shift every stmt index).
        const int entryIdx =
            (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
        if (pb == entryIdx && v.phiArgs.size() == realPreds + 1) {
            const uint32_t src = res(v.phiArgs[realPreds], 0);
            if (src != target) entryCopies.push_back({pb, target, src});
        }
    }

    // Rewrite reads: every recorded read of a blocked register resolves to
    // its version's target register.
    for (const auto& kv : ssa.readVersion) {
        const auto [b, i, r] = kv.first;
        if (!blocked.count(r) || b < 0 || b >= n) continue;
        const auto ni = vname.find(kv.second);
        if (ni == vname.end() || ni->second == r) continue;
        const ExprPtr repl = Expr::makeReg(ni->second);
        if (i == static_cast<int>(fn.blocks[b].stmts.size()))
            replaceTermRegRead(fn.blocks[b].term, r, repl);
        else if (i >= 0 && i < static_cast<int>(fn.blocks[b].stmts.size()))
            replaceStmtRegRead(fn.blocks[b].stmts[static_cast<size_t>(i)], r, repl);
    }
    // Materialize implicit `return` reads now that versions are resolved:
    // a bare Return's result-register version may live in a pseudo-register,
    // so the read becomes an explicit retVal — `return <pseudo>` observes
    // the same value the physical register would have held. FP returns read
    // fa0; everything else reads a0.
    const uint32_t retReg = fpReturn ? rv::FA0 : rv::A0;
    for (int b : bareReturns) {
        const int termIdx = static_cast<int>(fn.blocks[b].stmts.size());
        const auto it = ssa.readVersion.find(std::make_tuple(b, termIdx, retReg));
        if (it == ssa.readVersion.end()) continue;
        const auto ni = vname.find(it->second);
        const uint32_t target = ni != vname.end() ? ni->second : retReg;
        if (target != retReg)
            fn.blocks[b].term.retVal = Expr::makeReg(target);
    }
    // Rewrite defs: Assign dst of a blocked register takes its version's
    // target (pseudo unless pinned/clobbered).
    for (int b = 0; b < n; ++b) {
        for (size_t i = 0; i < fn.blocks[b].stmts.size(); ++i) {
            Stmt& s = fn.blocks[b].stmts[i];
            if (s.kind != StmtKind::Assign || !blocked.count(s.dst)) continue;
            const auto di = defVer.find(std::make_tuple(b, static_cast<int>(i), s.dst));
            if (di == defVer.end()) continue;
            const auto ni = vname.find(di->second);
            if (ni != vname.end()) s.dst = ni->second;
        }
    }
    // Entry-edge phi copies go at the head of the entry block — safe to
    // insert now that no pass below keys on statement indices.
    for (const auto& c : entryCopies) {
        if (c.dst == c.src) continue;
        fn.blocks[c.predBlock].stmts.insert(
            fn.blocks[c.predBlock].stmts.begin(),
            Stmt::makeAssign(c.dst, Expr::makeReg(c.src)));
    }
    // Materialize phi copies at predecessor tails.
    for (const auto& c : copies) {
        if (c.dst == c.src) continue;
        fn.blocks[c.predBlock].stmts.push_back(Stmt::makeAssign(c.dst, Expr::makeReg(c.src)));
    }

    // The split runs after the last DCE, so merge copies whose pseudo result
    // is never read (`p = q` edge materializations, chained dead versions)
    // would survive forever — and keep their source registers artificially
    // live (a phantom `a5` param in `main`). Sweep dead pseudo-register
    // assigns to a fixpoint; impure values stay (loads may observe stores).
    for (int iter = 0; iter < 8; ++iter) {
        std::unordered_set<uint32_t> reads;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) collectStmtReads(s, reads);
            collectReads(b.term.cond, reads);
            collectReads(b.term.targetExpr, reads);
            collectReads(b.term.switchIndex, reads);
            collectReads(b.term.retVal, reads);
            for (const auto& a : b.term.tailArgs) collectReads(a, reads);
        }
        bool removed = false;
        for (auto& b : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size());
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst >= 0x2000 &&
                    !reads.count(s.dst) && (!s.value || isPure(s.value))) {
                    removed = true;
                    continue;
                }
                kept.push_back(std::move(s));
            }
            b.stmts = std::move(kept);
        }
        if (!removed) break;
    }
}

namespace {

// Would renaming pseudo-register B onto A preserve semantics? Merging two
// versions that interfere only through their own phi copies (the loop-carried
// `a0_2 = a0_0` / `a0_0 = a0_2 + x` shadows) is safe iff the single merged
// cell always holds the value each read expects. PairState records what the
// merged cell provably holds at a program point: Eq (A and B agree), A (holds
// A's value), B (holds B's value), or Unk. A read of A is safe under A|Eq, a
// read of B under B|Eq; joins keep a state only when every predecessor agrees
// (Eq absorbs into the concrete state since it satisfies both reads).
enum class PairState : uint8_t { Unk, Eq, A, B };

PairState pairMeet(PairState x, PairState y) {
    if (x == y) return x;
    if (x == PairState::Unk || y == PairState::Unk) return PairState::Unk;
    if (x == PairState::Eq) return y;
    if (y == PairState::Eq) return x;
    return PairState::Unk;  // A vs B: the cell cannot hold both values
}

bool pseudoPairMergeSafe(const Function& fn, uint32_t A, uint32_t B) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return false;
    std::vector<std::vector<int>> pred(n);
    for (int b = 0; b < n; ++b)
        for (int s : fn.blocks[b].succ)
            if (s >= 0 && s < n) pred[s].push_back(b);

    // Defs only: Assign is the sole pseudo-register definition. A cross copy
    // (`A = B` / `B = A`) re-establishes equality; any other def of exactly
    // one member leaves the cell holding that member's value.
    auto transfer = [&](const Stmt& s, PairState st) -> PairState {
        if (s.kind != StmtKind::Assign) return st;
        const bool dA = s.dst == A, dB = s.dst == B;
        if (!dA && !dB) return st;
        if (s.value && s.value->kind == Expr::Kind::Reg &&
            ((dA && s.value->reg == B) || (dB && s.value->reg == A)))
            return PairState::Eq;
        return dA ? PairState::A : PairState::B;
    };
    auto blockOut = [&](int b, PairState in) {
        PairState st = in;
        for (const auto& s : fn.blocks[b].stmts) st = transfer(s, st);
        return st;
    };
    auto blockIn = [&](int b, const std::vector<PairState>& out) {
        if (pred[b].empty()) return PairState::Unk;
        PairState m = PairState::Eq;
        for (int p : pred[b]) m = pairMeet(m, out[p]);
        return m;
    };

    // Greatest-fixpoint over the four-state lattice (Eq is top). The
    // transfer is non-monotone (Unk -> A/B), so chaotic iteration may not
    // converge; an unconverged sweep leaves in[]/out[] mutually inconsistent
    // and the verification below could bless an unsound merge — bail out.
    std::vector<PairState> in(n, PairState::Unk), out(n, PairState::Eq);
    bool converged = false;
    for (int it = 0; it < 64; ++it) {
        bool ch = false;
        for (int b = 0; b < n; ++b) {
            const PairState i = blockIn(b, out);
            const PairState o = blockOut(b, i);
            if (i != in[b] || o != out[b]) {
                in[b] = i;
                out[b] = o;
                ch = true;
            }
        }
        if (!ch) { converged = true; break; }
    }
    if (!converged) return false;

    // Verify every read of A or B observes the value the merged cell holds.
    for (int b = 0; b < n; ++b) {
        PairState st = in[b];
        auto readsOk = [&](const std::unordered_set<uint32_t>& rs) {
            if (rs.count(A) && st != PairState::A && st != PairState::Eq)
                return false;
            if (rs.count(B) && st != PairState::B && st != PairState::Eq)
                return false;
            return true;
        };
        for (const auto& s : fn.blocks[b].stmts) {
            // `X = X` self-assigns observe their own cell — always safe, and
            // they must not poison the state (they are no-ops either way).
            const bool selfCopy = s.kind == StmtKind::Assign && s.value &&
                s.value->kind == Expr::Kind::Reg && s.value->reg == s.dst;
            if (!selfCopy) {
                std::unordered_set<uint32_t> rs;
                collectStmtReads(s, rs);
                if (!readsOk(rs)) return false;
            }
            st = transfer(s, st);
        }
        const Terminator& t = fn.blocks[b].term;
        std::unordered_set<uint32_t> rs;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            if (e) collectReads(e, rs);
        for (const auto& a : t.tailArgs) collectReads(a, rs);
        if (!readsOk(rs)) return false;
    }
    return true;
}

}  // namespace

// SSA-version coalescing for split pseudo-registers. splitRegVersions gives
// every SSA version of a dual-use register its own 0x2000+ pseudo, which
// leaves phi-copy noise behind (`a0_2 = a0_1` latch copies feeding
// `a0_1 = a0_2 + x`). Versions of the same architectural register with the
// same recovered type whose live ranges never overlap can share one name —
// the copies become `r = r` self-assigns and drop out. Only pseudo<->pseudo
// merges are attempted: architectural registers must keep their names for
// implicit ABI reads (calls clobber a0..a7) and pinned versions.
void coalescePseudoRegs(
    Function& fn,
    const std::unordered_map<uint32_t, std::string>* callReturns,
    const std::unordered_map<uint32_t,
        std::unordered_map<uint32_t, std::string>>* callParams) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;

    std::unordered_set<uint32_t> pseudo;
    auto noteExpr = [&](const ExprPtr& e) {
        if (!e) return;
        std::unordered_set<uint32_t> rs;
        collectReads(e, rs);
        for (uint32_t r : rs) if (r >= 0x2000) pseudo.insert(r);
    };
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.dst >= 0x2000) pseudo.insert(s.dst);
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            for (uint32_t r : rs) if (r >= 0x2000) pseudo.insert(r);
        }
        noteExpr(b.term.cond);
        noteExpr(b.term.targetExpr);
        noteExpr(b.term.retVal);
        noteExpr(b.term.switchIndex);
        for (const auto& a : b.term.tailArgs) noteExpr(a);
    }
    if (pseudo.size() < 2) return;

    const auto types = inferRegTypes(fn, callReturns, callParams);

    // Pseudo-only liveness: block-level upward-exposed use/def, then a
    // backward fixpoint. Calls/syscalls define only architectural
    // caller-saved registers, never pseudos, so they contribute reads only.
    std::vector<std::set<uint32_t>> use(n), def(n), liveIn(n), liveOut(n);
    for (int b = 0; b < n; ++b) {
        std::set<uint32_t> defined;
        auto blockReads = [&](const ExprPtr& e) {
            if (!e) return;
            std::unordered_set<uint32_t> rs;
            collectReads(e, rs);
            for (uint32_t r : rs) {
                if (r < 0x2000 || defined.count(r)) continue;
                use[b].insert(r);
            }
        };
        for (const auto& s : fn.blocks[b].stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    blockReads(s.value);
                    defined.insert(s.dst);
                    if (s.dst >= 0x2000) def[b].insert(s.dst);
                    break;
                case StmtKind::Store:
                    blockReads(s.addr);
                    blockReads(s.value);
                    break;
                case StmtKind::Call:
                    blockReads(s.callee);
                    for (const auto& a : s.args) blockReads(a);
                    break;
                case StmtKind::Syscall: break;
            }
        }
        const Terminator& t = fn.blocks[b].term;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            blockReads(e);
        for (const auto& a : t.tailArgs) blockReads(a);
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (int b = n - 1; b >= 0; --b) {
            std::set<uint32_t> out;
            for (int s : fn.blocks[b].succ)
                if (s >= 0 && s < n)
                    out.insert(liveIn[s].begin(), liveIn[s].end());
            std::set<uint32_t> in = use[b];
            for (uint32_t r : out)
                if (!def[b].count(r)) in.insert(r);
            if (in != liveIn[b] || out != liveOut[b]) {
                liveIn[b] = std::move(in);
                liveOut[b] = std::move(out);
                changed = true;
            }
        }
    }

    // Statement-granular interference: two versions interfere iff they are
    // simultaneously live at some program point (before any statement or
    // the terminator). Phi-copy pairs like `a0_2 = a0_1` never co-live —
    // the copy kills the source's range exactly where the destination's
    // begins — so they merge; genuinely overlapping versions do not.
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> interfere;
    auto record = [&](const std::set<uint32_t>& live) {
        for (uint32_t r : live) {
            auto& s = interfere[r];
            for (uint32_t o : live)
                if (o != r) s.insert(o);
        }
    };
    for (int b = 0; b < n; ++b) {
        const Terminator& t = fn.blocks[b].term;
        std::set<uint32_t> live = liveOut[b];
        {
            std::unordered_set<uint32_t> rs;
            for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
                if (e) collectReads(e, rs);
            for (const auto& a : t.tailArgs) collectReads(a, rs);
            std::set<uint32_t> pt;
            for (uint32_t r : rs)
                if (r >= 0x2000) pt.insert(r);
            pt.insert(live.begin(), live.end());
            record(pt);
            live = std::move(pt);
        }
        for (int i = static_cast<int>(fn.blocks[b].stmts.size()) - 1; i >= 0; --i) {
            const Stmt& s = fn.blocks[b].stmts[i];
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            std::set<uint32_t> defs;
            if (s.kind == StmtKind::Assign && s.dst >= 0x2000) defs.insert(s.dst);
            std::set<uint32_t> before;
            for (uint32_t r : rs)
                if (r >= 0x2000) before.insert(r);
            for (uint32_t r : live)
                if (!defs.count(r)) before.insert(r);
            record(before);
            live = std::move(before);
        }
    }

    // Group by (architectural base register, recovered type name); only
    // members with a type-map entry may merge — a missing entry would
    // default to int32_t and could fuse pointer and scalar versions.
    std::map<std::pair<uint32_t, std::string>, std::vector<uint32_t>> groups;
    for (uint32_t r : pseudo) {
        const auto it = types.find(r);
        if (it == types.end()) continue;
        const uint32_t base = (r - 0x2000) & 0x3F;
        groups[{base, it->second}].push_back(r);
    }

    // Greedy coloring per group: a version joins the first class whose
    // members it does not interfere with.
    std::vector<std::pair<uint32_t, uint32_t>> renames;  // member -> canonical
    for (auto& [key, members] : groups) {
        if (members.size() < 2) continue;
        std::sort(members.begin(), members.end());
        std::vector<std::vector<uint32_t>> classes;
        for (uint32_t r : members) {
            bool placed = false;
            for (auto& cls : classes) {
                bool ok = true;
                for (uint32_t c : cls) {
                    if (interfere[r].count(c) || interfere[c].count(r)) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    cls.push_back(r);
                    placed = true;
                    break;
                }
            }
            if (!placed) classes.push_back({r});
        }
        for (const auto& cls : classes) {
            if (cls.size() < 2) continue;
            const uint32_t canon = *std::min_element(cls.begin(), cls.end());
            for (uint32_t m : cls)
                if (m != canon) renames.emplace_back(m, canon);
        }
    }
    if (!renames.empty()) {
        for (const auto& [m, canon] : renames) {
            const ExprPtr repl = Expr::makeReg(canon);
            for (auto& b : fn.blocks) {
                for (auto& s : b.stmts) {
                    replaceStmtRegRead(s, m, repl);
                    if (s.kind == StmtKind::Assign && s.dst == m) s.dst = canon;
                }
                replaceTermRegRead(b.term, m, repl);
            }
        }
        // Merged phi copies collapse to `r = r`; drop them.
        for (auto& b : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size());
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst >= 0x2000 && s.value &&
                    s.value->kind == Expr::Kind::Reg && s.value->reg == s.dst) {
                    continue;
                }
                kept.push_back(std::move(s));
            }
            b.stmts = std::move(kept);
        }
    }

    // Phase 2 — copy-pair coalescing. Versions that interfere only through
    // their own phi copies (the loop-carried `a0_2 = a0_0` /
    // `a0_0 = a0_2 + x` shadows coloring cannot merge) can still share a
    // name when pseudoPairMergeSafe proves the merged cell always holds the
    // value each read expects. One merge per round; the IR changes each
    // time so the analysis reruns on the updated function.
    for (int round = 0; round < 32; ++round) {
        std::unordered_set<uint32_t> cur;
        auto scanExpr = [&](const ExprPtr& e) {
            if (!e) return;
            std::unordered_set<uint32_t> rs;
            collectReads(e, rs);
            for (uint32_t r : rs)
                if (r >= 0x2000) cur.insert(r);
        };
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.dst >= 0x2000) cur.insert(s.dst);
                std::unordered_set<uint32_t> rs;
                collectStmtReads(s, rs);
                for (uint32_t r : rs)
                    if (r >= 0x2000) cur.insert(r);
            }
            scanExpr(b.term.cond);
            scanExpr(b.term.targetExpr);
            scanExpr(b.term.retVal);
            scanExpr(b.term.switchIndex);
            for (const auto& a : b.term.tailArgs) scanExpr(a);
        }
        if (cur.size() < 2) break;
        std::map<std::pair<uint32_t, std::string>, std::vector<uint32_t>> g2;
        for (uint32_t r : cur) {
            const auto it = types.find(r);
            if (it == types.end()) continue;
            g2[{(r - 0x2000) & 0x3F, it->second}].push_back(r);
        }
        bool progress = false;
        for (auto& [key, mem] : g2) {
            if (progress || mem.size() < 2) continue;
            std::sort(mem.begin(), mem.end());
            for (size_t i = 0; i < mem.size() && !progress; ++i)
                for (size_t j = i + 1; j < mem.size() && !progress; ++j) {
                    if (!pseudoPairMergeSafe(fn, mem[i], mem[j])) continue;
                    const uint32_t canon = mem[i], drop = mem[j];
                    const ExprPtr repl = Expr::makeReg(canon);
                    for (auto& b : fn.blocks) {
                        for (auto& s : b.stmts) {
                            replaceStmtRegRead(s, drop, repl);
                            if (s.kind == StmtKind::Assign && s.dst == drop)
                                s.dst = canon;
                        }
                        replaceTermRegRead(b.term, drop, repl);
                    }
                    progress = true;
                }
        }
        if (!progress) break;
        for (auto& b : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size());
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst >= 0x2000 && s.value &&
                    s.value->kind == Expr::Kind::Reg && s.value->reg == s.dst) {
                    continue;
                }
                kept.push_back(std::move(s));
            }
            b.stmts = std::move(kept);
        }
    }
}

namespace {

// Loads from read-only data sections observe bytes that cannot change, so a
// word load at a constant address folds to the file contents. Narrow loads
// stay symbolic: byte accesses usually index strings or packed fields where
// `*(uint8_t *)(&name)` is more informative than a bare number.
ExprPtr foldConstDataLoad(const ExprPtr& e, const ElfFile& elf, int depth = 0,
                          ObjectAccessWidths* widths = nullptr) {
    if (!e || depth > 16) return e;
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp, foldConstDataLoad(e->lhs, elf, depth + 1, widths),
                                 foldConstDataLoad(e->rhs, elf, depth + 1, widths));
        case Expr::Kind::Un:
            return Expr::makeUn(e->unOp, foldConstDataLoad(e->lhs, elf, depth + 1, widths));
        case Expr::Kind::Load: {
            const ExprPtr addr = foldConstDataLoad(e->lhs, elf, depth + 1, widths);
            // FP loads (flw/fld) fold to FImm bit patterns from rodata —
            // this is how literal-pool constants reach FP registers.
            if (e->fpSize && (e->fpSize == 4 || e->fpSize == 8) &&
                addr->kind == Expr::Kind::Imm &&
                addr->imm >= 0 && addr->imm <= 0xffffffffLL &&
                elf.isReadOnlyData(static_cast<uint32_t>(addr->imm), e->fpSize)) {
                if (auto bytes = elf.view(static_cast<uint32_t>(addr->imm), e->fpSize)) {
                    uint64_t v = 0;
                    for (uint32_t i = 0; i < e->fpSize; ++i)
                        v |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
                    return Expr::makeFImm(static_cast<int64_t>(v), e->fpSize);
                }
            }
            if (!e->fpSize &&
                (e->width == 1 || e->width == 2 || e->width == 4) &&
                addr->kind == Expr::Kind::Imm &&
                addr->imm >= 0 && addr->imm <= 0xffffffffLL &&
                elf.isReadOnlyData(static_cast<uint32_t>(addr->imm), e->width)) {
                if (auto bytes = elf.view(static_cast<uint32_t>(addr->imm), e->width)) {
                    // The fold erases the access; record its width and sign
                    // so object typing can still see read-only-data loads.
                    if (widths && elf.objectAt(static_cast<uint32_t>(addr->imm))) {
                        auto& ai = (*widths)[static_cast<uint32_t>(addr->imm)];
                        ai.widths.insert(e->width);
                        ai.loadSignExt.insert(e->signExt);
                    }
                    uint32_t v = 0;
                    for (uint32_t i = 0; i < e->width; ++i)
                        v |= static_cast<uint32_t>((*bytes)[i]) << (8 * i);
                    const uint32_t mask = e->width == 4 ? 0xffffffffu
                                                        : ((1u << (e->width * 8)) - 1u);
                    if (e->signExt && (v & (1u << (e->width * 8 - 1)))) v |= ~mask;
                    return Expr::makeImm(static_cast<int32_t>(v));
                }
            }
            return Expr::makeLoad(addr, e->width, e->signExt, e->fpSize);
        }
        default:
            return e;
    }
}

}  // namespace

void foldConstDataLoads(
    Function& fn, const ElfFile& elf,
    ObjectAccessWidths* widths) {
    for (auto& block : fn.blocks) {
        for (auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    stmt.value = foldConstDataLoad(stmt.value, elf, 0, widths);
                    break;
                case StmtKind::Store:
                    stmt.addr = foldConstDataLoad(stmt.addr, elf, 0, widths);
                    stmt.value = foldConstDataLoad(stmt.value, elf, 0, widths);
                    break;
                case StmtKind::Call:
                    stmt.callee = foldConstDataLoad(stmt.callee, elf, 0, widths);
                    for (auto& arg : stmt.args)
                        arg = foldConstDataLoad(arg, elf, 0, widths);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        block.term.cond = foldConstDataLoad(block.term.cond, elf, 0, widths);
        block.term.targetExpr = foldConstDataLoad(block.term.targetExpr, elf, 0, widths);
        block.term.switchIndex = foldConstDataLoad(block.term.switchIndex, elf, 0, widths);
        block.term.retVal = foldConstDataLoad(block.term.retVal, elf, 0, widths);
    }
}

namespace {

// CSE temporaries are pseudo-registers 0x1000+ (see regName); each is
// defined immediately before the statement that reads it, so the temps
// need no SSA version, liveness, or type-map entry of their own.
constexpr uint32_t CSE_REG_BASE = 0x1000;
constexpr int CSE_MIN_COST = 3;
constexpr int CSE_MAX_ROUNDS = 64;

// Replaces every occurrence of `target` in `e` with Reg(temp). Load
// addresses are not descended into: their shape feeds the address printer
// (a1[i], &name, byte arithmetic), so occurrences there must not be
// rewritten — and are never counted either (see cseCollect/cseCount).
ExprPtr cseReplace(const ExprPtr& e, const ExprPtr& target, uint32_t temp, int depth = 0) {
    if (!e || depth > 16) return e;
    if (sameExpr(e, target)) return Expr::makeReg(temp);
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp,
                                 cseReplace(e->lhs, target, temp, depth + 1),
                                 cseReplace(e->rhs, target, temp, depth + 1));
        case Expr::Kind::Un:
            return Expr::makeUn(e->unOp, cseReplace(e->lhs, target, temp, depth + 1));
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
int cseCount(const ExprPtr& e, const ExprPtr& target, int depth = 0) {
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
void cseCollect(const ExprPtr& e, std::vector<ExprPtr>& out, int depth = 0) {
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
void cseForest(std::vector<ExprPtr>& forest, std::vector<Stmt>& temps, uint32_t& nextTemp) {
    for (int round = 0; round < CSE_MAX_ROUNDS; ++round) {
        std::vector<ExprPtr> nodes;
        for (const auto& e : forest) cseCollect(e, nodes);
        if (nodes.empty()) return;

        ExprPtr best;
        int bestCost = CSE_MIN_COST - 1;
        std::vector<ExprPtr> tried;
        for (const auto& u : nodes) {
            bool dup = false;
            for (const auto& t : tried)
                if (sameExpr(u, t)) { dup = true; break; }
            if (dup) continue;
            tried.push_back(u);
            int total = 0;
            for (const auto& e : forest) total += cseCount(e, u);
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

constexpr int XG_MAX_CANDIDATES = 48;

void xcseCollectForests(const Function& fn, std::vector<ExprPtr>& nodes) {
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    cseCollect(stmt.value, nodes);
                    break;
                case StmtKind::Store:
                    cseCollect(stmt.value, nodes);  // addr keeps its shape
                    break;
                case StmtKind::Call:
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
std::vector<ExprPtr> xcseCandidates(const Function& fn) {
    std::vector<ExprPtr> nodes;
    xcseCollectForests(fn, nodes);
    std::vector<ExprPtr> uniq;
    std::vector<int> counts;
    for (const auto& e : nodes) {
        size_t i = 0;
        for (; i < uniq.size(); ++i)
            if (sameExpr(uniq[i], e)) break;
        if (i == uniq.size()) {
            uniq.push_back(e);
            counts.push_back(1);
        } else {
            ++counts[i];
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

using XcseAvail = std::vector<int32_t>;  // candidate -> bound register, -1 = none

void xcseKillReg(XcseAvail& avail, const std::vector<std::unordered_set<uint32_t>>& reads,
                 uint32_t reg) {
    for (size_t i = 0; i < avail.size(); ++i) {
        if (avail[i] < 0) continue;
        if (static_cast<uint32_t>(avail[i]) == reg || reads[i].count(reg)) avail[i] = -1;
    }
}

void xcseKillClobbered(XcseAvail& avail,
                       const std::vector<std::unordered_set<uint32_t>>& reads) {
    for (uint32_t r = 0; r < 32; ++r)
        if (isCallerSaved(r)) xcseKillReg(avail, reads, r);
    for (uint32_t r = rv::F0; r <= rv::F31; ++r)
        if (isCallerSaved(r)) xcseKillReg(avail, reads, r);
}

// Updates availability for one statement. `matchValue` is the statement's
// value before rewriting: `dst = matchValue` binds a candidate to dst even
// when the emitted value was rewritten to the already-available register.
void xcseStep(const Stmt& stmt, const ExprPtr& matchValue, XcseAvail& avail,
              const std::vector<ExprPtr>& cand,
              const std::vector<std::unordered_set<uint32_t>>& reads) {
    switch (stmt.kind) {
        case StmtKind::Assign: {
            if (stmt.dst != rv::X0) xcseKillReg(avail, reads, stmt.dst);
            if (matchValue) {
                for (size_t i = 0; i < cand.size(); ++i) {
                    if (stmt.dst != rv::X0 && sameExpr(matchValue, cand[i]) &&
                        !exprReadsReg(matchValue, stmt.dst)) {
                        avail[i] = static_cast<int32_t>(stmt.dst);
                        break;
                    }
                }
            }
            break;
        }
        case StmtKind::Call:
            xcseKillClobbered(avail, reads);
            break;
        case StmtKind::Syscall:
            // Match the clobber set used by type inference: a0-a7, t0-t6.
            for (uint32_t r = rv::A0; r <= rv::A7; ++r) xcseKillReg(avail, reads, r);
            for (uint32_t r = rv::T0; r <= rv::T6; ++r) xcseKillReg(avail, reads, r);
            break;
        default:
            break;
    }
}

XcseAvail xcseTransfer(const BasicBlock& block, const XcseAvail& in,
                       const std::vector<ExprPtr>& cand,
                       const std::vector<std::unordered_set<uint32_t>>& reads) {
    XcseAvail out = in;
    for (const auto& stmt : block.stmts) xcseStep(stmt, stmt.value, out, cand, reads);
    return out;
}

ExprPtr xcseRewrite(const ExprPtr& e, const XcseAvail& avail,
                    const std::vector<ExprPtr>& cand, int depth = 0) {
    if (!e || depth > 16) return e;
    if (e->kind == Expr::Kind::Load) return e;  // addresses keep their shape
    for (size_t i = 0; i < cand.size(); ++i) {
        if (avail[i] >= 0 && sameExpr(e, cand[i])) return Expr::makeReg(static_cast<uint32_t>(avail[i]));
    }
    switch (e->kind) {
        case Expr::Kind::Bin: {
            ExprPtr l = xcseRewrite(e->lhs, avail, cand, depth + 1);
            ExprPtr r = xcseRewrite(e->rhs, avail, cand, depth + 1);
            if (l == e->lhs && r == e->rhs) return e;
            return Expr::makeBin(e->binOp, l, r);
        }
        case Expr::Kind::Un: {
            ExprPtr l = xcseRewrite(e->lhs, avail, cand, depth + 1);
            if (l == e->lhs) return e;
            return Expr::makeUn(e->unOp, l);
        }
        case Expr::Kind::Select: {
            ExprPtr c = xcseRewrite(e->lhs, avail, cand, depth + 1);
            ExprPtr t = xcseRewrite(e->rhs, avail, cand, depth + 1);
            ExprPtr el = xcseRewrite(e->selElse, avail, cand, depth + 1);
            if (c == e->lhs && t == e->rhs && el == e->selElse) return e;
            return Expr::makeSelect(c, t, el);
        }
        case Expr::Kind::Fma: {
            ExprPtr a = xcseRewrite(e->lhs, avail, cand, depth + 1);
            ExprPtr b = xcseRewrite(e->rhs, avail, cand, depth + 1);
            ExprPtr c = xcseRewrite(e->selElse, avail, cand, depth + 1);
            if (a == e->lhs && b == e->rhs && c == e->selElse) return e;
            return Expr::makeFma(e->fmaOp, e->width, a, b, c);
        }
        default:
            return e;
    }
}

}  // namespace

// Cross-statement/subexpression CSE: pure subexpressions (cost >= 3)
// occurring in at least two value positions function-wide are replaced by
// the register that most recently defined them, provided availability
// (every path agrees on the same bound register, with redefinition and
// call/syscall clobbers killing bindings) reaches the use. Complements the
// intra-statement pass, which only extracts duplicates within one
// statement's forest.
void eliminateCrossBlockCse(Function& fn) {
    const std::vector<ExprPtr> cand = xcseCandidates(fn);
    if (cand.empty()) return;
    const int n = static_cast<int>(fn.blocks.size());
    const int c = static_cast<int>(cand.size());

    std::vector<std::unordered_set<uint32_t>> reads(c);
    for (int i = 0; i < c; ++i) {
        std::unordered_set<uint32_t> rs;
        collectReads(cand[i], rs);
        reads[i] = std::move(rs);
    }

    // succ holds block ids; map them to vector positions.
    std::unordered_map<int, int> idToIdx;
    for (int i = 0; i < n; ++i) idToIdx[fn.blocks[i].id] = i;
    std::vector<std::vector<int>> preds(n);
    for (int i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ) {
            auto it = idToIdx.find(s);
            if (it != idToIdx.end()) preds[it->second].push_back(i);
        }

    const XcseAvail empty(c, -1);
    std::vector<XcseAvail> in(n, empty), out(n, empty);
    bool changed = true;
    for (int iter = 0; iter < 32 && changed; ++iter) {
        changed = false;
        for (int b = 0; b < n; ++b) {
            XcseAvail bin(c, -1);
            if (b != fn.entry && !preds[b].empty()) {
                bin = out[preds[b][0]];
                for (size_t p = 1; p < preds[b].size(); ++p) {
                    const XcseAvail& o = out[preds[b][p]];
                    for (int i = 0; i < c; ++i)
                        if (bin[i] != o[i]) bin[i] = -1;
                }
            }
            XcseAvail bout = xcseTransfer(fn.blocks[b], bin, cand, reads);
            if (bin != in[b] || bout != out[b]) {
                in[b] = std::move(bin);
                out[b] = std::move(bout);
                changed = true;
            }
        }
    }

    // If the fixpoint did not converge within the iteration cap, in[]/out[]
    // may hold stale bindings that no longer reflect all-paths agreement —
    // rewriting with them could substitute a register that does not hold
    // the candidate value on every path. Bail out conservatively.
    if (changed) return;

    // Rewrite pass: replay availability per block, substituting bound
    // registers for candidate subexpressions in value positions.
    for (int b = 0; b < n; ++b) {
        BasicBlock& block = fn.blocks[b];
        XcseAvail avail = in[b];
        for (auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign: {
                    ExprPtr orig = stmt.value;
                    stmt.value = xcseRewrite(stmt.value, avail, cand);
                    xcseStep(stmt, orig, avail, cand, reads);
                    break;
                }
                case StmtKind::Store:
                    stmt.value = xcseRewrite(stmt.value, avail, cand);
                    break;
                case StmtKind::Call:
                    for (auto& arg : stmt.args) arg = xcseRewrite(arg, avail, cand);
                    xcseStep(stmt, nullptr, avail, cand, reads);
                    break;
                case StmtKind::Syscall:
                    xcseStep(stmt, nullptr, avail, cand, reads);
                    break;
                default:
                    break;
            }
        }
        if (block.term.cond) block.term.cond = xcseRewrite(block.term.cond, avail, cand);
        if (block.term.retVal) block.term.retVal = xcseRewrite(block.term.retVal, avail, cand);
    }
}

namespace {
uint32_t nextFreeTmpReg(const Function& fn);
}  // namespace

// Intra-statement common-subexpression elimination: repeated pure
// subexpressions (cost >= 3, at least two occurrences) inside a single
// statement's value positions are extracted into tmp_N temporaries emitted
// immediately before it. Load/store addresses, call callees, and
// terminator targets are deliberately untouched. Run as the last IR
// transform, right before emission.
void eliminateCommonSubexprs(Function& fn) {
    // Start above any tmp_N temporaries already present (e.g. ones planted
    // by inlineTrivialCallees) — the 0x1000+ range is shared and unscanned.
    uint32_t nextTemp = nextFreeTmpReg(fn);
    for (auto& block : fn.blocks) {
        std::vector<Stmt> out;
        out.reserve(block.stmts.size());
        for (auto& stmt : block.stmts) {
            std::vector<Stmt> temps;
            std::vector<ExprPtr> forest;
            switch (stmt.kind) {
                case StmtKind::Assign:
                    forest.push_back(stmt.value);
                    break;
                case StmtKind::Store:
                    forest.push_back(stmt.value);  // addr keeps its shape
                    break;
                case StmtKind::Call:
                    forest = stmt.args;
                    break;
                case StmtKind::Syscall:
                    break;
            }
            if (!forest.empty()) {
                cseForest(forest, temps, nextTemp);
                switch (stmt.kind) {
                    case StmtKind::Assign:
                        stmt.value = forest[0];
                        break;
                    case StmtKind::Store:
                        stmt.value = forest[0];
                        break;
                    case StmtKind::Call:
                        stmt.args = forest;
                        break;
                    default:
                        break;
                }
            }
            for (auto& t : temps) out.push_back(std::move(t));
            out.push_back(std::move(stmt));
        }
        // The terminator condition is a value position too; its temps go
        // at the end of the block, still before the branch.
        std::vector<Stmt> termTemps;
        if (block.term.retVal) {
            std::vector<ExprPtr> forest{block.term.retVal};
            cseForest(forest, termTemps, nextTemp);
            block.term.retVal = forest[0];
        }
        if (block.term.cond) {
            std::vector<ExprPtr> forest{block.term.cond};
            cseForest(forest, termTemps, nextTemp);
            block.term.cond = forest[0];
        }
        for (auto& t : termTemps) out.push_back(std::move(t));
        block.stmts = std::move(out);
    }
}

// Splits a block that fuses a loop body with its back-edge latch — several
// statements ending in an unconditional jump to a conditional header — so
// the last statement becomes a separate latch block. The structurer's `for`
// recovery needs the init/header/body/latch block shape; this is plain CFG
// fission (body stmts keep their order ahead of the step), so semantics are
// unchanged. Runs at emission time, after every analysis.
void splitLoopSteps(Function& fn) {
    std::unordered_map<uint32_t, int> at;
    at.reserve(fn.blocks.size() * 2);
    for (int i = 0; i < static_cast<int>(fn.blocks.size()); ++i)
        at[fn.blocks[i].start] = i;
    uint32_t synth = 0xefff0000u;
    const int n0 = static_cast<int>(fn.blocks.size());
    for (int i = 0; i < n0; ++i) {
        BasicBlock& b = fn.blocks[i];
        if (b.term.kind != TermKind::Jump || b.stmts.size() < 2) continue;
        if (b.stmts.back().kind != StmtKind::Assign) continue;
        auto ht = at.find(b.term.target);
        if (ht == at.end()) continue;
        const int hid = ht->second;
        if (hid == i || hid >= n0) continue;
        if (fn.blocks[hid].term.kind != TermKind::CondJump) continue;
        // Require a real back-edge: b must be reachable from the header.
        std::vector<int> stack{hid};
        std::unordered_set<int> seen{hid};
        bool reaches = false;
        while (!stack.empty() && !reaches) {
            const int x = stack.back();
            stack.pop_back();
            for (int s : fn.blocks[x].succ) {
                if (s == i) {
                    reaches = true;
                    break;
                }
                if (s >= 0 && !seen.count(s)) {
                    seen.insert(s);
                    stack.push_back(s);
                }
            }
        }
        if (!reaches) continue;

        const uint32_t dest = b.term.target;
        const int latchId = static_cast<int>(fn.blocks.size());
        const uint32_t latchAddr = synth++;
        Stmt step = std::move(b.stmts.back());
        b.stmts.pop_back();
        b.term.target = latchAddr;
        b.succ.assign(1, latchId);

        BasicBlock latch;
        latch.id = latchId;
        latch.start = latchAddr;
        latch.end = latchAddr;
        latch.stmts.push_back(std::move(step));
        latch.term.kind = TermKind::Jump;
        latch.term.target = dest;
        latch.succ.assign(1, hid);
        at[latchAddr] = latchId;
        fn.blocks.push_back(std::move(latch));
    }
}

// Folds trailing argument-setup assignments (`a0 = ..; a1 = ..`) before a
// TailCall terminator into Terminator::tailArgs so the emitter prints
// `return f(expr0, expr1)` instead of `return f(a0, a1)`. Runs at emission
// time after all analyses; the assigns' only consumer is the call itself.
// Argument expressions resolve folded-register reads to their own folded
// values (the machine assigns them before the call), and the fold bails when
// a cyclic or depth-limited substitution would leave a folded register read.
void foldTailCallArgs(Function& fn) {
    for (auto& block : fn.blocks) {
        if (block.term.kind != TermKind::TailCall) continue;
        const int argc = block.term.argCount;
        if (argc <= 0 || argc > 8) continue;

        // Trailing run of assigns to distinct argument registers.
        std::unordered_map<uint32_t, ExprPtr> def;
        std::vector<int> foldIdx;
        std::unordered_set<uint32_t> seen;
        for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
            const Stmt& s = block.stmts[i];
            if (s.kind != StmtKind::Assign || !s.value) break;
            if (s.dst < rv::A0 || s.dst >= rv::A0 + static_cast<uint32_t>(argc)) break;
            if (seen.count(s.dst)) break;
            seen.insert(s.dst);
            foldIdx.push_back(i);
            def[s.dst] = s.value;
        }
        if (def.empty()) continue;

        // Resolve in program order: an assign's RHS observes the values of
        // argument registers folded *before* it, while a read of a register
        // folded later (or of the assigned register itself) sees the
        // pre-run value — which the erased assigns cannot express. Such a
        // read poisons that register's resolved value; if it reaches an
        // argument the whole fold bails rather than print a wrong value.
        std::vector<int> order = foldIdx;
        std::reverse(order.begin(), order.end());
        std::unordered_map<uint32_t, ExprPtr> resolved;
        for (int idx : order) {
            const Stmt& s = block.stmts[idx];
            ExprPtr res = resolveRegExprs(s.value, resolved);
            std::unordered_set<uint32_t> reads;
            collectReads(res, reads);
            bool poisoned = false;
            for (uint32_t rr : reads)
                if (def.count(rr)) { poisoned = true; break; }
            if (!poisoned) resolved[s.dst] = std::move(res);
        }

        std::vector<ExprPtr> args(argc);
        bool ok = true;
        for (int k = 0; k < argc && ok; ++k) {
            const uint32_t r = rv::A0 + static_cast<uint32_t>(k);
            if (!def.count(r)) {
                args[k] = Expr::makeReg(r);
                continue;
            }
            const auto ri = resolved.find(r);
            if (ri == resolved.end()) { ok = false; break; }
            args[k] = ri->second;
        }
        if (!ok) continue;

        block.term.tailArgs = std::move(args);
        for (int idx : foldIdx) block.stmts.erase(block.stmts.begin() + idx);
    }
}

namespace {

// Constant evaluator for pure leaf callees. `env` maps register number to
// its known 32-bit value; every RV32 arithmetic/logic/shift/compare op is
// modeled with wraparound semantics, and division follows the RISC-V
// specification for the two overflow/divide-by-zero-adjacent cases that C
// cannot express (INT32_MIN / -1, x / 0, x % 0 all fail the fold instead).
bool evalConst(const ExprPtr& e, const std::unordered_map<uint32_t, uint32_t>& env,
               uint32_t& out) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint32_t>(e->imm);
            return true;
        case Expr::Kind::Reg: {
            const auto it = env.find(e->reg);
            if (it == env.end()) return false;
            out = it->second;
            return true;
        }
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::Load:
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return false;
        case Expr::Kind::Un: {
            uint32_t v;
            if (!evalConst(e->lhs, env, v)) return false;
            switch (e->unOp) {
                case UnOp::Neg: out = 0u - v; return true;
                case UnOp::LogNot: out = v == 0 ? 1u : 0u; return true;
                case UnOp::BitNot: out = ~v; return true;
                case UnOp::Clz: {
                    // clz(0) == 32 per the Zbb spec.
                    int n = 0;
                    for (int i = 31; i >= 0 && !((v >> i) & 1u); --i) ++n;
                    out = static_cast<uint32_t>(n);
                    return true;
                }
                case UnOp::Ctz: {
                    // ctz(0) == 32 per the Zbb spec.
                    int n = 0;
                    for (int i = 0; i < 32 && !((v >> i) & 1u); ++i) ++n;
                    out = static_cast<uint32_t>(n);
                    return true;
                }
                case UnOp::CPop: {
                    uint32_t n = 0;
                    for (uint32_t t = v; t; t >>= 1) n += t & 1u;
                    out = n;
                    return true;
                }
                case UnOp::Rev8:
                    out = ((v & 0xffu) << 24) | ((v & 0xff00u) << 8) |
                          ((v >> 8) & 0xff00u) | ((v >> 24) & 0xffu);
                    return true;
                // FP/CSR unops never fold to a 32-bit integer constant.
                default: return false;
            }
            return false;
        }
        case Expr::Kind::Bin: {
            uint32_t a, b;
            if (!evalConst(e->lhs, env, a) || !evalConst(e->rhs, env, b)) return false;
            const uint32_t sh = b & 31;
            switch (e->binOp) {
                case BinOp::Add: out = a + b; return true;
                case BinOp::Sub: out = a - b; return true;
                case BinOp::Mul: out = a * b; return true;
                case BinOp::And: out = a & b; return true;
                case BinOp::Or:  out = a | b; return true;
                case BinOp::Xor: out = a ^ b; return true;
                case BinOp::Shl: out = a << sh; return true;
                case BinOp::Shr: out = a >> sh; return true;
                case BinOp::Sar:
                    out = static_cast<uint32_t>(static_cast<int32_t>(a) >> sh);
                    return true;
                case BinOp::Div:
                    if (b == 0) return false;
                    if (a == 0x80000000u && b == 0xFFFFFFFFu) { out = a; return true; }
                    out = static_cast<uint32_t>(static_cast<int32_t>(a) / static_cast<int32_t>(b));
                    return true;
                case BinOp::DivU:
                    if (b == 0) return false;
                    out = a / b;
                    return true;
                case BinOp::Rem:
                    if (b == 0) return false;
                    if (a == 0x80000000u && b == 0xFFFFFFFFu) { out = 0; return true; }
                    out = static_cast<uint32_t>(static_cast<int32_t>(a) % static_cast<int32_t>(b));
                    return true;
                case BinOp::RemU:
                    if (b == 0) return false;
                    out = a % b;
                    return true;
                case BinOp::MulH:
                    out = static_cast<uint32_t>(
                        (static_cast<int64_t>(static_cast<int32_t>(a)) *
                         static_cast<int64_t>(static_cast<int32_t>(b))) >> 32);
                    return true;
                case BinOp::MulHU:
                    out = static_cast<uint32_t>(
                        (static_cast<uint64_t>(a) * static_cast<uint64_t>(b)) >> 32);
                    return true;
                case BinOp::MulHSU:
                    out = static_cast<uint32_t>(
                        (static_cast<int64_t>(static_cast<int32_t>(a)) *
                         static_cast<int64_t>(static_cast<uint32_t>(b))) >> 32);
                    return true;
                case BinOp::Eq: out = a == b ? 1u : 0u; return true;
                case BinOp::Ne: out = a != b ? 1u : 0u; return true;
                case BinOp::Lt: out = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::Le: out = static_cast<int32_t>(a) <= static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::Gt: out = static_cast<int32_t>(a) > static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::Ge: out = static_cast<int32_t>(a) >= static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::LtU: out = a < b ? 1u : 0u; return true;
                case BinOp::LeU: out = a <= b ? 1u : 0u; return true;
                case BinOp::GtU: out = a > b ? 1u : 0u; return true;
                case BinOp::GeU: out = a >= b ? 1u : 0u; return true;
                // FP arithmetic/minmax/sign ops never fold to uint32;
                // FP compares could in principle but stay conservative.
                default: return false;
            }
            return false;
        }
        case Expr::Kind::Select: {
            uint32_t c;
            if (!evalConst(e->lhs, env, c)) return false;
            return evalConst(c != 0 ? e->rhs : e->selElse, env, out);
        }
    }
    return false;
}

// Evaluates a pure leaf callee under constant arguments by bounded path
// exploration: every block must contain only assigns and end in
// Jump/CondJump/Return — any store, call, syscall, load, switch, indirect
// jump, or tail call rejects the fold, since removing the call must not
// drop an observable effect or a potentially trapping op. CondJump
// conditions that evaluate to a constant prune to the taken edge; unknown
// conditions explore both. Every reachable return must produce the same
// value, so `if (c) return K; else return K` still folds.
bool evalLeafCall(const Function& callee, const std::vector<ExprPtr>& args,
                  uint32_t& out) {
    if (callee.blocks.empty()) return false;
    const size_t n = callee.blocks.size();
    std::unordered_map<uint32_t, size_t> blkAt;
    for (size_t i = 0; i < n; ++i) blkAt[callee.blocks[i].start] = i;
    for (const auto& b : callee.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Assign || !s.value) return false;
        }
        switch (b.term.kind) {
            case TermKind::Jump:
            case TermKind::Fall:
            case TermKind::Return:
                break;
            case TermKind::CondJump:
                if (!isPure(b.term.cond)) return false;
                break;
            default:
                return false;
        }
    }

    using Env = std::unordered_map<uint32_t, uint32_t>;
    Env seed;
    for (size_t i = 0; i < args.size() && i < 8; ++i) {
        if (!args[i] || args[i]->kind != Expr::Kind::Imm) return false;
        seed[rv::A0 + static_cast<uint32_t>(i)] = static_cast<uint32_t>(args[i]->imm);
    }
    const size_t entry =
        (callee.entry >= 0 && static_cast<size_t>(callee.entry) < n)
            ? static_cast<size_t>(callee.entry)
            : 0;

    struct Frame {
        size_t bi;
        Env env;
    };
    std::vector<Frame> stack;
    stack.push_back({entry, std::move(seed)});
    std::optional<uint32_t> result;
    int steps = 0;
    while (!stack.empty()) {
        // Path cap: diamonds and small loops stay cheap, runaway CFGs bail.
        if (++steps > 512) return false;
        Frame f = std::move(stack.back());
        stack.pop_back();
        const BasicBlock& b = callee.blocks[f.bi];
        Env env = std::move(f.env);
        for (const Stmt& s : b.stmts) {
            uint32_t v;
            if (evalConst(s.value, env, v)) env[s.dst] = v;
            else env.erase(s.dst);
        }
        // Successor frames carry a copy of the post-block environment.
        const auto emit = [&](size_t succBi) {
            stack.push_back({succBi, env});
        };
        switch (b.term.kind) {
            case TermKind::Return: {
                uint32_t v = 0;
                bool ok;
                if (b.term.retVal) {
                    ok = evalConst(b.term.retVal, env, v);
                } else {
                    const auto it = env.find(rv::A0);
                    ok = it != env.end();
                    if (ok) v = it->second;
                }
                if (!ok) return false;
                if (result && *result != v) return false;
                result = v;
                break;
            }
            case TermKind::Jump:
            case TermKind::Fall: {
                uint32_t next = b.term.kind == TermKind::Jump ? b.term.target : b.end;
                size_t succ = n;
                if (next && blkAt.count(next)) {
                    succ = blkAt[next];
                } else if (b.term.kind == TermKind::Jump && b.succ.size() == 1 &&
                           b.succ[0] >= 0 && static_cast<size_t>(b.succ[0]) < n) {
                    succ = static_cast<size_t>(b.succ[0]);
                }
                if (succ == n) return false;
                emit(succ);
                break;
            }
            case TermKind::CondJump: {
                const auto tit = blkAt.find(b.term.target);
                const auto fit = blkAt.find(b.term.fallthrough);
                if (tit == blkAt.end() || fit == blkAt.end()) return false;
                uint32_t c = 0;
                if (evalConst(b.term.cond, env, c)) {
                    emit(c != 0 ? tit->second : fit->second);
                } else if (tit->second == fit->second) {
                    emit(tit->second);
                } else {
                    emit(tit->second);
                    emit(fit->second);
                }
                break;
            }
            default:
                return false;
        }
    }
    if (!result) return false;
    out = *result;
    return true;
}

// Simultaneous register substitution: every Reg(r) read is replaced by
// env[r] in one pass, and inserted expressions are NOT rescanned — arg
// expressions may legitimately read caller registers that share numbers
// with callee argument registers.
ExprPtr substRegEnv(const ExprPtr& e,
                    const std::unordered_map<uint32_t, ExprPtr>& env) {
    if (!e) return e;
    if (e->kind == Expr::Kind::Reg) {
        const auto it = env.find(e->reg);
        return it != env.end() ? it->second : e;
    }
    if (e->kind == Expr::Kind::Bin)
        return Expr::makeBin(e->binOp, substRegEnv(e->lhs, env),
                             substRegEnv(e->rhs, env));
    if (e->kind == Expr::Kind::Un)
        return Expr::makeUn(e->unOp, substRegEnv(e->lhs, env));
    if (e->kind == Expr::Kind::Load)
        return Expr::makeLoad(substRegEnv(e->lhs, env), e->width, e->signExt, e->fpSize);
    if (e->kind == Expr::Kind::Select)
        return Expr::makeSelect(substRegEnv(e->lhs, env), substRegEnv(e->rhs, env),
                                substRegEnv(e->selElse, env));
    if (e->kind == Expr::Kind::Fma)
        return Expr::makeFma(e->fmaOp, e->width, substRegEnv(e->lhs, env),
                             substRegEnv(e->rhs, env), substRegEnv(e->selElse, env));
    return e;
}

// Taint-aware variant of substRegEnv for caller-side environments: an env
// entry of nullptr marks a register clobbered by a call/syscall or holding
// an impure value invalidated by a store. Returns nullptr when the
// expression reads such a register, propagating the taint so the register
// itself becomes unknown.
ExprPtr substRegEnvTainted(
    const ExprPtr& e, const std::unordered_map<uint32_t, ExprPtr>& env) {
    if (!e) return nullptr;
    if (e->kind == Expr::Kind::Reg) {
        const auto it = env.find(e->reg);
        if (it == env.end()) return e;
        return it->second;
    }
    if (e->kind == Expr::Kind::Bin) {
        ExprPtr l = substRegEnvTainted(e->lhs, env);
        ExprPtr r = substRegEnvTainted(e->rhs, env);
        return (l && r) ? Expr::makeBin(e->binOp, l, r) : nullptr;
    }
    if (e->kind == Expr::Kind::Un) {
        ExprPtr l = substRegEnvTainted(e->lhs, env);
        return l ? Expr::makeUn(e->unOp, l) : nullptr;
    }
    if (e->kind == Expr::Kind::Load) {
        ExprPtr l = substRegEnvTainted(e->lhs, env);
        return l ? Expr::makeLoad(l, e->width, e->signExt, e->fpSize) : nullptr;
    }
    if (e->kind == Expr::Kind::Select) {
        ExprPtr c = substRegEnvTainted(e->lhs, env);
        ExprPtr t = substRegEnvTainted(e->rhs, env);
        ExprPtr el = substRegEnvTainted(e->selElse, env);
        return (c && t && el) ? Expr::makeSelect(c, t, el) : nullptr;
    }
    if (e->kind == Expr::Kind::Fma) {
        ExprPtr a = substRegEnvTainted(e->lhs, env);
        ExprPtr b = substRegEnvTainted(e->rhs, env);
        ExprPtr c = substRegEnvTainted(e->selElse, env);
        return (a && b && c) ? Expr::makeFma(e->fmaOp, e->width, a, b, c) : nullptr;
    }
    return e;
}

// Builds a register->expr environment from a statement list for tail-call
// argument evaluation. Assigns compose expressions; calls/syscalls clobber
// caller-saved registers (nullptr = unknown); stores, calls, and syscalls
// invalidate impure (load-containing) values since memory may have changed.
std::unordered_map<uint32_t, ExprPtr> exprEnvFromStmts(
    const std::vector<Stmt>& stmts) {
    std::unordered_map<uint32_t, ExprPtr> env;
    for (const Stmt& s : stmts) {
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
            for (uint32_t r = 0; r < 32; ++r)
                if (isCallerSaved(r)) env[r] = nullptr;
            for (uint32_t r = rv::F0; r <= rv::F31; ++r)
                if (isCallerSaved(r)) env[r] = nullptr;
        }
        if (s.kind != StmtKind::Assign) {
            if (s.kind == StmtKind::Store || s.kind == StmtKind::Call ||
                s.kind == StmtKind::Syscall) {
                for (auto& [r, e] : env)
                    if (e && !isPure(e)) env[r] = nullptr;
            }
            continue;
        }
        if (!s.value) continue;
        env[s.dst] = substRegEnvTainted(s.value, env);
    }
    return env;
}

// Symbolic leaf inlining: a single-block callee of pure assigns ending in
// Return maps argument registers to the call's argument expressions and
// yields the return value's expression. The callee may write any register:
// dsts are reported so the caller can verify each non-a0 destination is
// unobservable after the call (no post-call reads, not live-out, not an
// implicit tail-call argument) — dead scratch writes then drop harmlessly.
// Register reads pass through unchanged, evaluating caller register values
// exactly as the machine would.
bool evalLeafExpr(const Function& callee, const std::vector<ExprPtr>& args,
                  ExprPtr& out, std::set<uint32_t>& dsts) {
    if (callee.blocks.size() != 1) return false;
    const BasicBlock& b = callee.blocks[0];
    if (b.term.kind != TermKind::Return) return false;
    std::unordered_map<uint32_t, ExprPtr> env;
    for (size_t i = 0; i < args.size() && i < 8; ++i) {
        if (args[i]) env[rv::A0 + static_cast<uint32_t>(i)] = args[i];
    }
    for (const Stmt& s : b.stmts) {
        if (s.kind != StmtKind::Assign || !s.value || s.dst == rv::X0 ||
            !isPure(s.value)) {
            return false;
        }
        env[s.dst] = substRegEnv(s.value, env);
        dsts.insert(s.dst);
    }
    if (b.term.retVal) {
        out = substRegEnv(b.term.retVal, env);
    } else {
        const auto it = env.find(rv::A0);
        if (it == env.end()) return false;
        out = it->second;
    }
    return out != nullptr;
}

// Negates a branch condition for path-condition accumulation: comparisons
// flip to their inverse op (cleaner than `!(a < b)`), double negation
// cancels, everything else wraps in `!`.
ExprPtr negatePathCond(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Bin && isComparison(e->binOp)) {
        BinOp inv = e->binOp;
        switch (e->binOp) {
            case BinOp::Eq: inv = BinOp::Ne; break;
            case BinOp::Ne: inv = BinOp::Eq; break;
            case BinOp::Lt: inv = BinOp::Ge; break;
            case BinOp::Ge: inv = BinOp::Lt; break;
            case BinOp::Gt: inv = BinOp::Le; break;
            case BinOp::Le: inv = BinOp::Gt; break;
            case BinOp::LtU: inv = BinOp::GeU; break;
            case BinOp::GeU: inv = BinOp::LtU; break;
            case BinOp::GtU: inv = BinOp::LeU; break;
            case BinOp::LeU: inv = BinOp::GtU; break;
            default: break;
        }
        return Expr::makeBin(inv, e->lhs, e->rhs);
    }
    if (e && e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) return e->lhs;
    return Expr::makeUn(UnOp::LogNot, e);
}

// Multi-block symbolic leaf inlining: bounded path exploration like
// evalLeafCall, but register environments hold expressions instead of
// constants. Argument registers map to the call's argument expressions;
// unmapped reads pass through as caller register reads (machine semantics).
// Every explored path carries a path condition — the conjunction of branch
// literals deciding it — and each Return yields (pathCond, resultExpr).
// Results merge right-to-left into nested Selects: the paths are exhaustive
// and mutually exclusive, so the final arm needs no condition. Cycles are
// rejected implicitly — a back-edge grows env expressions until the cost
// bound or step cap bails. Any store, call, syscall, load, switch, indirect
// jump, tail call, or impure value rejects the fold, matching evalLeafExpr.
bool evalLeafExprMB(const Function& callee, const std::vector<ExprPtr>& args,
                    ExprPtr& out, std::set<uint32_t>& dsts) {
    if (callee.blocks.empty()) return false;
    const size_t n = callee.blocks.size();
    std::unordered_map<uint32_t, size_t> blkAt;
    for (size_t i = 0; i < n; ++i) blkAt[callee.blocks[i].start] = i;
    for (const auto& b : callee.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Assign || !s.value || s.dst == rv::X0 ||
                !isPure(s.value)) {
                return false;
            }
        }
        switch (b.term.kind) {
            case TermKind::Jump:
            case TermKind::Fall:
            case TermKind::Return:
                break;
            case TermKind::CondJump:
                if (!isPure(b.term.cond)) return false;
                break;
            default:
                return false;
        }
    }

    using Env = std::unordered_map<uint32_t, ExprPtr>;
    Env seed;
    for (size_t i = 0; i < args.size() && i < 8; ++i) {
        if (args[i]) seed[rv::A0 + static_cast<uint32_t>(i)] = args[i];
    }
    const size_t entry =
        (callee.entry >= 0 && static_cast<size_t>(callee.entry) < n)
            ? static_cast<size_t>(callee.entry)
            : 0;

    struct Frame {
        size_t bi;
        Env env;
        ExprPtr pc;  // null = unconditional (path condition true)
    };
    std::vector<Frame> stack;
    stack.push_back({entry, seed, nullptr});
    std::vector<std::pair<ExprPtr, ExprPtr>> rets;  // (pathCond, value)
    int steps = 0;
    while (!stack.empty()) {
        if (++steps > 512 || rets.size() > 32) return false;
        Frame f = std::move(stack.back());
        stack.pop_back();
        const BasicBlock& b = callee.blocks[f.bi];
        Env env = std::move(f.env);
        bool bad = false;
        for (const Stmt& s : b.stmts) {
            ExprPtr v = substRegEnv(s.value, env);
            if (!v || exprCost(v) > 96) { bad = true; break; }
            env[s.dst] = v;
            dsts.insert(s.dst);
        }
        if (bad) return false;
        const auto emit = [&](size_t succBi, const ExprPtr& pc) {
            stack.push_back({succBi, env, pc});
        };
        const auto withCond = [&](const ExprPtr& lit) {
            if (!f.pc) return lit;
            if (!lit) return f.pc;
            return Expr::makeBin(BinOp::And, f.pc, lit);
        };
        switch (b.term.kind) {
            case TermKind::Return: {
                ExprPtr v;
                if (b.term.retVal) {
                    v = substRegEnv(b.term.retVal, env);
                } else {
                    const auto it = env.find(rv::A0);
                    if (it == env.end()) return false;
                    v = it->second;
                }
                if (!v || exprCost(v) > 400) return false;
                rets.push_back({f.pc, v});
                break;
            }
            case TermKind::Jump:
            case TermKind::Fall: {
                const uint32_t next =
                    b.term.kind == TermKind::Jump ? b.term.target : b.end;
                size_t succ = n;
                if (next && blkAt.count(next)) {
                    succ = blkAt[next];
                } else if (b.term.kind == TermKind::Jump && b.succ.size() == 1 &&
                           b.succ[0] >= 0 && static_cast<size_t>(b.succ[0]) < n) {
                    succ = static_cast<size_t>(b.succ[0]);
                }
                if (succ == n) return false;
                emit(succ, f.pc);
                break;
            }
            case TermKind::CondJump: {
                const auto tit = blkAt.find(b.term.target);
                const auto fit = blkAt.find(b.term.fallthrough);
                if (tit == blkAt.end() || fit == blkAt.end()) return false;
                // The path condition is embedded in the caller's result
                // expression, so it must see the same register→argument
                // substitution as stmt values and retVal — a raw callee
                // `a1` here would leak into the caller as a phantom read.
                ExprPtr cond = substRegEnv(b.term.cond, env);
                if (!cond || exprCost(cond) > 96) return false;
                // Constant conditions arrive as Imm (makeBin folds at
                // construction) and prune to the taken edge.
                if (cond->kind == Expr::Kind::Imm) {
                    emit(cond->imm != 0 ? tit->second : fit->second, f.pc);
                } else if (tit->second == fit->second) {
                    emit(tit->second, f.pc);
                } else {
                    emit(tit->second, withCond(cond));
                    emit(fit->second, withCond(negatePathCond(cond)));
                }
                break;
            }
            default:
                return false;
        }
    }
    if (rets.empty()) return false;
    // Right-to-left merge: the last path's condition is the residual else.
    ExprPtr result = rets.back().second;
    for (int i = static_cast<int>(rets.size()) - 2; i >= 0; --i) {
        result = Expr::makeSelect(rets[i].first ? rets[i].first : Expr::makeImm(1),
                                  rets[i].second, result);
        if (exprCost(result) > 600) return false;
    }
    out = result;
    return out != nullptr;
}

void propagateEntryConsts(Function& fn) {
    if (fn.blocks.empty()) return;
    const int entry =
        (fn.entry >= 0 && fn.entry < static_cast<int>(fn.blocks.size())) ? fn.entry : 0;
    BasicBlock& eb = fn.blocks[entry];

    std::unordered_map<uint32_t, int> defs;
    bool hasClobber = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign) ++defs[s.dst];
            if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) hasClobber = true;
        }
    }

    struct Cand {
        uint32_t reg;
        uint32_t val;
        int stmtIdx;
    };
    std::vector<Cand> cands;
    std::unordered_map<uint32_t, uint32_t> env;
    for (int i = 0; i < static_cast<int>(eb.stmts.size()); ++i) {
        const Stmt& s = eb.stmts[i];
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
            // A clobber invalidates every caller-saved env entry: later
            // assigns can no longer assume those registers held constants.
            for (uint32_t r = 0; r < 32; ++r)
                if (isCallerSaved(r)) env.erase(r);
            continue;
        }
        if (s.kind != StmtKind::Assign || s.dst == rv::X0 || s.dst == rv::SP ||
            s.dst == rv::RA)
            continue;
        const auto it = defs.find(s.dst);
        if (it == defs.end() || it->second != 1) continue;
        uint32_t v;
        if (!evalConst(s.value, env, v)) continue;
        env[s.dst] = v;  // later entry assigns may chain off this constant
        if (s.dst >= rv::A0 && s.dst < rv::A0 + 8) continue;
        if (hasClobber && isCallerSaved(s.dst)) continue;
        cands.push_back({s.dst, v, i});
    }
    if (cands.empty()) return;

    for (const Cand& c : cands) {
        const ExprPtr imm = Expr::makeImm(static_cast<int32_t>(c.val));
        for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
            BasicBlock& b = fn.blocks[bi];
            const int start = static_cast<int>(bi) == entry ? c.stmtIdx + 1 : 0;
            for (int j = start; j < static_cast<int>(b.stmts.size()); ++j)
                replaceStmtRegRead(b.stmts[j], c.reg, imm);
            replaceTermRegRead(b.term, c.reg, imm);
        }
    }
}

}  // namespace

namespace {

// Set-valued constant environment for multi-target call resolution. Each
// register maps to the sorted set of values it may hold on some incoming
// path; absence means unconstrained (the analysis top). Joins union the
// sets, so a register defined as &f on one arm and &g on another carries
// {f, g} into the merge — generalizing the old must-single-constant env,
// which is exactly the size-1 case. Sets are capped: overflow degrades the
// register to unconstrained rather than growing without bound.
using CallTargetSet = std::vector<uint32_t>;
using CallTargetEnv = std::unordered_map<uint32_t, CallTargetSet>;

constexpr size_t kMaxCallTargetSet = 64;

// Unions `b` into sorted-unique `a`; false when the union would exceed
// kMaxCallTargetSet — the caller then drops the register to unconstrained.
bool mergeCallTargetSets(CallTargetSet& a, const CallTargetSet& b) {
    CallTargetSet out;
    out.reserve(a.size() + b.size());
    std::set_union(a.begin(), a.end(), b.begin(), b.end(),
                   std::back_inserter(out));
    if (out.size() > kMaxCallTargetSet) return false;
    a = std::move(out);
    return true;
}

// Over-approximates the value set of `e` under `env`: every runtime value
// is guaranteed to be a member of the returned set. Returns false when the
// set cannot be bounded (unconstrained read, load, set overflow). Selects
// with a multi-valued condition union both arms — a superset of the actual
// outcomes, which is the safe direction for target collection.
bool evalCallTargetSet(const ExprPtr& e, const CallTargetEnv& env,
                       CallTargetSet& out) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = {static_cast<uint32_t>(e->imm)};
            return true;
        case Expr::Kind::Reg: {
            if (e->reg == rv::X0) {
                out = {0};
                return true;
            }
            const auto it = env.find(e->reg);
            if (it == env.end() || it->second.empty()) return false;
            out = it->second;
            return true;
        }
        case Expr::Kind::Select: {
            // The result is always one of the two arms, so an unproven or
            // multi-valued condition still yields the union of the arm
            // sets; only a proven singleton condition selects one arm.
            CallTargetSet cond;
            if (evalCallTargetSet(e->lhs, env, cond) && cond.size() == 1)
                return evalCallTargetSet(cond[0] != 0 ? e->rhs : e->selElse,
                                         env, out);
            CallTargetSet thenSet, elseSet;
            if (!evalCallTargetSet(e->rhs, env, thenSet) ||
                !evalCallTargetSet(e->selElse, env, elseSet))
                return false;
            out = std::move(thenSet);
            return mergeCallTargetSets(out, elseSet);
        }
        default:
            break;
    }
    // Bin/Un and the remaining kinds: provable only when every register
    // read is a known singleton, reducing the expression to evalConst.
    std::unordered_set<uint32_t> reads;
    collectReads(e, reads);
    std::unordered_map<uint32_t, uint32_t> scalar;
    for (uint32_t r : reads) {
        if (r == rv::X0) {
            scalar[r] = 0;
            continue;
        }
        const auto it = env.find(r);
        if (it == env.end() || it->second.size() != 1) return false;
        scalar[r] = it->second[0];
    }
    uint32_t v;
    if (!evalConst(e, scalar, v)) return false;
    out = {v};
    return true;
}

// Mask-bounded index proof for table-mediated calls: `x & m` provably
// lands in [0, m] for any x — the result's set bits are a subset of m's,
// so it can never exceed m — giving an inclusive slot range with no
// dominating range check required. Returns the mask when `e` has that
// shape (exactly one Imm side, 0 <= m <= 1023).
bool callTableMaskBound(const ExprPtr& e, int64_t& m) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::And)
        return false;
    const ExprPtr* immSide = nullptr;
    const bool rhsImm = e->rhs && e->rhs->kind == Expr::Kind::Imm;
    const bool lhsImm = e->lhs && e->lhs->kind == Expr::Kind::Imm;
    if (rhsImm && !lhsImm) immSide = &e->rhs;
    else if (lhsImm && !rhsImm) immSide = &e->lhs;
    if (!immSide) return false;
    m = (*immSide)->imm;
    return m >= 0 && m <= 1023;
}

// Table-mediated indirect-call target resolution: when an assignment's
// value is a word table load (`*(base + idx*4)`, or the PIC/offset form
// `anchor + *(base + idx*4)`) and the index is provably bounded — either an
// env-proven value set (constants, merged singletons) or a mask-bounded
// `x & m` index covering [0, m] — every slot in the proven range is read
// and the resulting target set over-approximates the register. Returns
// false (leave the register unconstrained) whenever the index range is
// unproven, any needed slot cannot be read, the slot address would wrap
// the 32-bit space, or the unique target count would exceed
// kMaxCallTargetSet: enumeration is all-or-nothing because a partial set
// would not over-approximate the runtime values.
bool evalTableCallTargets(const ExprPtr& value, const CallTargetEnv& env,
                          const std::unordered_map<uint32_t, ExprPtr>& defs,
                          const ElfFile& elf, CallTargetSet& out) {
    // Inline same-block register defs so load chains split across assigns
    // (`t = *(...); u = anchor + t`) and register indices classify.
    const ExprPtr resolved = resolveRegExprs(value, defs);
    TableDispatch td;
    if (!classifyTableTarget(resolved, td)) return false;

    // Proven index candidates: prefer the env's exact value set (covers
    // constants and merged singletons); fall back to the mask range.
    CallTargetSet idxSet;
    int64_t mask = -1;
    const bool haveSet =
        evalCallTargetSet(td.idx, env, idxSet) && !idxSet.empty();
    const bool haveMask = !haveSet && callTableMaskBound(td.idx, mask);
    if (!haveSet && !haveMask) return false;

    CallTargetSet targets;  // sorted unique
    const auto addSlot = [&](uint32_t idx) -> bool {
        // 64-bit slot address: a `base` near the top of the 32-bit space
        // must not wrap into a readable address (same rule as
        // recoverSwitches).
        const uint64_t entryAddr =
            static_cast<uint64_t>(td.base) + static_cast<uint64_t>(idx) * 4;
        if (entryAddr > 0xFFFFFFFFull) return false;
        const auto word = elf.readU32(static_cast<uint32_t>(entryAddr));
        if (!word) return false;
        const uint32_t t =
            td.offsetTable
                ? static_cast<uint32_t>(static_cast<uint64_t>(td.anchor) +
                                        static_cast<uint64_t>(*word))
                : *word;
        const auto it =
            std::lower_bound(targets.begin(), targets.end(), t);
        if (it != targets.end() && *it == t) return true;
        if (targets.size() >= kMaxCallTargetSet) return false;
        targets.insert(it, t);
        return true;
    };

    if (haveSet) {
        for (uint32_t idx : idxSet)
            if (!addSlot(idx)) return false;
    } else {
        for (int64_t i = 0; i <= mask; ++i)
            if (!addSlot(static_cast<uint32_t>(i))) return false;
    }
    if (targets.empty()) return false;
    out = std::move(targets);
    return true;
}

}  // namespace

void resolveIndirectCallTargets(Function& fn, const ElfFile& elf,
                                IndirectCallTargets* multiTargets) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;
    std::vector<std::vector<int>> pred(n);
    for (const auto& b : fn.blocks)
        for (int s : b.succ)
            if (s >= 0 && s < n) pred[s].push_back(b.id);

    // Forward transfer for the value-set environment: an Assign keeps its
    // destination's value set when the value expression evaluates under the
    // current env — or when it is a provably bounded jump-table load, in
    // which case the enumerated slot targets form the value set; anything
    // else erases the register. Calls/syscalls kill the clobbered set
    // (same model as liveness). `defs` records each register's last
    // same-block defining expression so table loads and indices split
    // across assigns still resolve; it is rebuilt per block scan and dies
    // with it, so only defs that strictly precede the current statement
    // are ever visible.
    const auto applyStmt = [&](const Stmt& s, CallTargetEnv& env,
                               std::unordered_map<uint32_t, ExprPtr>& defs) {
        switch (s.kind) {
            case StmtKind::Assign:
                if (s.dst == rv::X0) {
                    env[rv::X0] = CallTargetSet{0};
                } else {
                    CallTargetSet vals;
                    if (evalCallTargetSet(s.value, env, vals) && !vals.empty()) {
                        env[s.dst] = std::move(vals);
                    } else {
                        CallTargetSet tvals;
                        if (evalTableCallTargets(s.value, env, defs, elf, tvals))
                            env[s.dst] = std::move(tvals);
                        else
                            env.erase(s.dst);
                    }
                    defs[s.dst] = s.value;
                }
                return;
            case StmtKind::Call:
                for (uint32_t r = 0; r < 32; ++r)
                    if (isCallerSaved(r)) {
                        env.erase(r);
                        defs.erase(r);
                    }
                return;
            case StmtKind::Syscall:
                for (uint32_t r = rv::A0; r <= rv::A7; ++r) {
                    env.erase(r);
                    defs.erase(r);
                }
                for (uint32_t r = rv::T0; r <= rv::T2; ++r) {
                    env.erase(r);
                    defs.erase(r);
                }
                for (uint32_t r = rv::T3; r <= rv::T6; ++r) {
                    env.erase(r);
                    defs.erase(r);
                }
                return;
            case StmtKind::Store:
                return;
        }
    };

    const int entryIdx = (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
    std::vector<std::optional<CallTargetEnv>> in(n), out(n);
    in[entryIdx] = CallTargetEnv{{rv::X0, CallTargetSet{0}}};
    std::vector<char> queued(n, 1);
    std::vector<int> wl;
    wl.reserve(n);
    for (int i = 0; i < n; ++i) wl.push_back(i);
    for (size_t head = 0; head < wl.size(); ++head) {
        const int b = wl[head];
        queued[b] = 0;
        // Meet: a register's value set is the union over every computed
        // predecessor — absent on any path means unconstrained there, so
        // the union is unconstrained (nullopt = not yet known, i.e.
        // optimistic top — unreachable predecessors never constrain).
        std::optional<CallTargetEnv> bin;
        if (b == entryIdx) {
            bin = CallTargetEnv{{rv::X0, CallTargetSet{0}}};
        } else {
            for (int p : pred[b]) {
                if (!out[p]) continue;
                if (!bin) {
                    bin = *out[p];
                    continue;
                }
                for (auto it = bin->begin(); it != bin->end();) {
                    const auto jt = out[p]->find(it->first);
                    if (jt == out[p]->end() ||
                        !mergeCallTargetSets(it->second, jt->second))
                        it = bin->erase(it);
                    else
                        ++it;
                }
            }
        }
        in[b] = bin;
        std::optional<CallTargetEnv> res;
        if (bin) {
            CallTargetEnv env = *bin;
            std::unordered_map<uint32_t, ExprPtr> defs;
            for (const auto& s : fn.blocks[b].stmts) applyStmt(s, env, defs);
            env[rv::X0] = CallTargetSet{0};
            res = std::move(env);
        }
        if (res != out[b]) {
            out[b] = std::move(res);
            for (int s : fn.blocks[b].succ) {
                if (s >= 0 && s < n && !queued[s]) {
                    queued[s] = 1;
                    wl.push_back(s);
                }
            }
        }
    }

    // Rewrite pass: replay each block's value-set env and fold provably
    // constant callees. The executable-address gate keeps data constants
    // (which a jalr could never legitimately target) out of the direct-call
    // form; multi-target sets are recorded only when EVERY candidate is
    // executable, so the map never claims a data address as a call target.
    for (auto& b : fn.blocks) {
        CallTargetEnv env{{rv::X0, CallTargetSet{0}}};
        if (b.id >= 0 && b.id < n && in[b.id]) env = *in[b.id];
        env[rv::X0] = CallTargetSet{0};
        std::unordered_map<uint32_t, ExprPtr> defs;
        for (auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind == Expr::Kind::Reg) {
                const auto ci = env.find(s.callee->reg);
                if (ci != env.end() && !ci->second.empty()) {
                    const CallTargetSet& vals = ci->second;
                    if (vals.size() == 1 && elf.isExecutableAddress(vals[0])) {
                        s.callee = Expr::makeImm(static_cast<int32_t>(vals[0]));
                    } else if (vals.size() > 1 && multiTargets) {
                        const bool allExec =
                            std::all_of(vals.begin(), vals.end(),
                                        [&](uint32_t t) {
                                            return elf.isExecutableAddress(t);
                                        });
                        if (allExec) (*multiTargets)[&s] = vals;
                    }
                }
            }
            applyStmt(s, env, defs);
            env[rv::X0] = CallTargetSet{0};
        }
    }
}

// Program-level constant folding: a `call f(consts)` whose result register
// a0 is only read later in the same block becomes those reads spelled with
// the computed constant when f is a pure single-block leaf present in `fns`.
// Runs after every function has been built/simplified, before emission; only
// callees in the selected set qualify (single-function --func runs keep the
// call). Iterates to a fixpoint so folded callers can feed further folds,
// then re-simplifies each touched function so `5 + 2` collapses to `7`.
void foldConstCalls(std::vector<Function>& fns) {
    // Statement-level inlining runs first: it is the last program-level
    // IR transform main.cpp invokes before emission, and it is already
    // skipped for --with-callees exports (which must keep the recovered
    // call graph visible). Running before the const-fold rounds lets the
    // spliced statements take part in the usual fixpoint simplification.
    inlineTrivialCallees(fns);
    std::unordered_map<uint32_t, const Function*> byAddr;
    for (const auto& f : fns) byAddr[f.address] = &f;
    for (int round = 0; round < 8; ++round) {
        bool changed = false;
        for (auto& fn : fns) {
            bool fnChanged = false;
            // Lazily computed per function: block-start set for the
            // leaving-function CondJump check, and live-out sets proving
            // no successor block reads the call's a0 result.
            std::unordered_map<uint32_t, int> blockAt;
            std::vector<std::set<uint32_t>> liveOut;
            bool auxDone = false;
            for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
                auto& block = fn.blocks[bi];
                // Right-to-left so erasing a call never disturbs pending
                // lower indices; chains like `f(1); g(a0)` resolve over
                // fixpoint rounds as args turn constant.
                for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
                    const Stmt& call = block.stmts[i];
                    if (call.kind != StmtKind::Call || !call.callee ||
                        call.callee->kind != Expr::Kind::Imm) {
                        continue;
                    }
                    if (!auxDone) {
                        for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
                        liveOut = liveOutSets(fn);
                        auxDone = true;
                    }
                    const auto calleeIt =
                        byAddr.find(static_cast<uint32_t>(call.callee->imm));
                    if (calleeIt == byAddr.end()) continue;
                    if (!call.resultUsed) {
                        // Dead pure-call elimination: the result is unused,
                        // so the call survives only for side effects. A
                        // single-block pure leaf has none; every register
                        // it may write (a0 always — `return` lands in a0)
                        // must be unobservable after the call.
                        ExprPtr dummy;
                        std::set<uint32_t> dsts;
                        dsts.insert(rv::A0);
                        if (!evalLeafExpr(*calleeIt->second, call.args, dummy, dsts)) {
                            continue;
                        }
                        // An FP-valued leaf result lands in fa0, not a0 —
                        // dsts only tracks explicit callee assigns plus a0,
                        // so the implicit fa0 write would go unobserved and
                        // a post-call fa0 read would keep the pre-call value.
                        // Keep the call instead.
                        if (exprFpResult(dummy)) continue;
                        // Implicit argument reads: countTermRegReads covers
                        // marked tail calls (argCount >= 0), but a CondJump
                        // leaving the function with unknown arity still
                        // consumes a0..a7 without exprs it can see.
                        bool implicitArgs = false;
                        if (block.term.kind == TermKind::TailCall &&
                            block.term.tailArgs.empty()) {
                            implicitArgs = block.term.argCount != 0;
                        }
                        if (block.term.kind == TermKind::CondJump &&
                            (!blockAt.count(block.term.target) ||
                             !blockAt.count(block.term.fallthrough))) {
                            implicitArgs = true;
                        }
                        bool dstsOk = true;
                        for (uint32_t r : dsts) {
                            if (liveOut[bi].count(r) ||
                                (implicitArgs && r >= rv::A0 && r < rv::A0 + 8) ||
                                countTermRegReads(block.term, r) > 0) {
                                dstsOk = false;
                                break;
                            }
                            for (size_t j = static_cast<size_t>(i) + 1;
                                 j < block.stmts.size() && dstsOk; ++j) {
                                if (countStmtRegReads(block.stmts[j], r) > 0 ||
                                    stmtImplicitRegRead(block.stmts[j], r)) {
                                    dstsOk = false;
                                }
                            }
                            if (!dstsOk) break;
                        }
                        if (!dstsOk) continue;
                        // Erasing the call also erases its argument
                        // expressions — an impure arg (a Load) would lose
                        // its memory read. Require pure args, matching the
                        // symbolic fold path below.
                        bool pureArgs = true;
                        for (const auto& a : call.args)
                            if (a && !isPure(a)) { pureArgs = false; break; }
                        if (!pureArgs) continue;
                        block.stmts.erase(block.stmts.begin() + i);
                        fnChanged = changed = true;
                        continue;
                    }
                    // Every post-call statement must leave a0's value
                    // intact: no redefinition, and no call/syscall clobber.
                    std::vector<int> readStmts;
                    bool blocked = false;
                    for (size_t j = static_cast<size_t>(i) + 1;
                         j < block.stmts.size() && !blocked; ++j) {
                        const Stmt& s = block.stmts[j];
                        if ((s.kind == StmtKind::Assign && s.dst == rv::A0) ||
                            s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                            blocked = true;
                        } else if (countStmtRegReads(s, rv::A0) > 0) {
                            readStmts.push_back(static_cast<int>(j));
                        }
                    }
                    if (blocked) continue;
                    // The terminator may read a0 explicitly (cond, retVal,
                    // switchIndex, tailArgs, targetExpr) or implicitly: a
                    // plain `return` reads a0, a tail call with ABI-register
                    // args reads a0..a7, and a CondJump leaving the function
                    // is emitted as a tail call reading them too.
                    const bool implicitRet =
                        block.term.kind == TermKind::Return && !block.term.retVal;
                    const int termReads = countTermRegReads(block.term, rv::A0);
                    bool implicitArgs = false;
                    if (block.term.kind == TermKind::TailCall && block.term.tailArgs.empty()) {
                        implicitArgs = block.term.argCount != 0;
                    }
                    if (block.term.kind == TermKind::CondJump &&
                        (!blockAt.count(block.term.target) ||
                         !blockAt.count(block.term.fallthrough))) {
                        implicitArgs = true;
                    }
                    if (implicitArgs || liveOut[bi].count(rv::A0)) continue;
                    if (readStmts.empty() && termReads == 0 && !implicitRet) continue;
                    // a0-centric evaluators cannot model an FP-returning
                    // callee: its result lives in fa0 while a0 holds
                    // unrelated scratch, so folding would erase the call
                    // and misattribute the value (same class as #241).
                    if (analyzeSignature(*calleeIt->second).fpReturn) continue;
                    ExprPtr folded;
                    uint32_t v;
                    std::set<uint32_t> leafDsts;
                    // Symbolic inlining embeds the argument expressions at
                    // the result's read sites; an impure arg (a load) would
                    // move its memory read past any intervening store, so
                    // only pure arguments may fold.
                    bool pureArgs = true;
                    for (const auto& a : call.args)
                        if (a && !isPure(a)) { pureArgs = false; break; }
                    if (evalLeafCall(*calleeIt->second, call.args, v)) {
                        folded = Expr::makeImm(static_cast<int32_t>(v));
                        // evalLeafCall reports no destinations; collect the
                        // callee's architectural-register writes so the
                        // observability scan below also covers scratch and
                        // FP-register side effects it may leave behind.
                        for (const auto& cb : calleeIt->second->blocks)
                            for (const auto& s : cb.stmts)
                                if (s.kind == StmtKind::Assign &&
                                    (s.dst < 32 || rv::isFpReg(s.dst)))
                                    leafDsts.insert(s.dst);
                    } else {
                        if (!pureArgs ||
                            (!evalLeafExpr(*calleeIt->second, call.args, folded,
                                           leafDsts) &&
                             !evalLeafExprMB(*calleeIt->second, call.args, folded,
                                             leafDsts))) {
                            continue;
                        }
                    }
                    // Every non-a0 callee destination must be
                    // unobservable after the call: no post-call reads,
                    // not live-out, and not an implicit tail-call
                    // argument register. Scratch writes then drop.
                    bool dstsOk = true;
                    for (uint32_t r : leafDsts) {
                        if (r == rv::A0) continue;
                        if (liveOut[bi].count(r) ||
                            (implicitArgs && r >= rv::A0 && r < rv::A0 + 8)) {
                            dstsOk = false;
                            break;
                        }
                        for (size_t j = static_cast<size_t>(i) + 1;
                             j < block.stmts.size() && dstsOk; ++j) {
                            if (countStmtRegReads(block.stmts[j], r) > 0 ||
                                stmtImplicitRegRead(block.stmts[j], r)) {
                                dstsOk = false;
                            }
                        }
                        if (dstsOk && countTermRegReads(block.term, r) > 0) {
                            dstsOk = false;
                        }
                        if (!dstsOk) break;
                    }
                    if (!dstsOk) continue;
                    // An FP-valued inlined result belongs to fa0, not the
                    // a0 reads this path rewrites — substituting it (or
                    // erasing the call whose fa0 result stays live) would
                    // miscompile FP calls. Keep the call.
                    if (exprFpResult(folded)) continue;
                    // `folded` is evaluated at each a0 use site, but its
                    // register reads observed their call-site values: an
                    // intervening redefinition of any read register would
                    // change the result (symbolic inlining embeds caller
                    // argument expressions, which may read live registers).
                    std::unordered_set<uint32_t> foldedReads;
                    collectReads(folded, foldedReads);
                    if (!foldedReads.empty()) {
                        bool redef = false;
                        // The call is erased, so every register keeps its
                        // call-time value at the substitution sites — reads
                        // of a0 (the argument/result register) inside `folded`
                        // always denote the caller's a0 and stay correct.
                        // Callee scratch destinations are different: an
                        // unresolved Reg(t0) in `folded` would read the
                        // caller's t0, not the value the callee computed.
                        for (uint32_t r : foldedReads) {
                            if (r != rv::A0 && leafDsts.count(r)) {
                                redef = true;
                                break;
                            }
                        }
                        for (size_t j = static_cast<size_t>(i) + 1;
                             j < block.stmts.size() && !redef; ++j) {
                            const Stmt& s = block.stmts[j];
                            if (s.kind == StmtKind::Assign &&
                                foldedReads.count(s.dst)) {
                                redef = true;
                            }
                        }
                        if (redef) continue;
                    }
                    for (int j : readStmts) replaceStmtRegRead(block.stmts[j], rv::A0, folded);
                    if (implicitRet) {
                        block.term.retVal = folded;
                    } else if (termReads > 0) {
                        replaceTermRegRead(block.term, rv::A0, folded);
                    }
                    block.stmts.erase(block.stmts.begin() + i);
                    fnChanged = changed = true;
                }
                // Tail calls: `a0 = x; ...; tailcall f` is `return f(x)`.
                // When every argument register holds a constant (tailArgs
                // already folded, or trailing assigns that evaluate), the
                // whole terminator becomes `return <value>`; the dead arg
                // setup is removed by the re-simplification below.
                if (block.term.kind == TermKind::TailCall) {
                    const auto it = byAddr.find(block.term.target);
                    if (it != byAddr.end()) {
                        // The a0-centric evaluators cannot model an
                        // FP-returning callee (result in fa0, a0 is
                        // unrelated scratch) — keep the tail call.
                        const bool calleeFp =
                            analyzeSignature(*it->second).fpReturn;
                        std::vector<ExprPtr> args;
                        if (!block.term.tailArgs.empty()) {
                            args = block.term.tailArgs;
                        } else if (block.term.argCount > 0 && block.term.argCount <= 8) {
                            // Evaluate the block's assigns into a register
                            // environment; argument registers must all come
                            // out constant. Loads and unknown reads simply
                            // leave their register unknown.
                            std::unordered_map<uint32_t, uint32_t> env;
                            for (const Stmt& s : block.stmts) {
                                if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                                    for (uint32_t r = 0; r < 32; ++r)
                                        if (isCallerSaved(r)) env.erase(r);
                                    continue;
                                }
                                if (s.kind != StmtKind::Assign || !s.value) continue;
                                uint32_t v;
                                if (evalConst(s.value, env, v)) env[s.dst] = v;
                                else env.erase(s.dst);
                            }
                            for (int k = 0; k < block.term.argCount; ++k) {
                                const auto ait = env.find(rv::A0 + static_cast<uint32_t>(k));
                                if (ait == env.end()) { args.clear(); break; }
                                args.push_back(Expr::makeImm(static_cast<int32_t>(ait->second)));
                            }
                        }
                        uint32_t v;
                        if (!args.empty() && !calleeFp &&
                            evalLeafCall(*it->second, args, v)) {
                            block.term.kind = TermKind::Return;
                            block.term.retVal = Expr::makeImm(static_cast<int32_t>(v));
                            block.term.tailArgs.clear();
                            fnChanged = changed = true;
                            continue;
                        }
                        // Symbolic tail-call inlining: evaluate argument
                        // registers to expressions through the block's
                        // assign environment, then inline a pure leaf.
                        // A tail call has no continuation, so callee
                        // scratch destinations need no observability check.
                        std::vector<ExprPtr> eargs;
                        if (!block.term.tailArgs.empty()) {
                            eargs = block.term.tailArgs;
                        } else if (block.term.argCount > 0 &&
                                   block.term.argCount <= 8) {
                            const auto env = exprEnvFromStmts(block.stmts);
                            for (int k = 0; k < block.term.argCount; ++k) {
                                const uint32_t r = rv::A0 + static_cast<uint32_t>(k);
                                const auto ait = env.find(r);
                                eargs.push_back(ait == env.end()
                                                    ? Expr::makeReg(r)
                                                    : ait->second);
                                if (!eargs.back()) { eargs.clear(); break; }
                            }
                        }
                        ExprPtr folded;
                        std::set<uint32_t> leafDsts;
                        if (!eargs.empty() && !calleeFp &&
                            evalLeafExpr(*it->second, eargs, folded, leafDsts) &&
                            !exprFpResult(folded)) {
                            block.term.kind = TermKind::Return;
                            block.term.retVal = folded;
                            block.term.tailArgs.clear();
                            fnChanged = changed = true;
                        }
                    }
                }
            }
            if (fnChanged) simplifyFunction(fn);
        }
        if (!changed) break;
    }
}

namespace {

// ---------------------------------------------------------------------------
// Conservative function inlining (statement level)
// ---------------------------------------------------------------------------
//
// Complements the symbolic folding above: evalLeafExpr* collapses a leaf
// callee into one expression substituted at each a0 read, which only works
// when every read is reachable in-block with no intervening redefinition
// and the result expression stays small. This pass instead splices the
// callee's own assignment statements into the caller at the call site, so
// multi-statement helpers (and results live across blocks) survive as
// readable straight-line code. It is deliberately narrow:
//
//   * the callee must be a single basic block of plain Assign statements
//     (no stores, calls, syscalls, branches, or frame/pseudo registers)
//     ending in Return, at most 8 statements / ~48 expression nodes;
//   * the callee must have exactly ONE call site in the whole program
//     (Call statements, tail calls, and conditional tail calls all count);
//   * the inlined body's register writes keep their architectural names —
//     a call clobbers exactly the caller-saved registers the callee may
//     write, so the machine state after the spliced body is identical.
//     The only exception is a0 when the call result is dead: those defs
//     move to fresh tmp_N temporaries so no dead `a0 = ...` noise prints;
//   * argument expressions are substituted for the callee's a0..a7 reads.
//     An argument that reads a register the inlined body writes (or that
//     is impure, e.g. contains a load) is first bound to a tmp_N temporary
//     so it evaluates once, at the call point, before any callee write
//     can clobber a register it observes.
//
// The callee's standalone definition is always kept: emitted functions
// form a stable linkable interface, and name-dependent elision would
// break stripped-vs-symbolized output parity.

// Returns true when `callee` is a trivial inline candidate and fills `dsts`
// with the architectural registers its body defines.
bool trivialInlineShape(const Function& callee, std::set<uint32_t>& dsts) {
    if (callee.blocks.size() != 1) return false;
    const BasicBlock& b = callee.blocks[0];
    if (b.term.kind != TermKind::Return || !b.succ.empty()) return false;
    // Lifter provenance: buildFunction records a disassembly line per
    // instruction, so a lifted block always has one. Hand-built IR (unit
    // tests, synthetic callers) carries none and is left untouched.
    if (b.disasm.empty()) return false;
    if (b.stmts.size() > 8) return false;
    int cost = 0;
    std::unordered_set<uint32_t> defined;
    const auto readsOk = [&](const ExprPtr& e) {
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        for (uint32_t r : reads) {
            if (r == rv::X0) continue;
            // Pseudo-registers (frame slots 0x100+, CSE temps 0x1000+, SSA
            // splits 0x2000+) and the FP register file have no inlining
            // contract; ra is call-clobbered ABI state whose post-call
            // value (the return address) cannot be reproduced.
            if (r >= 0x100 || rv::isFpReg(r) || r == rv::RA) return false;
            // A read must be defined earlier in the block, an argument
            // register (bound to the call's argument expressions at the
            // site), or x0 — anything else would observe caller state the
            // spliced body cannot account for.
            if (!defined.count(r) && !isArgReg(r)) return false;
        }
        return true;
    };
    for (const Stmt& s : b.stmts) {
        if (s.kind != StmtKind::Assign || !s.value || s.dst == rv::X0)
            return false;
        cost += exprCost(s.value);
        if (cost > 48) return false;
        // Only caller-saved registers may be written: callee-saved writes
        // would need a save/restore the leaf body does not show, and
        // sp/gp/tp are frame/global state a trivial helper never touches.
        if (!isCallerSaved(s.dst) || s.dst == rv::RA || s.dst >= 0x100 ||
            rv::isFpReg(s.dst)) {
            return false;
        }
        if (!readsOk(s.value)) return false;
        defined.insert(s.dst);
        dsts.insert(s.dst);
    }
    return !b.term.retVal || readsOk(b.term.retVal);
}

// Highest tmp_N index (CSE_REG_BASE range) already present in `fn`, plus
// one — the next free inline temporary. CSE temps share the range, so both
// allocators must skip occupied slots (eliminateCommonSubexprs scans too).
uint32_t nextFreeTmpReg(const Function& fn) {
    uint32_t next = 0;
    const auto note = [&](uint32_t r) {
        if (r >= CSE_REG_BASE && r < CSE_REG_BASE + 256)
            next = std::max(next, r - CSE_REG_BASE + 1);
    };
    const auto noteExpr = [&](const ExprPtr& e) {
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        for (uint32_t r : reads) note(r);
    };
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    note(s.dst);
                    noteExpr(s.value);
                    break;
                case StmtKind::Store:
                    noteExpr(s.addr);
                    noteExpr(s.value);
                    break;
                case StmtKind::Call:
                    noteExpr(s.callee);
                    for (const auto& a : s.args) noteExpr(a);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        noteExpr(b.term.cond);
        noteExpr(b.term.targetExpr);
        noteExpr(b.term.retVal);
        noteExpr(b.term.switchIndex);
        for (const auto& a : b.term.tailArgs) noteExpr(a);
    }
    return next;
}

// Builds the replacement statement list for `call` (a Call to `callee`'s
// address inside `caller`). Returns false — leaving `out` unused — when
// the site fails the conservative checks; the caller then keeps the call.
bool buildInlineBody(const Function& callee, const Stmt& call, bool keepA0,
                     uint32_t& nextTmp, std::vector<Stmt>& out) {
    const BasicBlock& b = callee.blocks[0];
    const int argc = call.argCount >= 0 ? std::min(call.argCount, 8)
                                     : static_cast<int>(call.args.size());
    // Registers the spliced body writes architecturally. a0 is excluded
    // when the result is dead (its defs move to temporaries instead).
    std::unordered_set<uint32_t> written;
    for (const Stmt& s : b.stmts)
        if (s.dst != rv::A0 || keepA0) written.insert(s.dst);

    const auto allocTmp = [&]() -> uint32_t {
        if (nextTmp >= 256) return rv::X0;  // tmp_ range exhausted: bail
        return CSE_REG_BASE + nextTmp++;
    };

    // Argument environment: callee a0..a7 reads observe the call's
    // argument expressions. An argument that is impure or reads a
    // register the body writes is bound to a fresh temporary evaluated
    // once, before the spliced statements.
    std::unordered_map<uint32_t, ExprPtr> env;
    const size_t nargs = std::min<size_t>(call.args.size(), 8);
    for (size_t i = 0; i < nargs; ++i) {
        if (!call.args[i]) continue;
        const uint32_t areg = rv::A0 + static_cast<uint32_t>(i);
        bool safe = isPure(call.args[i]);
        if (safe) {
            std::unordered_set<uint32_t> reads;
            collectReads(call.args[i], reads);
            for (uint32_t r : reads)
                if (written.count(r)) { safe = false; break; }
        }
        if (!safe) {
            const uint32_t t = allocTmp();
            if (t == rv::X0) return false;
            out.push_back(Stmt::makeAssign(t, call.args[i]));
            env[areg] = Expr::makeReg(t);
        } else {
            env[areg] = call.args[i];
        }
    }

    std::unordered_set<uint32_t> defined;
    // A read left after substitution must be the callee's own earlier def,
    // an argument-register slot the call contract covers (< argc), or x0.
    const auto readsOk = [&](const ExprPtr& e) {
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        for (uint32_t r : reads) {
            if (r == rv::X0) continue;
            if (env.count(r) || defined.count(r)) continue;
            int idx = -1;
            if (isArgReg(r) && argRegIndex(r, idx) && idx < argc) continue;
            return false;
        }
        return true;
    };

    for (const Stmt& s : b.stmts) {
        if (!readsOk(s.value)) return false;
        Stmt moved = s;
        moved.value = substRegEnv(s.value, env);
        if (s.dst == rv::A0 && !keepA0) {
            const uint32_t t = allocTmp();
            if (t == rv::X0) return false;
            moved.dst = t;
            env[s.dst] = Expr::makeReg(t);
        } else {
            // The register now holds the callee's value: drop any argument
            // binding so later reads observe the architectural register.
            env.erase(s.dst);
        }
        defined.insert(s.dst);
        out.push_back(std::move(moved));
    }
    if (b.term.retVal) {
        if (!readsOk(b.term.retVal)) return false;
        if (keepA0) {
            out.push_back(Stmt::makeAssign(
                rv::A0, substRegEnv(b.term.retVal, env)));
        }
    }
    return true;
}

}  // namespace

void inlineTrivialCallees(std::vector<Function>& fns) {
    if (fns.size() < 2) return;
    std::unordered_map<uint32_t, size_t> fnIndex;
    for (size_t i = 0; i < fns.size(); ++i) fnIndex[fns[i].address] = i;

    // Count every call site per target address across the whole program:
    // Call statements, tail calls, and conditional tail calls (a CondJump
    // whose target leaves the function) all consume the callee.
    std::unordered_map<uint32_t, int> sites;
    for (const auto& fn : fns) {
        std::unordered_set<uint32_t> starts;
        for (const auto& b : fn.blocks) starts.insert(b.start);
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind == Expr::Kind::Imm) {
                    ++sites[static_cast<uint32_t>(s.callee->imm)];
                }
            }
            const Terminator& t = b.term;
            if (t.kind == TermKind::TailCall) {
                ++sites[t.target];
            } else if (t.kind == TermKind::CondJump) {
                // A CondJump edge leaving the function is a conditional
                // tail call — count EACH leaving destination. argCount is
                // annotated on every CondJump, so it cannot serve as the
                // leaving-function test; membership in `starts` can.
                if (!starts.count(t.target)) ++sites[t.target];
                if (!starts.count(t.fallthrough)) ++sites[t.fallthrough];
            }
        }
    }

    // Candidate check cache: address -> shape result (dsts unused here).
    std::unordered_map<uint32_t, bool> candidateOk;
    const auto isCandidate = [&](uint32_t addr) -> bool {
        const auto it = candidateOk.find(addr);
        if (it != candidateOk.end()) return it->second;
        bool ok = false;
        const auto fi = fnIndex.find(addr);
        if (fi != fnIndex.end() && addr != 0) {
            std::set<uint32_t> dsts;
            ok = trivialInlineShape(fns[fi->second], dsts);
        }
        candidateOk[addr] = ok;
        return ok;
    };

    for (auto& fn : fns) {
        uint32_t nextTmp = nextFreeTmpReg(fn);
        for (auto& block : fn.blocks) {
            // Same lifter-provenance gate as the callee side: only splice
            // into blocks buildFunction produced (disasm is populated per
            // instruction there; hand-built IR carries none).
            const bool lifted = !block.disasm.empty();
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (const Stmt& s : block.stmts) {
                bool done = false;
                if (lifted && s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind == Expr::Kind::Imm) {
                    const uint32_t addr =
                        static_cast<uint32_t>(s.callee->imm);
                    const auto sit = sites.find(addr);
                    if (sit != sites.end() && sit->second == 1 &&
                        isCandidate(addr)) {
                        const Function& callee = fns[fnIndex[addr]];
                        std::vector<Stmt> body;
                        // resultUsed is the emitter's own liveness answer:
                        // a dead a0 result lets the body's a0 defs become
                        // temporaries instead of dead register writes.
                        if (buildInlineBody(callee, s, s.resultUsed,
                                            nextTmp, body)) {
                            for (auto& st : body) kept.push_back(std::move(st));
                            done = true;
                        }
                    }
                }
                if (!done) kept.push_back(s);
            }
            block.stmts = std::move(kept);
        }
        // No re-simplification: substituteSsa inside simplifyFunction
        // would fold single-use tmp_N definitions back into their use
        // sites, reintroducing the register captures the temporaries
        // exist to prevent. Every emitted definition is used by
        // construction, so there is no dead code to sweep either.
    }
    // Inlined callees keep their standalone definitions: the emitted
    // function set is a stable, linkable interface (the differential
    // test resolves decompiled functions by name), and the
    // stripped-vs-symbolized parity check forbids name-dependent
    // elision — a `sub_<addr>` helper must survive exactly when its
    // symbolized twin does. This matches foldConstCalls, which likewise
    // folds call sites without removing callee definitions.
}

namespace {

ExprPtr makeRawBin(BinOp op, ExprPtr lhs, ExprPtr rhs) {
    auto e = std::make_shared<Expr>();
    e->kind = Expr::Kind::Bin;
    e->binOp = op;
    e->lhs = std::move(lhs);
    e->rhs = std::move(rhs);
    return e;
}

// Recognizes makeBin's signed pow2-division expansion
//   (x + ((x >>s 31) & (d-1))) >>s k    ==    x /s d    where d = 2^k
// The (x >>s 31) & mask bias is a fingerprint only this fold produces, so
// the match is exact even on coincidental shapes. On success returns the
// dividend and the shift count k (1..31).
bool matchSarDivPow2(const ExprPtr& e, ExprPtr& dividend, int& k) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Sar) return false;
    if (!e->rhs || e->rhs->kind != Expr::Kind::Imm ||
        e->rhs->imm < 1 || e->rhs->imm > 31) return false;
    const ExprPtr& sum = e->lhs;
    if (!sum || sum->kind != Expr::Kind::Bin || sum->binOp != BinOp::Add) {
        return false;
    }
    for (int side = 0; side < 2; ++side) {
        const ExprPtr& maybeBias = side ? sum->rhs : sum->lhs;
        const ExprPtr& maybeX = side ? sum->lhs : sum->rhs;
        if (!maybeBias || maybeBias->kind != Expr::Kind::Bin ||
            maybeBias->binOp != BinOp::And) continue;
        if (!maybeBias->rhs || maybeBias->rhs->kind != Expr::Kind::Imm) continue;
        k = static_cast<int>(e->rhs->imm);
        const uint32_t d = 1u << k;
        if (static_cast<uint32_t>(maybeBias->rhs->imm) != d - 1) continue;
        const ExprPtr& inner = maybeBias->lhs;
        if (!inner || inner->kind != Expr::Kind::Bin ||
            inner->binOp != BinOp::Sar) continue;
        if (!inner->rhs || inner->rhs->kind != Expr::Kind::Imm ||
            inner->rhs->imm != 31) continue;
        if (!sameExpr(inner->lhs, maybeX)) continue;
        dividend = maybeX;
        return true;
    }
    return false;
}

struct DivRemDef {
    ExprPtr value;
    int stmtIndex = -1;  // -1 for exprs evaluated inline at the use point
};

// Follows Reg reads through same-block assign defs (bounded). Returns the
// resolved expr and the defining stmt index (-1 when the input was not a
// resolvable Reg).
std::pair<ExprPtr, int> resolveDivRemDef(const ExprPtr& e,
                                         const std::unordered_map<uint32_t, DivRemDef>& defs) {
    ExprPtr cur = e;
    int idx = -1;
    for (int depth = 0; cur && cur->kind == Expr::Kind::Reg && depth < 8; ++depth) {
        const auto it = defs.find(cur->reg);
        if (it == defs.end()) break;
        idx = it->second.stmtIndex;
        cur = it->second.value;
    }
    return {cur, idx};
}

// The Rem fold `x - (q << k) -> x % 2^k` is only valid when q provably still
// holds x / 2^k at the use point: the dividend's register reads must not be
// redefined between the quotient's def and the use, and no store/call may
// intervene (loads inside x would otherwise observe new memory).
bool divRemGapSafe(const ExprPtr& dividend, int defIdx, int useIdx,
                   const std::vector<Stmt>& stmts) {
    if (defIdx < 0) return true;  // inline expr: evaluated at the use point
    std::unordered_set<uint32_t> reads;
    collectReads(dividend, reads);
    for (int i = defIdx + 1; i < useIdx && i < static_cast<int>(stmts.size()); ++i) {
        const Stmt& s = stmts[i];
        if (s.kind == StmtKind::Store || s.kind == StmtKind::Call ||
            s.kind == StmtKind::Syscall) return false;
        if (s.kind == StmtKind::Assign && reads.count(s.dst)) return false;
    }
    return true;
}

ExprPtr foldDivRemExpr(const ExprPtr& e,
                       const std::unordered_map<uint32_t, DivRemDef>& defs,
                       int useIdx, const std::vector<Stmt>& stmts, int depth) {
    if (!e || depth > 32) return e;
    ExprPtr cur = e;
    // Post-order: fold children first so an inline expansion inside a Shl
    // operand has already become a raw Div node.
    switch (cur->kind) {
        case Expr::Kind::Bin: {
            auto l = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            auto r = foldDivRemExpr(cur->rhs, defs, useIdx, stmts, depth + 1);
            if (l != cur->lhs || r != cur->rhs) {
                auto m = std::make_shared<Expr>(*cur);
                m->lhs = std::move(l);
                m->rhs = std::move(r);
                cur = m;
            }
            break;
        }
        case Expr::Kind::Un: {
            auto l = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            if (l != cur->lhs) {
                auto m = std::make_shared<Expr>(*cur);
                m->lhs = std::move(l);
                cur = m;
            }
            break;
        }
        case Expr::Kind::Select:
        case Expr::Kind::Fma: {
            auto c = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            auto t = foldDivRemExpr(cur->rhs, defs, useIdx, stmts, depth + 1);
            auto f = foldDivRemExpr(cur->selElse, defs, useIdx, stmts, depth + 1);
            if (c != cur->lhs || t != cur->rhs || f != cur->selElse) {
                auto m = std::make_shared<Expr>(*cur);
                m->lhs = std::move(c);
                m->rhs = std::move(t);
                m->selElse = std::move(f);
                cur = m;
            }
            break;
        }
        case Expr::Kind::Load: {
            auto a = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            if (a != cur->lhs) {
                auto m = std::make_shared<Expr>(*cur);
                m->lhs = std::move(a);
                cur = m;
            }
            break;
        }
        default:
            break;
    }
    // (x + ((x >>s 31) & (d-1))) >>s k  ->  x / d
    ExprPtr dividend;
    int k = 0;
    if (matchSarDivPow2(cur, dividend, k)) {
        return makeRawBin(BinOp::Div, dividend,
                          Expr::makeImm(static_cast<int64_t>(
                              static_cast<int32_t>(1u << k))));
    }
    // x - (x / 2^k << k)  ->  x % 2^k   (quotient may be a same-block reg)
    if (cur->kind == Expr::Kind::Bin && cur->binOp == BinOp::Sub &&
        cur->rhs && cur->rhs->kind == Expr::Kind::Bin &&
        cur->rhs->binOp == BinOp::Shl && cur->rhs->rhs &&
        cur->rhs->rhs->kind == Expr::Kind::Imm &&
        cur->rhs->rhs->imm >= 1 && cur->rhs->rhs->imm <= 31) {
        const int rk = static_cast<int>(cur->rhs->rhs->imm);
        const auto resolved = resolveDivRemDef(cur->rhs->lhs, defs);
        const ExprPtr& q = resolved.first;
        if (q && q->kind == Expr::Kind::Bin && q->binOp == BinOp::Div &&
            q->rhs && q->rhs->kind == Expr::Kind::Imm) {
            const uint32_t d = static_cast<uint32_t>(q->rhs->imm);
            int lz = 0;
            while ((d >> lz) > 1) ++lz;
            if (d >= 2 && (d & (d - 1)) == 0 && lz == rk &&
                sameExpr(cur->lhs, q->lhs) &&
                divRemGapSafe(cur->lhs, resolved.second, useIdx, stmts)) {
                return makeRawBin(BinOp::Rem, cur->lhs,
                                  Expr::makeImm(static_cast<int64_t>(
                                      static_cast<int32_t>(d))));
            }
        }
    }
    return cur;
}

}  // namespace

void foldPow2DivRem(Function& fn) {
    for (auto& block : fn.blocks) {
        std::unordered_map<uint32_t, DivRemDef> defs;
        const int n = static_cast<int>(block.stmts.size());
        for (int i = 0; i < n; ++i) {
            Stmt& s = block.stmts[i];
            switch (s.kind) {
                case StmtKind::Assign:
                    s.value = foldDivRemExpr(s.value, defs, i, block.stmts, 0);
                    defs[s.dst] = {s.value, i};
                    break;
                case StmtKind::Store:
                    s.addr = foldDivRemExpr(s.addr, defs, i, block.stmts, 0);
                    s.value = foldDivRemExpr(s.value, defs, i, block.stmts, 0);
                    break;
                case StmtKind::Call:
                    s.callee = foldDivRemExpr(s.callee, defs, i, block.stmts, 0);
                    for (auto& a : s.args)
                        a = foldDivRemExpr(a, defs, i, block.stmts, 0);
                    for (auto it = defs.begin(); it != defs.end();) {
                        if (isCallerSaved(it->first)) it = defs.erase(it);
                        else ++it;
                    }
                    break;
                case StmtKind::Syscall:
                    for (auto it = defs.begin(); it != defs.end();) {
                        if (isCallerSaved(it->first)) it = defs.erase(it);
                        else ++it;
                    }
                    break;
            }
        }
        const int termIdx = n;
        Terminator& t = block.term;
        switch (t.kind) {
            case TermKind::CondJump:
                t.cond = foldDivRemExpr(t.cond, defs, termIdx, block.stmts, 0);
                break;
            case TermKind::Return:
                if (t.retVal)
                    t.retVal = foldDivRemExpr(t.retVal, defs, termIdx,
                                              block.stmts, 0);
                break;
            case TermKind::IndirectJump:
                if (t.targetExpr)
                    t.targetExpr = foldDivRemExpr(t.targetExpr, defs, termIdx,
                                                  block.stmts, 0);
                if (t.isSwitch && t.switchIndex)
                    t.switchIndex = foldDivRemExpr(t.switchIndex, defs,
                                                   termIdx, block.stmts, 0);
                break;
            case TermKind::TailCall:
                for (auto& a : t.tailArgs)
                    a = foldDivRemExpr(a, defs, termIdx, block.stmts, 0);
                break;
            default:
                break;
        }
    }
}

namespace {

// Reverse postorder / immediate-dominator helpers for
// foldGuardedElseReturn (the Structurer keeps its own private copies).
std::vector<int> geRpo(const std::vector<std::vector<int>>& adj, int entry,
                         int n) {
    std::vector<bool> seen(n + 1, false);
    std::vector<int> order;
    std::vector<std::pair<int, size_t>> stack;
    if (entry >= 0 && entry <= n) {
        seen[entry] = true;
        stack.emplace_back(entry, 0);
    }
    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        const int id = stack[top].first;
        const auto& outs = id < static_cast<int>(adj.size()) ? adj[id]
                                                           : std::vector<int>{};
        if (stack[top].second < outs.size()) {
            const int s = outs[stack[top].second++];
            if (s >= 0 && s <= n && !seen[s]) {
                seen[s] = true;
                stack.emplace_back(s, 0);
            }
        } else {
            order.push_back(id);
            stack.pop_back();
        }
    }
    std::reverse(order.begin(), order.end());
    return order;
}

std::vector<int> geDom(const std::vector<std::vector<int>>& preds, int entry,
                         const std::vector<int>& rpo) {
    const int n = static_cast<int>(preds.size());
    std::vector<int> idom(n, -1), rpoNum(n, -1);
    for (size_t i = 0; i < rpo.size(); ++i) rpoNum[rpo[i]] = static_cast<int>(i);
    if (entry >= 0 && entry < n) idom[entry] = entry;
    const auto intersect = [&](int a, int b) {
        while (a != b) {
            while (rpoNum[a] > rpoNum[b]) a = idom[a];
            while (rpoNum[b] > rpoNum[a]) b = idom[b];
        }
        return a;
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (int b : rpo) {
            if (b < 0 || b >= n || b == entry) continue;
            int newIdom = -1;
            for (int p : preds[b]) {
                if (p < 0 || p >= n || idom[p] < 0) continue;
                newIdom = newIdom < 0 ? p : intersect(newIdom, p);
            }
            if (newIdom >= 0 && idom[b] != newIdom) {
                idom[b] = newIdom;
                changed = true;
            }
        }
    }
    return idom;
}

}  // namespace

// Guarded-else elimination: `if (c) { <region reaching J> } else { return K; }`
// where J is a bare `return E` block postdominating the then-side. When E
// evaluated under the guard's outgoing register environment equals K, the
// else edge is retargeted to J — the else block's `return K` and J's
// `return E` are the same value on that path, so the redundant arm folds
// away and the structurer emits the shared tail once. This is what turns
// `if (c) { do {...} while (c); return t0; } else { return 0; }` into a
// plain `while (c) {...} return t0;` once the emitter absorbs the guard.
//
// Safety: the else block must be statement-free (its only effect was the
// return), J must postdominate the then-side (every then path reaches it),
// and the equivalence is checked by substituting the guard's must-env
// register definitions into BOTH return expressions — identical substituted
// exprs evaluate identically at the same program point, loads included.
// Redirects are applied one at a time with fresh analyses since each edge
// change can shrink successor environments.
void foldGuardedElseReturn(Function& fn) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n < 3) return;
    std::unordered_map<uint32_t, int> idAt;
    for (const auto& b : fn.blocks) idAt[b.start] = b.id;
    const auto bid = [&](uint32_t addr) -> int {
        const auto it = idAt.find(addr);
        return it == idAt.end() ? -1 : it->second;
    };
    const auto retExprOf = [](const BasicBlock& b) -> ExprPtr {
        return b.term.retVal ? b.term.retVal : Expr::makeReg(rv::A0);
    };

    for (int round = 0; round < 8; ++round) {
        std::vector<std::vector<int>> succ(n), pred(n);
        for (const auto& b : fn.blocks) {
            for (int s : b.succ) {
                if (s >= 0 && s < n) {
                    succ[b.id].push_back(s);
                    pred[s].push_back(b.id);
                }
            }
        }

        // Forward must-env: reg -> closed defining expr (pure, no register
        // reads — e.g. constants). Entries only survive when every
        // predecessor agrees (sameExpr), so a present entry proves the
        // register holds that exact value on every path. Reg-bearing or
        // impure defs are dropped: their Reg reads would denote the def
        // point's values, which a query-time env cannot reconstruct.
        using EnvMap = std::unordered_map<uint32_t, ExprPtr>;
        const auto envEq = [](const EnvMap& a, const EnvMap& b) {
            if (a.size() != b.size()) return false;
            for (const auto& [r, e] : a) {
                const auto it = b.find(r);
                if (it == b.end() || !sameExpr(e, it->second)) return false;
            }
            return true;
        };
        const auto closedExpr = [](const ExprPtr& e) {
            if (!e || !isPure(e)) return false;
            std::unordered_set<uint32_t> reads;
            collectReads(e, reads);
            return reads.empty();
        };
        std::vector<EnvMap> envIn(n), envOut(n);
        const int entry = fn.entry >= 0 && fn.entry < n ? fn.entry : 0;
        const auto rpoFwd = geRpo(succ, entry, n - 1);
        bool envStable = false;
        for (int iter = 0; iter < 4 * n + 8 && !envStable; ++iter) {
            envStable = true;
            for (int b : rpoFwd) {
                if (b < 0 || b >= n) continue;
                std::unordered_map<uint32_t, ExprPtr> in;
                if (b == entry) {
                    // params/unknowns stay absent
                } else {
                    bool first = true;
                    for (int p : pred[b]) {
                        const auto& out = envOut[p];
                        if (first) {
                            in = out;
                            first = false;
                            continue;
                        }
                        for (auto it = in.begin(); it != in.end();) {
                            const auto jt = out.find(it->first);
                            if (jt == out.end() || !sameExpr(it->second, jt->second)) {
                                it = in.erase(it);
                            } else {
                                ++it;
                            }
                        }
                    }
                }
                auto out = in;
                for (const Stmt& s : fn.blocks[b].stmts) {
                    if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                        for (uint32_t r = 0; r < 32; ++r)
                            if (isCallerSaved(r)) out.erase(r);
                        for (uint32_t r = rv::F0; r <= rv::F31; ++r)
                            if (isCallerSaved(r)) out.erase(r);
                    }
                    if (s.kind == StmtKind::Assign && s.value) {
                        // Substitute known closed values, then keep the def
                        // only if the result is itself closed — env entries
                        // must denote values valid at every use point.
                        ExprPtr sub = substRegEnv(s.value, out);
                        if (closedExpr(sub)) out[s.dst] = std::move(sub);
                        else out.erase(s.dst);
                    } else if (s.kind != StmtKind::Assign) {
                        // Store/Call/Syscall don't write registers; closed
                        // pure values are unaffected by memory or clobbers
                        // beyond the caller-saved erase above.
                    }
                }
                if (!envEq(envIn[b], in) || !envEq(envOut[b], out))
                    envStable = false;
                envIn[b] = std::move(in);
                envOut[b] = std::move(out);
            }
        }
        if (!envStable) return;  // envs did not converge; stay conservative

        // Postdominators with a virtual exit (n), mirroring the Structurer.
        const int vexit = n;
        std::vector<std::vector<int>> fsucc(n + 1), radj(n + 1), rpredsPost(n + 1);
        for (int b = 0; b < n; ++b) {
            const BasicBlock& bb = fn.blocks[b];
            bool exitsFunction = succ[b].empty();
            if (bb.term.kind == TermKind::CondJump &&
                (bid(bb.term.target) < 0 || bid(bb.term.fallthrough) < 0)) {
                exitsFunction = true;
            }
            if (bb.term.kind == TermKind::Fall && idAt.count(bb.end) == 0) {
                exitsFunction = true;
            }
            fsucc[b] = succ[b];
            if (exitsFunction) fsucc[b].push_back(vexit);
        }
        for (int b = 0; b <= n; ++b) {
            for (int s : fsucc[b]) {
                if (s >= 0 && s <= n) {
                    radj[s].push_back(b);
                    rpredsPost[b].push_back(s);
                }
            }
        }
        const auto rpoPost = geRpo(radj, vexit, n);
        const auto ipdom = geDom(rpredsPost, vexit, rpoPost);

        bool applied = false;
        for (int gi = 0; gi < n && !applied; ++gi) {
            BasicBlock& g = fn.blocks[gi];
            if (g.term.kind != TermKind::CondJump) continue;
            const int T = bid(g.term.target);
            const int F = bid(g.term.fallthrough);
            if (T < 0 || F < 0 || T == F) continue;
            const BasicBlock& fb = fn.blocks[F];
            if (!fb.stmts.empty() || fb.term.kind != TermKind::Return) continue;
            const int J = ipdom[T];
            if (J < 0 || J >= n || J == F || J == T) continue;
            const BasicBlock& jb = fn.blocks[J];
            // J must be statement-free: redirecting the else edge to J
            // makes its statements execute on a path that previously
            // returned immediately, and its return value must be evaluated
            // purely from the guard's exit env (no local redefinitions).
            if (jb.term.kind != TermKind::Return || !jb.stmts.empty()) continue;
            const ExprPtr eJ = substRegEnv(retExprOf(jb), envOut[gi]);
            const ExprPtr eF = substRegEnv(retExprOf(fb), envOut[gi]);
            if (!eJ || !eF || !sameExpr(eJ, eF)) continue;
            // Redirect the false edge F -> J and mirror it in succ.
            g.term.fallthrough = jb.start;
            for (auto& s : g.succ) {
                if (s == F) s = J;
            }
            applied = true;
        }
        if (!applied) break;
    }
}

// ---------------------------------------------------------------------------
// Constant-store-sequence -> aggregate recovery (constseq.cc, gap #4)
// ---------------------------------------------------------------------------

namespace {

// recoverFrame promotes word-sized stack slots to pseudo-registers
// 0x100 + byteDepth for byteDepth in [1, FRAME_BUDGET] (see slotReg above).
// Only Assigns to that range can be promoted stores; CSE temps (0x1000+),
// SSA splits (0x2000+), and FP regs (0x4000+) are excluded by the range.
bool isFrameSlotReg(uint32_t r) {
    return r > SLOT_REG_BASE && r <= SLOT_REG_BASE + FRAME_BUDGET;
}

// Folds a store/assign value to a 32-bit constant. The env seeds x0 -> 0
// (the register always reads as zero); every other register must already
// be an Imm/Bin-of-Imms shape — evalConst rejects loads and reg reads.
bool constInitValue(const ExprPtr& e, uint32_t& out) {
    std::unordered_map<uint32_t, uint32_t> env;
    env[rv::X0] = 0;
    return evalConst(e, env, out);
}

// One candidate element of a constant-store run. `group` selects the
// ConstInitKind: 0 = slot assign, 1 = register-based store, 2 = absolute
// store. `off` is the unified sort key — the slot dst for group 0, the
// addrBaseOffset byte offset for group 1, the absolute address for group 2.
struct ConstCand {
    int group = -1;
    int64_t off = 0;
    uint32_t width = 0;
    uint32_t value = 0;
    uint32_t dst = 0;    // group 0: the slot pseudo-register
    ExprPtr base;        // group 1: shared address root expression
    size_t stmt = 0;     // statement index inside the block
};

bool classifyConstStore(const Stmt& s, ConstCand& c) {
    if (s.kind == StmtKind::Assign && s.value && isFrameSlotReg(s.dst)) {
        uint32_t v;
        if (!constInitValue(s.value, v)) return false;
        c.group = 0;
        c.off = static_cast<int64_t>(s.dst);
        c.width = 4;
        c.value = v;
        c.dst = s.dst;
        return true;
    }
    if (s.kind == StmtKind::Store && !s.atomic && s.fpSize == 0 && s.addr &&
        s.value && (s.width == 1 || s.width == 2 || s.width == 4)) {
        uint32_t v;
        if (!constInitValue(s.value, v)) return false;
        const uint32_t mask = s.width == 1 ? 0xffu
                              : s.width == 2 ? 0xffffu : 0xffffffffu;
        v &= mask;
        auto [root, off] = addrBaseOffset(s.addr);
        if (!root) return false;
        if (root->kind == Expr::Kind::Imm) {
            const int64_t a = root->imm + off;
            if (a < 0 || a > 0xffffffffLL) return false;
            c.group = 2;
            c.off = a;
        } else if (isPure(root)) {
            c.group = 1;
            c.off = off;
            c.base = root;
        } else {
            return false;
        }
        c.width = s.width;
        c.value = v;
        return true;
    }
    return false;
}

// A candidate joins the open run only when it has the same shape; register
// stores additionally require the identical address root so `*(p+k)` runs
// never merge with `*(q+k)` runs (sameExpr is structural).
bool constCandCompatible(const ConstCand& a, const ConstCand& b) {
    if (a.group != b.group) return false;
    if (a.group == 1) return sameExpr(a.base, b.base);
    return true;
}

// Dominator info over block ids (ids are dense 0..n-1, matching the
// succ-as-index convention used by forwardStoresAcrossBlocks).
struct ConstDomInfo {
    std::vector<int> idom;
    std::vector<char> reach;
    bool ok = false;
};

ConstDomInfo constDomInfo(const Function& fn) {
    ConstDomInfo d;
    const int n = static_cast<int>(fn.blocks.size());
    if (n <= 0) return d;
    std::vector<std::vector<int>> adj(n), pred(n);
    for (const auto& b : fn.blocks) {
        if (b.id < 0 || b.id >= n) continue;
        for (int s : b.succ) {
            if (s >= 0 && s < n) {
                adj[b.id].push_back(s);
                pred[s].push_back(b.id);
            }
        }
    }
    const int entry = (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
    const std::vector<int> rpo = geRpo(adj, entry, n - 1);
    d.reach.assign(n, 0);
    for (int b : rpo)
        if (b >= 0 && b < n) d.reach[b] = 1;
    d.idom = geDom(pred, entry, rpo);
    d.ok = true;
    return d;
}

bool constDominates(const ConstDomInfo& d, int a, int b) {
    if (a == b) return true;
    if (!d.ok || a < 0 || b < 0) return false;
    const int n = static_cast<int>(d.idom.size());
    int x = b;
    for (int guard = 0; x >= 0 && x < n && guard <= n; ++guard) {
        if (x == a) return true;
        x = d.idom[x];
    }
    return false;
}

// Reads of `want` registers in one statement's explicit expressions plus
// implicit ABI slots — collectStmtReadsAll covers both; terminator reads
// are scanned by the caller over the same reg set (implicit terminator
// reads are a0..a7/fa*, never frame-slot pseudo-registers).
void collectStmtRegReads(const Stmt& s, std::unordered_set<uint32_t>& reads) {
    collectStmtReadsAll(s, reads);
}

void collectTermRegReads(const Terminator& t, std::unordered_set<uint32_t>& reads) {
    collectReads(t.cond, reads);
    collectReads(t.targetExpr, reads);
    collectReads(t.retVal, reads);
    collectReads(t.switchIndex, reads);
    for (const auto& a : t.tailArgs) collectReads(a, reads);
}

// Slot-assign regions become declaration initializers: the write moves from
// its statement position to the aggregate's declaration at function entry.
// That is only faithful when every read of every member register observes
// the written value — i.e. each read is dominated by the run block (entry
// block included) or sits inside the run block at/after firstStmt. Reads
// in unreachable blocks can never execute and are ignored. Additionally
// each member register must have exactly one definition in the function —
// the run's assign — so no earlier or later write can disagree with the
// initializer.
bool slotRegionSafe(const Function& fn, const ConstDomInfo& dom, int runBlock,
                    size_t firstStmt, const std::vector<uint32_t>& dsts) {
    if (!dom.ok) return false;
    for (uint32_t d : dsts) {
        int defs = 0;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst == d) ++defs;
            }
        }
        if (defs != 1) return false;
    }
    const std::unordered_set<uint32_t> want(dsts.begin(), dsts.end());
    const int n = static_cast<int>(fn.blocks.size());
    for (int r = 0; r < n; ++r) {
        const BasicBlock& blk = fn.blocks[r];
        const size_t ns = blk.stmts.size();
        for (size_t k = 0; k <= ns; ++k) {
            std::unordered_set<uint32_t> reads;
            if (k < ns) collectStmtRegReads(blk.stmts[k], reads);
            else collectTermRegReads(blk.term, reads);
            bool hit = false;
            for (uint32_t d : want) {
                if (reads.count(d)) { hit = true; break; }
            }
            if (!hit) continue;
            if (r == runBlock) {
                // k == ns is the terminator: it executes after every
                // statement, so only reads strictly before firstStmt are
                // unsafe (k indexes statements; the run occupies
                // [firstStmt, firstStmt + stmtCount) and cannot read dsts).
                if (k < firstStmt) return false;
            } else {
                // Unreachable blocks never execute — their reads are dead.
                if (!dom.reach[r]) continue;
                // Reachable read: the run block must dominate it so the
                // writes always happen first.
                if (!constDominates(dom, runBlock, r)) return false;
            }
        }
    }
    return true;
}

// Turns one maximal run of compatible candidates in block `bi` into
// regions. Candidates are sorted by offset and split into maximal
// exactly-tiling segments; each accepted segment becomes one
// ConstInitRegion covering a contiguous statement range.
void collectConstRegions(const Function& fn, const ConstDomInfo& dom,
                         const ElfFile& elf, int bi,
                         std::vector<ConstCand>& elems,
                         std::vector<ConstInitRegion>& out) {
    if (elems.empty()) return;
    std::sort(elems.begin(), elems.end(),
              [](const ConstCand& a, const ConstCand& b) { return a.off < b.off; });

    // Partition into offset-contiguous tiles: a tile extends while the next
    // element starts exactly where the previous one ended (no gaps, no
    // overlaps — mixed 1/2/4-byte widths tile by bytes).
    struct Tile {
        std::vector<size_t> members;  // indices into elems
        int64_t lo = 0, hi = 0;       // covered byte range [lo, hi)
    };
    std::vector<Tile> tiles;
    for (size_t k = 0; k < elems.size();) {
        Tile t;
        t.lo = elems[k].off;
        t.hi = elems[k].off + elems[k].width;
        t.members.push_back(k);
        ++k;
        while (k < elems.size() && elems[k].off == t.hi) {
            t.hi = elems[k].off + elems[k].width;
            t.members.push_back(k);
            ++k;
        }
        tiles.push_back(std::move(t));
    }

    for (size_t ti = 0; ti < tiles.size(); ++ti) {
        const Tile& t = tiles[ti];
        const int64_t span = t.hi - t.lo;
        if (t.members.size() < 2 || span < 4 || span > 4096) continue;

        // The tile's statements must form one contiguous range containing
        // no statement that belongs to a different tile — the region is
        // expressed as [firstStmt, firstStmt + stmtCount).
        size_t sLo = elems[t.members.front()].stmt;
        size_t sHi = sLo;
        for (size_t m : t.members) {
            sLo = std::min(sLo, elems[m].stmt);
            sHi = std::max(sHi, elems[m].stmt);
        }
        if (sHi - sLo + 1 != t.members.size()) continue;
        std::unordered_set<size_t> mine;
        for (size_t m : t.members) mine.insert(elems[m].stmt);
        bool enclosedForeign = false;
        for (size_t s = sLo; s <= sHi; ++s) {
            if (!mine.count(s)) { enclosedForeign = true; break; }
        }
        if (enclosedForeign) continue;

        ConstInitRegion region;
        region.block = bi;
        region.firstStmt = sLo;
        region.stmtCount = sHi - sLo + 1;
        const int group = elems[t.members.front()].group;
        region.kind = group == 0 ? ConstInitKind::SlotAssigns
                       : group == 1 ? ConstInitKind::RegStores
                                    : ConstInitKind::AbsStores;
        region.baseOffset = t.lo;
        if (group == 1) region.baseExpr = elems[t.members.front()].base;

        // Pack the little-endian image and the element list.
        region.bytes.assign(static_cast<size_t>(span), 0);
        std::vector<uint32_t> dsts;
        bool reject = false;
        for (size_t m : t.members) {
            const ConstCand& e = elems[m];
            ConstInitElem ie;
            ie.offset = e.off - t.lo;
            ie.width = e.width;
            ie.value = e.value;
            ie.dst = e.dst;
            region.elems.push_back(ie);
            for (uint32_t b = 0; b < e.width; ++b)
                region.bytes[static_cast<size_t>(e.off - t.lo) + b] =
                    static_cast<uint8_t>(e.value >> (8 * b));
            if (group == 0) dsts.push_back(e.dst);
            if (group == 2) {
                const uint32_t a = static_cast<uint32_t>(e.off);
                if (elf.isExecutableAddress(a) ||
                    elf.isReadOnlyData(a, e.width)) {
                    reject = true;
                    break;
                }
            }
        }
        if (reject) continue;

        if (group == 0) {
            if (!slotRegionSafe(fn, dom, bi, sLo, dsts)) continue;
            region.baseOffset = t.lo;  // smallest member dst (reference)
        }
        out.push_back(std::move(region));
    }
}

}  // namespace

std::vector<ConstInitRegion> recoverConstInitRegions(const Function& fn,
                                                     const ElfFile& elf) {
    std::vector<ConstInitRegion> out;
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return out;

    // Lazily computed dominator info — only slot-assign candidates need it.
    ConstDomInfo dom;
    bool domTried = false;

    for (int bi = 0; bi < n; ++bi) {
        const auto& stmts = fn.blocks[bi].stmts;
        for (size_t i = 0; i < stmts.size();) {
            ConstCand first;
            if (!classifyConstStore(stmts[i], first)) { ++i; continue; }
            first.stmt = i;
            // Maximal run of compatible candidates.
            std::vector<ConstCand> run{first};
            size_t j = i + 1;
            for (; j < stmts.size(); ++j) {
                ConstCand e;
                if (!classifyConstStore(stmts[j], e)) break;
                if (!constCandCompatible(run.front(), e)) break;
                e.stmt = j;
                run.push_back(std::move(e));
            }
            // Only slot candidates need dominators; check cheaply first.
            bool needsDom = false;
            for (const auto& e : run)
                if (e.group == 0) { needsDom = true; break; }
            if (needsDom && !domTried) {
                dom = constDomInfo(fn);
                domTried = true;
            }
            collectConstRegions(fn, dom, elf, bi, run, out);
            i = j;
        }
    }
    return out;
}

std::vector<ConstInitRegion> applyConstInitRecovery(Function& fn,
                                                   const ElfFile& elf) {
    std::vector<ConstInitRegion> regions = recoverConstInitRegions(fn, elf);
    if (regions.empty()) return regions;

    // Erase covered statement ranges. Regions were collected in block order
    // and stmt order, so per block the ranges are already sorted; erase
    // back-to-front to keep earlier indices valid.
    std::unordered_map<int, std::vector<std::pair<size_t, size_t>>> byBlock;
    for (const auto& r : regions)
        byBlock[r.block].push_back({r.firstStmt, r.firstStmt + r.stmtCount});
    for (auto& [bi, ranges] : byBlock) {
        if (bi < 0 || bi >= static_cast<int>(fn.blocks.size())) continue;
        auto& stmts = fn.blocks[bi].stmts;
        std::sort(ranges.begin(), ranges.end());
        for (auto it = ranges.rbegin(); it != ranges.rend(); ++it) {
            const size_t lo = it->first, hi = std::min(it->second, stmts.size());
            if (lo < hi) stmts.erase(stmts.begin() + lo, stmts.begin() + hi);
        }
    }
    return regions;
}

}  // namespace dc
